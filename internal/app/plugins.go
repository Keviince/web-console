package app

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
)

// Only these presentation fields cross the portal API. Credentials, runtime
// hooks and upstream session state are deliberately outside this type.
type pluginInfo struct {
	ID              string         `json:"id"`
	Label           string         `json:"label"`
	Mode            string         `json:"mode"`
	Icon            string         `json:"icon"`
	Entry           string         `json:"entry"`
	Description     string         `json:"description,omitempty"`
	Hint            string         `json:"hint,omitempty"`
	FixedUser       string         `json:"fixedUser,omitempty"`
	NoUserColon     bool           `json:"noUserColon,omitempty"`
	UserPlaceholder string         `json:"userPlaceholder,omitempty"`
	SecretLabel     string         `json:"secretLabel,omitempty"`
	Options         []pluginOption `json:"options,omitempty"`
}

// Options are public, finite choices. Arbitrary text (especially secrets)
// must never be put in the unencrypted service config.
type pluginOption struct {
	Key     string         `json:"key"`
	Label   string         `json:"label"`
	Hint    string         `json:"hint,omitempty"`
	Choices []pluginChoice `json:"choices"` // first choice is the default
}
type pluginChoice struct {
	Value string `json:"value"`
	Label string `json:"label"`
}

const (
	modeAuto   = "auto"
	modeManual = "manual"
	modeLink   = "link"
)

type devicePlugin struct {
	Info      pluginInfo
	Order     int
	Adapter   deviceAdapter
	Normalize func(*Service, *url.URL) error
	Preflight func(context.Context, *http.Client, Service) error
	Proxy     proxyHooks
}

// Hooks are stateless and shared by all requests. Prepare runs once after
// origin checks. Apply and Capture run per upstream attempt, Modify only on
// the final response. A missing CanRetry means never replay a request.
type proxyHooks struct {
	ManualEntry          string
	Clear                func(*http.Client, Service)
	Internal             func(*App, http.ResponseWriter, *http.Request, Service, *gatewaySession) bool
	Prepare              func(*App, http.ResponseWriter, *http.Request, Service, *gatewaySession) (*http.Request, error)
	Rewrite              func(*http.Request)
	ForwardAuthorization bool
	PrivateCookie        string
	SessionCookie        string
	IsLogout             func(*http.Request) bool
	CanRetry             func(*http.Request) bool
	Apply                func(*http.Request, Service, *gatewaySession)
	Capture              func(*http.Response, Service, *gatewaySession) error
	Modify               func(*http.Response, Service, *gatewaySession, string) error
	BrowserCookie        func(*http.Cookie) bool
	Publish              func(*App, http.Header, Service, *gatewaySession, *url.URL)
}

type pluginRegistry map[string]*devicePlugin

var builtins = pluginRegistry{}
var pluginKey = regexp.MustCompile("^[a-z][a-z0-9_-]{0,63}$")
var errPluginUnavailable = errors.New("设备插件不可用，请检查当前版本是否包含该插件")

// Compiled plugins are registered during package initialization. Runtime
// installs publish a separate, immutable snapshot for each Store.
func registerPlugin(p devicePlugin) {
	if _, reserved := deviceDefaults[p.Info.ID]; reserved || customID(p.Info.ID) {
		panic("reserved runtime plugin ID: " + p.Info.ID)
	}
	if err := builtins.add(p); err != nil {
		panic(err)
	}
}

func (registry pluginRegistry) add(p devicePlugin) error {
	info := p.Info
	if !pluginKey.MatchString(info.ID) || info.ID == "all" || strings.TrimSpace(info.Label) == "" || registry[info.ID] != nil {
		return fmt.Errorf("invalid or duplicate device plugin %q", info.ID)
	}
	if !validEntry(info.Entry) || (p.Proxy.ManualEntry != "" && !validEntry(p.Proxy.ManualEntry)) {
		return fmt.Errorf("invalid entry for %s", info.ID)
	}
	switch info.Mode {
	case modeAuto:
		if p.Adapter == nil || (info.SecretLabel != "" && info.FixedUser == "") {
			return fmt.Errorf("incomplete authentication for %s", info.ID)
		}
	case modeManual, modeLink:
		if p.Adapter != nil || info.FixedUser != "" || info.SecretLabel != "" {
			return fmt.Errorf("unexpected credentials for %s", info.ID)
		}
	default:
		return fmt.Errorf("invalid mode for %s", info.ID)
	}
	keys := map[string]bool{}
	for _, opt := range info.Options {
		if !pluginKey.MatchString(opt.Key) || keys[opt.Key] || opt.Label == "" || len(opt.Choices) == 0 {
			return fmt.Errorf("invalid option for %s: %q", info.ID, opt.Key)
		}
		keys[opt.Key] = true
		seen := map[string]bool{}
		for _, c := range opt.Choices {
			if c.Value == "" || c.Label == "" || seen[c.Value] {
				return fmt.Errorf("invalid choice for %s.%s", info.ID, opt.Key)
			}
			seen[c.Value] = true
		}
	}
	registry[info.ID] = &p
	return nil
}

func (registry pluginRegistry) catalog() []pluginInfo {
	items := make([]pluginInfo, 0, len(registry))
	for _, p := range registry {
		items = append(items, p.Info)
	}
	slices.SortFunc(items, func(a, b pluginInfo) int {
		if d := cmp.Compare(registry[a.ID].Order, registry[b.ID].Order); d != 0 {
			return d
		}

		return strings.Compare(a.ID, b.ID)
	})
	return items
}

func (p *devicePlugin) validateOptions(s *Service) error {
	legacy := s.TPLinkProtocol
	s.TPLinkProtocol = ""
	values := make(map[string]string, len(p.Info.Options))
	for _, opt := range p.Info.Options {
		value, ok := s.Options[opt.Key]
		// Read the old API field only if the plugin declares that option.
		if opt.Key == "tplink-protocol" && legacy != "" {
			if ok && legacy != value {
				return errors.New("TP-Link 协议配置不一致")
			}
			value, ok = legacy, true
		}
		if !ok {
			value = opt.Choices[0].Value
		}
		if !slices.ContainsFunc(opt.Choices, func(c pluginChoice) bool { return c.Value == value }) {
			return fmt.Errorf("%s的选项无效", opt.Label)
		}
		values[opt.Key] = value
	}
	for key := range s.Options {
		if _, ok := values[key]; !ok {
			return errors.New("设备包含不支持的插件选项")
		}
	}
	// Preserve the on-disk representation for old clients.
	if v, ok := values["tplink-protocol"]; ok {
		s.TPLinkProtocol = v
		delete(values, "tplink-protocol")
	}
	s.Options = nil
	if len(values) > 0 {
		s.Options = values
	}
	return nil
}

func (registry pluginRegistry) storesCredentials(kind string) bool {
	p := registry[kind]
	return p != nil && p.Info.Mode == modeAuto
}

func (registry pluginRegistry) manualEntry(s Service) string {
	if p := registry[s.Type]; p != nil && p.Proxy.ManualEntry != "" {
		return p.Proxy.ManualEntry
	}
	return s.EntryPath
}
