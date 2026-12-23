package app

import (
	"bytes"
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
)

// These are distribution files, not a second live registry. Once installed,
// only the SQLite copy controls a device, including after an upgrade.
//
//go:embed devices/*.lua
var packages embed.FS

var deviceDefaults = readDevicePackages()

func readDevicePackages() map[string]pluginManifest {
	entries, err := packages.ReadDir("devices")
	if err != nil {
		panic(err)
	}
	result := map[string]pluginManifest{}
	for _, entry := range entries {
		data, err := packages.ReadFile("devices/" + entry.Name())
		if err != nil {
			panic(err)
		}
		header, script, ok := bytes.Cut(bytes.TrimPrefix(data, []byte("--[[")), []byte("]]"))
		var m pluginManifest
		d := json.NewDecoder(bytes.NewReader(header))
		d.DisallowUnknownFields()
		if !ok || d.Decode(&m) != nil || d.Decode(new(any)) != io.EOF || m.ID+".lua" != entry.Name() || m.Protocol == nil || customID(m.ID) || m.Auth.Script != "" {
			panic("invalid device package: " + entry.Name())
		}
		m.Auth.Script = strings.TrimSpace(string(script))
		result[m.ID] = m
	}
	return result
}

func customID(id string) bool { return strings.HasPrefix(id, "custom-") && len(id) > len("custom-") }

// Keep the install marker even on uninstall. One transaction also protects
// existing services during the first upgrade from compiled adapters.
func (s *Store) seedDevices() error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.Exec("CREATE TABLE IF NOT EXISTS device_plugin_seeds (id TEXT PRIMARY KEY)"); err != nil {
		return err
	}
	for id, m := range deviceDefaults {
		result, err := tx.Exec("INSERT OR IGNORE INTO device_plugin_seeds(id) VALUES(?)", id)
		if err != nil {
			return err
		}
		n, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if n == 0 {
			continue
		}
		if _, err = m.compile(); err != nil {
			return fmt.Errorf("安装 %s: %w", id, err)
		}
		raw, err := json.Marshal(m)
		if err != nil {
			return err
		}
		if _, err = tx.Exec("INSERT OR IGNORE INTO device_plugins(id,manifest,enabled,revision) VALUES(?,?,1,?)", id, raw, token()); err != nil {
			return err
		}
	}
	return tx.Commit()
}

type protocolSpec struct {
	Bridge          string            `json:"bridge"`
	Routes          map[string]string `json:"routes"`
	Order           int               `json:"order,omitempty"`
	UserPlaceholder string            `json:"userPlaceholder,omitempty"`
	SecretLabel     string            `json:"secretLabel,omitempty"`
	Options         []pluginOption    `json:"options,omitempty"`
	Hooks           []string          `json:"hooks,omitempty"`
}

type protocolAdapter struct {
	*protocolSpec
	code  loginRecipe
	clear func(*http.Client, Service)
}

func (m pluginManifest) compileProtocol() (*devicePlugin, error) {
	spec := m.Protocol
	if spec == nil || m.Auth.Type != "lua" || m.Auth != (loginRecipe{Type: "lua", Script: m.Auth.Script}) ||
		m.Auth.Script == "" || len(m.Auth.Script) > 16<<10 || strings.ContainsRune(m.Auth.Script, 0) ||
		!validEntry(m.Entry) || len(m.Entry) > 1024 || len(spec.Routes) > 12 || len(spec.Options) > 12 || spec.Order < 0 || spec.Order > 999 ||
		len(spec.UserPlaceholder) > 128 || len(spec.SecretLabel) > 90 {
		return nil, errors.New("请检查第二版插件的入口、协议声明和 Lua 源码")
	}
	if !customID(m.ID) {
		original, ok := deviceDefaults[m.ID]
		if !ok || spec.Bridge != original.Protocol.Bridge {
			return nil, errors.New("新增插件须使用 custom- 前缀，原设备类型不能更换协议桥接")
		}
	}
	for key, path := range spec.Routes {
		if !pluginKey.MatchString(key) || !validRecipePath(path) {
			return nil, errors.New("协议请求必须使用设备内的固定路径")
		}
	}
	if spec.Routes["check"] == "" || (spec.Bridge != "management" && spec.Routes["login"] == "") {
		return nil, errors.New("缺少登录或检查路径")
	}
	if spec.Bridge == "slp" && (spec.Routes["page"] == "" || spec.Routes["parameters"] == "" || spec.Routes["check"] != "/ds") {
		return nil, errInvalidRecipe
	}
	if spec.Bridge == "luci-stok" && spec.Routes["page"] == "" {
		return nil, errInvalidRecipe
	}
	if spec.Bridge == "vim-soap" && spec.Routes["check"] != "/sdk" {
		return nil, errInvalidRecipe
	}
	if spec.Bridge == "management" && !strings.HasPrefix(spec.Routes["check"], "/v8/management/") {
		return nil, errInvalidRecipe
	}
	a := protocolAdapter{protocolSpec: spec, code: m.Auth}
	p := devicePlugin{
		Info: pluginInfo{ID: m.ID, Label: m.Label, Icon: m.Icon, Mode: modeAuto, Entry: m.Entry,
			FixedUser: m.FixedUser, Description: m.Description, Hint: m.Hint, Options: spec.Options,
			UserPlaceholder: spec.UserPlaceholder, SecretLabel: spec.SecretLabel},
		Order: spec.Order,
	}
	if p.Order == 0 {
		p.Order = 105
	}
	if err := a.bindProxy(&p); err != nil {
		return nil, err
	}
	a.clear = p.Proxy.Clear
	p.Adapter = a
	registry := pluginRegistry{}
	if err := registry.add(p); err != nil {
		return nil, err
	}
	return registry[m.ID], nil
}

// The proxy binds only reviewed transformations. A package cannot inject
// arbitrary browser code or opt a write request into authentication retries.
func (a protocolAdapter) bindProxy(p *devicePlugin) error {
	switch a.Bridge {
	case "cookies":
		p.Proxy = proxyHooks{CanRetry: safeRequest, Publish: publishAuthCookies}
	case "jwt-cookie":
		p.Proxy = nanoProxy()
	case "private-cookie":
		p.Proxy = bliProxy()
	case "kvmd":
		p.Proxy = glProxy()
	case "pve-ticket":
		p.Proxy = pveProxy()
	case "vim-soap":
		p.Proxy = esxiProxy()
	case "slp":
		p.Normalize = normalizeTPLink
		p.Proxy = slpProxy(a)
	case "luci-stok":
		p.Proxy = miProxy(a)
	case "management":
		p.Proxy = managementProxy()
	case "bearer":
		p.Proxy = webProxyHooks()
		p.Proxy.Apply = headerAdapter{}.apply
	default:
		return errors.New("未知的协议桥接类型")
	}
	if err := a.attachHooks(&p.Proxy); err != nil {
		return err
	}
	if path := a.Routes["preflight"]; path != "" {
		p.Preflight = func(ctx context.Context, c *http.Client, s Service) error {
			if !strings.HasPrefix(s.UpstreamURL, "http://") {
				return nil
			}
			resp, err := call(ctx, c, "GET", s.UpstreamURL+path, nil)
			if err != nil {
				return err
			}
			finish(resp)
			return nil
		}
	}
	return nil
}
