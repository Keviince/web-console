package app

import (
	"context"
	"errors"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"path"
	"regexp"
	"strings"
)

// A manifest describes a bounded sequence of operations on the configured
// device. Only Lua hooks can compute custom fields. The host owns all I/O.
type pluginManifest struct {
	SchemaVersion int           `json:"schemaVersion"`
	ID            string        `json:"id"`
	Version       string        `json:"version"`
	Label         string        `json:"label"`
	Icon          string        `json:"icon"`
	Entry         string        `json:"entry"`
	Description   string        `json:"description,omitempty"`
	Hint          string        `json:"hint,omitempty"`
	FixedUser     string        `json:"fixedUser,omitempty"`
	Protocol      *protocolSpec `json:"protocol,omitempty"`
	Auth          loginRecipe   `json:"auth"`
}

type loginRecipe struct {
	Script        string `json:"script,omitempty"`
	Encoding      string `json:"encoding,omitempty"`
	ChallengePath string `json:"challengePath,omitempty"`
	Type          string `json:"type"`
	LoginPath     string `json:"loginPath,omitempty"`
	CheckPath     string `json:"checkPath,omitempty"`
	UsernameField string `json:"usernameField,omitempty"`
	PasswordField string `json:"passwordField,omitempty"`
	SessionCookie string `json:"sessionCookie,omitempty"`
	TokenField    string `json:"tokenField,omitempty"`
}

var errInvalidRecipe = errors.New("请检查插件的认证方式、登录路径、会话字段和检查路径")
var recipeField = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_-]{0,63}$`)
var recipeVersion = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$`)
var recipeBearer = regexp.MustCompile(`^[a-zA-Z0-9._~+/-]+=*$`)
var recipePath = regexp.MustCompile(`^/[A-Za-z0-9/._~-]*$`)

func validRecipePath(raw string) bool {
	if len(raw) > 512 || !recipePath.MatchString(raw) || !validEntry(raw) || strings.Contains(raw, "//") {
		return false
	}
	return raw == "/" || path.Clean(raw) == strings.TrimSuffix(raw, "/") && raw != "/__webconsole"
}

func (m pluginManifest) compile() (*devicePlugin, error) {
	if !pluginKey.MatchString(m.ID) || builtins[m.ID] != nil {
		return nil, errors.New("插件 ID 无效或与内置类型冲突")
	}
	if m.SchemaVersion != 2 && (m.SchemaVersion != 1 || m.Protocol != nil || !customID(m.ID)) {
		return nil, errors.New("插件须使用 schemaVersion 1 和 custom- 开头的唯一小写 ID")
	}
	if !recipeVersion.MatchString(m.Version) || strings.TrimSpace(m.Label) == "" || len(m.Label) > 90 || len(m.Description) > 360 || len(m.Hint) > 600 || len(m.FixedUser) > 128 || strings.ContainsAny(m.FixedUser, "\r\n") {
		return nil, errors.New("请检查插件版本、名称、说明和固定账号")
	}
	switch m.Icon {
	case "monitor", "network", "server", "lock", "link":
	default:
		return nil, errors.New("不支持的插件图标")
	}
	if m.SchemaVersion == 2 {
		return m.compileProtocol()
	}
	// Entry may contain a hash route. Only bare local paths may receive
	// credentials or be used for automated session checks.
	entry, _, _ := strings.Cut(m.Entry, "#")
	if len(m.Entry) > 1024 || !validEntry(m.Entry) || !validRecipePath(entry) {
		return nil, errors.New("入口必须是设备内的绝对路径，例如 /admin/")
	}
	a := m.Auth
	p := devicePlugin{Order: 105, Info: pluginInfo{
		ID: m.ID, Label: m.Label, Entry: m.Entry, Icon: m.Icon, Description: m.Description,
		Hint: m.Hint, Mode: modeAuto, FixedUser: m.FixedUser,
	}, Proxy: webProxyHooks()}
	switch a.Type {
	case "manual", "basic":
		if a != (loginRecipe{Type: a.Type}) {
			return nil, errInvalidRecipe
		}
		if a.Type == "manual" {
			if m.FixedUser != "" {
				return nil, errInvalidRecipe
			}
			p.Info.Mode = modeManual
		} else {
			basic := headerAdapter{}
			p.Info.NoUserColon = true
			p.Adapter = basic
			p.Proxy.Apply = basic.apply
		}
	case "form", "json", "lua":
		if !validRecipePath(a.LoginPath) || !validRecipePath(a.CheckPath) {
			return nil, errInvalidRecipe
		}
		if a.Type == "lua" {
			if (a.Encoding != "json" && a.Encoding != "form") || a.UsernameField != "" || a.PasswordField != "" || a.TokenField != "" ||
				(a.ChallengePath != "" && !validRecipePath(a.ChallengePath)) || a.Script == "" || len(a.Script) > 16<<10 {
				return nil, errInvalidRecipe
			}
		} else if a.Script != "" || a.Encoding != "" || a.ChallengePath != "" ||
			!recipeField.MatchString(a.UsernameField) || !recipeField.MatchString(a.PasswordField) || a.UsernameField == a.PasswordField ||
			(a.SessionCookie == "") == (a.TokenField == "") {
			return nil, errInvalidRecipe
		}
		if a.SessionCookie != "" {
			if !recipeField.MatchString(a.SessionCookie) || internalCookie(a.SessionCookie) {
				return nil, errInvalidRecipe
			}
			p.Proxy.PrivateCookie = a.SessionCookie
		} else {
			if len(a.TokenField) > 128 {
				return nil, errInvalidRecipe
			}
			if a.Type != "lua" {
				for _, part := range strings.Split(a.TokenField, ".") {
					if !recipeField.MatchString(part) {
						return nil, errInvalidRecipe
					}
				}
			}
			p.Proxy.Apply = headerAdapter{}.apply
		}
		p.Adapter = a
		p.Proxy.Clear = a.clear
	default:
		return nil, errors.New("认证类型须为 manual、basic、form、json 或 lua")
	}
	registry := pluginRegistry{}
	if err := registry.add(p); err != nil {
		return nil, err
	}
	return registry[m.ID], nil
}

// Login and Check never follow redirects, even within the device. Accept
// only the configured cookie or JSON token, not arbitrary upstream cookies.
func recipeClient(c *http.Client) *http.Client {
	probe := *c
	probe.Jar = nil
	probe.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &probe
}

func (a loginRecipe) Login(ctx context.Context, c *http.Client, s Service, cred Credentials) error {
	client := recipeClient(c)
	target := s.UpstreamURL + a.LoginPath
	var resp *http.Response
	var err error
	fields := map[string]string{a.UsernameField: cred.Username, a.PasswordField: cred.Password}
	encoding := a.Type
	if a.Type == "lua" {
		encoding = a.Encoding
		var challenge any
		if a.ChallengePath != "" {
			// Carry same-device pre-login cookies only into this login.
			client.Jar, _ = cookiejar.New(nil)
			res, err := call(ctx, client, "GET", s.UpstreamURL+a.ChallengePath, nil)
			if err != nil {
				return err
			}
			if res.StatusCode < 200 || res.StatusCode >= 300 {
				finish(res)
				if res.StatusCode == 429 {
					return errNativeRateLimit
				}
				return errNativeProtocol
			}
			if err := nativeJSON(res, &challenge); err != nil {
				return err
			}
		}
		result, err := a.runScript("login", cred.Username, cred.Password, challenge)
		if err != nil {
			return err
		}
		fields = result.(map[string]string)
	}
	if encoding == "form" {
		form := url.Values{}
		for k, v := range fields {
			form.Set(k, v)
		}
		resp, err = call(ctx, client, "POST", target, form)
	} else {
		req, buildErr := http.NewRequestWithContext(ctx, "POST", target, nil)
		if buildErr != nil {
			return errNativeProtocol
		}
		resp, err = nativeJSONCall(req, client, fields)
	}
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == 429 {
		return errNativeRateLimit
	}
	redirect := resp.StatusCode == 302 || resp.StatusCode == 303
	if resp.StatusCode < 200 || resp.StatusCode >= 300 && !(redirect && a.SessionCookie != "") {
		return errLogin
	}
	if a.SessionCookie != "" {
		for _, cookie := range resp.Cookies() {
			if cookie.Name == a.SessionCookie && cookie.Value != "" && cookie.MaxAge >= 0 {
				c.Jar.SetCookies(resp.Request.URL, []*http.Cookie{cookie})
				return nil
			}
		}
		return errLogin
	}
	var data any
	if err := readNativeJSON(resp.Body, &data); err != nil {
		return err
	}
	if a.Type == "lua" {
		data, err = a.runScript("token", data)
		if err != nil {
			return err
		}
	} else {
		for _, part := range strings.Split(a.TokenField, ".") {
			obj, ok := data.(map[string]any)
			if !ok {
				return errLogin
			}
			data = obj[part]
		}
	}
	value, ok := data.(string)
	if !ok || len(value) > 2048 || !recipeBearer.MatchString(value) {
		return errLogin
	}
	saveNativeSession(c, s, nativeAuth{Token: "Bearer " + value})
	return nil
}

func (a loginRecipe) Check(ctx context.Context, c *http.Client, s Service) error {
	r, err := http.NewRequestWithContext(ctx, "GET", s.UpstreamURL+a.CheckPath, nil)
	if err != nil {
		return errNativeProtocol
	}
	if a.SessionCookie != "" {
		for _, cookie := range c.Jar.Cookies(r.URL) {
			if cookie.Name == a.SessionCookie {
				r.AddCookie(cookie)
				break
			}
		}
		if r.Header.Get("Cookie") == "" {
			return errNeedsLogin
		}
	} else {
		token := nativeSession(c, s).Token
		if token == "" {
			return errNeedsLogin
		}
		r.Header.Set("Authorization", token)
	}
	resp, err := recipeClient(c).Do(r)
	if err != nil {
		return connectionError(err)
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case 401, 403:
		return errNeedsLogin
	case 429:
		return errNativeRateLimit
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return errNativeProtocol
	}
	if a.Type == "lua" {
		var data any
		if err := readNativeJSON(resp.Body, &data); err != nil {
			return err
		}
		valid, err := a.runScript("check", data)
		if err != nil {
			return err
		}
		if !valid.(bool) {
			return errNeedsLogin
		}
	}
	return nil
}

func (a loginRecipe) clear(c *http.Client, s Service) {
	if a.SessionCookie == "" {
		clearNativeSession(c, s)
		return
	}
	u, _ := url.Parse(s.UpstreamURL + a.CheckPath)
	for dir := u.Path; ; dir = path.Dir(dir) {
		c.Jar.SetCookies(u, []*http.Cookie{{Name: a.SessionCookie, Path: dir, MaxAge: -1}})
		if dir == "/" {
			break
		}
		c.Jar.SetCookies(u, []*http.Cookie{{Name: a.SessionCookie, Path: dir + "/", MaxAge: -1}})
	}
}
func (a loginRecipe) Logout(_ context.Context, c *http.Client, s Service) error {
	a.clear(c, s)
	return nil
}
func (loginRecipe) Expired(resp *http.Response) bool { return resp.StatusCode == 401 }
