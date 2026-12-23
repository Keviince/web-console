package app

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
)

func (a protocolAdapter) Login(ctx context.Context, c *http.Client, s Service, cred Credentials) error {
	err := a.run(ctx, c, s, "login", cred)
	if err != nil && a.Bridge == "private-cookie" {
		clearBlikvmSession(c, s)
	}
	return err
}

func (a protocolAdapter) Check(ctx context.Context, c *http.Client, s Service) error {
	return a.run(ctx, c, s, "check", Credentials{})
}

func (a protocolAdapter) Logout(ctx context.Context, c *http.Client, s Service) error {
	if a.clear != nil {
		defer a.clear(c, s)
	} else {
		defer clearNativeSession(c, s)
	}
	return a.run(ctx, c, s, "logout", Credentials{})
}

func (a protocolAdapter) detect(ctx context.Context, c *http.Client, s Service) error {
	result, err := a.code.runModule(true, "detect")
	if err != nil {
		return err
	}
	cmd := result.(protocolAction)
	path := a.Routes[cmd.Route]
	if path == "" || (cmd.Op != "slp-page" && cmd.Op != "get") || cmd.Route == "login" || cmd.Route == "logout" {
		return errLuaRun
	}
	var flags map[string]any
	if cmd.Op == "slp-page" {
		flags, err = a.routerChallenge(ctx, c, s, Credentials{}, cmd.Op, path)
	} else {
		flags, err = a.request(ctx, c, s, "detect", cmd, path)
	}
	if err != nil {
		return err
	}
	result, err = a.code.runModule(true, "detect", flags)
	if err != nil {
		return err
	}
	if result.(protocolAction).Op != "ok" {
		return errNativeProtocol
	}
	return nil
}

// Each step runs in a new VM, with no I/O or suspended VM while waiting
// for the device. Never submit the saved password twice in a single run.
func (a protocolAdapter) run(ctx context.Context, c *http.Client, s Service, stage string, cred Credentials) error {
	if stage == "login" && slices.Contains(a.Hooks, "detect") {
		if err := a.detect(ctx, c, s); err != nil {
			return err
		}
	}
	options := map[string]any{}
	for k, v := range s.Options {
		options[k] = v
	}
	if s.TPLinkProtocol != "" {
		options["tplink-protocol"] = s.TPLinkProtocol
	}
	last := ""
	var reply any
	var soap nativeAuth
	var form loginForm
	sent := false
	for range 8 {
		if err := ctx.Err(); err != nil {
			return err
		}
		result, err := a.code.runModule(true, stage, last, reply, cred.Username, cred.Password, options)
		if err != nil {
			return err
		}
		cmd := result.(protocolAction)
		switch cmd.Op {
		case "ok":
			if stage == "login" {
				if a.Bridge == "vim-soap" {
					if soap.Token == "" {
						return errNativeProtocol
					}
					saveNativeSession(c, s, soap)
					return nil
				}
				return a.save(c, s, cred, cmd)
			}
			return nil
		case "expired":
			return errNeedsLogin
		case "denied":
			return errLogin
		case "interactive":
			return a.failure(errNativeInteractive)
		case "protocol":
			return a.failure(errNativeProtocol)
		case "limited":
			if a.Bridge == "jwt-cookie" {
				retry := 5 * time.Minute
				if cmd.Retry > 0 {
					retry = time.Duration(min(cmd.Retry, 86400)) * time.Second
				}
				return &nanoRateLimitError{retry: retry}
			}
			return a.failure(errNativeRateLimit)
		case "uninitialized":
			return errors.New("设备尚未初始化，请先在原页面设置管理员密码")
		case "account":
			return errors.New("请使用设备指定的管理员账号")
		case "verify":
			if stage != "login" {
				return errLuaRun
			}
			if err := a.save(c, s, cred, cmd); err != nil {
				return err
			}
			return a.Check(ctx, c, s)
		}
		if stage == "logout" {
			if a.Bridge == "vim-soap" && cmd.Op == "soap-logout" {
				return vimLogout(ctx, c, s)
			}
			path := a.Routes["logout"]
			if path == "" || (cmd.Op != "get" && cmd.Op != "post") {
				return errLuaRun
			}
			resp, err := call(ctx, c, strings.ToUpper(cmd.Op), s.UpstreamURL+path, nil)
			if err == nil {
				finish(resp)
			}
			return err
		}
		if stage == "check" {
			if last != "" {
				return errLuaRun
			}
			cmd.Route = "check"
		} else {
			if sent {
				return errLuaRun
			}
			if cmd.Op == "form" || cmd.Op == "json" || cmd.Op == "html-form" || cmd.Op == "soap-login" {
				sent = true
				cmd.Route = "login"
			} else if cmd.Op == "read-form" || cmd.Op == "soap-version" || cmd.Op == "soap-discover" {
				cmd.Route = cmd.Op
			} else if cmd.Route == "check" || cmd.Route == "logout" || cmd.Route == "login" {
				return errLuaRun
			}
		}
		path := a.Routes[cmd.Route]
		if cmd.Op == "read-form" || cmd.Op == "soap-version" || cmd.Op == "soap-discover" {
			path = a.Routes["login"]
		}
		if path == "" {
			return errLuaRun
		}
		switch cmd.Op {
		case "read-form", "form-check", "html-form":
			if a.Bridge != "cookies" {
				return errLuaRun
			}
			switch {
			case cmd.Op == "read-form" && stage == "login", cmd.Op == "form-check" && stage == "check":
				reply, err = form.read(ctx, c, s, path)
			case cmd.Op == "html-form" && stage == "login":
				reply, err = form.submit(ctx, c, cmd)
			default:
				return errLuaRun
			}
		case "soap-version", "soap-discover", "soap-login":
			if stage != "login" || a.Bridge != "vim-soap" {
				return errLuaRun
			}
			reply, err = soap.vimHandshake(ctx, c, s, cmd, path)
		case "soap-check":
			if stage != "check" || a.Bridge != "vim-soap" {
				return errLuaRun
			}
			reply, err = vimSession(ctx, c, s)
		case "management-check":
			if stage != "check" || a.Bridge != "management" {
				return errLuaRun
			}
			reply, err = managementStatus(ctx, c, s, path)
		case "slp-page", "slp-parameters", "mi-challenge":
			if stage != "login" {
				return errLuaRun
			}
			reply, err = a.routerChallenge(ctx, c, s, cred, cmd.Op, path)
		case "get", "form", "json":
			reply, err = a.request(ctx, c, s, stage, cmd, path)
		default:
			return errLuaRun
		}
		if err != nil {
			return err
		}
		last = cmd.Route
		if last == "" {
			return errLuaRun
		}
	}
	return errLuaQuota
}

func (a protocolAdapter) failure(kind error) error {
	switch a.Bridge {
	case "kvmd":
		switch kind {
		case errNativeProtocol:
			return errGLProtocol
		case errNativeInteractive:
			return errGLInteractive
		case errNativeRateLimit:
			return errGLRateLimit
		}
	case "private-cookie":
		switch kind {
		case errNativeProtocol:
			return errBliProtocol
		case errNativeInteractive:
			return errBliInteractive
		case errNativeRateLimit:
			return errBliRateLimit
		}
	case "jwt-cookie":
		if kind == errNativeInteractive {
			return errNanoInteractive
		}
	}
	return kind
}

func (a protocolAdapter) save(c *http.Client, s Service, cred Credentials, cmd protocolAction) error {
	t := cmd.Token
	switch a.Bridge {
	case "jwt-cookie":
		if t != "" && t != "disabled" && strings.Count(t, ".") == 2 {
			u, _ := url.Parse(s.UpstreamURL)
			cookie := &http.Cookie{Name: "nano-kvm-token", Value: t, Path: "/", HttpOnly: true, Secure: u.Scheme == "https"}
			if cookie.Valid() != nil {
				return errNativeProtocol
			}
			c.Jar.SetCookies(u, []*http.Cookie{cookie})
		}
	case "kvmd":
		if !glinetTokenPattern.MatchString(t) {
			return errGLProtocol
		}
		saveGlinetSession(c, s, t)
	case "slp", "luci-stok":
		if !nativeTokenPattern.MatchString(t) {
			return errNativeProtocol
		}
		if a.Bridge == "luci-stok" {
			if _, err := xiaomiReturnPath(cmd.Location, s); err != nil {
				return err
			}
		}
		saveNativeSession(c, s, nativeAuth{Token: t, Username: cred.Username})
	case "pve-ticket":
		if pveChallenge(t) {
			return errNativeInteractive
		}
		if !validPVETicket(t) || cmd.User == "" || cmd.CSRF == "" || strings.ContainsAny(cmd.CSRF, "\r\n") {
			return errNativeProtocol
		}
		storePVETicket(c, s, nativeAuth{Token: t, Username: cmd.User, CSRF: cmd.CSRF})
	case "management", "bearer":
		if strings.TrimSpace(t) == "" || strings.ContainsAny(t, "\r\n\x00") {
			return errLogin
		}
		saveNativeSession(c, s, nativeAuth{Token: "Bearer " + strings.TrimSpace(t)})
	}
	return nil
}

func (a protocolAdapter) request(ctx context.Context, c *http.Client, s Service, stage string, cmd protocolAction, path string) (map[string]any, error) {
	var credential string
	if stage == "check" {
		credential = nativeSession(c, s).Token
		switch a.Bridge {
		case "slp", "luci-stok", "kvmd", "pve-ticket", "bearer":
			if credential == "" {
				return nil, errNeedsLogin
			}
		}
		switch a.Bridge {
		case "slp":
			path = "/stok=" + credential + path
		case "luci-stok":
			path = "/cgi-bin/luci/;stok=" + credential + path
		}
	}
	client := *c
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	target := s.UpstreamURL + path
	var resp *http.Response
	var err error
	switch cmd.Op {
	case "get":
		r, e := http.NewRequestWithContext(ctx, "GET", target, nil)
		if e != nil {
			return nil, errNativeProtocol
		}
		if a.Bridge == "kvmd" && credential != "" {
			r.Header.Set("token", credential)
		}
		if a.Bridge == "bearer" && credential != "" {
			r.Header.Set("Authorization", credential)
		}
		resp, err = client.Do(r)
		if err != nil {
			return nil, connectionError(err)
		}
	case "form":
		if stage != "login" {
			return nil, errLuaRun
		}
		data := url.Values{}
		for k, v := range cmd.Fields {
			text, ok := v.(string)
			if !ok {
				return nil, errLuaRun
			}
			data.Set(k, text)
		}
		resp, err = call(ctx, &client, "POST", target, data)
	case "json":
		if stage == "check" && (a.Bridge != "slp" || !readOnlySLP(cmd.Fields)) {
			return nil, errLuaRun
		}
		r, e := http.NewRequestWithContext(ctx, "POST", target, nil)
		if e != nil {
			return nil, errNativeProtocol
		}
		if a.Bridge == "private-cookie" {
			clearBlikvmSession(c, s)
			r.Header.Set("Origin", s.UpstreamURL)
		}
		resp, err = nativeJSONCall(r, &client, cmd.Fields)
	}
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	result := map[string]any{"status": resp.StatusCode}
	if a.Bridge == "pve-ticket" && stage == "check" {
		return result, nil
	}
	if a.Bridge == "cookies" {
		u, _ := url.Parse(s.UpstreamURL)
		names := map[string]any{}
		for _, cookie := range c.Jar.Cookies(u) {
			if cookie.Value != "" && !internalCookie(cookie.Name) {
				names[cookie.Name] = true
			}
		}
		result["cookies"] = names
		return result, nil
	}
	if a.Bridge == "jwt-cookie" {
		for _, cookie := range resp.Cookies() {
			if cookie.Name == "nano-kvm-token" && cookie.Value != "" && cookie.MaxAge >= 0 {
				result["issued"] = true
			}
		}
	}
	if a.Bridge == "private-cookie" {
		result["issued"] = blikvmCookie(c, s) != nil
	}
	limit := int64(128 << 10)
	if a.Bridge == "jwt-cookie" || a.Bridge == "private-cookie" {
		limit = 64 << 10
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil || int64(len(data)) > limit {
		return nil, a.failure(errNativeProtocol)
	}
	var obj map[string]any
	if json.Unmarshal(data, &obj) == nil {
		result["json"] = obj
		if msg, ok := obj["error"].(string); ok {
			result["error"] = strings.ToLower(msg)
		}
	}
	return result, nil
}

func readOnlySLP(fields map[string]any) bool {
	if fields["method"] != "get" {
		return false
	}
	body, err := json.Marshal(fields)
	var selectors map[string]json.RawMessage
	return err == nil && json.Unmarshal(body, &selectors) == nil && safeSLPRead(selectors)
}

var slpErrorCode = regexp.MustCompile(`"error_code"\s*:\s*(-?\d+)`)
var miErrorCode = regexp.MustCompile(`"code"\s*:\s*(-?\d+)`)

func (a protocolAdapter) Expired(resp *http.Response) bool {
	path := ""
	if resp.Request != nil {
		path = maskedRequestPath(resp.Request)
	}
	info := map[string]any{"status": resp.StatusCode, "path": path, "loginRequired": resp.Header.Get("X-LuCI-Login-Required") == "yes"}
	// Never read a stream or websocket to classify it. Inspect only known
	// finite response formats. Retain the prefix for the downstream client.
	if resp.StatusCode == 200 && ((a.Bridge == "slp" && strings.HasSuffix(path, "/ds")) || (a.Bridge == "luci-stok" && strings.Contains(path, "/api/"))) {
		responseCode := slpErrorCode
		if a.Bridge == "luci-stok" {
			responseCode = miErrorCode
		}
		if m := responseCode.FindSubmatch(responsePrefix(resp, 2048)); len(m) == 2 {
			info["code"] = string(m[1])
		}
	} else if resp.StatusCode == 500 && a.Bridge == "vim-soap" && esxiSDKPath(path) {
		root, err := decodeSOAP(responsePrefix(resp, 64<<10))
		info["soapExpired"] = err == nil && soapFault(root, "NotAuthenticated")
	} else if resp.StatusCode < 400 && info["loginRequired"] != true {
		return false
	}
	result, err := a.code.runModule(true, "expired", info)
	return err == nil && result == true
}
