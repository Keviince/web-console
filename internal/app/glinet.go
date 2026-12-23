package app

import (
	"encoding/json"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"strings"
)

// GLKVM uses KVMD-style forms, plus GL.iNet's token header, auth_token
// query parameter and password+OTP login. Keep it separate from PiKVM.

var errGLProtocol = &adapterError{errNativeProtocol, "GL.iNet KVM 响应不兼容当前登录协议，请使用原页面手动登录"}
var errGLInteractive = &adapterError{errNativeInteractive, "GL.iNet KVM 已开启双因素认证，请在原页面输入密码和验证码"}
var errGLRateLimit = &adapterError{errNativeRateLimit, "GL.iNet KVM 限制了登录尝试，请稍后再试或使用原页面登录"}
var glinetTokenPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{16,256}$`)

type glinetResponse struct {
	OK     *bool           `json:"ok"`
	Result json.RawMessage `json:"result"`
}

func saveGlinetSession(c *http.Client, s Service, value string) {
	saveNativeSession(c, s, nativeAuth{Token: value, Username: "admin"})
	// The native frontend sets this cookie itself. Token-only login responses
	// must replace any previous cookie before the backend checks the session.
	u, _ := url.Parse(s.UpstreamURL)
	c.Jar.SetCookies(u, []*http.Cookie{{Name: "auth_token", Value: value, Path: "/", HttpOnly: true, Secure: u.Scheme == "https"}})
}

func applyGlinetAuth(r *http.Request, s Service, g *gatewaySession) {
	auth := nativeSession(&http.Client{Jar: g.Jar}, s)
	for _, name := range []string{"token", "X-KVMD-User", "X-KVMD-Passwd"} {
		r.Header.Del(name)
	}
	cookies := r.Cookies()
	r.Header.Del("Cookie")
	for _, cookie := range cookies {
		if cookie.Name != "auth_token" {
			r.AddCookie(cookie)
		}
	}
	if auth.Token != "" {
		r.Header.Set("token", auth.Token)
		r.AddCookie(&http.Cookie{Name: "auth_token", Value: auth.Token})
	}
	q := r.URL.Query()
	if q.Has("auth_token") {
		q.Del("auth_token")
		if auth.Token != "" {
			q.Set("auth_token", auth.Token)
		}
		r.URL.RawQuery = q.Encode()
	}
}

func captureGlinetLogin(resp *http.Response, s Service, g *gatewaySession) error {
	if resp.StatusCode != http.StatusOK {
		return nil
	}
	body := responsePrefix(resp, (128<<10)+1)
	var data glinetResponse
	if len(body) > 128<<10 || json.Unmarshal(body, &data) != nil || data.OK == nil {
		return errGLProtocol
	}
	if !*data.OK {
		return nil
	}
	var envelope, result map[string]json.RawMessage
	var value string
	if json.Unmarshal(body, &envelope) != nil || json.Unmarshal(data.Result, &result) != nil || json.Unmarshal(result["token"], &value) != nil || !glinetTokenPattern.MatchString(value) {
		return errGLProtocol
	}
	g.authMu.Lock()
	saveGlinetSession(&http.Client{Jar: g.Jar}, s, value)
	g.Manual = true
	g.Version++
	g.authMu.Unlock()
	result["token"], _ = json.Marshal(nativeBrowserMarker)
	envelope["result"], _ = json.Marshal(result)
	body, _ = json.Marshal(envelope)
	replaceResponseBody(resp, body)
	return nil
}

func glinetSafeRequest(r *http.Request) bool {
	if !safeRequest(r) {
		return false
	}
	if path.Clean(r.URL.Path) != r.URL.Path {
		return false
	}
	if r.URL.Path == "/" || strings.HasPrefix(r.URL.Path, "/assets/") {
		return true
	}
	if isWebSocket(r) && (r.URL.Path == "/api/ws" || r.URL.Path == "/ws" || r.URL.Path == "/janus/ws") {
		return true
	}
	// GLKVM also exposes power, reset, firmware and storage actions as GETs.
	// Only observed read endpoints qualify for automatic session recovery.
	switch r.URL.Path {
	case "/streamer/stream", "/streamer/snapshot", "/api/auth/check", "/api/init/is_inited", "/api/2fa/is_enabled", "/api/2fa/show", "/api/info",
		"/api/streamer", "/api/streamer/snapshot", "/api/hid", "/api/atx", "/api/msd", "/api/msd/partition_show",
		"/api/system/get_config", "/api/system/get_param", "/api/system/get_network_config", "/api/system/get_hostname",
		"/api/system/time", "/api/system/timezone/list", "/api/system/ssl_cert", "/api/system/otg_functions",
		"/api/upgrade/version", "/api/upgrade/compare", "/api/upgrade/download_info", "/api/upgrade/get_edid",
		"/api/repeater/get_status", "/api/repeater/get_saved_ap_list", "/api/ap/status", "/api/switch", "/api/turn/get_turn":
		return true
	}
	return false
}

const glinetBootstrap = `
 if(config.authenticated){localStorage.setItem('gl-kvm-token-keys',JSON.stringify({glkvm:marker}));localStorage.setItem('gl-kvm-token-key',marker);cookie('auth_token',marker);}
 else{remove.call(localStorage,'gl-kvm-token-keys');remove.call(localStorage,'gl-kvm-token-key');document.cookie='auth_token=;path=/;expires=Thu, 01 Jan 1970 00:00:00 GMT';}
`

func glProxy() proxyHooks {
	profile := nativeProfile{
		Bootstrap: glinetBootstrap,
		Classify: func(r *http.Request, info *nativeRequestInfo) {
			info.Login = r.Method == "POST" && r.URL.Path == "/api/auth/login"
			info.Logout = r.Method == "POST" && r.URL.Path == "/api/auth/logout"
		},
		OnLogin: captureGlinetLogin,
	}
	return profile.hooks(proxyHooks{Apply: applyGlinetAuth, CanRetry: glinetSafeRequest, SessionCookie: "auth_token",
		BrowserCookie: func(c *http.Cookie) bool {
			if c.Name == "auth_token" {
				c.Value = nativeBrowserMarker
				c.HttpOnly = false
			}
			return true
		},
	})
}
