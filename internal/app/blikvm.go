package app

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
)

// BliKVM 3 uses the /api/v1 API and an HttpOnly session cookie. The native
// page restores its own account and permissions through /auth/me.

const blikvmSessionCookie = "blikvm_session"
const blikvmAPI = "/api/v1"

var errBliProtocol = &adapterError{errNativeProtocol, "BliKVM 响应不兼容当前登录协议，请使用原页面手动登录"}
var errBliInteractive = &adapterError{errNativeInteractive, "BliKVM 要求二次验证，请在原页面手动完成"}
var errBliRateLimit = &adapterError{errNativeRateLimit, "BliKVM 限制了登录尝试，请稍后再试或使用原页面登录"}

type blikvmUser struct {
	Username string `json:"username"`
	Role     string `json:"role"`
}

type blikvmResponse struct {
	OK    *bool  `json:"ok"`
	Error string `json:"error"`
	Data  struct {
		Enabled     *bool      `json:"enabled"`
		AuthEnabled *bool      `json:"authEnabled"`
		User        blikvmUser `json:"user"`
		Username    string     `json:"username"`
	} `json:"data"`
}

func blikvmCookie(c *http.Client, s Service) *http.Cookie {
	u, _ := url.Parse(s.UpstreamURL + "/")
	for _, cookie := range c.Jar.Cookies(u) {
		if cookie.Name == blikvmSessionCookie && cookie.Value != "" {
			return cookie
		}
	}
	return nil
}

func clearBlikvmSession(c *http.Client, s Service) {
	u, _ := url.Parse(s.UpstreamURL + "/")
	c.Jar.SetCookies(u, []*http.Cookie{{Name: blikvmSessionCookie, Path: "/", MaxAge: -1}})
}

func applyBlikvmAuth(r *http.Request) {
	r.Header.Del("Authorization")
	r.Header.Del("Username")
	q := r.URL.Query()
	if q.Has("token") {
		q.Del("token")
		r.URL.RawQuery = q.Encode()
	}
}

func captureBlikvmResponse(resp *http.Response, s Service, g *gatewaySession) error {
	if resp.Request.Method != "POST" {
		return nil
	}
	path := resp.Request.URL.Path
	if path != blikvmAPI+"/auth/login" && path != blikvmAPI+"/auth/logout" {
		return nil
	}
	resp.Header.Set("Cache-Control", "no-store")
	if path == blikvmAPI+"/auth/logout" && resp.StatusCode == http.StatusUnauthorized {
		clearBlikvmSession(&http.Client{Jar: g.Jar}, s)
		g.disconnect()
		return nil
	}
	if resp.StatusCode != http.StatusOK {
		return nil
	}
	body := responsePrefix(resp, (64<<10)+1)
	var data blikvmResponse
	if len(body) > 64<<10 || json.Unmarshal(body, &data) != nil || data.OK == nil {
		return errBliProtocol
	}
	if !*data.OK {
		return nil
	}
	g.authMu.Lock()
	defer g.authMu.Unlock()
	if path == blikvmAPI+"/auth/login" {
		if data.Data.User.Username == "" || blikvmCookie(&http.Client{Jar: g.Jar}, s) == nil {
			return errBliProtocol
		}
		g.Manual = true
		g.Version++
	} else {
		clearBlikvmSession(&http.Client{Jar: g.Jar}, s)
		g.disconnect()
	}
	return nil
}

func (a *App) prepareBlikvmPage(ctx context.Context, s Service, g *gatewaySession) error {
	g.authMu.Lock()
	if !g.Manual {
		g.authMu.Unlock()
		return a.ensureLogin(ctx, s, g, nil)
	}
	defer g.authMu.Unlock()
	c, err := clientFor(s, g)
	if err != nil {
		return err
	}
	defer c.Transport.(*http.Transport).CloseIdleConnections()
	if blikvmCookie(c, s) == nil {
		return nil
	}
	p := a.store.registry()[s.Type]
	if p == nil || p.Adapter == nil {
		return errPluginUnavailable
	}
	err = p.Adapter.Check(ctx, c, s)
	if errors.Is(err, errNeedsLogin) {
		clearBlikvmSession(c, s)
		return nil
	}
	if err != nil {
		logDeviceFailure(a.log, "device session check failed", s, "manual_session_check", err)
	}
	return err
}

func bliProxy() proxyHooks {
	return proxyHooks{
		ManualEntry: "/", Clear: clearBlikvmSession, PrivateCookie: blikvmSessionCookie,
		CanRetry: safeRequest,
		IsLogout: func(r *http.Request) bool { return r.Method == "POST" && r.URL.Path == blikvmAPI+"/auth/logout" },
		Apply:    func(r *http.Request, _ Service, _ *gatewaySession) { applyBlikvmAuth(r) },
		Capture:  captureBlikvmResponse,
		Prepare:  prepareBlikvmRequest,
		Rewrite: func(r *http.Request) {
			r.Header.Del("Username")
			if r.URL.Path == blikvmAPI+"/auth/login" || r.URL.Path == blikvmAPI+"/auth/logout" {
				r.Header.Set("Accept-Encoding", "identity")
			}
		},
		Modify: func(resp *http.Response, _ Service, _ *gatewaySession, _ string) error {
			if strings.HasPrefix(resp.Request.URL.Path, blikvmAPI+"/auth/") {
				resp.Header.Set("Cache-Control", "no-store")
			}
			return nil
		},
	}
}

func prepareBlikvmRequest(a *App, w http.ResponseWriter, r *http.Request, s Service, g *gatewaySession) (*http.Request, error) {
	if r.Method == "GET" && documentNavigation(r) {
		if err := a.prepareBlikvmPage(r.Context(), s, g); err != nil {
			return nil, err
		}
		if !g.manualMode() && r.URL.Path == "/" && s.EntryPath != "/" {
			http.Redirect(w, r, s.EntryPath, http.StatusSeeOther)
			return nil, nil
		}
	}
	return r, nil
}
