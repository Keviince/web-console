package app

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"time"
)

// This adapter matches the JSON username/password protocol observed on the
// user's NanoKVM. Older encrypted-password frontends need another adapter;
// passwords are never guessed or resubmitted in another format.

type nanoResponse struct {
	Code *int `json:"code"`
	Data struct {
		Token       string  `json:"token"`
		Username    string  `json:"username"`
		Enabled     bool    `json:"enabled"`
		Requires2FA bool    `json:"requires2FA"`
		Challenge   string  `json:"challenge"`
		RateLimited bool    `json:"rateLimited"`
		RetryAfter  float64 `json:"retryAfter"`
	} `json:"data"`
}

var errNanoInteractive = &adapterError{errNativeInteractive, "NanoKVM 要求二次验证，请在原页面手动完成"}

func nanoRead(resp *http.Response) (nanoResponse, error) {
	defer resp.Body.Close()
	var result nanoResponse
	b, err := io.ReadAll(io.LimitReader(resp.Body, (64<<10)+1))
	if err != nil || len(b) > 64<<10 {
		return result, errors.New("读取 NanoKVM 响应失败")
	}
	if err = json.Unmarshal(b, &result); err != nil || result.Code == nil {
		return result, errors.New("NanoKVM 响应不兼容当前登录协议，请手动登录")
	}
	return result, nil
}

type nanoRateLimitError struct{ retry time.Duration }

func (e *nanoRateLimitError) RetryDelay() time.Duration { return e.retry }
func (*nanoRateLimitError) Unwrap() error               { return errNativeRateLimit }
func (*nanoRateLimitError) Error() string {
	return "NanoKVM 限制了登录尝试，请稍后再试或使用原页面登录"
}

func (a *App) publishNanoMarker(header http.Header, expires time.Time) {
	cookie := &http.Cookie{Name: "nano-kvm-auth", Value: "1", Path: "/", Secure: !a.cfg.DevHTTP, SameSite: http.SameSiteStrictMode, Expires: expires}
	header.Add("Set-Cookie", cookie.String())
}

func nanoProxy() proxyHooks {
	return proxyHooks{
		CanRetry: safeRequest,
		IsLogout: func(r *http.Request) bool { return r.Method == "POST" && r.URL.Path == "/api/auth/logout" },
		Publish: func(a *App, h http.Header, _ Service, g *gatewaySession, _ *url.URL) {
			a.publishNanoMarker(h, g.Expires)
		},
		Prepare: prepareNanoPage,
	}
}

// Restore the hash router's marker only after a real session check.
func prepareNanoPage(a *App, w http.ResponseWriter, r *http.Request, s Service, g *gatewaySession) (*http.Request, error) {
	if r.Method == "GET" && r.URL.Path == "/" && documentNavigation(r) && !g.manualMode() {
		if err := a.ensureLogin(r.Context(), s, g, nil); err != nil {
			return nil, err
		}
		a.publishNanoMarker(w.Header(), g.Expires)
	}
	return r, nil
}
