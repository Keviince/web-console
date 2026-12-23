package app

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
)

type pikvmAdapter struct{}

func (pikvmAdapter) Login(ctx context.Context, c *http.Client, s Service, cred Credentials) error {
	resp, err := call(ctx, c, "POST", s.UpstreamURL+"/api/auth/login", url.Values{"user": {cred.Username}, "passwd": {cred.Password}})
	if err != nil {
		return err
	}
	defer finish(resp)
	if resp.StatusCode != http.StatusOK {
		return errLogin
	}
	u, _ := url.Parse(s.UpstreamURL)
	for _, cookie := range c.Jar.Cookies(u) {
		if cookie.Name == "auth_token" && cookie.Value != "" {
			return nil
		}
	}
	return errors.New("PiKVM 未返回有效登录会话，请手动登录")
}
func (pikvmAdapter) Check(ctx context.Context, c *http.Client, s Service) error {
	resp, err := call(ctx, c, "GET", s.UpstreamURL+"/api/auth/check", nil)
	if err != nil {
		return err
	}
	defer finish(resp)
	if resp.StatusCode == 401 || resp.StatusCode == 403 {
		return errNeedsLogin
	}
	if resp.StatusCode != 200 {
		return errors.New("PiKVM 登录检查失败")
	}
	return nil
}
func (pikvmAdapter) Logout(ctx context.Context, c *http.Client, s Service) error {
	resp, err := call(ctx, c, "POST", s.UpstreamURL+"/api/auth/logout", nil)
	if err == nil {
		finish(resp)
	}
	return err
}
func (pikvmAdapter) Expired(r *http.Response) bool {
	return r.StatusCode == 401 || (r.StatusCode == 403 && strings.HasPrefix(r.Request.URL.Path, "/api/"))
}

func init() {
	registerPlugin(devicePlugin{
		Info:  pluginInfo{ID: "pikvm", Label: "PiKVM", Mode: modeAuto, Icon: "monitor", Entry: "/kvm/", Description: "远程画面与键鼠控制"},
		Order: 10, Adapter: pikvmAdapter{},
		Preflight: func(ctx context.Context, client *http.Client, s Service) error {
			if !strings.HasPrefix(s.UpstreamURL, "http://") {
				return nil
			}
			// Detect an HTTPS-only endpoint before submitting credentials.
			response, err := call(ctx, client, "GET", s.UpstreamURL+"/api/auth/check", nil)
			if err != nil {
				return err
			}
			finish(response)
			return nil
		},
		Proxy: proxyHooks{CanRetry: safeRequest, Publish: publishAuthCookies},
	})
}
