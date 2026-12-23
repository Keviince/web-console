package app

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"

	"golang.org/x/net/html"
)

type luciAdapter struct{}

func (luciAdapter) Login(ctx context.Context, c *http.Client, s Service, cred Credentials) error {
	resp, err := call(ctx, c, "GET", s.UpstreamURL+"/cgi-bin/luci/", nil)
	if err != nil {
		return err
	}
	base := resp.Request.URL
	body, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	resp.Body.Close()
	if err != nil {
		return errors.New("读取 LuCI 登录页面失败")
	}
	form, action, challenge, found := luciForm(body)
	if challenge {
		return errors.New("LuCI 要求验证码或二次验证，请手动登录")
	}
	if !found {
		return errors.New("此 LuCI 登录页面不兼容自动登录，请手动登录")
	}
	form.Set("luci_username", cred.Username)
	form.Set("luci_password", cred.Password)
	u, err := url.Parse(action)
	if err != nil {
		return errors.New("LuCI 登录地址无效")
	}
	target := base.ResolveReference(u)
	root, _ := url.Parse(s.UpstreamURL)
	if target.Scheme != root.Scheme || target.Host != root.Host {
		return errors.New("LuCI 登录地址不能指向其他主机")
	}
	resp, err = call(ctx, c, "POST", target.String(), form)
	if err != nil {
		return err
	}
	defer finish(resp)
	if resp.StatusCode != 200 || resp.Header.Get("X-LuCI-Login-Required") == "yes" {
		return errLogin
	}
	return (luciAdapter{}).Check(ctx, c, s)
}
func (luciAdapter) Check(ctx context.Context, c *http.Client, s Service) error {
	resp, err := call(ctx, c, "GET", s.UpstreamURL+"/cgi-bin/luci/", nil)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.Header.Get("X-LuCI-Login-Required") == "yes" || resp.StatusCode == 401 {
		return errNeedsLogin
	}
	if resp.StatusCode != 200 {
		return errors.New("LuCI 登录检查失败")
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return errors.New("读取 LuCI 状态失败")
	}
	_, _, _, found := luciForm(body)
	if found {
		return errNeedsLogin
	}
	return nil
}
func (luciAdapter) Logout(ctx context.Context, c *http.Client, s Service) error {
	resp, err := call(ctx, c, "GET", s.UpstreamURL+"/cgi-bin/luci/admin/logout", nil)
	if err == nil {
		finish(resp)
	}
	return err
}
func (luciAdapter) Expired(r *http.Response) bool {
	return r.StatusCode == 401 || r.Header.Get("X-LuCI-Login-Required") == "yes"
}

// Only standard LuCI password forms are submitted; extra interactive fields are never guessed.
func luciForm(body []byte) (url.Values, string, bool, bool) {
	doc, err := html.Parse(strings.NewReader(string(body)))
	if err != nil {
		return nil, "", false, false
	}
	var result url.Values
	var action string
	var challenge bool
	var visit func(*html.Node)
	visit = func(n *html.Node) {
		if n.Type == html.ElementNode && n.Data == "form" && result == nil {
			fields := url.Values{}
			hasUser, hasPass, needs := false, false, false
			var inputs func(*html.Node)
			inputs = func(i *html.Node) {
				if i.Type == html.ElementNode && i.Data == "input" {
					attrs := map[string]string{}
					for _, v := range i.Attr {
						attrs[v.Key] = v.Val
					}
					name, kind := attrs["name"], attrs["type"]
					if name == "luci_username" {
						hasUser = true
					}
					if name == "luci_password" {
						hasPass = true
					}
					if kind == "hidden" && name != "" {
						fields.Add(name, attrs["value"])
					}
					if name != "" && name != "luci_username" && name != "luci_password" && kind != "hidden" && kind != "submit" && kind != "button" && kind != "checkbox" {
						needs = true
					}
				}
				for child := i.FirstChild; child != nil; child = child.NextSibling {
					inputs(child)
				}
			}
			inputs(n)
			if hasUser && hasPass {
				result = fields
				challenge = needs
				for _, v := range n.Attr {
					if v.Key == "action" {
						action = v.Val
					}
				}
			}
		}
		for child := n.FirstChild; child != nil; child = child.NextSibling {
			visit(child)
		}
	}
	visit(doc)
	return result, action, challenge, result != nil
}

func init() {
	registerPlugin(devicePlugin{
		Info:  pluginInfo{ID: "openwrt", Label: "OpenWrt", Mode: modeAuto, Icon: "network", Entry: "/cgi-bin/luci/", Description: "网络与路由配置管理"},
		Order: 50, Adapter: luciAdapter{}, Proxy: proxyHooks{CanRetry: safeRequest, Publish: publishAuthCookies},
	})
}
