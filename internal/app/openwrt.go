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

type loginForm struct {
	target string
	hidden url.Values
}

func (f *loginForm) read(ctx context.Context, c *http.Client, s Service, path string) (map[string]any, error) {
	resp, err := call(ctx, c, "GET", s.UpstreamURL+path, nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, (2<<20)+1))
	if err != nil || len(body) > 2<<20 {
		return nil, errNativeProtocol
	}
	fields, action, challenge, found := luciForm(body)
	if found && !challenge {
		u, err := url.Parse(action)
		if err != nil {
			return nil, errNativeProtocol
		}
		target := resp.Request.URL.ResolveReference(u)
		root, _ := url.Parse(s.UpstreamURL)
		if target.User != nil || target.Scheme != root.Scheme || target.Host != root.Host {
			return nil, errors.New("LuCI 登录地址不能指向其他主机")
		}
		f.target, f.hidden = target.String(), fields
	}
	return map[string]any{"status": resp.StatusCode, "found": found, "challenge": challenge, "loginRequired": resp.Header.Get("X-LuCI-Login-Required") == "yes"}, nil
}

func (f *loginForm) submit(ctx context.Context, c *http.Client, cmd protocolAction) (map[string]any, error) {
	if f.target == "" || f.hidden == nil {
		return nil, errNativeProtocol
	}
	for _, name := range []string{"luci_username", "luci_password"} {
		value, ok := cmd.Fields[name].(string)
		if !ok {
			return nil, errLuaRun
		}
		f.hidden.Set(name, value)
	}
	resp, err := call(ctx, c, "POST", f.target, f.hidden)
	if err != nil {
		return nil, err
	}
	defer finish(resp)
	return map[string]any{"status": resp.StatusCode, "loginRequired": resp.Header.Get("X-LuCI-Login-Required") == "yes"}, nil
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
