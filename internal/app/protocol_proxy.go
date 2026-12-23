package app

import (
	"context"
	"errors"
	"net/http"
	"strings"
)

type useStokKey struct{}

// Only expose method and path, with server-side tokens masked. The HTTP
// request, credentials, body, cookies and raw query stay on the host.
func maskedRequestPath(r *http.Request) string {
	return stokPath.ReplaceAllString(r.URL.Path, "${1}"+nativeBrowserMarker+"${3}")
}

func hookRequest(r *http.Request) map[string]any {
	return map[string]any{
		"method": r.Method,
		"path":   maskedRequestPath(r),
	}
}

func (a protocolAdapter) attachHooks(h *proxyHooks) error {
	seen := map[string]bool{}
	for _, name := range a.Hooks {
		if seen[name] {
			return errors.New("重复的协议钩子")
		}
		seen[name] = true
		switch name {
		case "detect", "before_request", "after_response":
		case "bootstrap":
			if a.Bridge != "slp" {
				return errors.New("此桥接不支持页面标记")
			}
		default:
			return errors.New("未知的协议钩子")
		}
	}
	if a.Bridge == "slp" {
		if !seen["bootstrap"] || !seen["before_request"] || !seen["detect"] {
			return errors.New("SLP 缺少设备检测、请求处理或页面标记钩子")
		}
		h.Apply = func(r *http.Request, s Service, g *gatewaySession) {
			if r.Context().Value(useStokKey{}) == true {
				routerAuth(r, s, g)
			}
		}
	}
	if seen["before_request"] {
		prepare := h.Prepare
		h.Prepare = func(app *App, w http.ResponseWriter, r *http.Request, s Service, g *gatewaySession) (*http.Request, error) {
			result, err := a.code.runModule(true, "before_request", hookRequest(r))
			if err != nil {
				return nil, err
			}
			switch result.(protocolAction).Op {
			case "block":
				http.Error(w, "设备插件拒绝了此请求", http.StatusForbidden)
				return nil, nil
			case "stok":
				if a.Bridge != "slp" || !strings.HasPrefix(r.URL.Path, "/stok=") {
					return nil, errLuaRun
				}
				r = r.WithContext(context.WithValue(r.Context(), useStokKey{}, true))
			case "pass":
			default:
				return nil, errLuaRun
			}
			if prepare != nil {
				return prepare(app, w, r, s, g)
			}
			return r, nil
		}
	}
	if seen["after_response"] {
		modify := h.Modify
		h.Modify = func(resp *http.Response, s Service, g *gatewaySession, origin string) error {
			if modify != nil {
				if err := modify(resp, s, g, origin); err != nil {
					return err
				}
			}
			info := hookRequest(resp.Request)
			info["status"] = resp.StatusCode
			result, err := a.code.runModule(true, "after_response", info)
			if err != nil {
				return err
			}
			switch result.(protocolAction).Op {
			case "no-store":
				resp.Header.Set("Cache-Control", "no-store")
			case "pass":
			default:
				return errLuaRun
			}
			return nil
		}
	}
	return nil
}

func (a protocolAdapter) marker() (string, error) {
	result, err := a.code.runModule(true, "bootstrap")
	if err != nil {
		return "", err
	}
	action := result.(protocolAction)
	if action.Op != "marker" || !recipeField.MatchString(action.Key) {
		return "", errLuaRun
	}
	return action.Key, nil
}
