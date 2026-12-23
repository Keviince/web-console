package app

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
)

// Static credentials stay in the server-side gateway session. No background
// retries: a rejected password/key cannot be renewed by resending it.
type headerAdapter struct{}

func headerKind(kind string) bool { return kind == "basic" || kind == "cpa" }

func (headerAdapter) Login(_ context.Context, c *http.Client, s Service, cred Credentials) error {
	if cred.Password == "" || strings.ContainsAny(cred.Password, "\r\n") && s.Type == "cpa" {
		return errLogin
	}
	header := "Bearer " + strings.TrimSpace(cred.Password)
	if s.Type == "basic" {
		if cred.Username == "" || strings.Contains(cred.Username, ":") {
			return errors.New("Basic Auth 用户名不能为空或包含冒号")
		}
		header = "Basic " + base64.StdEncoding.EncodeToString([]byte(cred.Username+":"+cred.Password))
	}
	saveNativeSession(c, s, nativeAuth{Token: header})
	return nil
}

func (headerAdapter) Check(ctx context.Context, c *http.Client, s Service) error {
	value := nativeSession(c, s).Token
	if value == "" {
		return errNeedsLogin
	}
	path := s.EntryPath
	if s.Type == "cpa" {
		path = "/v8/management/config"
	}
	r, err := http.NewRequestWithContext(ctx, "GET", s.UpstreamURL+path, nil)
	if err != nil {
		return errNativeProtocol
	}
	r.Header.Set("Authorization", value)
	probe := *c
	probe.Jar = nil
	resp, err := probe.Do(r)
	if err != nil {
		return connectionError(err)
	}
	defer finish(resp)
	if resp.StatusCode == 401 || resp.StatusCode == 403 {
		return errLogin
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return errNativeProtocol
	}
	if s.Type == "cpa" {
		var obj map[string]json.RawMessage
		if json.NewDecoder(http.MaxBytesReader(nil, resp.Body, 16<<20)).Decode(&obj) != nil || obj == nil {
			return errNativeProtocol
		}
	}
	return nil
}
func (headerAdapter) Logout(_ context.Context, c *http.Client, s Service) error {
	saveNativeSession(c, s, nativeAuth{})
	return nil
}
func (headerAdapter) Expired(*http.Response) bool { return false }

func applyHeaderAuth(r *http.Request, s Service, g *gatewaySession) {
	g.authMu.Lock()
	defer g.authMu.Unlock()
	if g.Manual || g.LastError != nil {
		return
	}
	upstream, err := url.Parse(s.UpstreamURL)
	if err != nil || !sameDeviceOrigin(r.URL, upstream) {
		r.Header.Del("Authorization")
		return
	}
	if s.Type == "cpa" {
		// Only substitute our placeholder on CPA management requests.
		if r.Header.Get("Authorization") != "Bearer "+nativeBrowserMarker {
			return
		}
		r.Header.Del("Authorization")
		if !strings.HasPrefix(r.URL.Path, "/v8/management/") && !strings.HasPrefix(r.URL.Path, "/v0/management/") {
			return
		}
	}
	if value := nativeSession(&http.Client{Jar: g.Jar}, s).Token; value != "" {
		r.Header.Set("Authorization", value)
	}
}

// Let CPA persist only the inert marker so same-origin plugins can reuse its
// saved login. Never opt a manually entered credential into persistence.
const cpaLoginBridge = `<script data-webconsole-cpa>
(() => {
  const timer = setInterval(() => {
    const field = document.querySelector('input[name="cpa-management-key"]');
    const form = field?.form;
    if (!form || field.disabled || field.readOnly || !location.hash.startsWith('#/login')) return;
    const origin = form.querySelector('[title="' + location.origin + '"]');
    if (!origin || form.querySelector('input[type="url"]') || field.getAttribute('aria-invalid') === 'true') return;
    clearInterval(timer);
    if (field.value && field.value !== 'webconsole-session') return;
    Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set.call(field, 'webconsole-session');
    field.dispatchEvent(new Event('input', {bubbles: true}));
    // CPA v8 uses one React-controlled checkbox. Leave unfamiliar forms alone.
    const boxes = form.querySelectorAll('input[type="checkbox"]');
    if (field.value === 'webconsole-session' && boxes.length === 1 && !boxes[0].checked && !boxes[0].disabled) {
      boxes[0].click();
    }
    requestAnimationFrame(() => {
      if (field.isConnected && field.value === 'webconsole-session' && form.contains(origin) &&
          origin.title === location.origin && !form.querySelector('input[type="url"]')) form.requestSubmit();
    });
  }, 120);
  setTimeout(() => clearInterval(timer), 15000);
})();
</script>`

const cpaUsageDashboard = "/v0/resource/plugins/client-usage/dashboard"

// Client Usage explicitly omits cookies when sending its bearer token. Only
// the gateway marker needs the device session cookie, and only on this origin.
const cpaUsageBridge = `<script data-webconsole-cpa-usage>
(() => {
  const fetch = window.fetch.bind(window);
  window.fetch = (input, init) => {
    if (init?.credentials === 'omit' && typeof input === 'string' &&
        new Headers(init.headers).get('Authorization') === 'Bearer webconsole-session') {
      const url = new URL(input, document.baseURI);
      if (url.origin === location.origin && (url.pathname.startsWith('/v0/management/plugins/client-usage/') ||
          url.pathname === '/v8/management/config/access/api-keys')) {
        return fetch(input, {...init, credentials: 'same-origin'});
      }
    }
    return fetch(input, init);
  };
})();
</script>`

func bridgeCPA(resp *http.Response, g *gatewaySession) {
	if resp.StatusCode != 200 || resp.Request.Method != "GET" ||
		!strings.HasPrefix(resp.Header.Get("Content-Type"), "text/html") {
		return
	}
	g.authMu.Lock()
	active := !g.Manual && g.LastError == nil && g.Version > 0
	g.authMu.Unlock()
	if !active {
		return
	}
	data := responsePrefix(resp, (32<<20)+1)
	if len(data) > 32<<20 {
		return
	}
	var pos int
	var script string
	switch resp.Request.URL.Path {
	case "/management.html":
		pos, script = bytes.LastIndex(data, []byte("</body>")), cpaLoginBridge
	case cpaUsageDashboard:
		pos, script = bytes.Index(data, []byte("<script")), cpaUsageBridge
	default:
		return
	}
	if pos >= 0 {
		replaceResponseBody(resp, bytes.Join([][]byte{data[:pos], []byte(script), data[pos:]}, nil))
	}
}
