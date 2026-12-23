package app

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"

	"golang.org/x/net/html"
)

func (n nativeProfile) serveBridge(a *App, w http.ResponseWriter, r *http.Request, s Service, g *gatewaySession) bool {
	if !strings.HasPrefix(r.URL.Path, "/__webconsole/native/") {
		return false
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Cross-Origin-Resource-Policy", "same-origin")
	if r.URL.Path == "/__webconsole/native/logout" {
		var input struct {
			CSRF string `json:"csrf"`
		}
		if r.Method != "POST" || r.Header.Get("Origin") != a.cfg.deviceOrigin(s.Slug) || json.NewDecoder(io.LimitReader(r.Body, 1024)).Decode(&input) != nil || !constantEqual(input.CSRF, g.CSRF) {
			http.Error(w, "请求无效", 403)
			return true
		}
		g.authMu.Lock()
		g.Manual = true
		g.Version++
		clearNativeSession(&http.Client{Jar: g.Jar}, s)
		g.authMu.Unlock()
		g.disconnect()
		w.WriteHeader(204)
		return true
	}
	if r.URL.Path != "/__webconsole/native/bootstrap.js" {
		http.NotFound(w, r)
		return true
	}
	if r.Method != "GET" {
		w.WriteHeader(405)
		return true
	}
	w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
	g.authMu.Lock()
	auth := nativeSession(&http.Client{Jar: g.Jar}, s)
	config, _ := json.Marshal(map[string]any{"kind": s.Type, "authenticated": auth.Token != "", "csrf": g.CSRF, "generation": g.Version, "expires": g.Expires.Format(http.TimeFormat)})
	g.authMu.Unlock()
	_, _ = fmt.Fprintf(w, `(()=>{
const config=%s, marker=%q;
const remove=Storage.prototype.removeItem;
function cookie(name,value){document.cookie=name+'='+encodeURIComponent(value)+';path=/;SameSite=Strict;expires='+config.expires+(location.protocol==='https:'?';Secure':'');}
function logout(){config.authenticated=false;cookie('wc_native_manual',config.csrf);fetch('/__webconsole/native/logout',{method:'POST',credentials:'same-origin',keepalive:true,headers:{'Content-Type':'application/json'},body:JSON.stringify({csrf:config.csrf})}).catch(()=>{});}
%s
})();`, config, nativeBrowserMarker, n.Bootstrap)
	return true
}

func (a *App) prepareNativePage(r *http.Request, s Service, g *gatewaySession) error {
	g.authMu.Lock()
	if !g.Manual {
		g.authMu.Unlock()
		return a.ensureLogin(r.Context(), s, g, nil)
	}
	defer g.authMu.Unlock()
	c, err := clientFor(s, g)
	if err != nil {
		return err
	}
	defer c.Transport.(*http.Transport).CloseIdleConnections()
	err = plugins[s.Type].Adapter.Check(r.Context(), c, s)
	if err == errNeedsLogin {
		clearNativeSession(c, s)
		return nil
	}
	if err != nil {
		logDeviceFailure(a.log, "device session check failed", s, "manual_session_check", err)
	}
	return err
}

func bridgeDocument(resp *http.Response, s Service, g *gatewaySession, maskBody bool) error {
	if resp.StatusCode != 200 {
		return nil
	}
	contentType := resp.Header.Get("Content-Type")
	isHTML := strings.HasPrefix(contentType, "text/html")
	isDocument := isHTML && resp.Request.Method == "GET" && documentNavigation(resp.Request)
	mask := maskBody && (isHTML || strings.Contains(contentType, "javascript") || strings.Contains(contentType, "json"))
	if !isDocument && !mask {
		return nil
	}
	if resp.Header.Get("Content-Encoding") != "" {
		return &proxyLoginError{errNativeProtocol}
	}
	b := responsePrefix(resp, (4<<20)+1)
	if len(b) > 4<<20 {
		return nil
	}
	auth := nativeSession(&http.Client{Jar: g.Jar}, s)
	if mask && auth.Token != "" {
		b = bytes.ReplaceAll(b, []byte(auth.Token), []byte(nativeBrowserMarker))
	}
	if isDocument {
		doc, err := html.Parse(bytes.NewReader(b))
		if err != nil {
			return &proxyLoginError{errNativeProtocol}
		}
		var head *html.Node
		var visit func(*html.Node)
		visit = func(n *html.Node) {
			if n.Type == html.ElementNode && n.Data == "head" {
				head = n
			}
			for child := n.FirstChild; child != nil; child = child.NextSibling {
				visit(child)
			}
		}
		visit(doc)
		if head != nil {
			head.InsertBefore(&html.Node{Type: html.ElementNode, Data: "script", Attr: []html.Attribute{{Key: "src", Val: "/__webconsole/native/bootstrap.js"}}}, head.FirstChild)
			var output bytes.Buffer
			if html.Render(&output, doc) != nil {
				return &proxyLoginError{errNativeProtocol}
			}
			b = output.Bytes()
		}
	}
	replaceResponseBody(resp, b)
	return nil
}

func nativeRedirectLocation(value string, s Service, g *gatewaySession) string {
	auth := nativeSession(&http.Client{Jar: g.Jar}, s)
	if auth.Token != "" {
		value = strings.ReplaceAll(value, auth.Token, nativeBrowserMarker)
	}
	return value
}

func (a *App) consumeNativeLogoutMarker(w http.ResponseWriter, r *http.Request, s Service, g *gatewaySession) {
	if r.Method != "GET" || !documentNavigation(r) {
		return
	}
	marker, err := r.Cookie("wc_native_manual")
	if err != nil || !constantEqual(marker.Value, g.CSRF) {
		return
	}
	g.authMu.Lock()
	g.Manual = true
	g.Version++
	clearNativeSession(&http.Client{Jar: g.Jar}, s)
	g.authMu.Unlock()
	g.disconnect()
	http.SetCookie(w, &http.Cookie{Name: "wc_native_manual", Path: "/", MaxAge: -1, Secure: !a.cfg.DevHTTP, SameSite: http.SameSiteStrictMode})
}
