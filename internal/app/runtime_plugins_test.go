package app

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

func sampleManifest(t *testing.T, ext string) pluginManifest {
	t.Helper()
	data, err := os.ReadFile("../../web/src/plugin-example." + ext)
	if err != nil {
		t.Fatal(err)
	}
	header, script, _ := strings.Cut(strings.TrimPrefix(string(data), "--[["), "]]")
	var m pluginManifest
	if err := json.Unmarshal([]byte(header), &m); err != nil {
		t.Fatal(err)
	}
	m.Auth.Script = strings.TrimSpace(script)
	return m
}

func TestRuntimeLuaLimitsAndIsolation(t *testing.T) {
	m := sampleManifest(t, "lua")
	if _, err := m.validateUpload(); err != nil {
		t.Fatal(err)
	}
	a := m.Auth
	for _, test := range []struct{ name, code string }{
		{"syntax", "return function"},
		{"loop", "while true do end"},
		{"memory", `local s="x" for i=1,30 do s=s..s end`},
		{"filesystem", `return io.open("ignored")`},
		{"module", `return require("os")`},
		{"missing hook", `return {login=function() end}`},
	} {
		t.Run(test.name, func(t *testing.T) {
			bad := a
			bad.Script = test.code
			if _, err := bad.runScript(""); err == nil {
				t.Fatal("unsafe or invalid script accepted")
			} else if (test.name == "memory" || test.name == "loop") && err != errLuaQuota {
				t.Fatal("expected quota termination", err)
			}
		})
	}
	a.Script = `return {
        login=function(user,pw)
            if io or os or package or debug or load or require or print or _G or previous then return nil end
            previous=user
            return {account=user, encoded=base64(pw)}
        end,
        check=function(data) return data.rows[1].ok end,
        token=function(data) return data.key end
    }`
	for range 2 {
		got, err := a.runScript("login", "user", "password", nil)
		if err != nil || got.(map[string]string)["encoded"] != "cGFzc3dvcmQ=" {
			t.Fatal("isolation", err)
		}
	}
	if got, err := a.runScript("check", map[string]any{"rows": []any{map[string]any{"ok": true}}}); err != nil || got != true {
		t.Fatal("table input", err)
	}
	a.Script = `return {login=function() while true do end end,token=function() end,check=function() end}`
	if _, err := a.runScript("login", "test", "private-marker", nil); err != errLuaQuota {
		t.Fatal("login did not enforce CPU quota", err)
	}
	a.Script = `return {login=function(user,pw) return pw() end,token=function() end,check=function() end}`
	if _, err := a.runScript("login", "test", "private-marker", nil); err == nil || strings.Contains(err.Error(), "private-marker") {
		t.Fatal("unsafe script error", err)
	}
}

func TestRuntimePluginLifecycle(t *testing.T) {
	a := testApp(t)
	portal, cookie := owner(a)
	base := a.cfg.PortalURL + "/api/runtime-plugins"
	manifest := sampleManifest(t, "lua")
	send := func(method, url string, body any, want int) *httptest.ResponseRecorder {
		t.Helper()
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		got := request(a, method, url, bytes.NewReader(raw), cookie, portal.CSRF)
		if got.Code != want {
			t.Fatalf("%s %s: %d, want %d: %s", method, url, got.Code, want, got.Body.String())
		}
		return got
	}
	if request(a, "GET", base, nil, nil, "").Code != 401 || request(a, "POST", base, nil, cookie, "").Code != 403 {
		t.Fatal("missing access control")
	}
	send("POST", base+"/preview", manifest, 200)
	if a.store.registry()[manifest.ID] != nil {
		t.Fatal("preview installed a plugin")
	}
	send("POST", base, manifest, 201)
	send("POST", base, manifest, 409)
	if plugins[manifest.ID] != nil {
		t.Fatal("registry leaked across stores")
	}
	catalog := send("GET", a.cfg.PortalURL+"/api/device-plugins", nil, 200).Body.String()
	if !strings.Contains(catalog, manifest.ID) || strings.Contains(catalog, `"script":`) || strings.Contains(catalog, "challenge.nonce") {
		t.Fatal("unexpected public metadata")
	}
	url := func() string {
		return base + "/" + manifest.ID + "?revision=" + a.store.runtime.Load().installed[manifest.ID].Revision
	}
	old := url()
	manifest.Version = "1.1.0"
	send("PUT", old, manifest, 200)
	send("DELETE", old, nil, 409)
	var logins atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/challenge":
			http.SetCookie(w, &http.Cookie{Name: "pre", Value: "challenge", Path: "/"})
			fmt.Fprint(w, `{"nonce":"salt"}`)
		case "/api/login":
			logins.Add(1)
			var data map[string]string
			pre, _ := r.Cookie("pre")
			if r.Method != "POST" || pre == nil || json.NewDecoder(r.Body).Decode(&data) != nil || data["account"] != "owner" || data["nonce"] != "salt" || data["proof"] != fmt.Sprintf("%x", sha256.Sum256([]byte("salt:fixture-password"))) {
				t.Error("incorrect custom login")
				w.WriteHeader(403)
				return
			}
			fmt.Fprint(w, `{"ok":true,"session":{"access":"session-marker"}}`)
		case "/api/me", "/admin/":
			if r.Header.Get("Authorization") != "Bearer session-marker" || r.Header.Get("Cookie") != "" {
				t.Error("incorrect token or cookie")
				w.WriteHeader(401)
				return
			}
			fmt.Fprint(w, `{"authenticated":true}`)
		default:
			t.Error("unexpected upstream request")
			w.WriteHeader(404)
		}
	}))
	defer upstream.Close()
	target := Service{Name: "Example", Slug: "demo", Type: manifest.ID, UpstreamURL: upstream.URL}
	services := a.cfg.PortalURL + "/api/services"
	created := send("POST", services, serviceInput{Service: target, Credentials: &Credentials{"owner", "fixture-password"}}, 201)
	if json.Unmarshal(created.Body.Bytes(), &target) != nil || !target.HasCredentials || target.EntryPath != manifest.Entry {
		t.Fatal("create")
	}
	send("POST", services+"/"+target.ID+"/test", nil, 200)
	g := enter(t, a, portal, target)
	if got := gatewayRequest(a, target, g, "GET", "/admin/", nil); got.Code != 200 || logins.Load() != 2 || strings.Contains(got.Body.String()+fmt.Sprint(got.Header()), "session-marker") {
		t.Fatal("proxy did not establish a private session", got.Code)
	}
	bad := manifest
	bad.Auth.LoginPath = "/different"
	send("PUT", url()+"&confirmScript=true", bad, 409)
	original := a.store.registry()[manifest.ID]
	stale := target
	stale.UpstreamURL = "https://previous.invalid"
	if _, err := a.store.loginCredentials(t.Context(), stale, original); err == nil {
		t.Fatal("credentials returned to a stale device")
	}
	revision := url()
	bad = manifest
	bad.Auth.Script = "return {}"
	send("PUT", revision+"&confirmScript=true", bad, 400)
	manifest.Auth.Script += "\n-- reviewed update"
	send("PUT", revision, manifest, 409)
	if g.isClosed() || url() != revision {
		t.Fatal("rejected update changed active state")
	}
	send("PUT", revision+"&confirmScript=true", manifest, 200)
	if _, err := a.store.loginCredentials(t.Context(), target, original); err == nil {
		t.Fatal("credentials returned to a replaced plugin")
	}
	if !g.isClosed() || url() == revision {
		t.Fatal("update did not revoke existing access")
	}
	g = enter(t, a, portal, target)
	if got := gatewayRequest(a, target, g, "GET", "/admin/", nil); got.Code != 200 || logins.Load() != 3 {
		t.Fatal("updated plugin did not establish a fresh session")
	}
	send("DELETE", url(), nil, 409)
	ticket := a.sessions.ticket(portal, target.ID)
	send("PATCH", url(), map[string]bool{"enabled": false}, 200)
	if !g.isClosed() || a.sessions.redeem(ticket, target.ID) != nil || a.store.registry()[manifest.ID] != nil {
		t.Fatal("disable left active access")
	}
	send("POST", services+"/"+target.ID+"/launch", nil, 409)
	verifyReload := func(enabled bool) {
		t.Helper()
		reopened, err := OpenStore(a.cfg.DataDir, a.cfg.Key)
		if err != nil {
			t.Fatal(err)
		}
		defer reopened.Close()
		if (reopened.registry()[manifest.ID] != nil) != enabled || reopened.runtime.Load().installed[manifest.ID].Manifest.Version != "1.1.0" {
			t.Fatal("lost plugin state")
		}
		cred, err := reopened.Credentials(t.Context(), target.ID)
		if err != nil || cred.Password != "fixture-password" {
			t.Fatal("stored credentials lost")
		}
	}
	verifyReload(false)
	send("PATCH", url(), map[string]bool{"enabled": true}, 200)
	verifyReload(true)
	if enter(t, a, portal, target) == nil {
		t.Fatal("re-enable")
	}
	send("DELETE", services+"/"+target.ID, nil, 200)
	send("DELETE", url(), nil, 200)
	if a.store.registry()[manifest.ID] != nil {
		t.Fatal("uninstall failed")
	}
}

func TestRuntimeManifestValidation(t *testing.T) {
	a := testApp(t)
	p, cookie := owner(a)
	root := a.cfg.PortalURL + "/api/runtime-plugins"
	for _, bad := range []string{`{"code":"ignored"}`, `{} {}`, strings.Repeat(" ", 129<<10) + "{}"} {
		if got := request(a, "POST", root, strings.NewReader(bad), cookie, p.CSRF); got.Code != 400 {
			t.Fatal("invalid upload accepted")
		}
	}
	m := sampleManifest(t, "json")
	for _, edit := range []func(*pluginManifest){
		func(m *pluginManifest) { m.ID = "pikvm" },
		func(m *pluginManifest) { m.Entry = "//external.test" },
		func(m *pluginManifest) { m.Auth.CheckPath = "/__webconsole/start" },
		func(m *pluginManifest) { m.Auth.LoginPath = "https://external.test/login" },
		func(m *pluginManifest) { m.Auth.LoginPath = "/%2e%2e/elsewhere" },
		func(m *pluginManifest) { m.Auth.LoginPath = "/a/../elsewhere" },
		func(m *pluginManifest) { m.Auth.Script = "return {}" },
		func(m *pluginManifest) { m.Auth.SessionCookie = "wc_gateway" },
		func(m *pluginManifest) { m.Auth.TokenField = "access" },
	} {
		invalid := m
		edit(&invalid)
		if _, err := invalid.validateUpload(); err == nil {
			t.Error("invalid plugin accepted")
		}
	}
	for _, kind := range []string{"basic", "manual"} {
		copy := m
		copy.Auth = loginRecipe{Type: kind}
		if _, err := copy.validateUpload(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestRuntimeFormAndJSON(t *testing.T) {
	for _, kind := range []string{"form", "json", "lua"} {
		t.Run(kind, func(t *testing.T) {
			a := testApp(t)
			p, cookie := owner(a)
			m := sampleManifest(t, "json")
			if kind == "json" {
				m.Auth.Type = kind
				m.Auth.SessionCookie = ""
				m.Auth.TokenField = "session.token"
			} else if kind == "lua" {
				m.Auth = loginRecipe{
					Type: "lua", Encoding: "form", LoginPath: "/login", CheckPath: "/api/me", SessionCookie: "sid",
					Script: `return {
						login=function(user, password, challenge)
							if challenge == nil then return {username=user,password=password} end
						end,
						check=function(response) return response.active end
					}`,
				}
			}
			raw, _ := json.Marshal(m)
			if got := request(a, "POST", a.cfg.PortalURL+"/api/runtime-plugins", bytes.NewReader(raw), cookie, p.CSRF); got.Code != 201 {
				t.Fatal(got.Body.String())
			}
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == m.Auth.LoginPath {
					if kind != "json" {
						if r.FormValue("password") != "fixture-secret" {
							t.Error("bad form")
						}
						http.SetCookie(w, &http.Cookie{Name: "sid", Value: "token-value", Path: "/"})
						w.Header().Set("Location", "https://example.invalid/")
						w.WriteHeader(303)
					} else {
						var data map[string]string
						if json.NewDecoder(r.Body).Decode(&data) != nil || data["password"] != "fixture-secret" {
							t.Error("bad JSON")
						}
						fmt.Fprint(w, `{"session":{"token":"token-value"}}`)
					}
					return
				}
				if kind != "json" && r.Header.Get("Cookie") != "sid=token-value" || kind == "json" && r.Header.Get("Authorization") != "Bearer token-value" {
					t.Error("no auth")
				}
				if kind == "lua" && r.URL.Path == m.Auth.CheckPath {
					fmt.Fprint(w, `{"active":true}`)
					return
				}
				if r.URL.Path == m.Entry {
					w.WriteHeader(401)
				}
			}))
			defer upstream.Close()
			s := Service{ID: token(), Name: "test", Slug: "test", Type: m.ID, UpstreamURL: upstream.URL}
			if err := a.store.registry().validateService(&s, a.cfg); err != nil {
				t.Fatal(err)
			}
			if err := a.store.SaveWithCredentials(t.Context(), s, &Credentials{"user", "fixture-secret"}); err != nil {
				t.Fatal(err)
			}
			g := enter(t, a, p, s)
			got := gatewayRequest(a, s, g, "GET", m.Entry, nil)
			if got.Code != 401 || got.Header().Get("X-WebConsole-Session-Expired") != "true" || strings.Contains(fmt.Sprint(got.Header()), "token-value") {
				t.Fatal("unsafe retry or token disclosure")
			}
		})
	}
}

func TestRuntimeCatalogConcurrentReaders(t *testing.T) {
	a := testApp(t)
	p, cookie := owner(a)
	m := sampleManifest(t, "json")
	raw, _ := json.Marshal(m)
	root := a.cfg.PortalURL + "/api/runtime-plugins"
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for range 100 {
				_ = a.store.registry().catalog()
			}
		})
	}
	defer wg.Wait()
	for range 6 {
		if got := request(a, "POST", root, bytes.NewReader(raw), cookie, p.CSRF); got.Code != 201 {
			t.Fatal(got.Code)
		}
		id := a.store.runtime.Load().installed[m.ID].Revision
		if got := request(a, "DELETE", root+"/"+m.ID+"?revision="+id, nil, cookie, p.CSRF); got.Code != 200 {
			t.Fatal(got.Code)
		}
	}
}
