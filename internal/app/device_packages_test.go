package app

import (
	"bytes"
	"encoding/json"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
)

func packageAPI(t *testing.T, a *App) func(string, string, any, int) *httptest.ResponseRecorder {
	t.Helper()
	p, cookie := owner(a)
	return func(method, path string, body any, want int) *httptest.ResponseRecorder {
		t.Helper()
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		resp := request(a, method, a.cfg.PortalURL+"/api/runtime-plugins"+path, bytes.NewReader(raw), cookie, p.CSRF)
		if resp.Code != want {
			t.Fatalf("%s %s: %d, want %d: %.200s", method, path, resp.Code, want, resp.Body.String())
		}
		return resp
	}
}

func TestDevicePackagesRoundTrip(t *testing.T) {
	a := testApp(t)
	call := packageAPI(t, a)
	var items []installedPlugin
	if err := json.Unmarshal(call("GET", "", nil, 200).Body.Bytes(), &items); err != nil || len(items) != 10 {
		t.Fatal("expected ten installed packages", len(items), err)
	}
	var defaults map[string]pluginManifest
	if err := json.Unmarshal(call("GET", "/defaults", nil, 200).Body.Bytes(), &defaults); err != nil || !reflect.DeepEqual(defaults, deviceDefaults) {
		t.Fatal("default catalog", err)
	}
	for _, id := range []string{"basic", "proxy", "link"} {
		if builtins[id] == nil {
			t.Fatal("missing builtin", id)
		}
		call("DELETE", "/"+id, nil, 400)
		m := defaults["tplink"]
		m.ID = id
		call("POST", "", m, 400)
	}
	for _, item := range items {
		id := item.Manifest.ID
		if builtins[id] != nil || !reflect.DeepEqual(defaults[id], item.Manifest) || !item.Enabled {
			t.Fatal("not installed from package", id)
		}
		old := a.store.registry()[id]
		if _, ok := old.Adapter.(protocolAdapter); !ok {
			t.Fatal("compiled fallback", id)
		}
		call("DELETE", "/"+id+"?revision="+item.Revision, nil, 200)
		if a.store.registry()[id] != nil {
			t.Fatal("active after removal", id)
		}
	}
	reopened, err := OpenStore(a.cfg.DataDir, a.cfg.Key)
	if err != nil {
		t.Fatal(err)
	}
	if len(reopened.runtime.Load().installed) != 0 {
		t.Fatal("reinstalled deleted packages")
	}
	reopened.Close()
	for _, item := range items {
		call("POST", "/preview", item.Manifest, 200)
		call("POST", "", item.Manifest, 201)
		id := item.Manifest.ID
		if !reflect.DeepEqual(plugins[id].Info, a.store.registry()[id].Info) {
			t.Fatal("metadata changed", id)
		}
	}
}

func TestDevicePackageUpgradeAndLiveUpdate(t *testing.T) {
	a := testApp(t)
	f := newNative(t, "tplink")
	s := addNative(t, a, f, "router")
	call := packageAPI(t, a)
	custom := sampleManifest(t, "json")
	call("POST", "", custom, 201)
	customRevision := a.store.runtime.Load().installed[custom.ID].Revision
	// Reproduce a v0.1.7 database: only user plugins, with an existing
	// TP-Link service and its encrypted credentials.
	_, err := a.store.db.Exec("DELETE FROM device_plugins WHERE id NOT LIKE 'custom-%'; DROP TABLE device_plugin_seeds")
	if err != nil {
		t.Fatal(err)
	}
	if err := a.store.loadPlugins(); err != nil {
		t.Fatal(err)
	}
	if a.store.runtime.Load().installed[custom.ID].Revision != customRevision {
		t.Fatal("existing upload overwritten")
	}
	original, err := a.store.Get(t.Context(), s.ID)
	if err != nil || original.TPLinkProtocol != "slp" || !original.HasCredentials {
		t.Fatal("lost service on upgrade", err)
	}
	p, _ := owner(a)
	g := enter(t, a, p, s)
	item := a.store.runtime.Load().installed[s.Type]
	path := "/tplink?revision=" + item.Revision
	call("DELETE", path, nil, 409)
	bad := item.Manifest
	bad.Auth.Script = "return {}"
	call("PUT", path+"&confirmScript=true", bad, 400)
	bad = item.Manifest
	bad.Auth.Script = strings.ReplaceAll(bad.Auth.Script, "after_response = function", "missing = function")
	call("PUT", path+"&confirmScript=true", bad, 400)
	updated := item.Manifest
	updated.Version = "1.2.3"
	updated.Auth.Script = strings.ReplaceAll(updated.Auth.Script, `key="token"`, `key="new-token"`)
	updated.Auth.Script = strings.ReplaceAll(updated.Auth.Script, `if starts(req.path,`, `if req.path=="/forbidden" then return {op="block"} end
    if starts(req.path,`)
	call("PUT", path, updated, 409)
	if g.isClosed() {
		t.Fatal("failed update revoked a working session")
	}
	call("PUT", path+"&confirmScript=true", updated, 200)
	if !g.isClosed() {
		t.Fatal("updated code reused the previous session")
	}
	g = enter(t, a, p, s)
	boot := gatewayRequest(a, s, g, "GET", "/__webconsole/native/bootstrap.js", nil)
	if !strings.Contains(boot.Body.String(), "new-token") || strings.Contains(boot.Body.String(), f.authToken()) {
		t.Fatal("modified bootstrap not applied")
	}
	if got := gatewayRequest(a, s, g, "GET", "/forbidden", nil); got.Code != 403 {
		t.Fatal("request hook not applied", got.Code)
	}
	if got := nativeRead(a, s, g, false); got.Code != 200 || got.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("SLP or response hook failed", got.Code)
	}
	rev := a.store.runtime.Load().installed[s.Type].Revision
	call("PATCH", "/tplink?revision="+rev, map[string]bool{"enabled": false}, 200)
	reopened, err := OpenStore(a.cfg.DataDir, a.cfg.Key)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	saved := reopened.runtime.Load().installed[s.Type]
	if reopened.registry()[s.Type] != nil || saved.Enabled || saved.Manifest.Auth.Script != updated.Auth.Script {
		t.Fatal("reset disabled or customized package")
	}
	if !g.isClosed() {
		t.Fatal("session still active")
	}
	if got, err := reopened.Get(t.Context(), s.ID); err != nil || !reflect.DeepEqual(original, got) {
		t.Fatal("service changed")
	}
	call("PATCH", "/tplink?revision="+saved.Revision, map[string]bool{"enabled": true}, 200)
	if enter(t, a, p, s) == nil {
		t.Fatal("cannot reopen migrated service")
	}
}

func TestDevicePackageValidation(t *testing.T) {
	for _, edit := range []func(*pluginManifest){
		func(m *pluginManifest) { m.ID = "all" },
		func(m *pluginManifest) { m.ID = "pve" },
		func(m *pluginManifest) { m.Protocol.Bridge = "unknown" },
		func(m *pluginManifest) { m.Protocol.Routes["login"] = "https://outside.example/" },
		func(m *pluginManifest) { m.Protocol.Routes["login"] = "/__webconsole/start" },
		func(m *pluginManifest) { m.Protocol.Routes["check"] = "" },
		func(m *pluginManifest) { m.Protocol.Hooks = []string{"arbitrary"} },
		func(m *pluginManifest) { m.Auth.Script = "while true do end" },
	} {
		var m pluginManifest
		raw, _ := json.Marshal(deviceDefaults["tplink"])
		if err := json.Unmarshal(raw, &m); err != nil {
			t.Fatal(err)
		}
		edit(&m)
		if _, err := m.validateUpload(); err == nil {
			t.Fatal("invalid package accepted")
		}
	}
}

func TestDevicePackageIndependentCopy(t *testing.T) {
	a := testApp(t)
	f := newNative(t, "tplink")
	call := packageAPI(t, a)
	m := deviceDefaults["tplink"]
	m.ID = "custom-ac"
	m.Label = "AC"
	call("POST", "", m, 201)
	installed := a.store.runtime.Load().installed["tplink"]
	call("DELETE", "/tplink?revision="+installed.Revision, nil, 200)
	s := Service{ID: token(), Name: "AC", Slug: "wifi", Type: m.ID, UpstreamURL: f.server.URL}
	if err := a.store.registry().validateService(&s, a.cfg); err != nil {
		t.Fatal(err)
	}
	if err := a.store.SaveWithCredentials(t.Context(), s, &Credentials{"admin", "fixture-password"}); err != nil {
		t.Fatal(err)
	}
	p, _ := owner(a)
	g := enter(t, a, p, s)
	path := "/stok=" + nativeBrowserMarker + "/ds"
	r := gatewayRequest(a, s, g, "POST", path, strings.NewReader(`{"method":"get","firmware":{"name":"config"}}`))
	if r.Code != 200 || !strings.Contains(r.Body.String(), "TL-R479G+") || strings.Contains(r.Body.String(), f.authToken()) {
		t.Fatal("cloned package failed", r.Code)
	}
}

func TestDevicePackageDoesNotReplayLogin(t *testing.T) {
	a := testApp(t)
	f := newNative(t, "tplink")
	m := deviceDefaults["tplink"]
	m.Auth.Script = strings.Replace(m.Auth.Script, `return {op="ok", token=data.stok}`, `return {op="json",fields={method="do",login={}}}`, 1)
	p, err := m.validateUpload()
	if err != nil {
		t.Fatal(err)
	}
	s := Service{ID: token(), Type: m.ID, UpstreamURL: f.server.URL}
	user, _ := owner(a)
	g := a.sessions.redeem(a.sessions.ticket(user, s.ID), s.ID)
	c, err := clientFor(s, g)
	if err != nil {
		t.Fatal(err)
	}
	defer c.CloseIdleConnections()
	if err = p.Adapter.Login(t.Context(), c, s, Credentials{"admin", "fixture-password"}); err != errLuaRun || f.logins.Load() != 1 {
		t.Fatal("login replay", err)
	}
	if readOnlySLP(map[string]any{"method": "set", "system": map[string]any{"name": "config"}}) {
		t.Fatal("write treated as check")
	}
}
