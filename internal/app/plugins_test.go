package app

import (
	"bytes"
	"context"
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
)

// Test-only catalog for fixtures that exercise a default installation
// without a Store. Production starts from the three built-in types.
var plugins pluginRegistry

func TestMain(m *testing.M) {
	plugins = maps.Clone(builtins)
	for _, item := range deviceDefaults {
		p, err := item.validateUpload()
		if err != nil {
			panic(item.ID + ": " + err.Error())
		}
		plugins[item.ID] = p
	}
	os.Exit(m.Run())
}

// A real extension compiled only into the test binary. Playwright also
// consumes its catalog entry to exercise a type the React app has never seen.
type exampleAdapter struct{}

func (exampleAdapter) Login(_ context.Context, c *http.Client, s Service, cred Credentials) error {
	if cred.Username != "admin" || cred.Password != "fixture-secret" {
		return errLogin
	}
	saveNativeSession(c, s, nativeAuth{Token: "fixture-session"})
	return nil
}
func (exampleAdapter) Check(_ context.Context, c *http.Client, s Service) error {
	if nativeSession(c, s).Token == "" {
		return errNeedsLogin
	}
	return nil
}
func (exampleAdapter) Logout(_ context.Context, c *http.Client, s Service) error {
	clearNativeSession(c, s)
	return nil
}
func (exampleAdapter) Expired(resp *http.Response) bool { return resp.StatusCode == 401 }

func init() {
	registerPlugin(devicePlugin{
		Info: pluginInfo{ID: "example-box", Label: "Example Box", Icon: "server", Mode: modeAuto, Entry: "/console/", FixedUser: "admin",
			Options: []pluginOption{{Key: "edition", Label: "控制台版本", Choices: []pluginChoice{{"v1", "Classic"}, {"v2", "Modern"}}}},
		},
		Order: 999, Adapter: exampleAdapter{},
		Proxy: proxyHooks{
			Apply: func(r *http.Request, s Service, g *gatewaySession) {
				r.Header.Set("X-Edition", s.Options["edition"])
				r.Header.Set("X-Session", nativeSession(&http.Client{Jar: g.Jar}, s).Token)
			},
			Modify: func(resp *http.Response, _ Service, _ *gatewaySession, _ string) error {
				resp.Header.Del("X-Session")
				return nil
			},
		},
	})
}

func TestPluginCatalog(t *testing.T) {
	a := testApp(t)
	url := a.cfg.PortalURL + "/api/device-plugins"
	p, cookie := owner(a)
	if got := request(a, "GET", url, nil, nil, ""); got.Code != 401 {
		t.Fatal("public catalog", got.Code)
	}
	if got := request(a, "POST", url, nil, cookie, p.CSRF); got.Code != 405 {
		t.Fatal("writable catalog", got.Code)
	}
	got := request(a, "GET", url, nil, cookie, "")
	var items []pluginInfo
	if got.Code != 200 || json.Unmarshal(got.Body.Bytes(), &items) != nil || !reflect.DeepEqual(items, plugins.catalog()) {
		t.Fatal(got.Body.String())
	}
	for _, name := range []string{"pikvm", "nanokvm", "blikvm", "glinet", "openwrt", "pve", "esxi", "tplink", "xiaomi", "cpa", "basic", "proxy", "link", "example-box"} {
		if plugins[name] == nil {
			t.Errorf("missing plugin %s", name)
		}
	}
	for _, info := range items {
		s := Service{Name: "Example", Slug: "test", Type: info.ID, UpstreamURL: "https://example.test"}
		if err := plugins.validateService(&s, a.cfg); err != nil || s.EntryPath != info.Entry || plugins.storesCredentials(info.ID) != (info.Mode == modeAuto) {
			t.Fatalf("invalid default for %s: %v", info.ID, err)
		}
	}
	if path := os.Getenv("WEBCONSOLE_PLUGINS_BROWSER_FIXTURE"); path != "" {
		if err := os.WriteFile(path, got.Body.Bytes(), 0600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestPluginRegistration(t *testing.T) {
	registry := pluginRegistry{}
	p := *plugins["example-box"]
	if err := registry.add(p); err != nil {
		t.Fatal(err)
	}
	if registry.add(p) == nil {
		t.Fatal("duplicate plugin replaced an existing one")
	}
	for _, edit := range []func(*devicePlugin){
		func(p *devicePlugin) { p.Info.ID = "all" },
		func(p *devicePlugin) { p.Info.ID = "../invalid" },
		func(p *devicePlugin) { p.Adapter = nil },
		func(p *devicePlugin) { p.Info.Mode = modeManual },
		func(p *devicePlugin) { p.Info.Entry = "//elsewhere.test" },
		func(p *devicePlugin) { p.Info.Options = []pluginOption{{Key: "x", Label: "x"}} },
	} {
		candidate := p
		edit(&candidate)
		if (pluginRegistry{}).add(candidate) == nil {
			t.Errorf("accepted malformed plugin: %+v", candidate.Info)
		}
	}
}

func TestPluginExtension(t *testing.T) {
	a := testApp(t)
	p, cookie := owner(a)
	var calls atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Header.Get("X-Edition") != "v2" || r.Header.Get("X-Session") != "fixture-session" {
			t.Error("plugin hooks missing")
		}
		w.Header().Set("X-Session", "fixture-session")
		w.WriteHeader(401)
	}))
	defer upstream.Close()
	s := Service{Name: "Box", Slug: "box", Type: "example-box", UpstreamURL: upstream.URL}
	if err := plugins.validateService(&s, a.cfg); err != nil || s.Options["edition"] != "v1" {
		t.Fatal("option default", err)
	}
	for _, options := range []map[string]string{{"edition": "v3"}, {"secret": "unexpected"}} {
		invalid := s
		invalid.Options = options
		if plugins.validateService(&invalid, a.cfg) == nil {
			t.Fatal("unrecognized option accepted")
		}
	}
	s.Options["edition"] = "v2"
	body, _ := json.Marshal(serviceInput{Service: s, Credentials: &Credentials{"admin", "fixture-secret"}})
	url := a.cfg.PortalURL + "/api/services"
	created := request(a, "POST", url, bytes.NewReader(body), cookie, p.CSRF)
	if created.Code != 201 || strings.Contains(created.Body.String(), "fixture-secret") || json.Unmarshal(created.Body.Bytes(), &s) != nil {
		t.Fatal("could not create device", created.Code)
	}
	stored, err := a.store.Get(t.Context(), s.ID)
	if err != nil || stored.Options["edition"] != "v2" || !stored.HasCredentials {
		t.Fatal("plugin settings lost", err)
	}
	if got := request(a, "POST", url+"/"+s.ID+"/test", nil, cookie, p.CSRF); got.Code != 200 {
		t.Fatal(got.Body.String())
	}
	g := enter(t, a, p, stored)
	got := gatewayRequest(a, stored, g, "GET", "/console/", nil)
	if got.Code != 401 || got.Header().Get("X-Session") != "" || got.Header().Get("X-WebConsole-Session-Expired") != "true" || calls.Load() != 1 {
		t.Fatal("unsafe defaults or missing response hook", got.Code, calls.Load())
	}
	s.Type = "openwrt"
	s.Options = nil
	update, _ := json.Marshal(s)
	if got := request(a, "PUT", url+"/"+s.ID, bytes.NewReader(update), cookie, p.CSRF); got.Code != 400 {
		t.Fatal("credentials reused across plugins")
	}
}

func TestMissingPluginFailsClosed(t *testing.T) {
	a := testApp(t)
	p, cookie := owner(a)
	s := Service{ID: token(), Slug: "missing", Name: "Missing", Type: "uninstalled", UpstreamURL: "https://example.test"}
	if plugins.validateService(&s, a.cfg) == nil || plugins.storesCredentials(s.Type) {
		t.Fatal("unregistered type accepted")
	}
	if _, err := plugins.checkDeviceConnection(t.Context(), s, func() (Credentials, error) { t.Fatal("read credentials"); return Credentials{}, nil }); err != errPluginUnavailable {
		t.Fatal(err)
	}
	if err := a.store.Save(t.Context(), s); err != nil {
		t.Fatal(err)
	}
	url := a.cfg.PortalURL + "/api/services/" + s.ID
	for _, path := range []string{"/launch", "/test"} {
		if got := request(a, "POST", url+path, nil, cookie, p.CSRF); got.Code != 409 {
			t.Fatal(path, got.Code)
		}
	}
	if got := request(a, "GET", a.cfg.deviceOrigin(s.Slug)+"/", nil, nil, ""); got.Code != 404 {
		t.Fatal(got.Code)
	}
	if got := request(a, "DELETE", url, nil, cookie, p.CSRF); got.Code != 200 {
		t.Fatal("orphaned device cannot be removed")
	}
}
