package app

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestHeaderGateway(t *testing.T) {
	for _, kind := range []string{"basic", "cpa"} {
		t.Run(kind, func(t *testing.T) {
			a := testApp(t)
			secret := "fixture-secret:and-more"
			expected := "Basic " + base64.StdEncoding.EncodeToString([]byte("user:"+secret))
			if kind == "cpa" {
				expected = "Bearer " + secret
			}
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if strings.Contains(r.Header.Get("Cookie"), "wc_") {
					t.Error("gateway cookie leaked")
				}
				if kind == "cpa" && (r.URL.Path == "/management.html" || r.URL.Path == cpaUsageDashboard) {
					if r.Header.Get("Authorization") != "" {
						t.Error("credential on page")
					}
					w.Header().Set("Content-Type", "text/html")
					fmt.Fprint(w, "<html><head><script>start()</script></head><body>CPA</body></html>")
					return
				}
				if kind == "cpa" && r.URL.Path == "/v1/models" {
					if r.Header.Get("Authorization") != "" {
						t.Error("credential on other endpoint")
					}
					return
				}
				if r.Header.Get("Authorization") != expected {
					w.WriteHeader(401)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				fmt.Fprint(w, `{"ok":true}`)
			}))
			defer upstream.Close()
			s := Service{ID: token(), Slug: kind, Name: kind, Type: kind, UpstreamURL: upstream.URL}
			if err := plugins.validateService(&s, a.cfg); err != nil {
				t.Fatal(err)
			}
			if (kind == "cpa" && s.EntryPath != "/management.html") || (kind == "basic" && s.EntryPath != "/") {
				t.Fatal("incorrect default path")
			}
			if err := a.store.SaveWithCredentials(context.Background(), s, &Credentials{"user", secret}); err != nil {
				t.Fatal(err)
			}
			p, _ := owner(a)
			launch := request(a, "GET", a.cfg.deviceOrigin(kind)+"/__webconsole/start?ticket="+a.sessions.ticket(p, s.ID), nil, nil, "")
			if launch.Code != 303 {
				t.Fatalf("launch %d: %s", launch.Code, launch.Body.String())
			}
			cookie := launch.Result().Cookies()[0]
			get := func(path, authorization string) *httptest.ResponseRecorder {
				req := httptest.NewRequest("GET", a.cfg.deviceOrigin(kind)+path, nil)
				req.AddCookie(cookie)
				req.Header.Set("Authorization", authorization)
				w := httptest.NewRecorder()
				a.ServeHTTP(w, req)
				if strings.Contains(w.Body.String()+fmt.Sprint(w.Header()), secret) {
					t.Fatal("credential exposed")
				}
				return w
			}
			page := get(s.EntryPath, "")
			if page.Code != 200 {
				t.Fatal(page.Code)
			}
			if kind == "cpa" {
				if !strings.Contains(page.Body.String(), "data-webconsole-cpa") {
					t.Fatal("missing CPA bridge")
				}
				dashboard := get(cpaUsageDashboard, "").Body.String()
				if !strings.Contains(dashboard, "data-webconsole-cpa-usage") ||
					strings.Index(dashboard, "data-webconsole-cpa-usage") >= strings.Index(dashboard, "start()") {
					t.Fatal("usage bridge must precede dashboard scripts")
				}
				if get("/v0/management/plugins/client-usage/health", "Bearer "+nativeBrowserMarker).Code != 200 {
					t.Fatal("usage plugin could not authenticate")
				}
				if get("/v8/management/config", "Bearer "+nativeBrowserMarker).Code != 200 {
					t.Fatal("no CPA substitution")
				}
				if get("/v8/management/config", "").Code != 401 {
					t.Fatal("missing marker was authorized")
				}
				get("/v1/models", "Bearer "+nativeBrowserMarker)
			}
			a.sessions.revokeDevice(s.ID)
			for _, path := range []string{"/v8/management/config", "/v0/management/plugins/client-usage/report"} {
				if get(path, "Bearer "+nativeBrowserMarker).Code != 401 {
					t.Fatal("revoked grant accepted")
				}
			}
		})
	}
}

func TestBasicRejectsUnauthorizedAndForeignRedirect(t *testing.T) {
	for _, code := range []int{401, 403, 302} {
		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Location", "https://different.invalid/")
			w.WriteHeader(code)
		}))
		_, err := plugins.checkDeviceConnection(context.Background(), Service{ID: token(), Type: "basic", UpstreamURL: upstream.URL, EntryPath: "/"}, func() (Credentials, error) { return Credentials{"user", "pass"}, nil })
		upstream.Close()
		if err == nil {
			t.Fatalf("unexpected success for %d", code)
		}
	}
}
