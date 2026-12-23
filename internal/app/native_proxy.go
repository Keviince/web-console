package app

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"strconv"
)

type nativeRequestKey struct{}
type nativeRequestInfo struct {
	Operation           string
	Safe, Login, Logout bool
}

func nativeInfo(r *http.Request) nativeRequestInfo {
	value, _ := r.Context().Value(nativeRequestKey{}).(nativeRequestInfo)
	return value
}

func setRequestBody(r *http.Request, b []byte) {
	r.Body = io.NopCloser(bytes.NewReader(b))
	r.ContentLength = int64(len(b))
	r.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(b)), nil }
}

type inspectBody func(*http.Request, []byte, Service, *gatewaySession, *nativeRequestInfo) []byte

func (n nativeProfile) prepareRequest(r *http.Request, s Service, g *gatewaySession) *http.Request {
	info := nativeRequestInfo{}
	if n.Classify != nil {
		n.Classify(r, &info)
	}
	inspect := r.Method == "POST" && r.Body != nil && n.InspectPath != nil && n.InspectPath(r.URL.Path)
	if inspect {
		original := r.Body
		b, err := io.ReadAll(io.LimitReader(original, (2<<20)+1))
		if err != nil || len(b) > 2<<20 {
			r.Body = &prefixReadCloser{Reader: io.MultiReader(bytes.NewReader(b), original), Closer: original}
			return r.WithContext(context.WithValue(r.Context(), nativeRequestKey{}, info))
		}
		_ = original.Close()
		b = n.Body(r, b, s, g, &info)
		setRequestBody(r, b)
	}
	return r.WithContext(context.WithValue(r.Context(), nativeRequestKey{}, info))
}

// Only the native read selectors qualify; arbitrary do/set payloads, mixed
// operations or unknown request fields are never replayed.
func safeDeviceRequest(r *http.Request) bool {
	return safeRequest(r) || nativeInfo(r).Safe && r.GetBody != nil
}

func replaceResponseBody(resp *http.Response, b []byte) {
	_ = resp.Body.Close()
	resp.Body = io.NopCloser(bytes.NewReader(b))
	resp.ContentLength = int64(len(b))
	resp.Header.Set("Content-Length", strconv.Itoa(len(b)))
	resp.Header.Set("Cache-Control", "no-store")
	for _, key := range []string{"ETag", "Last-Modified", "Content-MD5", "Digest"} {
		resp.Header.Del(key)
	}
}

func (n nativeProfile) capture(resp *http.Response, s Service, g *gatewaySession) error {
	info := nativeInfo(resp.Request)
	if n.OnLogin != nil && info.Login {
		if err := n.OnLogin(resp, s, g); err != nil {
			return err
		}
	}
	if n.OnResponse != nil {
		if err := n.OnResponse(resp, s, g); err != nil {
			return err
		}
	}
	if info.Logout {
		g.authMu.Lock()
		g.Manual = true
		g.Version++
		n.clear(&http.Client{Jar: g.Jar}, s)
		g.authMu.Unlock()
		g.disconnect()
	}
	if info.Login && nativeSession(&http.Client{Jar: g.Jar}, s).Token != "" {
		resp.Header.Add("Set-Cookie", (&http.Cookie{Name: "wc_native_manual", Path: "/", MaxAge: -1}).String())
	}
	return nil
}

// nativeProfile composes the shared native session and page bridge with
// protocol-specific request inspection, authentication and response capture.
type nativeProfile struct {
	Marker                 func() (string, error)
	sessionCookie          string
	Bootstrap              string
	Redirect               func(string) bool
	InitSession            func(*App, Service, *gatewaySession)
	Classify               func(*http.Request, *nativeRequestInfo)
	InspectPath            func(string) bool
	Body                   inspectBody
	OnLogin                func(*http.Response, Service, *gatewaySession) error
	OnResponse             func(*http.Response, Service, *gatewaySession) error
	MaskBody, MaskLocation bool
	Cache                  func(*http.Response)
}

func (n nativeProfile) hooks(h proxyHooks) proxyHooks {
	if (n.InspectPath == nil) != (n.Body == nil) {
		panic("native body inspection requires a path filter and a handler")
	}
	n.sessionCookie = h.SessionCookie
	h.Internal = n.serveBridge
	h.Clear = n.clear
	h.Rewrite = func(r *http.Request) { r.Header.Set("Accept-Encoding", "identity") }
	h.IsLogout = func(r *http.Request) bool { return nativeInfo(r).Logout }
	h.Prepare = n.prepare
	h.Capture = n.capture
	h.Modify = n.modify
	return h
}

func (n nativeProfile) prepare(a *App, w http.ResponseWriter, r *http.Request, s Service, g *gatewaySession) (*http.Request, error) {
	n.consumeNativeLogoutMarker(a, w, r, s, g)
	if r.Method == "GET" && documentNavigation(r) {
		if err := a.prepareNativePage(r, s, g); err != nil {
			return nil, err
		}
		if n.Redirect != nil && n.Redirect(r.URL.Path) && !g.manualMode() && r.URL.RequestURI() != s.EntryPath {
			http.Redirect(w, r, s.EntryPath, http.StatusSeeOther)
			return nil, nil
		}
	}
	if n.InitSession != nil {
		n.InitSession(a, s, g)
	}
	return n.prepareRequest(r, s, g), nil
}
func (n nativeProfile) modify(resp *http.Response, s Service, g *gatewaySession, _ string) error {
	if n.Cache != nil {
		n.Cache(resp)
	}
	if err := bridgeDocument(resp, s, g, n.MaskBody); err != nil {
		return err
	}
	if location := resp.Header.Get("Location"); n.MaskLocation && location != "" {
		resp.Header.Set("Location", nativeRedirectLocation(location, s, g))
	}
	return nil
}
