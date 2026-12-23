package app

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
)

type pveLoginResponse struct {
	Data struct {
		Ticket   string `json:"ticket"`
		Username string `json:"username"`
		CSRF     string `json:"CSRFPreventionToken"`
	} `json:"data"`
}

func validPVETicket(ticket string) bool {
	return strings.HasPrefix(ticket, "PVE:") && !pveChallenge(ticket) && len(ticket) < 32<<10 && !strings.ContainsAny(ticket, "\r\n\x00 \";")
}

func storePVETicket(c *http.Client, s Service, auth nativeAuth) {
	saveNativeSession(c, s, auth)
	u, _ := url.Parse(s.UpstreamURL + "/")
	c.Jar.SetCookies(u, []*http.Cookie{{Name: "PVEAuthCookie", Value: auth.Token, Path: "/", HttpOnly: true, Secure: u.Scheme == "https"}})
}

func pveLoginPath(path string) bool {
	return path == "/api2/json/access/ticket" || path == "/api2/extjs/access/ticket"
}

func capturePVELogin(resp *http.Response, s Service, g *gatewaySession) error {
	if resp.StatusCode != 200 {
		return nil
	}
	b := responsePrefix(resp, (128<<10)+1)
	var result pveLoginResponse
	if len(b) > 128<<10 || json.Unmarshal(b, &result) != nil {
		return errNativeProtocol
	}
	if result.Data.Ticket == "" {
		return nil
	}
	g.authMu.Lock()
	defer g.authMu.Unlock()
	c := &http.Client{Jar: g.Jar}
	auth := nativeSession(c, s)
	if result.Data.Username != "" {
		auth.Username = result.Data.Username
	}
	if result.Data.CSRF != "" {
		auth.CSRF = result.Data.CSRF
	}
	if pveChallenge(result.Data.Ticket) {
		auth.Token = ""
		saveNativeSession(c, s, auth)
		return nil // Native MFA needs its challenge; this is not an authenticated ticket.
	}
	if !validPVETicket(result.Data.Ticket) || auth.Username == "" || auth.CSRF == "" {
		return errNativeProtocol
	}
	auth.Token = result.Data.Ticket
	storePVETicket(c, s, auth)
	var envelope map[string]json.RawMessage
	_ = json.Unmarshal(b, &envelope)
	var data map[string]json.RawMessage
	_ = json.Unmarshal(envelope["data"], &data)
	data["ticket"], _ = json.Marshal(nativeBrowserMarker)
	envelope["data"], _ = json.Marshal(data)
	out, _ := json.Marshal(envelope)
	replaceResponseBody(resp, out)
	g.Version++
	return nil
}

const pveBootstrap = `
 remove.call(localStorage,'ProxmoxUser');
 if(config.authenticated)cookie('PVEAuthCookie',marker);else document.cookie='PVEAuthCookie=;path=/;expires=Thu, 01 Jan 1970 00:00:00 GMT';
 let proto=document,desc;while(proto&&!desc){desc=Object.getOwnPropertyDescriptor(proto,'cookie');proto=Object.getPrototypeOf(proto);}
 if(desc?.get&&desc?.set){Object.defineProperty(document,'cookie',{configurable:true,get(){return desc.get.call(document);},set(value){desc.set.call(document,value);if(/^PVEAuthCookie=;/i.test(value))logout();}});}
`

func pveBody(r *http.Request, b []byte, s Service, g *gatewaySession, info *nativeRequestInfo) []byte {
	info.Login = true
	form, err := url.ParseQuery(string(b))
	if err == nil && form.Get("password") == nativeBrowserMarker {
		auth := nativeSession(&http.Client{Jar: g.Jar}, s)
		if auth.Token != "" {
			form.Set("password", auth.Token)
			b = []byte(form.Encode())
		}
	}

	return b
}

func pveAuth(r *http.Request, s Service, g *gatewaySession) {
	auth := nativeSession(&http.Client{Jar: g.Jar}, s)
	r.Header.Del("CSRFPreventionToken")
	if auth.CSRF != "" {
		r.Header.Set("CSRFPreventionToken", auth.CSRF)
	}
}

func pveProxy() proxyHooks {
	profile := nativeProfile{Bootstrap: pveBootstrap, InspectPath: pveLoginPath, Body: pveBody, OnLogin: capturePVELogin}
	return profile.hooks(proxyHooks{Apply: pveAuth, CanRetry: safeRequest, SessionCookie: "PVEAuthCookie",
		BrowserCookie: func(c *http.Cookie) bool {
			if c.Name == "PVEAuthCookie" && !pveChallenge(c.Value) {
				c.Value = nativeBrowserMarker
				c.HttpOnly = false
			}
			return true
		},
	})
}

func pveChallenge(ticket string) bool {
	return strings.HasPrefix(ticket, "PVE:!tfa!") || strings.HasPrefix(ticket, "PVE:tfa!")
}
