package app

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

func esxiSDKPath(path string) bool { return path == "/sdk" || path == "/sdk/" }

type soapNode struct {
	Name     string
	Text     string
	Attr     []xml.Attr
	Children []*soapNode
}

func (n *soapNode) UnmarshalXML(d *xml.Decoder, start xml.StartElement) error {
	n.Name, n.Attr = start.Name.Local, start.Attr
	for {
		t, err := d.Token()
		if err != nil {
			return err
		}
		switch value := t.(type) {
		case xml.StartElement:
			child := &soapNode{}
			if err := d.DecodeElement(child, &value); err != nil {
				return err
			}
			n.Children = append(n.Children, child)
		case xml.CharData:
			n.Text += string(value)
		case xml.EndElement:
			n.Text = strings.TrimSpace(n.Text)
			return nil
		}
	}
}
func (n *soapNode) find(name string) *soapNode {
	if n == nil {
		return nil
	}
	if n.Name == name {
		return n
	}
	for _, child := range n.Children {
		if found := child.find(name); found != nil {
			return found
		}
	}
	return nil
}
func (n *soapNode) child(name string) *soapNode {
	if n != nil {
		for _, child := range n.Children {
			if child.Name == name {
				return child
			}
		}
	}
	return nil
}
func (n *soapNode) value(name string) string {
	if child := n.find(name); child != nil {
		return child.Text
	}
	return ""
}

func decodeSOAP(b []byte) (*soapNode, error) {
	var root soapNode
	if xml.Unmarshal(b, &root) != nil {
		return nil, errNativeProtocol
	}
	if root.Name != "Envelope" || root.child("Body") == nil {
		return nil, errNativeProtocol
	}
	return &root, nil
}
func soapFault(root *soapNode, name string) bool {
	fault := root.find("Fault")
	if fault == nil {
		return false
	}
	var visit func(*soapNode) bool
	visit = func(n *soapNode) bool {
		if n.Name == name || n.Name == name+"Fault" {
			return true
		}
		for _, attr := range n.Attr {
			if attr.Name.Local == "type" && (attr.Value == name || strings.HasSuffix(attr.Value, ":"+name)) {
				return true
			}
		}
		for _, child := range n.Children {
			if visit(child) {
				return true
			}
		}
		return false
	}
	return visit(fault)
}
func xmlValue(s string) string {
	var b bytes.Buffer
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

func esxiSOAP(ctx context.Context, c *http.Client, s Service, auth nativeAuth, operation, inner string) (*soapNode, error) {
	body := `<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/"><soapenv:Body><` + operation + ` xmlns="urn:vim25">` + inner + `</` + operation + `></soapenv:Body></soapenv:Envelope>`
	r, _ := http.NewRequestWithContext(ctx, "POST", s.UpstreamURL+"/sdk", strings.NewReader(body))
	r.Header.Set("Content-Type", "text/xml; charset=utf-8")
	r.Header.Set("SOAPAction", `"urn:vim25/`+auth.Version+`"`)
	r.Header.Set("VMware-CSRF-Token", auth.CSRF)
	resp, err := c.Do(r)
	if err != nil {
		return nil, connectionError(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == 401 {
		return nil, errNeedsLogin
	}
	if resp.StatusCode == 429 {
		return nil, errNativeRateLimit
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, (1<<20)+1))
	if err != nil || len(b) > 1<<20 {
		return nil, errNativeProtocol
	}
	root, err := decodeSOAP(b)
	if err != nil {
		return nil, err
	}
	if soapFault(root, "NotAuthenticated") {
		return nil, errNeedsLogin
	}
	if soapFault(root, "InvalidLogin") {
		return nil, errLogin
	}
	if root.find("Fault") != nil || resp.StatusCode != 200 {
		return nil, errors.New("ESXi API 请求失败，请核对账号权限")
	}
	return root, nil
}

var esxiVersionPattern = regexp.MustCompile(`^[0-9]+(?:\.[0-9]+){1,4}$`)

// Keep SOAP session identifiers and manager references out of the Lua VM.
func (auth *nativeAuth) vimHandshake(ctx context.Context, c *http.Client, s Service, cmd protocolAction, path string) (map[string]any, error) {
	switch cmd.Op {
	case "soap-version":
		text, err := publicDeviceText(ctx, c, s, path)
		if err != nil {
			return nil, err
		}
		var versions soapNode
		if xml.Unmarshal([]byte(text), &versions) != nil {
			return nil, errNativeProtocol
		}
		version := ""
		for _, namespace := range versions.Children {
			if namespace.Name == "namespace" && namespace.value("name") == "urn:vim25" {
				version = namespace.value("version")
				break
			}
		}
		if !esxiVersionPattern.MatchString(version) {
			return nil, errNativeProtocol
		}
		*auth = nativeAuth{CSRF: token(), Version: version}
		return map[string]any{"version": version}, nil
	case "soap-discover":
		if auth.Version == "" {
			return nil, errLuaRun
		}
		content, err := esxiSOAP(ctx, c, s, *auth, "RetrieveServiceContent", `<_this type="ServiceInstance">ServiceInstance</_this>`)
		if err != nil {
			return nil, err
		}
		auth.SessionManager, auth.PropertyCollector = content.value("sessionManager"), content.value("propertyCollector")
		if auth.SessionManager == "" || auth.PropertyCollector == "" {
			return nil, errNativeProtocol
		}
		return map[string]any{"ready": true}, nil
	case "soap-login":
		user, _ := cmd.Fields["userName"].(string)
		password, _ := cmd.Fields["password"].(string)
		locale, _ := cmd.Fields["locale"].(string)
		if auth.SessionManager == "" || user == "" || password == "" || !recipeField.MatchString(locale) {
			return nil, errLuaRun
		}
		root, err := esxiSOAP(ctx, c, s, *auth, "Login", `<_this type="SessionManager">`+xmlValue(auth.SessionManager)+`</_this><userName>`+xmlValue(user)+`</userName><password>`+xmlValue(password)+`</password><locale>`+locale+`</locale>`)
		if err != nil {
			return nil, err
		}
		session := root.find("LoginResponse").find("returnval")
		if session == nil {
			return nil, errNativeProtocol
		}
		auth.Username, auth.SessionID = session.value("userName"), session.value("key")
		u, _ := url.Parse(s.UpstreamURL + "/sdk")
		for _, cookie := range c.Jar.Cookies(u) {
			if cookie.Name == "vmware_soap_session" {
				auth.Token = cookie.Value
			}
		}
		if auth.Token == "" || auth.SessionID == "" || auth.Username == "" {
			return nil, errNativeProtocol
		}
		return map[string]any{"user": auth.Username}, nil
	}
	return nil, errLuaRun
}

func esxiCurrentSession(root *soapNode) *soapNode {
	var visit func(*soapNode) *soapNode
	visit = func(n *soapNode) *soapNode {
		if n.Name == "propSet" && n.value("name") == "currentSession" {
			return n.child("val")
		}
		for _, child := range n.Children {
			if found := visit(child); found != nil {
				return found
			}
		}
		return nil
	}
	return visit(root)
}

func vimSession(ctx context.Context, c *http.Client, s Service) (map[string]any, error) {
	auth := nativeSession(c, s)
	if auth.Token == "" || auth.PropertyCollector == "" || auth.SessionManager == "" {
		return nil, errNeedsLogin
	}
	root, err := esxiSOAP(ctx, c, s, auth, "RetrievePropertiesEx", `<_this type="PropertyCollector">`+xmlValue(auth.PropertyCollector)+`</_this><specSet><propSet><type>SessionManager</type><pathSet>currentSession</pathSet></propSet><objectSet><obj type="SessionManager">`+xmlValue(auth.SessionManager)+`</obj></objectSet></specSet><options/>`)
	if err != nil {
		return nil, err
	}
	session := esxiCurrentSession(root)
	return map[string]any{"active": session != nil && session.value("key") != "" && session.value("userName") != ""}, nil
}
func vimLogout(ctx context.Context, c *http.Client, s Service) error {
	auth := nativeSession(c, s)
	if auth.Token != "" && auth.SessionManager != "" {
		_, _ = esxiSOAP(ctx, c, s, auth, "Logout", `<_this type="SessionManager">`+xmlValue(auth.SessionManager)+`</_this>`)
	}
	clearNativeSession(c, s)
	return nil
}

const esxiBootstrap = `
 let state={};try{state=JSON.parse(localStorage.getItem('vmware_esx_host_state')||'{}')||{};}catch{}
 const host=location.hostname+':'+(location.port||(location.protocol==='https:'?'443':'80'));
 const session=config.csrf+':'+config.generation;
 if(state.webconsoleSession!==session){state.filters=[];state.longpoll_version='';}
 state.webconsoleSession=session;
 state.vmware_esx_host=host;state.hostname=location.hostname;state.csrf_token=marker;
 localStorage.setItem('vmware_esx_host_state',JSON.stringify(state));cookie('vmware_esx_host',host);
`

func esxiBody(r *http.Request, b []byte, s Service, g *gatewaySession, info *nativeRequestInfo) []byte {
	root, err := decodeSOAP(b)
	if err == nil && len(root.child("Body").Children) == 1 {
		info.Operation = root.child("Body").Children[0].Name
		info.Login, info.Logout = info.Operation == "Login", info.Operation == "Logout"
		switch info.Operation {
		case "RetrieveServiceContent", "RetrieveProperties", "RetrievePropertiesEx", "ContinueRetrievePropertiesEx", "WaitForUpdates", "WaitForUpdatesEx", "SessionIsActive":
			info.Safe = true
		}
		if info.Operation == "SessionIsActive" || info.Operation == "TerminateSession" {
			auth := nativeSession(&http.Client{Jar: g.Jar}, s)
			if auth.SessionID != "" {
				b = bytes.ReplaceAll(b, []byte(">"+nativeBrowserMarker+"<"), []byte(">"+xmlValue(auth.SessionID)+"<"))
			}
		}
		if !info.Login {
			auth := nativeSession(&http.Client{Jar: g.Jar}, s)
			visitESXiReferences(root, func(reference string) {
				if original := auth.References[reference]; original != "" {
					b = replaceXMLLeaf(b, reference, original)
				}
			})
		}
	}

	return b
}

func esxiAuth(r *http.Request, s Service, g *gatewaySession) {
	auth := nativeSession(&http.Client{Jar: g.Jar}, s)
	r.Header.Del("X-Vsphere-Proxy")
	r.Header.Del("VMware-CSRF-Token")
	if auth.CSRF != "" {
		r.Header.Set("VMware-CSRF-Token", auth.CSRF)
	}
}

func captureESXiResponse(resp *http.Response, s Service, g *gatewaySession) error {
	if resp.StatusCode != 200 || !esxiSDKPath(resp.Request.URL.Path) || resp.Request.Method != "POST" {
		return nil
	}
	info := nativeInfo(resp.Request)
	b := responsePrefix(resp, (4<<20)+1)
	if len(b) > 4<<20 {
		return nil
	}
	root, err := decodeSOAP(b)
	if err != nil {
		return err
	}
	g.authMu.Lock()
	c := &http.Client{Jar: g.Jar}
	auth := nativeSession(c, s)
	if info.Operation == "RetrieveServiceContent" {
		if value := root.value("sessionManager"); value != "" {
			auth.SessionManager = value
		}
		if value := root.value("propertyCollector"); value != "" {
			auth.PropertyCollector = value
		}
		if value := root.value("apiVersion"); esxiVersionPattern.MatchString(value) {
			auth.Version = value
		}
	}
	if info.Login {
		session := root.find("LoginResponse").find("returnval")
		if session != nil {
			auth.References = nil
			auth.Username, auth.SessionID = session.value("userName"), session.value("key")
			u, _ := url.Parse(s.UpstreamURL + "/sdk")
			for _, cookie := range g.Jar.Cookies(u) {
				if cookie.Name == "vmware_soap_session" {
					auth.Token = cookie.Value
				}
			}
			g.Version++
		}
	}
	// ESXi embeds the current session key in managed-object IDs such as
	// session[uuid]...ContainerView. Remember complete IDs so subsequent SOAP
	// references can be restored without rewriting names or other user data.
	visitESXiReferences(root, func(reference string) {
		if auth.SessionID != "" && strings.Contains(reference, auth.SessionID) {
			masked := strings.ReplaceAll(reference, auth.SessionID, nativeBrowserMarker)
			if auth.References == nil {
				auth.References = map[string]string{}
			}
			auth.References[masked] = reference
			b = replaceXMLLeaf(b, reference, masked)
		}
	})
	saveNativeSession(c, s, auth)
	g.authMu.Unlock()
	for _, secret := range []string{auth.Token, auth.SessionID} {
		if secret != "" {
			b = replaceXMLLeaf(b, secret, nativeBrowserMarker)
		}
	}
	replaceResponseBody(resp, b)
	return nil
}

func replaceXMLLeaf(b []byte, from, to string) []byte {
	return bytes.ReplaceAll(b, []byte(">"+xmlValue(from)+"<"), []byte(">"+xmlValue(to)+"<"))
}

func visitESXiReferences(root *soapNode, visit func(string)) {
	if root == nil {
		return
	}
	for _, attr := range root.Attr {
		if attr.Name.Local == "type" && (attr.Name.Space == "" || attr.Value == "ManagedObjectReference" || strings.HasSuffix(attr.Value, ":ManagedObjectReference")) && len(root.Children) == 0 {
			visit(root.Text)
			break
		}
	}
	for _, child := range root.Children {
		visitESXiReferences(child, visit)
	}
}

func esxiProxy() proxyHooks {
	profile := nativeProfile{
		Bootstrap: esxiBootstrap, InitSession: (*App).ensureESXiCSRF,
		Redirect:    func(path string) bool { return path == "/" },
		InspectPath: esxiSDKPath, Body: esxiBody, OnResponse: captureESXiResponse,
	}
	return profile.hooks(proxyHooks{Apply: esxiAuth, CanRetry: safeDeviceRequest, SessionCookie: "vmware_soap_session",
		BrowserCookie: func(c *http.Cookie) bool { return c.Name != "vmware_soap_session" },
	})
}

func (a *App) ensureESXiCSRF(s Service, g *gatewaySession) {
	g.authMu.Lock()
	defer g.authMu.Unlock()
	c := &http.Client{Jar: g.Jar}
	auth := nativeSession(c, s)
	if auth.CSRF == "" {
		auth.CSRF = token()
		saveNativeSession(c, s, auth)
	}
}
