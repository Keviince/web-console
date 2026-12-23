package app

import (
	"context"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"
)

type tplinkResponse struct {
	Code *int   `json:"error_code"`
	Stok string `json:"stok"`
}
type xiaomiResponse struct {
	Code  *int   `json:"code"`
	Token string `json:"token"`
	URL   string `json:"url"`
}

var tplinkPasswordProtocol = regexp.MustCompile(`(?s)orgAuthPwd\s*=\s*function\([^)]*\)\s*\{return\s+this\.securityEncode\([^,]+,\s*["']([A-Za-z0-9]{4,128})["'],\s*["']([A-Za-z0-9]{128,512})["']\)`)
var tplinkPasswordFunction = regexp.MustCompile(`(?s)orgAuthPwd\s*=\s*function\(\s*([A-Za-z_$][\w$]*)\s*\)\s*\{([^{}]+)\}`)
var tplinkPasswordVariables = regexp.MustCompile(`(?s)^\s*var\s+([A-Za-z_$][\w$]*)\s*=\s*["']([A-Za-z0-9]{4,128})["']\s*;\s*var\s+([A-Za-z_$][\w$]*)\s*=\s*((?:["'][A-Za-z0-9]+["']\s*\+\s*)*["'][A-Za-z0-9]+["'])\s*;\s*return\s+this\.securityEncode\(\s*([A-Za-z_$][\w$]*)\s*,\s*([A-Za-z_$][\w$]*)\s*,\s*([A-Za-z_$][\w$]*)\s*\)\s*;?\s*$`)
var tplinkStringPart = regexp.MustCompile(`["']([A-Za-z0-9]+)["']`)

// Parse only the two observed SLP forms; never execute device JavaScript.
func tplinkProtocol(source string) (string, string, error) {
	if match := tplinkPasswordProtocol.FindStringSubmatch(source); len(match) == 3 {
		return match[1], match[2], nil
	}
	fn := tplinkPasswordFunction.FindStringSubmatch(source)
	if len(fn) != 3 || len(fn[2]) > 4096 {
		return "", "", errNativeProtocol
	}
	vars := tplinkPasswordVariables.FindStringSubmatch(fn[2])
	if len(vars) != 8 || vars[5] != fn[1] || vars[6] != vars[1] || vars[7] != vars[3] {
		return "", "", errNativeProtocol
	}
	var alphabet strings.Builder
	for _, part := range tplinkStringPart.FindAllStringSubmatch(vars[4], -1) {
		alphabet.WriteString(part[1])
	}
	if alphabet.Len() < 128 || alphabet.Len() > 512 {
		return "", "", errNativeProtocol
	}
	return vars[2], alphabet.String(), nil
}

var xiaomiModePattern = regexp.MustCompile(`newEncryptMode\s*=\s*parseInt\(['"]([01])['"]\)`)
var xiaomiKeyPattern = regexp.MustCompile(`\bkey:\s*['"]([a-fA-F0-9]{32,64})['"]`)
var xiaomiDevicePattern = regexp.MustCompile(`\bdeviceId\s*=\s*['"]([a-fA-F0-9:]{17})['"]`)
var stokPath = regexp.MustCompile(`^(/cgi-bin/luci/;stok=|/stok=)([^/]*)(/.*)?$`)

func publicDeviceText(ctx context.Context, c *http.Client, s Service, path string) (string, error) {
	resp, err := call(ctx, c, "GET", s.UpstreamURL+path, nil)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return "", errNativeProtocol
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, (1<<20)+1))
	if err != nil || len(b) > 1<<20 {
		return "", errNativeProtocol
	}
	return string(b), nil
}

// The SLP firmware encodes UTF-16 code units, matching JavaScript charCodeAt.
func tplinkPassword(password, salt, alphabet string) string {
	p, k := utf16.Encode([]rune(password)), utf16.Encode([]rune(salt))
	size := max(len(p), len(k))
	var output strings.Builder
	for i := 0; i < size; i++ {
		var a, b uint16 = 187, 187
		if i >= len(p) {
			b = k[i]
		} else if i >= len(k) {
			a = p[i]
		} else {
			a, b = p[i], k[i]
		}
		output.WriteByte(alphabet[int(a^b)%len(alphabet)])
	}
	return output.String()
}

func xiaomiPassword(password, key, nonce string, sha256Mode bool) string {
	if sha256Mode {
		inner := sha256.Sum256([]byte(password + key))
		outer := sha256.Sum256([]byte(nonce + hex.EncodeToString(inner[:])))
		return hex.EncodeToString(outer[:])
	}
	inner := sha1.Sum([]byte(password + key))
	outer := sha1.Sum([]byte(nonce + hex.EncodeToString(inner[:])))
	return hex.EncodeToString(outer[:])
}

func xiaomiReturnPath(value string, s Service) (string, error) {
	u, err := url.Parse(value)
	if err != nil || u.User != nil {
		return "", errNativeProtocol
	}
	origin, _ := url.Parse(s.UpstreamURL)
	if u.IsAbs() || u.Host != "" {
		if !sameDeviceOrigin(u, origin) {
			return "", errNativeProtocol
		}
	}
	if !strings.HasPrefix(u.Path, "/cgi-bin/luci/") || strings.ContainsAny(value, "\r\n\\") {
		return "", errNativeProtocol
	}
	u.Scheme, u.Host = "", ""
	u.Path = stokPath.ReplaceAllString(u.Path, "${1}"+nativeBrowserMarker+"${3}")
	u.RawPath = ""
	return u.String(), nil
}

func (a protocolAdapter) tplinkBody(r *http.Request, b []byte, s Service, g *gatewaySession, info *nativeRequestInfo) []byte {
	var data map[string]json.RawMessage
	if json.Unmarshal(b, &data) == nil {
		var method string
		_ = json.Unmarshal(data["method"], &method)
		info.Login = r.URL.Path == a.Routes["login"] && method == "do" && data["login"] != nil
		var system map[string]json.RawMessage
		_ = json.Unmarshal(data["system"], &system)
		info.Logout = method == "do" && system["logout"] != nil
		info.Safe = strings.HasSuffix(r.URL.Path, "/ds") && method == "get" && safeSLPRead(data)
	}
	return b
}

func routerAuth(r *http.Request, s Service, g *gatewaySession) {
	auth := nativeSession(&http.Client{Jar: g.Jar}, s)
	if auth.Token != "" {
		r.URL.Path = stokPath.ReplaceAllString(r.URL.Path, "${1}"+auth.Token+"${3}")
		r.URL.RawPath = ""
	}
}

type routerLoginParser func([]byte, Service, map[string]json.RawMessage) (nativeAuth, error)

func (parse routerLoginParser) capture(resp *http.Response, s Service, g *gatewaySession) error {
	if resp.StatusCode != 200 {
		return nil
	}
	b := responsePrefix(resp, (128<<10)+1)
	if len(b) > 128<<10 {
		return errNativeProtocol
	}
	var envelope map[string]json.RawMessage
	if json.Unmarshal(b, &envelope) != nil {
		return errNativeProtocol
	}
	auth, err := parse(b, s, envelope)
	if err != nil || auth.Token == "" {
		return err
	}
	g.authMu.Lock()
	saveNativeSession(&http.Client{Jar: g.Jar}, s, auth)
	g.Version++
	g.authMu.Unlock()
	out, _ := json.Marshal(envelope)
	replaceResponseBody(resp, out)
	return nil
}

func safeSLPRead(data map[string]json.RawMessage) bool {
	if len(data) < 2 {
		return false
	}
	for key, value := range data {
		if key == "method" {
			continue
		}
		var fields map[string]json.RawMessage
		if json.Unmarshal(value, &fields) != nil || len(fields) == 0 {
			return false
		}
		for selector := range fields {
			if selector != "name" && selector != "table" {
				return false
			}
			var one string
			var list []string
			if json.Unmarshal(fields[selector], &one) != nil && json.Unmarshal(fields[selector], &list) != nil {
				return false
			}
		}
	}
	return true
}

func slpProxy(a protocolAdapter) proxyHooks {
	tplink := nativeProfile{
		Marker: a.marker, Cache: cacheTPLinkStatic, MaskLocation: true,
		Redirect:    func(path string) bool { return path == a.Routes["page"] || path == "/mobile_login.htm" },
		InspectPath: func(path string) bool { return path == a.Routes["login"] || strings.HasSuffix(path, "/ds") },
		Body:        a.tplinkBody, OnLogin: routerLoginParser(parseTPLinkLogin).capture,
	}
	return tplink.hooks(proxyHooks{ManualEntry: a.Routes["page"], CanRetry: safeDeviceRequest})
}
func miProxy(a protocolAdapter) proxyHooks {
	xiaomi := nativeProfile{
		Redirect: func(path string) bool {
			return path == "/" || path == a.Routes["page"] || path == "/cgi-bin/luci/web/home"
		},
		Classify: func(r *http.Request, info *nativeRequestInfo) {
			info.Login = r.Method == "POST" && r.URL.Path == a.Routes["login"]
			info.Logout = strings.HasSuffix(r.URL.Path, "/web/logout") || strings.HasSuffix(r.URL.Path, "/api/xqsystem/logout")
		},
		OnLogin: routerLoginParser(parseXiaomiLogin).capture, MaskBody: true, MaskLocation: true,
	}
	return xiaomi.hooks(proxyHooks{ManualEntry: a.Routes["page"], Apply: routerAuth, CanRetry: safeRequest})
}
func normalizeTPLink(s *Service, u *url.URL) error {
	if u.Path == "/login.htm" {
		u.Path = ""
	}
	return nil
}

func parseTPLinkLogin(b []byte, s Service, envelope map[string]json.RawMessage) (nativeAuth, error) {
	var auth nativeAuth

	var result tplinkResponse
	if json.Unmarshal(b, &result) != nil || result.Code == nil {
		return auth, errNativeProtocol
	}
	if *result.Code != 0 {
		return auth, nil
	}
	if !nativeTokenPattern.MatchString(result.Stok) {
		return auth, errNativeProtocol
	}
	auth.Token = result.Stok
	envelope["stok"], _ = json.Marshal(nativeBrowserMarker)

	return auth, nil
}

func parseXiaomiLogin(b []byte, s Service, envelope map[string]json.RawMessage) (nativeAuth, error) {
	var auth nativeAuth

	var result xiaomiResponse
	if json.Unmarshal(b, &result) != nil || result.Code == nil {
		return auth, errNativeProtocol
	}
	if *result.Code != 0 {
		return auth, nil
	}
	if !nativeTokenPattern.MatchString(result.Token) {
		return auth, errNativeProtocol
	}
	path, err := xiaomiReturnPath(result.URL, s)
	if err != nil {
		return auth, err
	}
	auth.Token, auth.Username = result.Token, "admin"
	envelope["token"], _ = json.Marshal(nativeBrowserMarker)
	envelope["url"], _ = json.Marshal(path)

	return auth, nil
}

func (a protocolAdapter) routerChallenge(ctx context.Context, c *http.Client, s Service, cred Credentials, op, path string) (map[string]any, error) {
	text, err := publicDeviceText(ctx, recipeClient(c), s, path)
	if err != nil {
		return nil, err
	}
	if a.Bridge == "slp" {
		if op == "slp-page" {
			return map[string]any{"supported": strings.Contains(text, `data-interface-type="SLP"`) && strings.Contains(text, "orgAuthPwd")}, nil
		}
		if op == "slp-parameters" {
			salt, alphabet, err := tplinkProtocol(text)
			if err != nil {
				return nil, err
			}
			return map[string]any{"username": strings.ReplaceAll(url.QueryEscape(cred.Username), "+", "%20"), "password": tplinkPassword(cred.Password, salt, alphabet)}, nil
		}
	}
	if a.Bridge != "luci-stok" || op != "mi-challenge" {
		return nil, errLuaRun
	}
	mode, key, device := xiaomiModePattern.FindStringSubmatch(text), xiaomiKeyPattern.FindStringSubmatch(text), xiaomiDevicePattern.FindStringSubmatch(text)
	if len(mode) != 2 || len(key) != 2 || len(device) != 2 || !strings.Contains(text, a.Routes["login"]) {
		return nil, errNativeProtocol
	}
	random, err := rand.Int(rand.Reader, big.NewInt(10000))
	if err != nil {
		return nil, errNativeProtocol
	}
	nonce := "0_" + device[1] + "_" + strconv.FormatInt(time.Now().Unix(), 10) + "_" + random.String()
	return map[string]any{"nonce": nonce, "password": xiaomiPassword(cred.Password, key[1], nonce, mode[1] == "1")}, nil
}
