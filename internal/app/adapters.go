package app

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

type deviceAdapter interface {
	Login(context.Context, *http.Client, Service, Credentials) error
	Check(context.Context, *http.Client, Service) error
	Logout(context.Context, *http.Client, Service) error
	Expired(*http.Response) bool
}

var errNeedsLogin = errors.New("设备会话已失效")
var errLogin = errors.New("设备账号密码错误或需要二次验证，请检查凭据或手动登录")

func newTransport(s Service) (*http.Transport, error) {
	if s.IgnoreCertificateTime && s.CertificatePin == "" {
		return nil, errors.New("忽略证书有效期仅适用于固定证书指纹模式")
	}
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.Proxy = nil
	t.DialContext = (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext
	t.ResponseHeaderTimeout = 20 * time.Second
	t.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	if s.CertificatePin != "" {
		if s.TrustedCA != "" {
			return nil, errors.New("可信 CA 与固定证书指纹只能选择一种")
		}
		pin, err := hex.DecodeString(normalizePin(s.CertificatePin))
		if err != nil || len(pin) != sha256.Size {
			return nil, errors.New("证书指纹必须是 64 位 SHA-256 十六进制文本")
		}
		// The configured certificate is the trust anchor. No other certificate,
		// including one issued for the same hostname, is accepted in this mode.
		t.TLSClientConfig.InsecureSkipVerify = true
		t.TLSClientConfig.VerifyConnection = func(state tls.ConnectionState) error {
			if len(state.PeerCertificates) == 0 {
				return errCertificatePin
			}
			leaf := state.PeerCertificates[0]
			hash := sha256.Sum256(leaf.Raw)
			if subtle.ConstantTimeCompare(hash[:], pin) != 1 {
				return errCertificatePin
			}
			now := time.Now()
			if !s.IgnoreCertificateTime && (now.Before(leaf.NotBefore) || now.After(leaf.NotAfter)) {
				return errPinnedCertificateTime
			}
			return nil
		}
	}
	if s.TrustedCA != "" {
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM([]byte(s.TrustedCA)) {
			return nil, errors.New("可信证书必须是 PEM 格式的 CA 或设备证书")
		}
		t.TLSClientConfig.RootCAs = pool
	}
	return t, nil
}
func clientFor(s Service, g *gatewaySession) (*http.Client, error) {
	t, err := newTransport(s)
	if err != nil {
		return nil, err
	}
	origin, _ := url.Parse(s.UpstreamURL)
	return &http.Client{Transport: t, Jar: g.Jar, Timeout: 20 * time.Second, CheckRedirect: func(r *http.Request, via []*http.Request) error {
		if len(via) > 8 {
			return errDeviceRedirectLimit
		}
		if r.URL.User != nil || !sameDeviceOrigin(r.URL, origin) {
			if origin.Scheme == "http" && r.URL.Scheme == "https" && strings.EqualFold(r.URL.Hostname(), origin.Hostname()) {
				return errDeviceHTTPSRedirect
			}
			return errDeviceRedirectOrigin
		}
		return nil
	}}, nil
}
func call(ctx context.Context, c *http.Client, method, target string, form url.Values) (*http.Response, error) {
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	r, err := http.NewRequestWithContext(ctx, method, target, body)
	if err != nil {
		return nil, errors.New("设备请求无效")
	}
	if form != nil {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	resp, err := c.Do(r)
	if err != nil {
		return nil, connectionError(err)
	}
	return resp, nil
}
func connectionError(err error) error {
	var diagnosed *deviceConnectionError
	if errors.As(err, &diagnosed) {
		return diagnosed
	}
	reason, message := classifyDeviceConnection(err)
	return &deviceConnectionError{reason: reason, message: message, cause: err}
}

var errCertificatePin = errors.New("certificate fingerprint mismatch")
var errPinnedCertificateTime = errors.New("pinned certificate outside validity period")

func normalizePin(pin string) string {
	return strings.ToLower(strings.ReplaceAll(strings.TrimSpace(pin), ":", ""))
}
func finish(resp *http.Response) {
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
	_ = resp.Body.Close()
}

func (a *App) ensureLogin(ctx context.Context, s Service, g *gatewaySession, failedVersion *uint64) error {
	g.authMu.Lock()
	defer g.authMu.Unlock()
	if g.isClosed() {
		return errors.New("设备访问会话已撤销，请从门户重新打开")
	}
	p := a.store.registry()[s.Type]
	if p == nil || p.Info.Mode == modeLink {
		return errPluginUnavailable
	}
	if g.Manual || p.Info.Mode == modeManual {
		return nil
	}
	if failedVersion != nil && g.Version != *failedVersion {
		return g.LastError
	}
	c, err := clientFor(s, g)
	if err != nil {
		logDeviceFailure(a.log, "device login failed", s, "transport", err)
		return err
	}
	defer c.Transport.(*http.Transport).CloseIdleConnections()
	if failedVersion == nil {
		err = p.Adapter.Check(ctx, c, s)
		if err == nil {
			return nil
		}
		if !errors.Is(err, errNeedsLogin) {
			logDeviceFailure(a.log, "device session check failed", s, "session_check", err)
			return err
		}
	}
	if g.LastError != nil && time.Now().Before(g.RetryAfter) {
		return g.LastError
	}
	if time.Since(g.LastAttempt) < 30*time.Second && g.LastError != nil {
		return g.LastError
	}
	g.LastAttempt = time.Now()
	cred, err := a.store.loginCredentials(ctx, s, p)
	stage := "credentials"
	if err == nil {
		stage = "login"
		err = p.Adapter.Login(ctx, c, s, cred)
	}
	if err == nil {
		stage = "session_check"
		err = p.Adapter.Check(ctx, c, s)
	}
	g.LastError = err
	if err != nil {
		delay := 30 * time.Second
		var limited interface{ RetryDelay() time.Duration }
		if errors.As(err, &limited) {
			delay = max(delay, limited.RetryDelay())
		} else if errors.Is(err, errNativeRateLimit) {
			delay = 5 * time.Minute
		}
		g.RetryAfter = time.Now().Add(delay)
	} else {
		g.RetryAfter = time.Time{}
	}
	g.Version++
	if err != nil {
		logDeviceFailure(a.log, "device login failed", s, stage, err)
	} else {
		a.log.Info("device login successful", "service", s.ID)
	}
	return err
}

// Keep a device-specific, user-facing message while exposing a common error
// category for diagnostics and retry policies.
type adapterError struct {
	category error
	message  string
}

func (e *adapterError) Error() string { return e.message }
func (e *adapterError) Unwrap() error { return e.category }
