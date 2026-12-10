package route

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ReCasaOS/CasaOS-Common/model"
	"github.com/ReCasaOS/CasaOS-Gateway/common"
	"github.com/ReCasaOS/CasaOS-Gateway/service"
	"gotest.tools/v3/assert"
)

// serverPair is a self-signed server certificate for names, valid from notBefore to notAfter, and its key, in PEM.
func serverPair(t *testing.T, notBefore, notAfter time.Time, names ...string) (certPEM, keyPEM string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	assert.NilError(t, err)
	template := x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), NotBefore: notBefore, NotAfter: notAfter,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	for _, name := range names {
		if ip := net.ParseIP(name); ip != nil {
			template.IPAddresses = append(template.IPAddresses, ip)
		} else {
			template.DNSNames = append(template.DNSNames, name)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, &template, &template, &key.PublicKey, key)
	assert.NilError(t, err)
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	assert.NilError(t, err)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}))
}

func validPair(t *testing.T, names ...string) (string, string) {
	return serverPair(t, time.Now().Add(-time.Hour), time.Now().Add(30*24*time.Hour), names...)
}

// certEnv is the management API of a box whose user-service knows account 1 (admin) and 2 (user).
type certEnv struct {
	*readOnlyEnv
	router http.Handler
}

func newCertEnv(t *testing.T) *certEnv {
	env := newReadOnlyEnv(t)
	env.mgmt.TLSDir = t.TempDir()
	return &certEnv{env, NewManagementRoute(env.mgmt).GetRoute()}
}

func (e *certEnv) do(t *testing.T, method, path, auth string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var raw string
	if body != nil {
		b, err := json.Marshal(body)
		assert.NilError(t, err)
		raw = string(b)
	}
	req := httptest.NewRequest(method, path, strings.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	if strings.HasPrefix(auth, "Internal ") {
		req.RemoteAddr = "127.0.0.1:0" // a service of this box
	}
	w := httptest.NewRecorder()
	e.router.ServeHTTP(w, req)
	return w
}

func TestOnlyTheOwnerHandlesTheCertificate(t *testing.T) {
	env := newCertEnv(t)
	cert, key := validPair(t, "nas.example.com")
	body := map[string]string{"certificate": cert, "key": key}

	for _, tc := range []struct {
		name, auth string
		want       int
	}{
		{"no token", "", http.StatusUnauthorized},
		{"an account of role user", env.token(t, 2), http.StatusForbidden},
		{"an account that is gone", env.token(t, 4), http.StatusUnauthorized},
	} {
		for _, call := range []struct {
			method, path string
			body         any
		}{
			{http.MethodGet, "/v1/gateway/certificate", nil},
			{http.MethodPut, "/v1/gateway/certificate", body},
			{http.MethodDelete, "/v1/gateway/certificate", nil},
			{http.MethodGet, "/v1/gateway/httpsredirect", nil},
			{http.MethodPut, "/v1/gateway/httpsredirect", map[string]bool{"enabled": false}},
			{http.MethodPut, "/v1/gateway/httpsport", map[string]string{"port": "8443"}},
		} {
			w := env.do(t, call.method, call.path, tc.auth, call.body)
			assert.Equal(t, w.Code, tc.want, "%s: %s %s", tc.name, call.method, call.path)
		}
	}
	_, err := os.Stat(common.ImportedPath(env.mgmt.TLSDir))
	assert.Assert(t, os.IsNotExist(err), "nothing may be imported by them")

	assert.Equal(t, env.do(t, http.MethodGet, "/v1/gateway/certificate", env.token(t, 1), nil).Code, http.StatusOK)
	assert.Equal(t, env.do(t, http.MethodGet, "/v1/gateway/certificate", env.internal(t), nil).Code, http.StatusOK)
}

func TestImportShowsTheNamesNeverTheKey(t *testing.T) {
	env := newCertEnv(t)
	owner := env.token(t, 1)
	cert, key := validPair(t, "nas.example.com")

	w := env.do(t, http.MethodGet, "/v1/gateway/certificate", owner, nil)
	assert.Equal(t, w.Code, http.StatusOK)
	assert.Assert(t, strings.Contains(w.Body.String(), `"data":null`), w.Body.String())

	w = env.do(t, http.MethodPut, "/v1/gateway/certificate", owner, map[string]string{"certificate": cert, "key": key})
	assert.Equal(t, w.Code, http.StatusOK, w.Body.String())
	assert.Assert(t, strings.Contains(w.Body.String(), `"names":["nas.example.com"]`), w.Body.String())

	w = env.do(t, http.MethodGet, "/v1/gateway/certificate", owner, nil)
	assert.Assert(t, strings.Contains(w.Body.String(), `"names":["nas.example.com"]`) && strings.Contains(w.Body.String(), `"expired":false`), w.Body.String())
	assert.Assert(t, !strings.Contains(w.Body.String(), "PRIVATE KEY"), w.Body.String())

	_, other := validPair(t, "nas.example.com")
	w = env.do(t, http.MethodPut, "/v1/gateway/certificate", owner, map[string]string{"certificate": cert, "key": other})
	assert.Equal(t, w.Code, http.StatusBadRequest)
	assert.Assert(t, strings.Contains(w.Body.String(), "does not belong"), w.Body.String())
	assert.Assert(t, !strings.Contains(w.Body.String(), "PRIVATE KEY"), w.Body.String())

	w = env.do(t, http.MethodPut, "/v1/gateway/certificate", owner, map[string]string{"certificate": cert + strings.Repeat("A", 200<<10), "key": key})
	assert.Assert(t, w.Code == http.StatusBadRequest || w.Code == http.StatusRequestEntityTooLarge, "too large: %d", w.Code)

	w = env.do(t, http.MethodDelete, "/v1/gateway/certificate", owner, nil)
	assert.Equal(t, w.Code, http.StatusOK)
	w = env.do(t, http.MethodGet, "/v1/gateway/certificate", owner, nil)
	assert.Assert(t, strings.Contains(w.Body.String(), `"data":null`), w.Body.String())
}

func TestTheRedirectNeedsACertificateAndTheHTTPSPort(t *testing.T) {
	env := newCertEnv(t)
	owner := env.token(t, 1)
	on := map[string]bool{"enabled": true}

	env.mgmt.State.SetHTTPSServed("443")
	w := env.do(t, http.MethodPut, "/v1/gateway/httpsredirect", owner, on)
	assert.Equal(t, w.Code, http.StatusBadRequest, "no certificate imported")

	cert, key := validPair(t, "nas.example.com")
	assert.Equal(t, env.do(t, http.MethodPut, "/v1/gateway/certificate", owner, map[string]string{"certificate": cert, "key": key}).Code, http.StatusOK)

	env.mgmt.State.SetHTTPSServed("")
	w = env.do(t, http.MethodPut, "/v1/gateway/httpsredirect", owner, on)
	assert.Equal(t, w.Code, http.StatusBadRequest, "HTTPS is off")
	assert.Assert(t, !env.mgmt.State.GetHTTPSRedirect())

	env.mgmt.State.SetHTTPSServed("443")
	w = env.do(t, http.MethodPut, "/v1/gateway/httpsredirect", owner, on)
	assert.Equal(t, w.Code, http.StatusBadRequest, "no certificate picker: nothing would be redirected")

	def, err := common.SelfSigned(t.TempDir())
	assert.NilError(t, err)
	env.mgmt.Picker, err = common.NewCertPicker(def, env.mgmt.TLSDir)
	assert.NilError(t, err)
	assert.Equal(t, env.do(t, http.MethodPut, "/v1/gateway/httpsredirect", owner, map[string]string{}).Code, http.StatusBadRequest, "enabled is required")
	assert.Equal(t, env.do(t, http.MethodPut, "/v1/gateway/httpsredirect", owner, on).Code, http.StatusOK)
	assert.Assert(t, strings.Contains(env.do(t, http.MethodGet, "/v1/gateway/httpsredirect", owner, nil).Body.String(), `"data":true`))

	// removing the certificate turns the redirect off with it
	assert.Equal(t, env.do(t, http.MethodDelete, "/v1/gateway/certificate", owner, nil).Code, http.StatusOK)
	assert.Assert(t, !env.mgmt.State.GetHTTPSRedirect())
}

// When gateway.ini gives the public port its certificate, there is no HTTPS port: nothing imported would be served.
func TestNoImportWhenGatewayIniGivesTheCertificate(t *testing.T) {
	env := newCertEnv(t)
	env.mgmt.TLSFromConfig = true
	owner := env.token(t, 1)
	cert, key := validPair(t, "nas.example.com")

	w := env.do(t, http.MethodPut, "/v1/gateway/certificate", owner, map[string]string{"certificate": cert, "key": key})
	assert.Equal(t, w.Code, http.StatusBadRequest)
	assert.Assert(t, strings.Contains(w.Body.String(), "gateway.ini"), w.Body.String())
	w = env.do(t, http.MethodPut, "/v1/gateway/httpsredirect", owner, map[string]bool{"enabled": true})
	assert.Assert(t, w.Code == http.StatusBadRequest && strings.Contains(w.Body.String(), "gateway.ini"), w.Body.String())
	assert.Equal(t, env.do(t, http.MethodPut, "/v1/gateway/httpsredirect", owner, map[string]bool{"enabled": false}).Code, http.StatusOK)
}

// redirectEnv is a box with an imported certificate for nas.example.com, HTTPS served on 443 and
// the redirect on: only browsers opening the dashboard by that name are sent to HTTPS.
func redirectEnv(t *testing.T, notBefore, notAfter time.Time) (*readOnlyEnv, http.Handler) {
	t.Helper()
	env := newReadOnlyEnv(t)
	redirectOn(t, env.mgmt, notBefore, notAfter)

	return env, NewGatewayRoute(env.mgmt).GetRoute()
}

// redirectOn imports a certificate for nas.example.com and 2001:db8::5, serves HTTPS on 443 and
// turns the redirect on.
func redirectOn(t *testing.T, mgmt *service.Management, notBefore, notAfter time.Time) {
	t.Helper()
	dir := t.TempDir()
	cert, key := serverPair(t, notBefore, notAfter, "nas.example.com", "2001:db8::5")
	assert.NilError(t, os.MkdirAll(filepath.Join(dir, common.ImportedDir), 0o700))
	assert.NilError(t, os.WriteFile(common.ImportedPath(dir), []byte(cert+key), 0o600))

	def, err := common.SelfSigned(dir)
	assert.NilError(t, err)
	mgmt.Picker, err = common.NewCertPicker(def, dir)
	assert.NilError(t, err)
	mgmt.State.SetHTTPSServed("443")
	assert.NilError(t, mgmt.State.SetHTTPSRedirect(true))
}

// With the dashboard's files alone registered, an API path falls to "/" too: the redirect still
// leaves it on HTTP.
func TestTheRedirectLeavesAnUnregisteredAPIPathAlone(t *testing.T) {
	files := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	t.Cleanup(files.Close)
	state := service.NewState()
	assert.NilError(t, state.SetRuntimePath(t.TempDir()))
	mgmt := service.NewManagementService(state)
	assert.NilError(t, mgmt.CreateRoute(&model.Route{Path: "/", Target: files.URL}))
	redirectOn(t, mgmt, time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
	h := NewGatewayRoute(mgmt).GetRoute()

	assert.Equal(t, plain(h, http.MethodGet, "http://nas.example.com/", nil).Code, http.StatusTemporaryRedirect)
	for _, p := range []string{"/v1", "/v1/users/status", "/v2/mcp/summary", "/v3/unknown"} {
		w := plain(h, http.MethodGet, "http://nas.example.com"+p, nil)
		assert.Assert(t, w.Code != http.StatusTemporaryRedirect, "%s was redirected", p)
	}
}

func plain(h http.Handler, method, target string, edit func(*http.Request)) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, target, nil)
	req.RemoteAddr = "192.168.1.20:50000"
	if edit != nil {
		edit(req)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	return w
}

func TestBrowsersAreSentToHTTPSByACoveredName(t *testing.T) {
	env, h := redirectEnv(t, time.Now().Add(-time.Hour), time.Now().Add(time.Hour))

	w := plain(h, http.MethodGet, "http://nas.example.com/", nil)
	assert.Equal(t, w.Code, http.StatusTemporaryRedirect)
	assert.Equal(t, w.Header().Get("Location"), "https://nas.example.com/")
	assert.Equal(t, w.Header().Get("Cache-Control"), "no-store")

	w = plain(h, http.MethodHead, "http://NAS.example.com:80/index.html?a=b", nil)
	assert.Equal(t, w.Header().Get("Location"), "https://NAS.example.com/index.html?a=b")

	w = plain(h, http.MethodGet, "http://nas.example.com/", func(r *http.Request) {
		r.Header.Set("Forwarded", "for=192.168.1.20;host=https.example.com;proto=http") // https in a name only
	})
	assert.Equal(t, w.Code, http.StatusTemporaryRedirect)

	w = plain(h, http.MethodGet, "http://[2001:db8::5]/", nil)
	assert.Equal(t, w.Header().Get("Location"), "https://[2001:db8::5]/")

	env.mgmt.State.SetHTTPSServed("8443")
	w = plain(h, http.MethodGet, "http://nas.example.com/", nil)
	assert.Equal(t, w.Header().Get("Location"), "https://nas.example.com:8443/")
	w = plain(h, http.MethodGet, "http://[2001:db8::5]:80/", nil)
	assert.Equal(t, w.Header().Get("Location"), "https://[2001:db8::5]:8443/")
}

func TestTheRedirectLeavesEverythingElseOnHTTP(t *testing.T) {
	env, h := redirectEnv(t, time.Now().Add(-time.Hour), time.Now().Add(time.Hour))

	for _, tc := range []struct {
		name, method, target string
		edit                 func(*http.Request)
	}{
		{"the health check", http.MethodGet, "http://nas.example.com/ping", nil},
		{"the API", http.MethodGet, "http://nas.example.com/v1/users/status", nil},
		{"an API path no service has registered", http.MethodGet, "http://nas.example.com/v3/unknown", nil},
		{"the dashboards' summary (Homarr)", http.MethodGet, "http://nas.example.com/v2/mcp/summary", func(r *http.Request) { r.Header.Set("Authorization", "Bearer mcp-token") }},
		{"a write", http.MethodPost, "http://nas.example.com/", nil},
		{"an address", http.MethodGet, "http://192.168.1.10/", nil},
		{"a name the certificate does not cover", http.MethodGet, "http://casaos.local/", nil},
		{"a service of the box on loopback", http.MethodGet, "http://nas.example.com/", func(r *http.Request) { r.RemoteAddr = "127.0.0.1:40000" }},
		{"a service of the box on IPv6 loopback", http.MethodGet, "http://nas.example.com/", func(r *http.Request) { r.RemoteAddr = "[::1]:40000" }},
		{"a proxy that speaks HTTPS", http.MethodGet, "http://nas.example.com/", func(r *http.Request) { r.Header.Set("X-Forwarded-Proto", "https") }},
		{"a websocket", http.MethodGet, "http://nas.example.com/", func(r *http.Request) {
			r.Header.Set("Connection", "Upgrade")
			r.Header.Set("Upgrade", "websocket")
		}},
		{"proxies that spoke HTTPS first", http.MethodGet, "http://nas.example.com/", func(r *http.Request) { r.Header.Set("X-Forwarded-Proto", "https, http") }},
		{"a proxy that says Forwarded", http.MethodGet, "http://nas.example.com/", func(r *http.Request) { r.Header.Set("Forwarded", "for=192.168.1.20;proto=https") }},
		{"the HTTPS port itself", http.MethodGet, "http://nas.example.com/", func(r *http.Request) { r.TLS = &tls.ConnectionState{} }},
	} {
		w := plain(h, tc.method, tc.target, tc.edit)
		assert.Assert(t, w.Code != http.StatusTemporaryRedirect, "%s was redirected to %s", tc.name, w.Header().Get("Location"))
	}
	assert.Assert(t, len(env.hits.list()) >= 2, "the API calls must reach their service: %v", env.hits.list())

	env.mgmt.State.SetHTTPSServed("")
	assert.Equal(t, plain(h, http.MethodGet, "http://nas.example.com/", nil).Code, http.StatusOK, "HTTPS off")
	env.mgmt.State.SetHTTPSServed("443")
	assert.NilError(t, env.mgmt.State.SetHTTPSRedirect(false))
	assert.Equal(t, plain(h, http.MethodGet, "http://nas.example.com/", nil).Code, http.StatusOK, "redirect off")
}

// An expired certificate makes the redirect inert: the owner keeps the plain port.
func TestAnExpiredCertificateRedirectsNobody(t *testing.T) {
	_, h := redirectEnv(t, time.Now().Add(-48*time.Hour), time.Now().Add(-time.Hour))

	assert.Equal(t, plain(h, http.MethodGet, "http://nas.example.com/", nil).Code, http.StatusOK)
}
