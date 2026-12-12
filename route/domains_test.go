package route

import (
	"crypto/tls"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ReCasaOS/CasaOS-Common/model"
	"github.com/ReCasaOS/CasaOS-Gateway/common"
	"github.com/ReCasaOS/CasaOS-Gateway/pkg/guard"
	"github.com/ReCasaOS/CasaOS-Gateway/service"
	"gotest.tools/v3/assert"
)

const (
	testToken   = "evaGxfADs6pSRb2LAv9IZf17Dt3juxGJ-PCt92wr-oA"
	testKeyAuth = testToken + ".9jg46WB3rR_AHD-EBXdN7cBkH1WOu0tA3M9fm21mqTI"
)

// domainEnv is a box with an app on loopback, the dashboard behind "/", and the gateway's routes.
type domainEnv struct {
	mgmt  *service.Management
	route http.Handler
	app   string // the app's loopback URL
}

func newDomainEnv(t *testing.T) *domainEnv {
	t.Helper()
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "app "+r.URL.Path)
	}))
	t.Cleanup(app.Close)
	dashboard := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "dashboard local="+r.Header.Get(LocalHeader))
	}))
	t.Cleanup(dashboard.Close)

	state := service.NewState()
	assert.NilError(t, state.SetRuntimePath(t.TempDir()))
	mgmt := service.NewManagementService(state)
	mgmt.TLSDir = t.TempDir()
	assert.NilError(t, mgmt.CreateRoute(&model.Route{Path: "/", Target: dashboard.URL}))
	return &domainEnv{mgmt: mgmt, route: NewGatewayRoute(mgmt).GetRoute(), app: app.URL}
}

func (e *domainEnv) get(t *testing.T, host, path, from string, overTLS bool, header map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "http://"+host+path, nil)
	req.RemoteAddr = from
	if overTLS {
		req.TLS = &tls.ConnectionState{ServerName: host}
	}
	for k, v := range header {
		req.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	e.route.ServeHTTP(w, req)
	return w
}

func TestADomainIsItsAppsOverHTTPS(t *testing.T) {
	env := newDomainEnv(t)
	assert.NilError(t, env.mgmt.SetDomains(service.DomainsConfig{Domains: []service.Domain{
		{Host: "App.Example.com", Target: env.app, Cert: service.CertLetsEncrypt},
		{Host: "gone.example.com", Cert: service.CertLetsEncrypt},
	}}))

	// every path is the app's: the gateway's own routes and the dashboard's are never served on a domain
	for _, path := range []string{"/", "/ping", "/v1/gateway/certificate", "/v1/users/login", acmeChallengePath + testToken} {
		w := env.get(t, "app.example.com", path, "203.0.113.5:4000", true, nil)
		assert.Equal(t, w.Code, http.StatusOK, path)
		assert.Equal(t, w.Body.String(), "app "+path)
	}

	// the name as a browser may write it: any case, a port, the root's dot
	for _, host := range []string{"APP.example.com.", "app.example.com:8443", "App.Example.Com.:443"} {
		w := env.get(t, host, "/", "203.0.113.5:4000", true, nil)
		assert.Equal(t, w.Body.String(), "app /", host)
	}

	// a proxy in front that received HTTPS
	w := env.get(t, "app.example.com:80", "/", "192.168.1.2:4000", false, map[string]string{"X-Forwarded-Proto": "https"})
	assert.Equal(t, w.Body.String(), "app /")

	w = env.get(t, "gone.example.com", "/", "203.0.113.5:4000", true, nil)
	assert.Equal(t, w.Code, http.StatusBadGateway)
	assert.Assert(t, !strings.Contains(w.Body.String(), "dashboard"))
}

func TestADomainOverPlainHTTPAnswersChallengesAndGoesToHTTPS(t *testing.T) {
	env := newDomainEnv(t)
	assert.NilError(t, env.mgmt.SetDomains(service.DomainsConfig{Domains: []service.Domain{{Host: "app.example.com", Target: env.app, Cert: service.CertLetsEncrypt}}}))
	assert.NilError(t, env.mgmt.SetChallenge("APP.example.com", testToken, testKeyAuth))

	w := env.get(t, "app.example.com", acmeChallengePath+testToken, "203.0.113.5:4000", false, nil)
	assert.Equal(t, w.Code, http.StatusOK)
	assert.Equal(t, w.Body.String(), testKeyAuth)

	w = env.get(t, "app.example.com", acmeChallengePath+"other"+testToken, "203.0.113.5:4000", false, nil)
	assert.Equal(t, w.Code, http.StatusNotFound)

	// a token is the domain's alone: another name of the box does not serve it
	w = env.get(t, "192.168.1.5", acmeChallengePath+testToken, "192.168.1.2:4000", false, nil)
	assert.Assert(t, !strings.Contains(w.Body.String(), testKeyAuth))

	env.mgmt.DeleteChallenge("app.example.com", testToken)
	w = env.get(t, "app.example.com", acmeChallengePath+testToken, "203.0.113.5:4000", false, nil)
	assert.Equal(t, w.Code, http.StatusNotFound)

	// no app content over plain HTTP: HTTPS, on its port, or nothing
	env.mgmt.State.SetHTTPSServed("443")
	w = env.get(t, "app.example.com", "/a?b=c", "203.0.113.5:4000", false, nil)
	assert.Equal(t, w.Code, http.StatusTemporaryRedirect)
	assert.Equal(t, w.Header().Get("Location"), "https://app.example.com/a?b=c")

	env.mgmt.State.SetHTTPSServed("8443")
	w = env.get(t, "app.example.com:8080", "/", "203.0.113.5:4000", false, nil)
	assert.Equal(t, w.Header().Get("Location"), "https://app.example.com:8443/")

	env.mgmt.State.SetHTTPSServed("")
	w = env.get(t, "app.example.com", "/", "203.0.113.5:4000", false, nil)
	assert.Equal(t, w.Code, http.StatusServiceUnavailable)
}

func TestChallengesBelongToDomainsAndKeepAcrossPushes(t *testing.T) {
	env := newDomainEnv(t)
	cfg := service.DomainsConfig{Domains: []service.Domain{
		{Host: "a.example.com", Target: env.app, Cert: service.CertLetsEncrypt},
		{Host: "b.example.com", Target: env.app, Cert: service.CertLetsEncrypt},
	}}
	assert.NilError(t, env.mgmt.SetDomains(cfg))

	assert.ErrorIs(t, env.mgmt.SetChallenge("c.example.com", testToken, testKeyAuth), service.ErrNoDomain)
	for _, bad := range [][2]string{{"short", testKeyAuth}, {testToken, "no-dot-" + testToken}, {testToken + "/x", testKeyAuth}, {testToken, testKeyAuth + "\n"}} {
		assert.ErrorIs(t, env.mgmt.SetChallenge("a.example.com", bad[0], bad[1]), service.ErrBadChallenge, bad[0])
	}
	assert.NilError(t, env.mgmt.SetChallenge("a.example.com", testToken, testKeyAuth))
	assert.NilError(t, env.mgmt.SetChallenge("b.example.com", testToken, testKeyAuth))

	// an edit pushed during a validation keeps its token; a domain removed takes its own along
	cfg.Domains = cfg.Domains[:1]
	assert.NilError(t, env.mgmt.SetDomains(cfg))
	_, ok := env.mgmt.DomainChallenge("a.example.com", testToken)
	assert.Assert(t, ok)
	cfg.Domains = append(cfg.Domains, service.Domain{Host: "b.example.com", Target: env.app, Cert: service.CertLetsEncrypt})
	assert.NilError(t, env.mgmt.SetDomains(cfg))
	_, ok = env.mgmt.DomainChallenge("b.example.com", testToken)
	assert.Assert(t, !ok)
}

func TestTheDashboardAnswersLocalAddressesOnceADomainIsSet(t *testing.T) {
	env := newDomainEnv(t)
	dashboard := func(from string, header map[string]string) *httptest.ResponseRecorder {
		return env.get(t, "192.168.1.5", "/", from, false, header)
	}

	// no domain: as before, from anywhere; the core learns who is local
	assert.Equal(t, dashboard("203.0.113.5:4000", map[string]string{LocalHeader: "1"}).Body.String(), "dashboard local=")
	assert.Equal(t, dashboard("192.168.1.2:4000", nil).Body.String(), "dashboard local=1")

	assert.NilError(t, env.mgmt.SetHost(service.HostRoute{Host: "jellyfin.mybox.example.org", Target: env.app}))
	assert.NilError(t, env.mgmt.SetDomains(service.DomainsConfig{Domains: []service.Domain{{Host: "app.example.com", Target: env.app, Cert: service.CertLetsEncrypt}}}))

	for _, from := range []string{"127.0.0.1:1", "[::1]:1", "192.168.1.2:1", "10.0.0.7:1", "172.20.0.3:1", "100.101.102.103:1",
		"169.254.10.1:1", "[fe80::1%eth0]:1", "[fd7a:115c:a1e0::1]:1", "[::ffff:192.168.1.2]:1"} {
		w := dashboard(from, nil)
		assert.Equal(t, w.Body.String(), "dashboard local=1", from)
	}

	for _, tc := range []struct {
		from   string
		header map[string]string
		seen   string
	}{
		{"203.0.113.5:4000", nil, "203.0.113.5"},
		{"[2001:db8::5]:4000", nil, "2001:db8::5"},
		{"100.128.0.1:4000", nil, "100.128.0.1"},                                                              // just above CGNAT
		{"127.0.0.1:4000", map[string]string{"X-Forwarded-For": "192.168.1.2, 198.51.100.7"}, "198.51.100.7"}, // a proxy on the box
		{"172.17.0.2:4000", map[string]string{"X-Real-IP": "198.51.100.7"}, "198.51.100.7"},                   // a proxy in Docker
		{"192.168.1.2:4000", map[string]string{"X-Forwarded-For": "unknown"}, "unknown"},
		{"127.0.0.1:4000", map[string]string{"Forwarded": `for="[2001:db8::5]:4711";proto=https`}, "2001:db8::5"}, // RFC 7239
		{"127.0.0.1:4000", map[string]string{"Forwarded": "for=192.168.1.2, For=198.51.100.7"}, "198.51.100.7"},
		{"127.0.0.1:4000", map[string]string{"Forwarded": "for=_hidden;proto=https"}, "_hidden"},
	} {
		w := dashboard(tc.from, tc.header)
		assert.Equal(t, w.Code, http.StatusForbidden, tc.from)
		assert.Assert(t, strings.Contains(w.Body.String(), "not from "+tc.seen+"."), w.Body.String())
	}
	// every dashboard path, its API included; /ping, the Gateway's check of itself on a public address, says pong only
	for _, path := range []string{"/", "/v1/users/login", "/v2/app_management/compose"} {
		assert.Equal(t, env.get(t, "192.168.1.5", path, "203.0.113.5:4000", false, nil).Code, http.StatusForbidden, path)
	}
	assert.Equal(t, env.get(t, "203.0.113.9:80", "/ping", "203.0.113.9:4000", false, nil).Body.String(), "pong from gateway service")
	// a local proxy in front still gets in when it says so
	assert.Equal(t, dashboard("127.0.0.1:4000", map[string]string{"X-Forwarded-For": "192.168.1.2"}).Body.String(), "dashboard local=1")
	assert.Equal(t, dashboard("127.0.0.1:4000", map[string]string{"Forwarded": `for="192.168.1.2:5000";proto=https;by=127.0.0.1`}).Body.String(), "dashboard local=1")

	// apps stay apps: the domain and a shared app's host
	assert.Equal(t, env.get(t, "app.example.com", "/", "203.0.113.5:4000", true, nil).Body.String(), "app /")
	assert.Equal(t, env.get(t, "jellyfin.mybox.example.org", "/", "203.0.113.5:4000", false, nil).Body.String(), "app /")

	// the owner kept it open
	assert.NilError(t, env.mgmt.SetDomains(service.DomainsConfig{DashboardPublic: true, Domains: []service.Domain{{Host: "app.example.com", Target: env.app, Cert: service.CertLetsEncrypt}}}))
	assert.Equal(t, dashboard("203.0.113.5:4000", nil).Body.String(), "dashboard local=")

	// no domain left: open again
	assert.NilError(t, env.mgmt.SetDomains(service.DomainsConfig{}))
	assert.Assert(t, !env.mgmt.DashboardLocked())
}

func TestOnlyTheOwnerPushesDomains(t *testing.T) {
	env := newCertEnv(t)
	body := service.DomainsConfig{Domains: []service.Domain{{Host: "app.example.com", Target: "http://127.0.0.1:8096", Cert: service.CertLetsEncrypt}}}
	cert, key := validPair(t, "app.example.com")

	for _, tc := range []struct {
		name, auth string
		want       int
	}{
		{"no token", "", http.StatusUnauthorized},
		{"an account of role user", env.token(t, 2), http.StatusForbidden},
	} {
		for _, call := range []struct {
			method, path string
			body         any
		}{
			{http.MethodPut, "/v1/gateway/domains", body},
			{http.MethodPut, "/v1/gateway/domains/app.example.com/challenges/" + testToken, map[string]string{"key_authorization": testKeyAuth}},
			{http.MethodDelete, "/v1/gateway/domains/app.example.com/challenges/" + testToken, nil},
			{http.MethodPut, "/v1/gateway/domains/app.example.com/certificate", map[string]string{"certificate": cert, "key": key}},
		} {
			w := env.do(t, call.method, call.path, tc.auth, call.body)
			assert.Equal(t, w.Code, tc.want, "%s: %s %s", tc.name, call.method, call.path)
		}
	}
	assert.Assert(t, !env.mgmt.DashboardLocked())

	assert.Equal(t, env.do(t, http.MethodPut, "/v1/gateway/domains", env.internal(t), body).Code, http.StatusNoContent)
	assert.Equal(t, env.do(t, http.MethodPut, "/v1/gateway/domains", env.token(t, 1), body).Code, http.StatusNoContent)
	assert.Assert(t, env.mgmt.DashboardLocked())
}

func TestPushedDomainsAreChecked(t *testing.T) {
	env := newCertEnv(t)
	push := func(d ...service.Domain) *httptest.ResponseRecorder {
		return env.do(t, http.MethodPut, "/v1/gateway/domains", env.internal(t), service.DomainsConfig{Domains: d})
	}
	ok := service.Domain{Host: "app.example.com", Target: "http://127.0.0.1:8096", Cert: service.CertLetsEncrypt}

	for _, bad := range []service.Domain{
		{Host: "app", Target: ok.Target, Cert: ok.Cert},
		{Host: "192.168.1.5", Target: ok.Target, Cert: ok.Cert},
		{Host: "a.example.com/x", Target: ok.Target, Cert: ok.Cert},
		{Host: ok.Host, Target: "http://192.168.1.10:8096", Cert: ok.Cert}, // LAN targets are lot 3
		{Host: ok.Host, Target: ok.Target, Cert: "self"},
		{Host: ok.Host, Target: ok.Target, Cert: ok.Cert, Wildcard: "example.com"},            // a parent without the wildcard
		{Host: ok.Host, Target: ok.Target, Cert: service.CertWildcard},                        // the wildcard without its parent
		{Host: ok.Host, Target: ok.Target, Cert: service.CertWildcard, Wildcard: "other.com"}, // not under it
		{Host: "a.b.example.com", Target: ok.Target, Cert: service.CertWildcard, Wildcard: "example.com"},
		{Host: "example.com", Target: ok.Target, Cert: service.CertWildcard, Wildcard: "example.com"},
		{Host: "example.com", Target: ok.Target, Cert: service.CertWildcard, Wildcard: "com"},                  // *.com
		{Host: "x." + longParent(45), Target: ok.Target, Cert: service.CertWildcard, Wildcard: longParent(45)}, // its file name: 256 bytes
	} {
		w := push(bad)
		assert.Equal(t, w.Code, http.StatusBadRequest, "%+v", bad)
	}
	assert.Equal(t, push(ok, ok).Code, http.StatusBadRequest)
	assert.Equal(t, env.do(t, http.MethodPut, "/v1/gateway/domains", env.internal(t), nil).Code, http.StatusBadRequest)
	assert.Assert(t, !env.mgmt.DashboardLocked())

	assert.Equal(t, push(ok).Code, http.StatusNoContent)

	w := env.do(t, http.MethodPut, "/v1/gateway/domains/other.example.com/challenges/"+testToken, env.internal(t), map[string]string{"key_authorization": testKeyAuth})
	assert.Equal(t, w.Code, http.StatusNotFound)
	w = env.do(t, http.MethodPut, "/v1/gateway/domains/app.example.com/challenges/"+testToken, env.internal(t), map[string]string{"key_authorization": "x"})
	assert.Equal(t, w.Code, http.StatusBadRequest)

	// gateway.ini gives the plain port a certificate: Let's Encrypt could not check anything over it
	env.mgmt.TLSFromConfig = true
	assert.Equal(t, push(ok).Code, http.StatusBadRequest)
	assert.Equal(t, push().Code, http.StatusNoContent)
	env.mgmt.TLSFromConfig = false
	assert.Equal(t, push(service.Domain{Host: "x." + longParent(44), Target: ok.Target, Cert: service.CertWildcard, Wildcard: longParent(44)}).Code, http.StatusNoContent)
}

// longParent is three labels of 63 characters and one of last: 192+last characters.
func longParent(last int) string {
	l := strings.Repeat("a", 63)
	return l + "." + l + "." + l + "." + strings.Repeat("b", last)
}

func TestDomainsUnderAWildcardShareItsCertificate(t *testing.T) {
	dir := t.TempDir()
	state := service.NewState()
	assert.NilError(t, state.SetRuntimePath(t.TempDir()))
	m := service.NewManagementService(state)
	m.TLSDir = "/tls"
	assert.NilError(t, m.LoadDomains(dir))

	assert.NilError(t, m.SetDomains(service.DomainsConfig{Domains: []service.Domain{
		{Host: "jellyfin.home.example.com", Target: "http://127.0.0.1:8096", Cert: service.CertWildcard, Wildcard: "Home.Example.com."},
		{Host: "nextcloud.home.example.com", Target: "http://127.0.0.1:8080", Cert: service.CertWildcard, Wildcard: "home.example.com"},
		{Host: "photos.home.example.com", Target: "http://127.0.0.1:2342", Cert: service.CertLetsEncrypt},
	}}))
	wildcard := common.WildcardCertPath("/tls", "home.example.com")
	assert.Equal(t, m.DomainCertFile("jellyfin.home.example.com"), wildcard)
	assert.Equal(t, m.DomainCertFile("NEXTCLOUD.home.example.com"), wildcard)
	assert.Equal(t, m.DomainCertFile("photos.home.example.com"), common.DomainCertPath("/tls", "photos.home.example.com", false), "a name under it with its own certificate keeps it")
	assert.Equal(t, m.DomainCertFile("other.home.example.com"), "", "only the listed names")
	_, ok := m.DomainProxy("jellyfin.home.example.com")
	assert.Assert(t, ok)

	// the parent is saved with the domain, so the same file is served after a restart
	again := service.NewManagementService(state)
	again.TLSDir = "/tls"
	assert.NilError(t, again.LoadDomains(dir))
	assert.Equal(t, again.DomainCertFile("jellyfin.home.example.com"), wildcard)
}

func TestADomainTakesTheOwnersCertificateForItsNameOnly(t *testing.T) {
	env := newCertEnv(t)
	assert.Equal(t, env.do(t, http.MethodPut, "/v1/gateway/domains", env.internal(t), service.DomainsConfig{Domains: []service.Domain{
		{Host: "app.example.com", Target: "http://127.0.0.1:8096", Cert: service.CertLetsEncrypt},
	}}).Code, http.StatusNoContent)
	put := func(host, cert, key string) *httptest.ResponseRecorder {
		return env.do(t, http.MethodPut, "/v1/gateway/domains/"+host+"/certificate", env.internal(t), map[string]string{"certificate": cert, "key": key})
	}

	cert, key := validPair(t, "other.example.com")
	w := put("app.example.com", cert, key)
	assert.Equal(t, w.Code, http.StatusBadRequest)
	assert.Assert(t, strings.Contains(w.Body.String(), "does not cover app.example.com"), w.Body.String())

	cert, key = validPair(t, "*.example.com")
	assert.Equal(t, put("nas.example.com", cert, key).Code, http.StatusNotFound) // not one of the domains

	w = put("App.Example.com", cert, key)
	assert.Equal(t, w.Code, http.StatusOK, w.Body.String())
	info, err := os.Stat(common.DomainCertPath(env.mgmt.TLSDir, "app.example.com", true))
	assert.NilError(t, err)
	if os.PathSeparator == '/' {
		assert.Equal(t, info.Mode().Perm(), os.FileMode(0o600))
	}
	_, err = os.Stat(common.DomainCertPath(env.mgmt.TLSDir, "app.example.com", false))
	assert.Assert(t, os.IsNotExist(err), "Let's Encrypt's file is the core's")
	assert.Assert(t, !strings.Contains(w.Body.String(), "PRIVATE"), "never the key back")
}

func TestASharedAppsHostIsNeverADomain(t *testing.T) {
	env := newDomainEnv(t)
	shared := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "shared "+r.URL.Path) }))
	t.Cleanup(shared.Close)
	assert.NilError(t, env.mgmt.SetHost(service.HostRoute{Host: "jellyfin.mybox.example.org", Target: shared.URL}))
	// a core gone wrong pushes the same name as a domain: the host table keeps it, with whatever guards it there
	assert.NilError(t, env.mgmt.SetDomains(service.DomainsConfig{Domains: []service.Domain{{Host: "jellyfin.mybox.example.org", Target: env.app, Cert: service.CertLetsEncrypt}}}))
	assert.Equal(t, env.get(t, "jellyfin.mybox.example.org", "/", "192.168.1.2:4000", true, nil).Body.String(), "shared /")
	assert.Equal(t, env.mgmt.DomainCertFile("jellyfin.mybox.example.org"), "", "nor its certificate over HTTPS")
}

func TestAListThatDoesNotReadKeepsTheDashboardClosed(t *testing.T) {
	dir := t.TempDir()
	assert.NilError(t, os.WriteFile(filepath.Join(dir, service.DomainsFile), []byte(`{"domains": [`), 0o600))
	state := service.NewState()
	assert.NilError(t, state.SetRuntimePath(t.TempDir()))

	m := service.NewManagementService(state)
	assert.Assert(t, m.LoadDomains(dir) != nil)
	assert.Assert(t, m.DashboardLocked(), "the saved list may have closed it")

	// the core's push says what holds
	assert.NilError(t, m.SetDomains(service.DomainsConfig{}))
	assert.Assert(t, !m.DashboardLocked())

	// gateway.ini gives the port its own certificate: no domain is served, and no push could open it again
	assert.NilError(t, os.WriteFile(filepath.Join(dir, service.DomainsFile), []byte(`{"domains": [`), 0o600))
	ownTLS := service.NewManagementService(state)
	ownTLS.TLSFromConfig = true
	assert.Assert(t, ownTLS.LoadDomains(dir) != nil)
	assert.Assert(t, !ownTLS.DashboardLocked())
}

func TestDomainsSurviveARestart(t *testing.T) {
	dir := t.TempDir()
	state := service.NewState()
	assert.NilError(t, state.SetRuntimePath(t.TempDir()))

	m := service.NewManagementService(state)
	assert.NilError(t, m.LoadDomains(dir))
	assert.NilError(t, m.SetDomains(service.DomainsConfig{Domains: []service.Domain{{Host: "app.example.com", Target: "http://127.0.0.1:8096", Cert: service.CertImported}}}))
	assert.NilError(t, m.SetChallenge("app.example.com", testToken, testKeyAuth))

	again := service.NewManagementService(state)
	again.TLSDir = "/tls"
	assert.NilError(t, again.LoadDomains(dir))
	assert.Assert(t, again.DashboardLocked(), "the lock holds at boot, before the core pushes")
	assert.Equal(t, again.DomainCertFile("APP.example.com"), common.DomainCertPath("/tls", "app.example.com", true))
	_, ok := again.DomainChallenge("app.example.com", testToken)
	assert.Assert(t, !ok, "challenges are never kept")
	assert.Equal(t, again.DomainCertFile("other.example.com"), "")

	// gateway.ini gives the public port its own certificate since: the domains are not served, nor the dashboard closed
	ownTLS := service.NewManagementService(state)
	ownTLS.TLSDir, ownTLS.TLSFromConfig = "/tls", true
	assert.NilError(t, ownTLS.LoadDomains(dir))
	assert.Assert(t, !ownTLS.DashboardLocked())
	assert.Equal(t, ownTLS.DomainCertFile("app.example.com"), "")
	_, err := os.Stat(filepath.Join(dir, service.DomainsFile))
	assert.NilError(t, err, "the list stays for when gateway.ini gives the port back")
}

func TestADomainsAppNeverGetsTheAccessCookie(t *testing.T) {
	env := newDomainEnv(t)
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, r.Header.Get("Cookie"))
	}))
	t.Cleanup(app.Close)
	assert.NilError(t, env.mgmt.SetDomains(service.DomainsConfig{Domains: []service.Domain{{Host: "app.example.com", Target: app.URL, Cert: service.CertLetsEncrypt}}}))

	w := env.get(t, "app.example.com", "/", "203.0.113.5:4000", true, map[string]string{"Cookie": "theme=dark; " + guard.CookieName + "=secret"})
	assert.Equal(t, w.Body.String(), "theme=dark")
}
