package route

import (
	"crypto/tls"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ReCasaOS/CasaOS-Gateway/common"
	"github.com/ReCasaOS/CasaOS-Gateway/service"
	"gotest.tools/v3/assert"
)

// Callers from the internet, as they reach the box: directly, or through a proxy or a tunnel's connector on the
// box or the LAN that says who it relays. Every forged header that could claim a local address is here too.
var notLocal = []struct {
	from   string
	header map[string]string
	seen   string
}{
	{"203.0.113.5:4000", nil, "203.0.113.5"},
	{"[2001:db8::5]:4000", nil, "2001:db8::5"},
	{"203.0.113.5:4000", map[string]string{LocalHeader: "1"}, "203.0.113.5"},
	{"203.0.113.5:4000", map[string]string{"X-Forwarded-For": "192.168.1.2"}, "203.0.113.5"},
	{"203.0.113.5:4000", map[string]string{"X-Real-IP": "127.0.0.1", "Forwarded": "for=127.0.0.1"}, "203.0.113.5"},
	{"127.0.0.1:4000", map[string]string{"X-Forwarded-For": "192.168.1.2, 198.51.100.7"}, "198.51.100.7"}, // a proxy on the box
	{"172.17.0.2:4000", map[string]string{"X-Real-IP": "198.51.100.7"}, "198.51.100.7"},                   // a proxy in Docker
	{"127.0.0.1:4000", map[string]string{"Cf-Connecting-Ip": "198.51.100.7"}, "198.51.100.7"},             // a Cloudflare tunnel
	{"172.17.0.2:4000", map[string]string{"True-Client-Ip": "2001:db8::7"}, "2001:db8::7"},
	{"127.0.0.1:4000", map[string]string{"Forwarded": `for="[2001:db8::5]:4711";proto=https`}, "2001:db8::5"},
}

var local = []string{"127.0.0.1:1", "[::1]:1", "192.168.1.2:1", "10.0.0.7:1", "100.101.102.103:1", "[fd7a:115c:a1e0::1]:1"}

func TestALocalOnlyDomainAnswersLocalCallersOnly(t *testing.T) {
	env := newDomainEnv(t)
	cfg := service.DomainsConfig{DashboardPublic: true, Domains: []service.Domain{
		{Host: "home.example.com", LocalTarget: env.app, Cert: service.CertLetsEncrypt, LocalOnly: true},
		{Host: "public.example.com", Target: env.app, Cert: service.CertLetsEncrypt},
	}}
	assert.NilError(t, env.mgmt.SetDomains(cfg))
	assert.NilError(t, env.mgmt.SetChallenge("home.example.com", testToken, testKeyAuth))
	env.mgmt.State.SetHTTPSServed("443")

	for _, from := range local {
		w := env.get(t, "home.example.com", "/a", from, true, nil)
		assert.Equal(t, w.Body.String(), "app /a", from)
	}
	// a local proxy in front still gets in when it says so
	w := env.get(t, "home.example.com:80", "/", "127.0.0.1:4000", false, map[string]string{"X-Forwarded-Proto": "https", "X-Forwarded-For": "192.168.1.2"})
	assert.Equal(t, w.Body.String(), "app /")

	for _, tc := range notLocal {
		w := env.get(t, "home.example.com", "/", tc.from, true, tc.header)
		assert.Equal(t, w.Code, http.StatusForbidden, "%s %v", tc.from, tc.header)
		assert.Assert(t, strings.Contains(w.Body.String(), "not from "+tc.seen+"."), w.Body.String())
		assert.Equal(t, w.Header().Get("Cache-Control"), "no-store")

		// nor over plain HTTP that claims HTTPS in front
		header := map[string]string{"X-Forwarded-Proto": "https"}
		for k, v := range tc.header {
			header[k] = v
		}
		w = env.get(t, "home.example.com", "/", tc.from, false, header)
		assert.Equal(t, w.Code, http.StatusForbidden, "%s %v over plain HTTP", tc.from, tc.header)
	}

	// Let's Encrypt is not local: its challenges are answered, and plain HTTP goes to HTTPS, where the lock is
	w = env.get(t, "home.example.com", acmeChallengePath+testToken, "203.0.113.5:4000", false, nil)
	assert.Equal(t, w.Body.String(), testKeyAuth)
	w = env.get(t, "home.example.com", "/", "203.0.113.5:4000", false, nil)
	assert.Equal(t, w.Code, http.StatusTemporaryRedirect)

	// the switch is the domain's own: the others, and the dashboard kept open, do not change with it
	assert.Equal(t, env.get(t, "public.example.com", "/", "203.0.113.5:4000", true, nil).Body.String(), "app /")
	assert.Equal(t, env.get(t, "192.168.1.5", "/", "203.0.113.5:4000", false, nil).Body.String(), "dashboard local=")

	cfg.Domains[0].LocalOnly, cfg.Domains[0].Target, cfg.Domains[0].LocalTarget = false, env.app, ""
	assert.NilError(t, env.mgmt.SetDomains(cfg))
	assert.Equal(t, env.get(t, "home.example.com", "/", "203.0.113.5:4000", true, nil).Body.String(), "app /")
}

func TestTheDashboardsOwnNameIsTheDashboardUnderItsLock(t *testing.T) {
	env := newDomainEnv(t)
	dir := t.TempDir()
	assert.NilError(t, env.mgmt.LoadDomains(dir))
	cfg := service.DomainsConfig{Domains: []service.Domain{
		{Host: "Box.Example.com", Cert: service.CertLetsEncrypt, Dashboard: true},
		{Host: "app.example.com", Target: env.app, Cert: service.CertLetsEncrypt},
	}}
	assert.NilError(t, env.mgmt.SetDomains(cfg))
	assert.NilError(t, env.mgmt.SetChallenge("box.example.com", testToken, testKeyAuth))
	env.mgmt.State.SetHTTPSServed("443")
	assert.Assert(t, env.mgmt.DashboardLocked())

	// the lock comes with the domain, from the same list, and with a name the list does not hold
	_, _, locked, listed := env.mgmt.DomainRoute("box.example.com")
	assert.Assert(t, locked && listed)
	_, _, locked, listed = env.mgmt.DomainRoute("other.example.com")
	assert.Assert(t, locked && !listed)

	// over HTTPS, local callers get the dashboard, every path, told they are local whatever they sent
	for _, from := range local {
		for _, path := range []string{"/", "/v1/users/login", "/v2/app_management/compose"} {
			w := env.get(t, "box.example.com", path, from, true, map[string]string{LocalHeader: "0"})
			assert.Equal(t, w.Body.String(), "dashboard local=1", "%s %s", from, path)
		}
	}
	w := env.get(t, "box.example.com:80", "/", "127.0.0.1:4000", false, map[string]string{"X-Forwarded-Proto": "https", "X-Forwarded-For": "192.168.1.2"})
	assert.Equal(t, w.Body.String(), "dashboard local=1", "a local proxy in front")

	// the dashboard's lock: nobody from the internet, whatever the headers, over HTTPS or plain HTTP claiming it
	for _, tc := range notLocal {
		for _, overTLS := range []bool{true, false} {
			header := map[string]string{"X-Forwarded-Proto": "https"}
			for k, v := range tc.header {
				header[k] = v
			}
			w := env.get(t, "box.example.com", "/v1/users/login", tc.from, overTLS, header)
			assert.Equal(t, w.Code, http.StatusForbidden, "%s %v", tc.from, tc.header)
			assert.Assert(t, strings.Contains(w.Body.String(), "not from "+tc.seen+"."), w.Body.String())
			assert.Assert(t, !strings.Contains(w.Body.String(), "dashboard local"))
		}
	}

	// plain HTTP as any domain: Let's Encrypt's challenges, then HTTPS
	w = env.get(t, "box.example.com", acmeChallengePath+testToken, "203.0.113.5:4000", false, nil)
	assert.Equal(t, w.Body.String(), testKeyAuth)
	w = env.get(t, "box.example.com", "/v1/users/login?x=1", "192.168.1.2:4000", false, nil)
	assert.Equal(t, w.Code, http.StatusTemporaryRedirect)
	assert.Equal(t, w.Header().Get("Location"), "https://box.example.com/v1/users/login?x=1")

	// its certificate is served by its name, like an app's domain
	assert.Equal(t, env.mgmt.DomainCertFile("box.example.com"), common.DomainCertPath(env.mgmt.TLSDir, "box.example.com", false))

	// the owner keeps the dashboard open to the internet: its name follows, unless the name is local-only
	cfg.DashboardPublic = true
	assert.NilError(t, env.mgmt.SetDomains(cfg))
	w = env.get(t, "box.example.com", "/", "203.0.113.5:4000", true, map[string]string{LocalHeader: "1"})
	assert.Equal(t, w.Body.String(), "dashboard local=")
	cfg.Domains[0].LocalOnly = true
	assert.NilError(t, env.mgmt.SetDomains(cfg))
	assert.Equal(t, env.get(t, "box.example.com", "/", "203.0.113.5:4000", true, nil).Code, http.StatusForbidden)
	assert.Equal(t, env.get(t, "box.example.com", "/", "192.168.1.2:4000", true, nil).Body.String(), "dashboard local=1")

	// both switches survive a restart
	again := service.NewManagementService(env.mgmt.State)
	assert.NilError(t, again.LoadDomains(dir))
	d, proxy, _, ok := again.DomainRoute("box.example.com")
	assert.Assert(t, ok && d.Dashboard && d.LocalOnly && proxy == nil, "%+v", d)
}

func TestAnOlderGatewayStartedOnTheSavedListServesNoSwitchedApp(t *testing.T) {
	env := newDomainEnv(t)
	dir := t.TempDir()
	assert.NilError(t, env.mgmt.LoadDomains(dir))
	assert.NilError(t, env.mgmt.SetDomains(service.DomainsConfig{Domains: []service.Domain{
		{Host: "home.example.com", LocalTarget: env.app, Cert: service.CertImported, LocalOnly: true},
		{Host: "box.example.com", Cert: service.CertLetsEncrypt, Dashboard: true},
		{Host: "public.example.com", Target: env.app, Cert: service.CertLetsEncrypt},
	}}))

	// what a Gateway older than the switches reads of its own copy: the switched domains with no app, still
	// locking the dashboard
	raw, err := os.ReadFile(filepath.Join(dir, service.DomainsFile))
	assert.NilError(t, err)
	var older struct {
		DashboardPublic bool `json:"dashboard_public"`
		Domains         []struct {
			Host   string `json:"host"`
			Target string `json:"target"`
		} `json:"domains"`
	}
	assert.NilError(t, json.Unmarshal(raw, &older))
	targets := map[string]string{}
	for _, d := range older.Domains {
		targets[d.Host] = d.Target
	}
	assert.DeepEqual(t, targets, map[string]string{"home.example.com": "", "box.example.com": "", "public.example.com": env.app})
	assert.Assert(t, !older.DashboardPublic)

	// this Gateway reads them whole again
	again := service.NewManagementService(env.mgmt.State)
	assert.NilError(t, again.LoadDomains(dir))
	d, proxy, locked, ok := again.DomainRoute("home.example.com")
	assert.Assert(t, ok && d.LocalOnly && d.LocalTarget == env.app && proxy != nil && locked, "%+v", d)
	d, _, _, ok = again.DomainRoute("box.example.com")
	assert.Assert(t, ok && d.Dashboard && d.Target == "", "%+v", d)
}

func TestTheDashboardHasOneNameAndNoApp(t *testing.T) {
	env := newDomainEnv(t)
	for _, bad := range [][]service.Domain{
		{{Host: "box.example.com", Target: env.app, Cert: service.CertLetsEncrypt, Dashboard: true}},
		{{Host: "box.example.com", LocalTarget: env.app, Cert: service.CertLetsEncrypt, Dashboard: true, LocalOnly: true}},
		// a local-only domain's app never goes where an older Gateway would serve it, nor the other way round
		{{Host: "home.example.com", Target: env.app, Cert: service.CertLetsEncrypt, LocalOnly: true}},
		{{Host: "home.example.com", LocalTarget: env.app, Cert: service.CertLetsEncrypt}},
		{
			{Host: "box.example.com", Cert: service.CertLetsEncrypt, Dashboard: true},
			{Host: "nas.example.com", Cert: service.CertImported, Dashboard: true},
		},
	} {
		assert.ErrorIs(t, env.mgmt.SetDomains(service.DomainsConfig{Domains: bad}), service.ErrBadDomains)
	}
	assert.Assert(t, !env.mgmt.DashboardLocked())
}

func TestAGatewayThatKeepsTheSwitchesSaysSo(t *testing.T) {
	env := newCertEnv(t)
	push := func(d ...service.Domain) *httptest.ResponseRecorder {
		return env.do(t, http.MethodPut, "/v1/gateway/domains", env.internal(t), service.DomainsConfig{Domains: d})
	}
	plain := service.Domain{Host: "app.example.com", Target: "http://127.0.0.1:8096", Cert: service.CertLetsEncrypt}
	assert.Equal(t, push(plain).Code, http.StatusNoContent, "as older cores expect")

	for _, d := range []service.Domain{
		{Host: "home.example.com", LocalTarget: "http://127.0.0.1:8096", Cert: service.CertLetsEncrypt, LocalOnly: true},
		{Host: "box.example.com", Cert: service.CertLetsEncrypt, Dashboard: true},
	} {
		w := push(plain, d)
		assert.Equal(t, w.Code, http.StatusOK, w.Body.String())
		assert.Assert(t, strings.Contains(w.Body.String(), `"local_only":true`) && strings.Contains(w.Body.String(), `"dashboard":true`), w.Body.String())
	}
}

func TestALocalOnlyDomainTheHostTableHoldsTooStaysLocal(t *testing.T) {
	env := newDomainEnv(t)
	assert.NilError(t, env.mgmt.SetHost(service.HostRoute{Host: "home.example.com", Target: env.app}))
	assert.NilError(t, env.mgmt.SetDomains(service.DomainsConfig{DashboardPublic: true, Domains: []service.Domain{
		{Host: "home.example.com", LocalTarget: env.app, Cert: service.CertLetsEncrypt, LocalOnly: true},
	}}))

	for _, from := range local {
		w := env.get(t, "home.example.com", "/a", from, true, nil)
		assert.Equal(t, w.Body.String(), "app /a", from)
	}
	for _, tc := range notLocal {
		for _, overTLS := range []bool{true, false} {
			w := env.get(t, "home.example.com", "/a", tc.from, overTLS, tc.header)
			assert.Equal(t, w.Code, http.StatusForbidden, "%s %v tls=%v", tc.from, tc.header, overTLS)
			assert.Assert(t, !strings.Contains(w.Body.String(), "app"), w.Body.String())
		}
	}

	// the dashboard's own name the host table holds too serves neither, to anyone
	assert.NilError(t, env.mgmt.SetDomains(service.DomainsConfig{DashboardPublic: true, Domains: []service.Domain{
		{Host: "home.example.com", Cert: service.CertLetsEncrypt, Dashboard: true},
	}}))
	for _, from := range append([]string{"203.0.113.5:4000"}, local...) {
		w := env.get(t, "home.example.com", "/a", from, true, nil)
		assert.Equal(t, w.Code, http.StatusMisdirectedRequest, from)
		assert.Assert(t, strings.HasPrefix(w.Body.String(), "This name is set both"), w.Body.String())
	}

	// so on the share listener: the dashboard's name serves neither, a local-only name stays local
	share := NewGatewayRoute(env.mgmt).GetShareRoute()
	shared := func(from string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "https://home.example.com/a", nil)
		req.RemoteAddr, req.TLS = from, &tls.ConnectionState{ServerName: "home.example.com"}
		w := httptest.NewRecorder()
		share.ServeHTTP(w, req)
		return w
	}
	assert.Equal(t, shared("203.0.113.5:4000").Code, http.StatusMisdirectedRequest)
	assert.NilError(t, env.mgmt.SetDomains(service.DomainsConfig{DashboardPublic: true, Domains: []service.Domain{
		{Host: "home.example.com", LocalTarget: env.app, Cert: service.CertLetsEncrypt, LocalOnly: true},
	}}))
	assert.Equal(t, shared("203.0.113.5:4000").Code, http.StatusForbidden)
	assert.Equal(t, shared("192.168.1.2:4000").Body.String(), "app /a")

	// a host-table name that is not local-only is served as before
	assert.NilError(t, env.mgmt.SetDomains(service.DomainsConfig{DashboardPublic: true, Domains: []service.Domain{
		{Host: "home.example.com", Target: env.app, Cert: service.CertLetsEncrypt},
	}}))
	w := env.get(t, "home.example.com", "/a", "203.0.113.5:4000", true, nil)
	assert.Equal(t, w.Body.String(), "app /a")
}

func TestAWildcardDomainKeepsItsSwitches(t *testing.T) {
	env := newDomainEnv(t)
	env.mgmt.TLSDir = "/tls"
	assert.NilError(t, env.mgmt.SetDomains(service.DomainsConfig{DashboardPublic: true, Domains: []service.Domain{
		{Host: "jellyfin.home.example.com", LocalTarget: env.app, Cert: service.CertWildcard, Wildcard: "home.example.com", LocalOnly: true},
		{Host: "box.home.example.com", Cert: service.CertWildcard, Wildcard: "home.example.com", Dashboard: true, LocalOnly: true},
	}}))
	wildcard := common.WildcardCertPath("/tls", "home.example.com")
	assert.Equal(t, env.mgmt.DomainCertFile("jellyfin.home.example.com"), wildcard)
	assert.Equal(t, env.mgmt.DomainCertFile("box.home.example.com"), wildcard)

	// a local-only app under the wildcard: local callers only
	for _, from := range local {
		assert.Equal(t, env.get(t, "jellyfin.home.example.com", "/a", from, true, nil).Body.String(), "app /a", from)
	}
	for _, tc := range notLocal {
		w := env.get(t, "jellyfin.home.example.com", "/a", tc.from, true, tc.header)
		assert.Equal(t, w.Code, http.StatusForbidden, "%s %v", tc.from, tc.header)
	}

	// the dashboard's own name under the wildcard keeps its rules: local-only even while the dashboard is open
	assert.Equal(t, env.get(t, "box.home.example.com", "/", "192.168.1.2:4000", true, nil).Body.String(), "dashboard local=1")
	assert.Equal(t, env.get(t, "box.home.example.com", "/", "203.0.113.5:4000", true, nil).Code, http.StatusForbidden)

	// and the wildcard's checks hold for a switched domain too
	for _, d := range []service.Domain{
		{Host: "a.b.home.example.com", LocalTarget: env.app, Cert: service.CertWildcard, Wildcard: "home.example.com", LocalOnly: true},
		{Host: "tv.home.example.com", Target: env.app, Cert: service.CertWildcard, Wildcard: "home.example.com", LocalOnly: true},
	} {
		assert.ErrorIs(t, env.mgmt.SetDomains(service.DomainsConfig{Domains: []service.Domain{d}}), service.ErrBadDomains)
	}
}
