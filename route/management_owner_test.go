package route

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/ReCasaOS/CasaOS-Common/model"
	"github.com/ReCasaOS/CasaOS-Gateway/pkg/guard"
	"github.com/ReCasaOS/CasaOS-Gateway/service"
	"gotest.tools/v3/assert"
)

const ownerTestGuard = `{"secret":"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=","protection":true,"apps":{"a.b.c":{"app":"a","access":"code","policy":{"waf":"off","rules_off":[],"allow":[],"block":[],"countries":{"mode":"none","list":[]},"rate_per_min":600,"ban":{"waf_hits":10,"waf_window_s":600,"scan_404":100,"scan_window_s":60,"rate_strikes":3,"rate_window_s":600,"code_fails":5,"code_window_s":600}}}},"people":[]}`

// ownerCalls are the calls of the management API that only a service of this box or the owner
// may make, each with the answer it gives them.
var ownerCalls = []struct {
	method, path string
	body         any
	ok           int
}{
	{http.MethodPost, "/v1/gateway/routes", model.Route{Path: "/v1/owner-test", Target: "http://127.0.0.1:1"}, http.StatusCreated},
	{http.MethodPut, "/v1/gateway/hosts", service.HostRoute{Host: "app.example.com", Target: "http://127.0.0.1:1"}, http.StatusCreated},
	{http.MethodDelete, "/v1/gateway/hosts/app.example.com", nil, http.StatusNoContent},
	{http.MethodPut, "/v1/gateway/port", model.ChangePortRequest{Port: "8080"}, http.StatusOK},
	{http.MethodGet, "/v1/gateway/guard", nil, http.StatusOK},
	{http.MethodPut, "/v1/gateway/guard", json.RawMessage(ownerTestGuard), http.StatusNoContent},
	{http.MethodGet, "/v1/gateway/guard/events", nil, http.StatusOK},
	{http.MethodGet, "/v1/gateway/guard/bans", nil, http.StatusOK},
	{http.MethodDelete, "/v1/gateway/guard/bans/192.0.2.1", nil, http.StatusNoContent},
}

func newOwnerEnv(t *testing.T) *certEnv {
	env := newCertEnv(t)
	g, err := guard.New(env.dir, env.dir, "", time.Now)
	assert.NilError(t, err)
	env.mgmt.Guard = g
	return env
}

func TestManagementCallsRefuseOtherAccounts(t *testing.T) {
	env := newOwnerEnv(t)
	port := env.mgmt.GetGatewayPort()

	for _, tc := range []struct {
		name, auth string
		want       int
	}{
		{"no token", "", http.StatusUnauthorized},
		{"an account of role user", env.token(t, userID), http.StatusForbidden},
		{"an account that is gone", env.token(t, goneID), http.StatusUnauthorized},
	} {
		for _, call := range ownerCalls {
			w := env.do(t, call.method, call.path, tc.auth, call.body)
			assert.Equal(t, w.Code, tc.want, "%s: %s %s", tc.name, call.method, call.path)
		}
	}

	for _, r := range env.mgmt.GetRoutes() {
		assert.Assert(t, r.Path != "/v1/owner-test", "no route may be added by them")
	}
	assert.Equal(t, len(env.mgmt.GetHosts()), 0, "no host may be added by them")
	assert.Equal(t, env.mgmt.GetGatewayPort(), port, "the port may not be moved by them")
	assert.Assert(t, !env.mgmt.Guard.Status().Configured, "the guard may not be set by them")

	// what they may still read
	for _, path := range []string{"/v1/gateway/routes", "/v1/gateway/hosts", "/v1/gateway/port", "/v1/gateway/httpsport"} {
		assert.Equal(t, env.do(t, http.MethodGet, path, env.token(t, userID), nil).Code, http.StatusOK, path)
	}
}

func TestManagementCallsLetTheOwnerAndServicesThrough(t *testing.T) {
	for _, who := range []string{"the owner", "a service of this box"} {
		env := newOwnerEnv(t)
		auth := env.token(t, adminID)
		if who == "a service of this box" {
			auth = env.internal(t)
		}

		for _, call := range ownerCalls {
			w := env.do(t, call.method, call.path, auth, call.body)
			assert.Equal(t, w.Code, call.ok, "%s: %s %s: %s", who, call.method, call.path, w.Body.String())
		}

		found := false
		for _, r := range env.mgmt.GetRoutes() {
			found = found || r.Path == "/v1/owner-test"
		}
		assert.Assert(t, found, "%s: the route is registered", who)
		assert.Equal(t, len(env.mgmt.GetHosts()), 0, "%s: the host is set, then removed", who)
		assert.Equal(t, env.mgmt.GetGatewayPort(), "8080", who)
		assert.Assert(t, env.mgmt.Guard.Status().Configured, who)
	}
}

func TestWritesWithoutABody(t *testing.T) {
	env := newOwnerEnv(t)
	for _, call := range []struct{ method, path string }{
		{http.MethodPut, "/v1/gateway/port"},
		{http.MethodPost, "/v1/gateway/routes"},
	} {
		w := env.do(t, call.method, call.path, env.internal(t), nil)
		assert.Equal(t, w.Code, http.StatusBadRequest, "%s %s", call.method, call.path)
	}
}
