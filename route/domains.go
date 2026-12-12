package route

import (
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/ReCasaOS/CasaOS-Common/model"
	"github.com/ReCasaOS/CasaOS-Common/utils/common_err"
	"github.com/ReCasaOS/CasaOS-Common/utils/logger"
	"github.com/ReCasaOS/CasaOS-Gateway/common"
	"github.com/ReCasaOS/CasaOS-Gateway/pkg/guard"
	"github.com/ReCasaOS/CasaOS-Gateway/service"
	"github.com/labstack/echo/v4"
	"go.uber.org/zap"
)

// LocalHeader is set to "1" on a request the gateway hands to the dashboard's services when its caller is
// local (localRequest), and never left as the client sent it. The core reads it before it lets the owner
// close the dashboard to the internet: one rule, the gateway's, for both.
const LocalHeader = "X-Casaos-Local"

const acmeChallengePath = "/.well-known/acme-challenge/"

// refusedOutside answers a caller outside the box's network and VPNs of a local-only domain with a plain 403.
func refusedOutside(w http.ResponseWriter, r *http.Request, domain service.Domain) bool {
	if !domain.LocalOnly {
		return false
	}
	local, seen := localRequest(r)
	if local {
		return false
	}
	w.Header().Set("Cache-Control", "no-store")
	http.Error(w, "This name answers on the local network of its box and through a VPN only, not from "+seen+
		". Connect from home or through your VPN to open it.", http.StatusForbidden)
	return true
}

// servedByNeither answers a request by the dashboard's own name that the host table holds too: the dashboard's
// name never serves an app, so neither answers by it.
func servedByNeither(w http.ResponseWriter, domain service.Domain) bool {
	if !domain.Dashboard {
		return false
	}
	w.Header().Set("Cache-Control", "no-store")
	http.Error(w, "This name is set both for the dashboard and for a shared app: the box serves neither by it.", http.StatusMisdirectedRequest)
	return true
}

// serveDomain serves r when its Host is one of the owner's domains (CasaOS#294) and reports whether it did.
// Over plain HTTP a domain answers Let's Encrypt's challenges and sends everything else to HTTPS; over HTTPS
// (or behind a proxy that received HTTPS) it is its app's, and never the dashboard's or the gateway's own
// routes, except the dashboard's own name: that one is left to the dashboard, under its lock. A local-only
// domain answers local callers only, by the lock's rule, and Let's Encrypt's challenges to anyone.
func (g *GatewayRoute) serveDomain(w http.ResponseWriter, r *http.Request, domain service.Domain, proxy *httputil.ReverseProxy) bool {
	m := g.management

	if r.TLS == nil && !behindHTTPS(r) {
		if token, found := strings.CutPrefix(r.URL.Path, acmeChallengePath); found {
			keyAuth, ok := m.DomainChallenge(r.Host, token)
			if !ok {
				http.NotFound(w, r)
				return true
			}
			w.Header().Set("Content-Type", "text/plain")
			_, _ = io.WriteString(w, keyAuth)
			return true
		}

		port := m.State.GetHTTPSServed()
		if port == "" {
			http.Error(w, "This domain is served over HTTPS only, and HTTPS is turned off on this box.", http.StatusServiceUnavailable)
			return true
		}
		w.Header().Set("Cache-Control", "no-store") // the owner may remove the domain again
		http.Redirect(w, r, httpsURL(hostOnly(r), port, r), http.StatusTemporaryRedirect)
		return true
	}

	if refusedOutside(w, r, domain) {
		return true
	}

	if domain.Dashboard {
		return false // the dashboard's own routes and its lock, as by the box's address
	}

	if proxy == nil {
		http.Error(w, "The app of this domain is not installed, or has no web port.", http.StatusBadGateway)
		return true
	}
	guard.StripCookie(r) // the access cookie of shared apps never reaches an app, as in serveHost
	proxy.ServeHTTP(w, r)
	return true
}

// cgnat is 100.64.0.0/10: Tailscale's addresses, and the fleet's private network.
var cgnat = netip.MustParsePrefix("100.64.0.0/10")

// localAddr is a loopback, private (RFC 1918, IPv6 ULA), link-local or CGNAT address.
func localAddr(s string) bool {
	a, err := netip.ParseAddr(strings.TrimSpace(s))
	if err != nil {
		return false
	}
	a = a.Unmap().WithZone("")
	return a.IsLoopback() || a.IsPrivate() || a.IsLinkLocalUnicast() || cgnat.Contains(a)
}

// localRequest reports that r comes from a local address: its connection's, and every address a proxy wrote in
// X-Forwarded-For, X-Real-IP, or Cloudflare's own headers (a tunnel's connector on the box). The headers only
// ever make a request less local, so a visitor cannot claim an address to get in; a proxy on the box or the LAN
// that relays a visitor from the internet keeps it out. seen is the first address that is not local.
func localRequest(r *http.Request) (local bool, seen string) {
	peer, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil || !localAddr(peer) {
		return false, peer
	}

	for _, name := range []string{"X-Forwarded-For", "X-Real-IP", "Cf-Connecting-Ip", "True-Client-Ip"} {
		for _, header := range r.Header.Values(name) {
			for _, a := range strings.Split(header, ",") {
				if !localAddr(a) {
					return false, strings.TrimSpace(a)
				}
			}
		}
	}

	// Forwarded (RFC 7239): for="[2001:db8::1]:4711" or for=192.0.2.60; "unknown" and hidden names are not local
	for _, header := range r.Header.Values("Forwarded") {
		for _, pair := range strings.FieldsFunc(header, func(c rune) bool { return c == ',' || c == ';' }) {
			key, value, ok := strings.Cut(strings.TrimSpace(pair), "=")
			if !ok || !strings.EqualFold(key, "for") {
				continue
			}
			value = strings.Trim(value, `"`)
			if host, _, err := net.SplitHostPort(value); err == nil {
				value = host
			}
			if value = strings.Trim(value, "[]"); !localAddr(value) {
				return false, value
			}
		}
	}

	return true, ""
}

func badRequest(ctx echo.Context, message string) error {
	return ctx.JSON(http.StatusBadRequest, model.Result{Success: common_err.CLIENT_ERROR, Message: message})
}

// putDomains replaces the owner's domains at once (the core pushes them whole).
func (m *ManagementRoute) putDomains(ctx echo.Context) error {
	var c *service.DomainsConfig
	if err := ctx.Bind(&c); err != nil || c == nil {
		return badRequest(ctx, "a list of domains is required")
	}

	if m.management.TLSFromConfig && len(c.Domains) > 0 {
		return badRequest(ctx, errTLSFromConfig+": the plain port speaks HTTPS, and Let's Encrypt checks a domain over plain HTTP")
	}

	if err := m.management.SetDomains(*c); err != nil {
		if errors.Is(err, service.ErrBadDomains) {
			return badRequest(ctx, err.Error())
		}
		logger.Error("Failed to save the domains", zap.Error(err))
		return ctx.JSON(http.StatusInternalServerError, model.Result{Success: common_err.SERVICE_ERROR, Message: "the domains could not be saved"})
	}

	// an older gateway takes these switches without a word and serves such a domain to everyone: the core sends
	// them only to a gateway that says it keeps them. Older cores, which never send them, still get 204.
	if slices.ContainsFunc(c.Domains, func(d service.Domain) bool { return d.LocalOnly || d.Dashboard }) {
		return ctx.JSON(http.StatusOK, model.Result{Success: common_err.SUCCESS, Message: common_err.GetMsg(common_err.SUCCESS),
			Data: map[string]bool{"local_only": true, "dashboard": true}})
	}
	return ctx.NoContent(http.StatusNoContent)
}

// putChallenge serves a key authorization of Let's Encrypt (or the core's probe) for one of the domains.
func (m *ManagementRoute) putChallenge(ctx echo.Context) error {
	var body struct {
		KeyAuthorization string `json:"key_authorization"`
	}
	if err := ctx.Bind(&body); err != nil {
		return badRequest(ctx, "a key authorization is required")
	}

	switch err := m.management.SetChallenge(ctx.Param("host"), ctx.Param("token"), body.KeyAuthorization); {
	case errors.Is(err, service.ErrNoDomain):
		return ctx.JSON(http.StatusNotFound, model.Result{Success: common_err.CLIENT_ERROR, Message: err.Error()})
	case err != nil:
		return badRequest(ctx, err.Error())
	}

	return ctx.NoContent(http.StatusNoContent)
}

func (m *ManagementRoute) deleteChallenge(ctx echo.Context) error {
	m.management.DeleteChallenge(ctx.Param("host"), ctx.Param("token"))
	return ctx.NoContent(http.StatusNoContent)
}

// putDomainCertificate imports the owner's own certificate for one of the domains, checked as the HTTPS port's
// (ParseImport), which must cover the domain. The core then switches the domain to it.
func (m *ManagementRoute) putDomainCertificate(ctx echo.Context) error {
	var body struct {
		Certificate string `json:"certificate"`
		Key         string `json:"key"`
	}
	if err := ctx.Bind(&body); err != nil { // its text may quote the body: not sent back
		return badRequest(ctx, "a certificate and its private key are required, as PEM text")
	}

	host := service.NormalizeHost(ctx.Param("host"))
	// a listed host never holds "..": the check says so before the name becomes a file's (CodeQL follows it)
	if _, ok := m.management.DomainProxy(host); !ok || strings.Contains(host, "..") {
		return ctx.JSON(http.StatusNotFound, model.Result{Success: common_err.CLIENT_ERROR, Message: service.ErrNoDomain.Error()})
	}

	m.certMu.Lock()
	defer m.certMu.Unlock()

	pair, info, err := common.ParseImport(body.Certificate, body.Key, time.Now())
	var refused common.ImportError
	if errors.As(err, &refused) {
		return badRequest(ctx, refused.Error())
	}
	if err != nil {
		return ctx.JSON(http.StatusInternalServerError, model.Result{Success: common_err.SERVICE_ERROR, Message: "the certificate could not be checked"})
	}

	if loaded, err := tls.X509KeyPair(pair, pair); err != nil || loaded.Leaf == nil || loaded.Leaf.VerifyHostname(host) != nil {
		return badRequest(ctx, "the certificate does not cover "+host+": it names "+strings.Join(info.Names, ", "))
	}

	if err := common.WriteAtomic(common.DomainCertPath(m.management.TLSDir, host, true), pair); err != nil {
		logger.Error("Failed to save the certificate of a domain", zap.Error(err))
		return ctx.JSON(http.StatusInternalServerError, model.Result{Success: common_err.SERVICE_ERROR, Message: "the certificate could not be saved"})
	}

	logger.Info("A certificate was imported for a domain", zap.String("domain", host), zap.Time("not_after", info.NotAfter))

	return ctx.JSON(http.StatusOK, model.Result{Success: common_err.SUCCESS, Message: common_err.GetMsg(common_err.SUCCESS), Data: info})
}
