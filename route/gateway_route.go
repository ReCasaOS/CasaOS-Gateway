package route

import (
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/ReCasaOS/CasaOS-Common/utils/logger"
	"github.com/ReCasaOS/CasaOS-Gateway/pkg/guard"
	"github.com/ReCasaOS/CasaOS-Gateway/service"
	"go.uber.org/zap"
)

type GatewayRoute struct {
	management *service.Management
}

func NewGatewayRoute(management *service.Management) *GatewayRoute {
	return &GatewayRoute{
		management: management,
	}
}

// the function is to ensure the request source IP is correct.
func rewriteRequestSourceIP(r *http.Request) {
	// we may receive two kinds of requests. a request from reverse proxy. a request from client.

	// in reverse proxy, X-Forwarded-For will like
	// `X-Forwarded-For:[192.168.6.102]`(normal)
	// `X-Forwarded-For:[::1, 192.168.6.102]`(hacked) Note: the ::1 is inject by attacker.
	// `X-Forwarded-For:[::1]`(normal or hacked) local request. But it from browser have JWT. So we can and need to verify it
	// `X-Forwarded-For:[::1,::1]`(normal or hacked) attacker can build the request to bypass the verification.
	// But in the case. the remoteAddress should be the real ip. So we can use remoteAddress to verify it.

	ipList := []string{}

	// when r.Header.Get("X-Forwarded-For") is "". the ipList should be empty.
	// fix https://github.com/IceWhaleTech/CasaOS/issues/1247
	if r.Header.Get("X-Forwarded-For") != "" {
		ipList = strings.Split(r.Header.Get("X-Forwarded-For"), ",")

		// when r.Header.Get("X-Forwarded-For") is "". to clean the ipList.
		// fix https://github.com/IceWhaleTech/CasaOS/issues/1247
		if len(ipList) == 1 && ipList[0] == "" {
			ipList = []string{}
		}
	}

	r.Header.Del("X-Forwarded-For")
	r.Header.Del("X-Real-IP")

	// Note: the X-Forwarded-For depend the correct config from reverse proxy.
	// otherwise the X-Forwarded-For may be empty.
	// SplitHostPort drops the brackets of an IPv6 peer ("[::1]:41000"); a peer it cannot read is no proxy.
	remoteIP, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		remoteIP = ""
	}
	if len(ipList) > 0 && (remoteIP == "127.0.0.1" || remoteIP == "::1") {
		// to process the request from reverse proxy

		// in reverse proxy, X-Forwarded-For will container multiple IPs.
		// if the request is from reverse proxy, the r.RemoteAddr will be 127.0.0.1.
		// So we need get ip from X-Forwarded-For
		r.Header.Add("X-Forwarded-For", ipList[len(ipList)-1])
	}
	// to process the request from client.
	// the gateway will add the X-Forwarded-For to request header.
	// So we didn't need to add it.
}

// serveHost proxies r when its Host is in the host table and reports whether it did.
// The host proxy sets X-Forwarded-* itself, so rewriteRequestSourceIP is not used here.
// The access cookie never reaches an app, on either listener.
func (g *GatewayRoute) serveHost(w http.ResponseWriter, r *http.Request) bool {
	proxy := g.management.GetHostProxy(r.Host)
	if proxy == nil {
		return false
	}
	guard.StripCookie(r)
	proxy.ServeHTTP(w, r)
	return true
}

// GetShareRoute serves host routes only; anything else is 404. No /ping, no path routes. The guard,
// when there is one, filters every request first.
func (g *GatewayRoute) GetShareRoute() http.Handler {
	var h http.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// an owner's domain the host table holds too keeps its rules here as well
		if domain, _, _, listed := g.management.DomainRoute(r.Host); listed && (servedByNeither(w, domain) || refusedOutside(w, r, domain)) {
			return
		}
		if !g.sharedHost(r.Host) || !g.serveHost(w, r) {
			guard.NotFromApp(w)
			w.WriteHeader(http.StatusNotFound)
		}
	})
	if g.management.Guard != nil {
		h = g.management.Guard.Handler(h)
	}
	return h
}

// sharedHost reports a host the share listener may serve. The config lists every shared host: once
// the core has pushed one, a host of the table it does not list is not served. Before that (a core
// that pushes no config), every host of the table is.
func (g *GatewayRoute) sharedHost(host string) bool {
	gd := g.management.Guard
	if gd == nil || !gd.Configured() {
		return true
	}
	_, listed := gd.Config().Apps[guard.NormalizeHost(host)]
	return listed
}

// codeHost reports a host whose guard config wants an access code: it is served only on the share
// listener, where the gate runs, never by host routing on the dashboard listener. A broken guard
// cannot tell which hosts are protected, so every host counts as one.
func (g *GatewayRoute) codeHost(host string) bool {
	gd := g.management.Guard
	return gd != nil && (gd.Broken() || gd.Config().Apps[guard.NormalizeHost(host)].Access == "code")
}

func (g *GatewayRoute) GetRoute() *http.ServeMux {
	gatewayMux := http.NewServeMux()
	gatewayMux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		// an owner's domain is its app's, whatever the path: it never reaches the dashboard, unless it is the
		// dashboard's own name, which goes on below to the dashboard's lock. A shared app's host is the host
		// table's, and keeps its access code: the core never makes one a domain.
		// the domain and the dashboard's lock come from one list, read once: a list replaced during the request
		// never judges it by half
		domain, app, locked, listed := g.management.DomainRoute(r.Host)
		if listed {
			if g.management.GetHostProxy(r.Host) == nil {
				if g.serveDomain(w, r, domain, app) {
					return
				}
			} else if servedByNeither(w, domain) || refusedOutside(w, r, domain) { // a name the host table holds too
				return
			}
		}

		// the gateway's own routes (the certificate and its key) are never handed to an app's host, nor the
		// dashboard's own name, whatever the host table holds by the time it is looked at again
		if !strings.HasPrefix(r.URL.Path, "/v1/gateway/") && !(listed && domain.Dashboard) && !g.codeHost(r.Host) && g.serveHost(w, r) {
			return
		}

		// the Gateway's own readiness check, which says nothing: it answers whatever the lock, as the Gateway
		// probes itself on the address it listens on, a public one included
		if r.URL.Path == "/ping" {
			w.WriteHeader(http.StatusOK)
			if _, err := w.Write([]byte("pong from gateway service")); err != nil {
				logger.Error("Failed to `pong` in resposne to `ping`", zap.Any("error", err))
			}
			return
		}

		// The dashboard from here on. Once the owner has a domain, it answers local addresses only (CasaOS#294,
		// Option A); the core learns from LocalHeader whether the caller is local, by the same rule.
		local, seen := localRequest(r)
		r.Header.Del(LocalHeader)
		if local {
			r.Header.Set(LocalHeader, "1")
		} else if locked {
			w.Header().Set("Cache-Control", "no-store")
			http.Error(w, "The dashboard of this box answers on its local network and through a VPN only, not from "+seen+
				". Connect from home or through your VPN to open it.", http.StatusForbidden)
			return
		}

		if target, ok := g.httpsTarget(r); ok {
			w.Header().Set("Cache-Control", "no-store") // the owner may turn it off again
			http.Redirect(w, r, target, http.StatusTemporaryRedirect)
			return
		}

		proxy := g.management.GetProxy(r.URL.Path)

		if proxy == nil {
			w.WriteHeader(http.StatusNotFound)
			return
		}

		// to fix https://github.com/IceWhaleTech/CasaOS/security/advisories/GHSA-32h8-rgcj-2g3c#event-102885
		// API V1 and V2 both read ip from request header. So the fix is effective for v1 and v2.
		rewriteRequestSourceIP(r)

		g.closedForUsers(proxy).ServeHTTP(w, r)
	})

	return gatewayMux
}

// httpsTarget is where a browser opening the dashboard over plain HTTP is sent when the owner
// turned the redirect on (CasaOS#176): a GET or HEAD of the dashboard's own files, not of an app's
// host, from another machine, by a name or address the imported certificate covers while it is
// valid, and while the HTTPS port is served. The API (/v1, /v2...), /ping, writes, websockets, the
// box's own services and a proxy that already speaks HTTPS are never sent: they go on as before.
func (g *GatewayRoute) httpsTarget(r *http.Request) (string, bool) {
	m := g.management
	port := m.State.GetHTTPSServed()
	if r.TLS != nil || !m.State.GetHTTPSRedirect() || port == "" || m.Picker == nil || behindHTTPS(r) ||
		r.Header.Get("Upgrade") != "" || apiPath(r.URL.Path) || !g.isStaticFile(r) || m.GetHostProxy(r.Host) != nil {
		return "", false
	}

	if peer, _, err := net.SplitHostPort(r.RemoteAddr); err != nil || net.ParseIP(peer).IsLoopback() {
		return "", false
	}

	host := hostOnly(r)
	if !m.Picker.ImportedCovers(host, time.Now()) {
		return "", false
	}

	return httpsURL(host, port, r), true
}

// httpsURL is r's address over HTTPS on port, for host without its port.
func httpsURL(host, port string, r *http.Request) string {
	if port != "443" {
		host = net.JoinHostPort(host, port)
	} else if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}

	return "https://" + host + r.URL.RequestURI()
}

// hostOnly is r's Host without its port; an IPv6 address loses its brackets.
func hostOnly(r *http.Request) string {
	if h, _, err := net.SplitHostPort(r.Host); err == nil {
		return h
	}
	return strings.TrimSuffix(strings.TrimPrefix(r.Host, "["), "]") // no port: an IPv6 address on port 80, or a name
}

// behindHTTPS is a request a proxy in front received over HTTPS, as it says in X-Forwarded-Proto
// (one value or a list) or Forwarded: sending it to HTTPS again would loop.
// apiPath is a path of the services' API, which no browser is sent away from, even when no service
// has registered it yet.
func apiPath(p string) bool {
	for _, v := range []string{"/v1", "/v2", "/v3"} {
		if p == v || strings.HasPrefix(p, v+"/") {
			return true
		}
	}

	return false
}

func behindHTTPS(r *http.Request) bool {
	for _, header := range r.Header.Values("X-Forwarded-Proto") { // "https" or a list, one per proxy
		for _, proto := range strings.Split(header, ",") {
			if strings.EqualFold(strings.TrimSpace(proto), "https") {
				return true
			}
		}
	}
	for _, header := range r.Header.Values("Forwarded") { // for=...;proto=https, one element per proxy
		for _, param := range strings.FieldsFunc(header, func(c rune) bool { return c == ',' || c == ';' }) {
			k, v, _ := strings.Cut(strings.TrimSpace(param), "=")
			if strings.EqualFold(k, "proto") && strings.EqualFold(strings.Trim(v, `"`), "https") {
				return true
			}
		}
	}

	return false
}
