package service

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http/httputil"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/ReCasaOS/CasaOS-Gateway/common"
)

// The owner's domains (CasaOS#294): a name the owner holds, pointed at an app of this box, served over HTTPS
// with a certificate the core gets from Let's Encrypt (or the owner imported). The core keeps the list and
// pushes it whole; the gateway serves it and answers Let's Encrypt's HTTP-01 challenges for it.
const DomainsFile = "domains.json" // in the gateway's data path: the dashboard's lock holds at boot, before the core runs

// Where a domain's certificate comes from, which picks its file (common.DomainCertPath).
const (
	CertLetsEncrypt = "letsencrypt"
	CertImported    = "imported"
	CertWildcard    = "wildcard" // the certificate of *.<Wildcard>, shared by every domain one label under it
)

const (
	maxDomains    = 100
	maxChallenges = 8 // per domain: one per order in flight and the core's own reachability probe
)

// DomainsConfig is the body of PUT /v1/gateway/domains.
type DomainsConfig struct {
	DashboardPublic bool     `json:"dashboard_public"` // the owner keeps the dashboard reachable from the internet
	Domains         []Domain `json:"domains"`
}

type Domain struct {
	Host   string `json:"host"`
	Target string `json:"target"` // a loopback URL, like the host table's; "" while the app has no web port
	Cert   string `json:"cert"`   // CertLetsEncrypt, CertImported or CertWildcard

	Wildcard string `json:"wildcard,omitempty"` // with CertWildcard: the parent, Host minus its first label

	LocalOnly bool `json:"local_only,omitempty"` // answers local callers only, by the dashboard lock's rule
	Dashboard bool `json:"dashboard,omitempty"`  // the dashboard's own name: no app, and always under the dashboard lock

	// LocalTarget is a local-only domain's app, never in Target: a Gateway older than the switch, which reads
	// neither field, then serves no app by that name, whether the list comes from the core or from its own copy.
	LocalTarget string `json:"local_target,omitempty"`
}

var (
	ErrBadDomains   = errors.New("invalid domains")
	ErrNoDomain     = errors.New("no such domain")
	ErrBadChallenge = errors.New("invalid challenge")
)

// A token and a key authorization are base64url (RFC 8555 8.1); the core's probe uses the same form.
var (
	tokenPattern   = regexp.MustCompile(`^[A-Za-z0-9_-]{16,128}$`)
	keyAuthPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{16,128}\.[A-Za-z0-9_-]{16,128}$`)
)

type domainRoute struct {
	Domain
	proxy      *httputil.ReverseProxy // nil when there is no target
	challenges map[string]string      // token -> key authorization, memory only
}

// LoadDomains reads the domains kept in dir and saves every later change there. A missing file is no domain.
func (g *Management) LoadDomains(dir string) error {
	path := filepath.Join(dir, DomainsFile)

	g.domainMu.Lock()
	g.domainsPath = path
	g.domainMu.Unlock()

	raw, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}

	var c DomainsConfig
	var routes map[string]*domainRoute
	if err == nil {
		if err = json.Unmarshal(raw, &c); err == nil {
			routes, err = domainRoutes(c, nil)
		}
	}

	g.domainMu.Lock()
	defer g.domainMu.Unlock()
	if err != nil {
		// a list that was saved and does not read may have closed the dashboard: it stays closed to the internet
		// until the core pushes the list again, at its next pass (within 15 minutes). Not while gateway.ini gives
		// the port its own certificate: no domain is served then, and no list with one is taken to open it again.
		g.domainsUnread = !g.TLSFromConfig
		return err
	}
	if g.TLSFromConfig {
		// gateway.ini gave the public port its own certificate since the list was saved: no domain is served, as
		// none is taken in that mode. The file stays, for when gateway.ini gives the port back.
		routes = nil
	}
	g.domains, g.dashboardPublic = routes, c.DashboardPublic
	return nil
}

// SetDomains replaces every domain and the dashboard's switch at once, keeping the pending challenges of the
// domains that stay, and saves them.
func (g *Management) SetDomains(c DomainsConfig) error {
	g.domainMu.Lock()
	defer g.domainMu.Unlock()

	routes, err := domainRoutes(c, g.domains)
	if err != nil {
		return err
	}

	if g.domainsPath != "" {
		saved := DomainsConfig{DashboardPublic: c.DashboardPublic, Domains: make([]Domain, 0, len(routes))}
		for _, d := range routes {
			saved.Domains = append(saved.Domains, d.Domain)
		}
		raw, err := json.Marshal(saved)
		if err != nil {
			return err
		}
		if err := common.WriteAtomic(g.domainsPath, raw); err != nil {
			return err
		}
	}

	g.domains, g.dashboardPublic, g.domainsUnread = routes, c.DashboardPublic, false
	return nil
}

// domainRoutes checks c and builds its routes; the challenges of old carry over to a domain kept.
func domainRoutes(c DomainsConfig, old map[string]*domainRoute) (map[string]*domainRoute, error) {
	if len(c.Domains) > maxDomains {
		return nil, fmt.Errorf("%w: more than %d domains", ErrBadDomains, maxDomains)
	}

	routes := make(map[string]*domainRoute, len(c.Domains))
	dashboard := ""
	for _, d := range c.Domains {
		host := NormalizeHost(d.Host)
		if len(host) > 253 || !hostPattern.MatchString(host) || net.ParseIP(host) != nil {
			return nil, fmt.Errorf("%w: %q is not a domain name", ErrBadDomains, d.Host)
		}
		if _, twice := routes[host]; twice {
			return nil, fmt.Errorf("%w: %s is listed twice", ErrBadDomains, host)
		}
		parent := ""
		switch d.Cert {
		case CertLetsEncrypt, CertImported:
			if d.Wildcard != "" {
				return nil, fmt.Errorf("%w: %s: a wildcard goes with cert %s", ErrBadDomains, host, CertWildcard)
			}
		case CertWildcard:
			// *.parent covers one label: app.parent, never a.b.parent nor parent itself
			if _, parent, _ = strings.Cut(host, "."); parent != NormalizeHost(d.Wildcard) || !hostPattern.MatchString(parent) {
				return nil, fmt.Errorf("%w: %s is not one label under %q", ErrBadDomains, host, d.Wildcard)
			}
			if len(parent) > common.MaxWildcardParent {
				return nil, fmt.Errorf("%w: %s: a wildcard's parent has %d characters at most", ErrBadDomains, host, common.MaxWildcardParent)
			}
		default:
			return nil, fmt.Errorf("%w: %s: cert is %q, not %s, %s or %s", ErrBadDomains, host, d.Cert, CertLetsEncrypt, CertImported, CertWildcard)
		}

		app := d.Target
		switch {
		case d.LocalOnly && d.Target != "":
			return nil, fmt.Errorf("%w: %s is local-only: its app goes in local_target", ErrBadDomains, host)
		case d.LocalOnly:
			app = d.LocalTarget
		case d.LocalTarget != "":
			return nil, fmt.Errorf("%w: %s: local_target is for a local-only domain", ErrBadDomains, host)
		}

		if d.Dashboard {
			if app != "" {
				return nil, fmt.Errorf("%w: %s is the dashboard's name, not an app's", ErrBadDomains, host)
			}
			if dashboard != "" {
				return nil, fmt.Errorf("%w: the dashboard has one name, not %s and %s", ErrBadDomains, dashboard, host)
			}
			dashboard = host
		}

		d.Host, d.Wildcard = host, parent // the whole domain, its switches and its wildcard's parent, as checked
		r := &domainRoute{Domain: d, challenges: map[string]string{}}
		if app != "" {
			target, err := parseHostTarget(app)
			if err != nil {
				return nil, fmt.Errorf("%w: %s: %w", ErrBadDomains, host, err)
			}
			r.proxy = newHostProxy(target)
		}
		if o := old[host]; o != nil {
			r.challenges = o.challenges
		}
		routes[host] = r
	}

	return routes, nil
}

// DomainProxy reports whether host is one of the owner's domains, and its app's proxy (nil when it has none).
func (g *Management) DomainProxy(host string) (*httputil.ReverseProxy, bool) {
	g.domainMu.RLock()
	defer g.domainMu.RUnlock()

	d, ok := g.domains[NormalizeHost(host)]
	if !ok {
		return nil, false
	}
	return d.proxy, true
}

// DomainRoute is DomainProxy with the domain itself, read at once.
// locked is DashboardLocked as the same list has it, listed or not, so that a request is judged by one list,
// never by a domain of the list replaced and the lock of the new one.
func (g *Management) DomainRoute(host string) (d Domain, proxy *httputil.ReverseProxy, locked, ok bool) {
	g.domainMu.RLock()
	defer g.domainMu.RUnlock()

	r, ok := g.domains[NormalizeHost(host)]
	if !ok {
		return Domain{}, nil, g.locked(), false
	}
	return r.Domain, r.proxy, g.locked(), true
}

// DomainCertFile is the file of name's certificate, from the source the owner chose, or "" when name is not
// one of the owner's domains. The certificate picker serves it on the HTTPS port.
func (g *Management) DomainCertFile(name string) string {
	if g.GetHostProxy(name) != nil {
		return "" // a shared app's host is the host table's, over HTTPS as over HTTP
	}
	g.domainMu.RLock()
	defer g.domainMu.RUnlock()

	d, ok := g.domains[NormalizeHost(name)]
	if !ok || g.TLSDir == "" {
		return ""
	}
	if d.Cert == CertWildcard {
		return common.WildcardCertPath(g.TLSDir, d.Wildcard)
	}
	return common.DomainCertPath(g.TLSDir, d.Host, d.Cert == CertImported)
}

// DashboardLocked reports that the dashboard answers local addresses only (Option A of CasaOS#294): the owner
// has a domain, pending or served, and did not keep the dashboard open to the internet.
func (g *Management) DashboardLocked() bool {
	g.domainMu.RLock()
	defer g.domainMu.RUnlock()
	return g.locked()
}

// locked is DashboardLocked, with domainMu held.
func (g *Management) locked() bool {
	return g.domainsUnread || (len(g.domains) > 0 && !g.dashboardPublic)
}

// SetChallenge serves keyAuth at /.well-known/acme-challenge/<token> of host, over plain HTTP.
func (g *Management) SetChallenge(host, token, keyAuth string) error {
	if !tokenPattern.MatchString(token) || !keyAuthPattern.MatchString(keyAuth) {
		return ErrBadChallenge
	}

	g.domainMu.Lock()
	defer g.domainMu.Unlock()

	d, ok := g.domains[NormalizeHost(host)]
	if !ok {
		return ErrNoDomain
	}
	if _, set := d.challenges[token]; !set && len(d.challenges) >= maxChallenges {
		return fmt.Errorf("%w: more than %d challenges at once", ErrBadChallenge, maxChallenges)
	}
	d.challenges[token] = keyAuth
	return nil
}

// DeleteChallenge is idempotent.
func (g *Management) DeleteChallenge(host, token string) {
	g.domainMu.Lock()
	defer g.domainMu.Unlock()

	if d, ok := g.domains[NormalizeHost(host)]; ok {
		delete(d.challenges, token)
	}
}

// DomainChallenge is the key authorization host serves for token.
func (g *Management) DomainChallenge(host, token string) (string, bool) {
	g.domainMu.RLock()
	defer g.domainMu.RUnlock()

	d, ok := g.domains[NormalizeHost(host)]
	if !ok {
		return "", false
	}
	keyAuth, ok := d.challenges[token]
	return keyAuth, ok
}
