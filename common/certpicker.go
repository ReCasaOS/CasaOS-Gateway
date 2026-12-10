package common

import (
	"crypto/tls"
	"crypto/x509"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Names of the share certificate in the gateway's tls directory.
const ShareCertFile, ShareKeyFile = "share.crt", "share.key"

// CertPicker serves the share certificate when the client asks for a name it
// covers, and the gateway's usual certificate otherwise. On the HTTPS port
// (HTTPSConfig), the certificate of one of the owner's domains (Domain), then
// the certificate the owner imported (ImportedPath) come in between, for the
// names they cover.
//
// The share certificate is obtained by the core (ACME DNS-01 through the relay)
// and dropped here; the gateway only serves it. It is re-read when the file's
// mtime changes, so a renewal needs no restart.
//
// The default pair and the imported one are followed the same way, so an
// administrator's renewal or import is served without a restart.
type CertPicker struct {
	// Domain is the file of the certificate of name when it is one of the owner's domains, else "".
	// Set before serving; nil serves no domain.
	Domain func(name string) string

	mu       sync.Mutex
	def      watchedPair
	share    watchedPair
	imported watchedPair             // chain and key in one file
	domains  map[string]*watchedPair // by file, made as names are asked for
}

// watchedPair is a certificate pair on disk, re-read when the certificate's
// mtime changes.
type watchedPair struct {
	certPath, keyPath string
	sticky            bool // keep the last pair when the files are gone

	cert        *tls.Certificate
	leaf        *x509.Certificate
	from, until time.Time // when the chain can be served: see Validity
	mod         time.Time

	failed time.Time // newest mtime of the pair that did not load: not parsed again until it changes
}

// read follows the files by mtime. A pair that does not load (the two files
// caught mid-write) keeps the previous one, and the previous mtime, so the next
// call tries again. A missing certificate forgets the pair unless it is sticky.
func (w *watchedPair) read() error {
	info, err := os.Stat(w.certPath)
	if err != nil {
		if !w.sticky {
			w.cert, w.leaf, w.mod = nil, nil, time.Time{}
		}
		return err
	}
	if info.ModTime().Equal(w.mod) {
		return nil
	}
	stamp := info.ModTime() // a bad pair is retried when either file changes
	if k, err := os.Stat(w.keyPath); err == nil && k.ModTime().After(stamp) {
		stamp = k.ModTime()
	}
	if stamp.Equal(w.failed) {
		return nil
	}

	var cert tls.Certificate
	if w.certPath == w.keyPath { // one file, read once: an import renamed in between two reads would mix two pairs
		var raw []byte
		if raw, err = os.ReadFile(w.certPath); err == nil {
			cert, err = tls.X509KeyPair(raw, raw)
		}
	} else {
		cert, err = tls.LoadX509KeyPair(w.certPath, w.keyPath)
	}
	if err == nil {
		chain := make([]*x509.Certificate, len(cert.Certificate))
		for i := 0; err == nil && i < len(chain); i++ {
			chain[i], err = x509.ParseCertificate(cert.Certificate[i])
		}
		if err == nil {
			w.cert, w.leaf, w.mod = &cert, chain[0], info.ModTime()
			w.from, w.until = Validity(chain)
			return nil
		}
	}
	w.failed = stamp
	return err
}

// NewCertPicker loads def, which must load, and watches it and dir/share.{crt,key}.
func NewCertPicker(def TLSConfig, dir string) (*CertPicker, error) {
	p := &CertPicker{
		def:      watchedPair{certPath: def.CertFile, keyPath: def.KeyFile, sticky: true},
		share:    watchedPair{certPath: filepath.Join(dir, ShareCertFile), keyPath: filepath.Join(dir, ShareKeyFile)},
		imported: watchedPair{certPath: ImportedPath(dir), keyPath: ImportedPath(dir)},
		domains:  map[string]*watchedPair{},
	}
	if err := p.def.read(); err != nil {
		return nil, err
	}

	return p, nil
}

// GetCertificate is the share certificate when it exists and covers the server
// name of the hello, else the default one. It never fails: a share pair that
// cannot be read must not take the dashboard down with it.
func (p *CertPicker) GetCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	return p.pick(hello, false), nil
}

// GetHTTPSCertificate is GetCertificate with the imported certificate in between,
// for the names it covers. A browser sends no name for an address: the imported
// certificate is then served when it covers the address the client connected
// to. An expired imported certificate is still served, so the browser says why.
func (p *CertPicker) GetHTTPSCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	return p.pick(hello, true), nil
}

func (p *CertPicker) pick(hello *tls.ClientHelloInfo, withImport bool) *tls.Certificate {
	p.mu.Lock()
	defer p.mu.Unlock()

	_ = p.share.read()
	_ = p.def.read() // sticky: a failure keeps the pair loaded at start or since

	name := hello.ServerName
	if p.share.cert != nil && name != "" && p.share.leaf.VerifyHostname(name) == nil {
		return p.share.cert
	}

	if withImport && name != "" && p.Domain != nil {
		if path := p.Domain(name); path != "" {
			w := p.domains[path]
			if w == nil {
				w = &watchedPair{certPath: path, keyPath: path}
				p.domains[path] = w
			}
			if _ = w.read(); w.cert != nil {
				return w.cert // expired too, so the browser says why
			}
		}
	}

	if withImport {
		_ = p.imported.read()
		if name == "" && hello.Conn != nil {
			name, _, _ = net.SplitHostPort(hello.Conn.LocalAddr().String())
		}
		if p.imported.cert != nil && name != "" && p.imported.leaf.VerifyHostname(name) == nil {
			return p.imported.cert
		}
	}

	return p.def.cert
}

// ImportedCovers reports that the HTTPS port serves the imported certificate for host, and that
// its chain is valid at now. The share certificate comes first for the names it covers.
func (p *CertPicker) ImportedCovers(host string, now time.Time) bool {
	p.mu.Lock()
	defer p.mu.Unlock()

	_ = p.share.read()
	if p.share.cert != nil && p.share.leaf.VerifyHostname(host) == nil {
		return false
	}

	_ = p.imported.read()
	w := p.imported

	return w.leaf != nil && !now.Before(w.from) && !now.After(w.until) && w.leaf.VerifyHostname(host) == nil
}

// Config is the TLS configuration of a listener that picks by name: the share
// listener, and the public port when gateway.ini gives it a certificate.
func (p *CertPicker) Config() *tls.Config {
	return &tls.Config{GetCertificate: p.GetCertificate, MinVersion: tls.VersionTLS12}
}

// HTTPSConfig is the TLS configuration of the HTTPS port, the one listener that
// serves the imported certificate.
func (p *CertPicker) HTTPSConfig() *tls.Config {
	return &tls.Config{GetCertificate: p.GetHTTPSCertificate, MinVersion: tls.VersionTLS12}
}
