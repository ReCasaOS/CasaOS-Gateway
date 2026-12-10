package common

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Each writePair gets an mtime a second later than the previous one, so the
// picker sees a change without the tests sleeping.
var pairClock = time.Now().Add(-time.Hour)

func makePair(t *testing.T, names ...string) (certPEM, keyPEM []byte) {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "share"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     names,
	}
	der, err := x509.CreateCertificate(rand.Reader, &template, &template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}

	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
}

func touch(t *testing.T, paths ...string) {
	t.Helper()

	pairClock = pairClock.Add(time.Second)
	for _, p := range paths {
		if err := os.Chtimes(p, pairClock, pairClock); err != nil {
			t.Fatal(err)
		}
	}
}

func writePair(t *testing.T, dir string, names ...string) {
	t.Helper()

	certPEM, keyPEM := makePair(t, names...)
	crt, key := filepath.Join(dir, ShareCertFile), filepath.Join(dir, ShareKeyFile)
	if err := os.WriteFile(crt, certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(key, keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	touch(t, crt, key)
}

func newPicker(t *testing.T, dir string) *CertPicker {
	t.Helper()

	def, err := SelfSigned(dir)
	if err != nil {
		t.Fatal(err)
	}
	p, err := NewCertPicker(def, dir)
	if err != nil {
		t.Fatal(err)
	}

	return p
}

func pick(t *testing.T, p *CertPicker, name string) []string {
	t.Helper()

	cert, err := p.GetCertificate(&tls.ClientHelloInfo{ServerName: name})
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}

	return leaf.DNSNames
}

func isDefault(names []string) bool { return len(names) > 0 && names[0] == "localhost" }

func TestPicksTheShareCertificateBySNI(t *testing.T) {
	dir := t.TempDir()
	writePair(t, dir, "*.mybox.box.example.org")
	p := newPicker(t, dir)

	got := pick(t, p, "jellyfin.mybox.box.example.org")
	if len(got) != 1 || got[0] != "*.mybox.box.example.org" {
		t.Fatalf("the wildcard must be served for its subdomain: %v", got)
	}
	// A wildcard covers one label only, and the bare name is not under it.
	for _, name := range []string{"mybox.box.example.org", "casaos.local", ""} {
		if got := pick(t, p, name); !isDefault(got) {
			t.Fatalf("%q must get the default certificate: %v", name, got)
		}
	}
}

func TestReloadsTheSharePairWhenItChanges(t *testing.T) {
	dir := t.TempDir()
	writePair(t, dir, "*.mybox.box.example.org")
	p := newPicker(t, dir)

	if got := pick(t, p, "a.mybox.box.example.org"); isDefault(got) {
		t.Fatal("the first share pair must be served")
	}

	writePair(t, dir, "*.other.box.example.org")
	got := pick(t, p, "x.other.box.example.org")
	if len(got) != 1 || got[0] != "*.other.box.example.org" {
		t.Fatalf("the new pair must be served without a new picker: %v", got)
	}
}

func TestBrokenSharePairKeepsThePrevious(t *testing.T) {
	dir := t.TempDir()
	writePair(t, dir, "*.mybox.box.example.org")
	p := newPicker(t, dir)
	name := "a.mybox.box.example.org"

	if isDefault(pick(t, p, name)) {
		t.Fatal("the first share pair must be served")
	}

	// A certificate whose key is not share.key, as when the two files are caught mid-write.
	otherCert, _ := makePair(t, "*.broken.box.example.org")
	crt := filepath.Join(dir, ShareCertFile)
	if err := os.WriteFile(crt, otherCert, 0o600); err != nil {
		t.Fatal(err)
	}
	touch(t, crt)

	if got := pick(t, p, name); len(got) != 1 || got[0] != "*.mybox.box.example.org" {
		t.Fatalf("a broken pair must keep the previous one: %v", got)
	}
	if got := pick(t, p, name); len(got) != 1 || got[0] != "*.mybox.box.example.org" { // known-bad file is not re-parsed, still the previous
		t.Fatalf("a second handshake must still get the previous pair: %v", got)
	}

	writePair(t, dir, "*.fixed.box.example.org")
	if got := pick(t, p, "a.fixed.box.example.org"); len(got) != 1 || got[0] != "*.fixed.box.example.org" {
		t.Fatalf("the fixed pair must be served: %v", got)
	}
}

func TestNoShareFilesMeansTheDefault(t *testing.T) {
	dir := t.TempDir()
	p := newPicker(t, dir)

	if got := pick(t, p, "a.mybox.box.example.org"); !isDefault(got) {
		t.Fatalf("no share files: default expected: %v", got)
	}

	writePair(t, dir, "*.mybox.box.example.org")
	if isDefault(pick(t, p, "a.mybox.box.example.org")) {
		t.Fatal("the share pair must be served once written")
	}

	_ = os.Remove(filepath.Join(dir, ShareCertFile))
	_ = os.Remove(filepath.Join(dir, ShareKeyFile))
	if got := pick(t, p, "a.mybox.box.example.org"); !isDefault(got) {
		t.Fatalf("a removed share pair must be forgotten: %v", got)
	}
}

func TestDefaultPairFollowsTheFiles(t *testing.T) {
	dir := t.TempDir()
	def := TLSConfig{CertFile: filepath.Join(dir, "admin.crt"), KeyFile: filepath.Join(dir, "admin.key")}
	writeDefault := func(certPEM, keyPEM []byte) {
		t.Helper()
		if err := os.WriteFile(def.CertFile, certPEM, 0o600); err != nil {
			t.Fatal(err)
		}
		if keyPEM != nil {
			if err := os.WriteFile(def.KeyFile, keyPEM, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		touch(t, def.CertFile, def.KeyFile)
	}

	writeDefault(makePair(t, "old.local"))
	p, err := NewCertPicker(def, dir)
	if err != nil {
		t.Fatal(err)
	}
	if got := pick(t, p, "casaos.local"); len(got) != 1 || got[0] != "old.local" {
		t.Fatalf("the first default pair must be served: %v", got)
	}

	// The administrator renews the certificate: served without a new picker.
	writeDefault(makePair(t, "new.local"))
	if got := pick(t, p, "casaos.local"); len(got) != 1 || got[0] != "new.local" {
		t.Fatalf("the renewed default pair must be served: %v", got)
	}

	// A certificate whose key is not the key file: the previous default keeps serving.
	brokenCert, _ := makePair(t, "broken.local")
	writeDefault(brokenCert, nil)
	if got := pick(t, p, "casaos.local"); len(got) != 1 || got[0] != "new.local" {
		t.Fatalf("a broken default pair must keep the previous one: %v", got)
	}
}

func TestDefaultPairMustLoad(t *testing.T) {
	if _, err := NewCertPicker(TLSConfig{CertFile: "nope", KeyFile: "nope"}, t.TempDir()); err == nil {
		t.Fatal("a default pair that does not load must fail the picker")
	}
}

// localConn is a connection known only by the address the client dialled.
type localConn struct {
	net.Conn
	local net.Addr
}

func (c localConn) LocalAddr() net.Addr { return c.local }

func importFor(t *testing.T, dir string, leaf issued) {
	t.Helper()
	pair, _, err := ParseImport(leaf.certPEM(), leaf.keyPEM(t), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := SaveImport(dir, pair); err != nil {
		t.Fatal(err)
	}
	touch(t, ImportedPath(dir))
}

// pickHTTPS is the certificate the HTTPS port serves for name.
func pickHTTPS(t *testing.T, p *CertPicker, name string) []string {
	t.Helper()
	cert, err := p.GetHTTPSCertificate(&tls.ClientHelloInfo{ServerName: name})
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	return leaf.DNSNames
}

func pickAt(t *testing.T, p *CertPicker, ip string) []string {
	t.Helper()
	cert, err := p.GetHTTPSCertificate(&tls.ClientHelloInfo{Conn: localConn{local: &net.TCPAddr{IP: net.ParseIP(ip), Port: 443}}})
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	return leaf.DNSNames
}

func TestPicksTheImportedCertificateForTheNamesItCovers(t *testing.T) {
	dir := t.TempDir()
	p := newPicker(t, dir)
	importFor(t, dir, server(t, nil, "nas.example.com", "192.168.1.10"))

	if got := pickHTTPS(t, p, "NAS.example.com"); len(got) != 1 || got[0] != "nas.example.com" {
		t.Fatalf("the imported certificate must be served for its name: %v", got)
	}
	// a browser sends no name for an address: the address it dialled decides
	if got := pickAt(t, p, "192.168.1.10"); len(got) != 1 || got[0] != "nas.example.com" {
		t.Fatalf("the imported certificate must be served for its address: %v", got)
	}
	for _, name := range []string{"other.example.com", "casaos.local", ""} {
		if got := pickHTTPS(t, p, name); !isDefault(got) {
			t.Fatalf("%q must get the box's own certificate: %v", name, got)
		}
	}
	if got := pickAt(t, p, "10.0.0.5"); !isDefault(got) {
		t.Fatalf("an address it does not cover must get the box's own certificate: %v", got)
	}
	// the share listener, and the public port when gateway.ini gives it a certificate, never serve it
	if got := pick(t, p, "nas.example.com"); !isDefault(got) {
		t.Fatalf("only the HTTPS port serves the import: %v", got)
	}
	if !p.ImportedCovers("nas.example.com", time.Now()) || p.ImportedCovers("other.example.com", time.Now()) {
		t.Fatal("ImportedCovers must follow the names of the certificate")
	}

	if err := RemoveImport(dir); err != nil {
		t.Fatal(err)
	}
	if got := pickHTTPS(t, p, "nas.example.com"); !isDefault(got) {
		t.Fatalf("removed, the import must no longer be served: %v", got)
	}
	if p.ImportedCovers("nas.example.com", time.Now()) {
		t.Fatal("removed, the import covers nothing")
	}
}

func TestTheShareCertificateWinsOverAnImportedWildcard(t *testing.T) {
	dir := t.TempDir()
	writePair(t, dir, "*.mybox.box.example.org")
	p := newPicker(t, dir)
	importFor(t, dir, server(t, nil, "*.mybox.box.example.org", "nas.example.com"))

	if got := pickHTTPS(t, p, "jellyfin.mybox.box.example.org"); len(got) != 1 {
		t.Fatalf("a share name must get the share certificate: %v", got)
	}
	if got := pickHTTPS(t, p, "nas.example.com"); len(got) != 2 {
		t.Fatalf("a name of the import alone must get the import: %v", got)
	}
	// the redirect follows what the HTTPS port serves
	if p.ImportedCovers("jellyfin.mybox.box.example.org", time.Now()) || !p.ImportedCovers("nas.example.com", time.Now()) {
		t.Fatal("a share name is served the share certificate, not the import")
	}
}

// An issuer that ends before the server certificate ends the chain: the redirect stops with it.
func TestAnImportEndsWithItsIssuer(t *testing.T) {
	dir := t.TempDir()
	p := newPicker(t, dir)
	root := ca(t, "Home Root", nil)
	short := issue(t, x509.Certificate{
		Subject: pkix.Name{CommonName: "Short Intermediate"}, IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign, NotAfter: time.Now().Add(10 * 24 * time.Hour),
	}, &root)
	leaf := server(t, &short, "nas.example.com")
	pair, _, err := ParseImport(leaf.certPEM()+short.certPEM(), leaf.keyPEM(t), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := SaveImport(dir, pair); err != nil {
		t.Fatal(err)
	}
	touch(t, ImportedPath(dir))

	if !p.ImportedCovers("nas.example.com", time.Now()) || p.ImportedCovers("nas.example.com", time.Now().Add(11*24*time.Hour)) {
		t.Fatal("the import covers its name until its issuer ends, not after")
	}
}

// An expired import is still served, so the browser says why, but it no longer counts for the redirect.
func TestAnExpiredImportIsServedButCoversNothing(t *testing.T) {
	dir := t.TempDir()
	p := newPicker(t, dir)
	leaf := issue(t, x509.Certificate{DNSNames: []string{"nas.example.com"}, NotBefore: time.Now().Add(-48 * time.Hour), NotAfter: time.Now().Add(-time.Hour)}, nil)
	if err := os.MkdirAll(filepath.Join(dir, ImportedDir), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ImportedPath(dir), []byte(leaf.certPEM()+leaf.keyPEM(t)), 0o600); err != nil {
		t.Fatal(err)
	}
	touch(t, ImportedPath(dir))

	if got := pickHTTPS(t, p, "nas.example.com"); len(got) != 1 || got[0] != "nas.example.com" {
		t.Fatalf("an expired import must still be served: %v", got)
	}
	if p.ImportedCovers("nas.example.com", time.Now()) {
		t.Fatal("an expired import must not count for the redirect")
	}
	info, err := ReadImport(dir, time.Now())
	if err != nil || info == nil || !info.Expired {
		t.Fatalf("an expired import must say so: %+v %v", info, err)
	}
}

// A real handshake: a client dialling an address sends no name, and gets the import that covers it.
func TestAHandshakeByAddressGetsTheImport(t *testing.T) {
	dir := t.TempDir()
	p := newPicker(t, dir)
	importFor(t, dir, server(t, nil, "nas.example.com", "127.0.0.1"))

	ln, err := tls.Listen("tcp", "127.0.0.1:0", p.HTTPSConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.(*tls.Conn).Handshake()
			c.Close()
		}
	}()

	for _, serverName := range []string{"", "nas.example.com"} {
		c, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{InsecureSkipVerify: true, ServerName: serverName})
		if err != nil {
			t.Fatal(err)
		}
		got := c.ConnectionState().PeerCertificates[0].DNSNames
		c.Close()
		if len(got) != 1 || got[0] != "nas.example.com" {
			t.Fatalf("server name %q: the import must be served, got %v", serverName, got)
		}
	}
}
