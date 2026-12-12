package common

import (
	"os"
	"path/filepath"
	"testing"
)

// writeDomain writes a chain and key for names in one file at path, as the core and the import do.
func writeDomain(t *testing.T, path string, names ...string) {
	t.Helper()
	certPEM, keyPEM := makePair(t, names...)
	if err := WriteAtomic(path, append(certPEM, keyPEM...)); err != nil {
		t.Fatal(err)
	}
	touch(t, path)
}

func TestADomainGetsItsOwnCertificateOnTheHTTPSPortOnly(t *testing.T) {
	dir := t.TempDir()
	p := newPicker(t, dir)
	imported := false
	p.Domain = func(name string) string {
		if name != "app.example.com" {
			return ""
		}
		return DomainCertPath(dir, name, imported)
	}
	importFor(t, dir, server(t, nil, "*.example.com"))

	// no file yet (pending): the owner's import, then the box's own
	if got := pickHTTPS(t, p, "app.example.com"); len(got) != 1 || got[0] != "*.example.com" {
		t.Fatalf("pending domain: %v", got)
	}

	writeDomain(t, DomainCertPath(dir, "app.example.com", false), "app.example.com")
	if got := pickHTTPS(t, p, "app.example.com"); len(got) != 1 || got[0] != "app.example.com" {
		t.Fatalf("domain with its certificate: %v", got)
	}
	if got := pick(t, p, "app.example.com"); !isDefault(got) {
		t.Fatalf("the share listener and gateway.ini's port never serve a domain: %v", got)
	}
	if got := pickHTTPS(t, p, "nas.example.com"); len(got) != 1 || got[0] != "*.example.com" {
		t.Fatalf("another name: %v", got)
	}

	// the owner switches to an import: its own file, Let's Encrypt's stays where it is
	imported = true
	if got := pickHTTPS(t, p, "app.example.com"); len(got) != 1 || got[0] != "*.example.com" {
		t.Fatalf("import chosen, not there yet: %v", got)
	}
	writeDomain(t, DomainCertPath(dir, "app.example.com", true), "app.example.com", "www.app.example.com")
	if got := pickHTTPS(t, p, "app.example.com"); len(got) != 2 {
		t.Fatalf("import of the domain: %v", got)
	}

	if err := os.Remove(DomainCertPath(dir, "app.example.com", true)); err != nil {
		t.Fatal(err)
	}
	if got := pickHTTPS(t, p, "app.example.com"); len(got) != 1 || got[0] != "*.example.com" {
		t.Fatalf("import removed: %v", got)
	}
}

func TestNamesUnderAWildcardGetTheSameCertificate(t *testing.T) {
	dir := t.TempDir()
	p := newPicker(t, dir)
	p.Domain = func(name string) string {
		if name == "jellyfin.home.example.com" || name == "nextcloud.home.example.com" {
			return WildcardCertPath(dir, "home.example.com")
		}
		return ""
	}

	if got := pickHTTPS(t, p, "jellyfin.home.example.com"); !isDefault(got) {
		t.Fatalf("pending wildcard: %v", got)
	}
	writeDomain(t, WildcardCertPath(dir, "home.example.com"), "*.home.example.com")
	for _, name := range []string{"jellyfin.home.example.com", "nextcloud.home.example.com"} {
		if got := pickHTTPS(t, p, name); len(got) != 1 || got[0] != "*.home.example.com" {
			t.Fatalf("%s: %v", name, got)
		}
	}
	if len(p.domains) != 1 {
		t.Fatalf("one file read once for every name under it, got %d", len(p.domains))
	}
}

func TestDomainCertificatesLiveApartBySource(t *testing.T) {
	if DomainCertPath("/tls", "a.example.com", true) == DomainCertPath("/tls", "a.example.com", false) {
		t.Fatal("one file per source")
	}
	if got := filepath.Dir(DomainCertPath("/tls", "a.example.com", false)); got != filepath.Join("/tls", DomainsDir) {
		t.Fatal(got)
	}
}

func TestADomainsFileStaysInItsDirectory(t *testing.T) {
	for _, host := range []string{"../../etc/passwd", "/etc/passwd", "a/../../b", "..", ""} {
		if got := filepath.Dir(DomainCertPath("/tls", host, true)); got != filepath.Join("/tls", DomainsDir) {
			t.Fatalf("%q lands in %s", host, got)
		}
		if got := filepath.Dir(WildcardCertPath("/tls", host)); got != filepath.Join("/tls", DomainsDir) {
			t.Fatalf("wildcard %q lands in %s", host, got)
		}
	}
}
