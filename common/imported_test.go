package common

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// issued is a certificate and its key, as a CA or a server certificate of a test chain.
type issued struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func (i issued) certPEM() string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: i.cert.Raw}))
}

func (i issued) keyPEM(t *testing.T) string {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(i.key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
}

// issue signs template with parent (itself when parent is nil).
func issue(t *testing.T, template x509.Certificate, parent *issued) issued {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template.SerialNumber, _ = rand.Int(rand.Reader, big.NewInt(1<<62))
	if template.NotBefore.IsZero() {
		template.NotBefore = time.Now().Add(-time.Hour)
	}
	if template.NotAfter.IsZero() {
		template.NotAfter = time.Now().Add(90 * 24 * time.Hour)
	}
	signer, signerKey := &template, key
	if parent != nil {
		signer, signerKey = parent.cert, parent.key
	}
	der, err := x509.CreateCertificate(rand.Reader, &template, signer, &key.PublicKey, signerKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return issued{cert, key}
}

func ca(t *testing.T, name string, parent *issued) issued {
	return issue(t, x509.Certificate{
		Subject: pkix.Name{CommonName: name}, IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}, parent)
}

func server(t *testing.T, parent *issued, names ...string) issued {
	template := x509.Certificate{
		Subject:     pkix.Name{CommonName: "server"},
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	for _, n := range names {
		if ip := net.ParseIP(n); ip != nil {
			template.IPAddresses = append(template.IPAddresses, ip)
		} else {
			template.DNSNames = append(template.DNSNames, n)
		}
	}
	return issue(t, template, parent)
}

// An issuer can end before the certificate it signed: the chain ends with it. A root's dates do
// not count, browsers check their own copy.
func TestAnIssuerEndsTheChain(t *testing.T) {
	now := time.Now()
	oldRoot := issue(t, x509.Certificate{
		Subject: pkix.Name{CommonName: "Old Root"}, IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
		NotBefore: now.Add(-48 * time.Hour), NotAfter: now.Add(-time.Hour),
	}, nil)
	short := issue(t, x509.Certificate{
		Subject: pkix.Name{CommonName: "Short Intermediate"}, IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
		NotAfter: now.Add(10 * 24 * time.Hour),
	}, &oldRoot)
	leaf := server(t, &short, "nas.example.com")

	pair, info, err := ParseImport(leaf.certPEM()+short.certPEM()+oldRoot.certPEM(), leaf.keyPEM(t), now)
	if err != nil {
		t.Fatalf("an expired root sent along must not count: %v", err)
	}
	if !info.NotAfter.Equal(short.cert.NotAfter) {
		t.Fatalf("the chain ends with its issuer: %v, want %v", info.NotAfter, short.cert.NotAfter)
	}
	dir := t.TempDir()
	if err := SaveImport(dir, pair); err != nil {
		t.Fatal(err)
	}
	if got, err := ReadImport(dir, now.Add(11*24*time.Hour)); err != nil || got == nil || !got.Expired || !got.NotAfter.Equal(short.cert.NotAfter) {
		t.Fatalf("read back, the chain is over when its issuer is: %+v %v", got, err)
	}

	// a cross-signed issuer keeps its name under another key: it is no root, its dates count
	cross := issue(t, x509.Certificate{
		Subject: pkix.Name{CommonName: "Old Root"}, IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
		NotBefore: now.Add(-48 * time.Hour), NotAfter: now.Add(-time.Hour),
	}, &oldRoot)
	leaf = server(t, &cross, "nas.example.com")
	for _, chain := range []string{leaf.certPEM() + cross.certPEM() + oldRoot.certPEM(), leaf.certPEM() + cross.certPEM()} {
		if _, _, err := ParseImport(chain, leaf.keyPEM(t), now); err == nil || !strings.Contains(err.Error(), "certificate 2 of the chain, an issuer, is valid from") {
			t.Fatalf("an expired issuer under a root's name must be refused: %v", err)
		}
	}

	gone := issue(t, x509.Certificate{
		Subject: pkix.Name{CommonName: "Gone Intermediate"}, IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
		NotBefore: now.Add(-48 * time.Hour), NotAfter: now.Add(-time.Hour),
	}, &oldRoot)
	leaf = server(t, &gone, "nas.example.com")
	if _, _, err := ParseImport(leaf.certPEM()+gone.certPEM(), leaf.keyPEM(t), now); err == nil || !strings.Contains(err.Error(), "certificate 2 of the chain, an issuer, is valid from") {
		t.Fatalf("an expired intermediate must be refused: %v", err)
	}
}

// Each issuer must be allowed to issue a web server's certificate at that depth, as browsers check.
func TestImportChecksWhatEachIssuerMayIssue(t *testing.T) {
	root := ca(t, "Home Root", nil)

	clientOnly := issue(t, x509.Certificate{
		Subject: pkix.Name{CommonName: "Client CA"}, IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}, &root)
	leaf := server(t, &clientOnly, "nas.example.com")
	if _, _, err := ParseImport(leaf.certPEM()+clientOnly.certPEM()+root.certPEM(), leaf.keyPEM(t), time.Now()); err == nil || !strings.Contains(err.Error(), "certificate 2 of the chain, an issuer, may not issue") {
		t.Fatalf("an issuer for client certificates only must be refused: %v", err)
	}

	top := issue(t, x509.Certificate{
		Subject: pkix.Name{CommonName: "Top CA"}, IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
		MaxPathLen: 0, MaxPathLenZero: true,
	}, &root)
	mid := ca(t, "Mid CA", &top)
	leaf = server(t, &mid, "nas.example.com")
	if _, _, err := ParseImport(leaf.certPEM()+mid.certPEM()+top.certPEM()+root.certPEM(), leaf.keyPEM(t), time.Now()); err == nil || !strings.Contains(err.Error(), "certificate 3 of the chain, an issuer, allows 0 intermediate") {
		t.Fatalf("an issuer that allows no intermediate below it must be refused: %v", err)
	}
	leaf = server(t, &top, "nas.example.com")
	if _, _, err := ParseImport(leaf.certPEM()+top.certPEM()+root.certPEM(), leaf.keyPEM(t), time.Now()); err != nil {
		t.Fatalf("it may still sign the server certificate itself: %v", err)
	}
}

func TestImportsAServerCertificateAndItsChain(t *testing.T) {
	root := ca(t, "Home Root", nil)
	inter := ca(t, "Home Intermediate", &root)
	leaf := server(t, &inter, "nas.example.com", "192.168.1.10")

	pair, info, err := ParseImport(leaf.certPEM()+inter.certPEM()+root.certPEM(), leaf.keyPEM(t), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(info.Names, ",") != "nas.example.com,192.168.1.10" || info.Issuer != "Home Intermediate" || info.Expired {
		t.Fatalf("unexpected info: %+v", info)
	}
	if _, err := tls.X509KeyPair(pair, pair); err != nil {
		t.Fatalf("the kept file must load as one pair: %v", err)
	}

	dir := t.TempDir()
	if err := SaveImport(dir, pair); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		st, err := os.Stat(ImportedPath(dir))
		if err != nil {
			t.Fatal(err)
		}
		if st.Mode().Perm() != 0o600 {
			t.Fatalf("the key is readable by others: %v", st.Mode())
		}
	}
	entries, _ := os.ReadDir(filepath.Join(dir, ImportedDir))
	if len(entries) != 1 {
		t.Fatalf("a temporary file was left behind: %v", entries)
	}

	got, err := ReadImport(dir, time.Now())
	if err != nil || got == nil || strings.Join(got.Names, ",") != "nas.example.com,192.168.1.10" {
		t.Fatalf("read back: %+v %v", got, err)
	}

	leftover := filepath.Join(dir, ImportedDir, ".import-123") // an import cut short before its rename
	if err := os.WriteFile(leftover, pair, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := RemoveImport(dir); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(leftover); !os.IsNotExist(err) {
		t.Fatalf("a copy of the key was left behind: %v", err)
	}
	if got, err := ReadImport(dir, time.Now()); got != nil || err != nil {
		t.Fatalf("removed, yet read: %+v %v", got, err)
	}
	if err := RemoveImport(dir); err != nil {
		t.Fatalf("removing nothing is not an error: %v", err)
	}
}

// What mkcert and `openssl req -x509` make: one self-signed certificate, often marked as a CA,
// with a PKCS#1 or SEC 1 key.
func TestImportsASingleSelfSignedCertificate(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	template := x509.Certificate{
		SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "nas.lan"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, DNSNames: []string{"nas.lan"},
	}
	der, err := x509.CreateCertificate(rand.Reader, &template, &template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	keyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}))

	if _, info, err := ParseImport(certPEM, keyPEM, time.Now()); err != nil || info.Issuer != "nas.lan" {
		t.Fatalf("%+v %v", info, err)
	}
}

func TestImportRefusals(t *testing.T) {
	root := ca(t, "Root", nil)
	inter := ca(t, "Intermediate", &root)
	leaf := server(t, &inter, "nas.example.com")
	other := server(t, &inter, "nas.example.com")
	expired := issue(t, x509.Certificate{DNSNames: []string{"nas.example.com"}, NotBefore: time.Now().Add(-48 * time.Hour), NotAfter: time.Now().Add(-24 * time.Hour)}, &inter)
	early := issue(t, x509.Certificate{DNSNames: []string{"nas.example.com"}, NotBefore: time.Now().Add(24 * time.Hour)}, &inter)
	nameless := issue(t, x509.Certificate{Subject: pkix.Name{CommonName: "nas.example.com"}}, &inter)
	client := issue(t, x509.Certificate{DNSNames: []string{"nas.example.com"}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}, &inter)

	// the issuer's name, but not a CA: it cannot sign
	notCA := issue(t, x509.Certificate{Subject: pkix.Name{CommonName: "Intermediate"}, BasicConstraintsValid: true}, &root)
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	edDER, err := x509.MarshalPKCS8PrivateKey(edKey)
	if err != nil {
		t.Fatal(err)
	}
	ed25519PEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: edDER}))
	rsaSmall, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	rsaSmallPEM := string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(rsaSmall)}))

	keyBlock, _ := pem.Decode([]byte(leaf.keyPEM(t)))
	legacyEncrypted := string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Headers: map[string]string{"Proc-Type": "4,ENCRYPTED", "DEK-Info": "AES-128-CBC,00"}, Bytes: keyBlock.Bytes}))
	pkcs8Encrypted := string(pem.EncodeToMemory(&pem.Block{Type: "ENCRYPTED PRIVATE KEY", Bytes: keyBlock.Bytes}))

	for _, tc := range []struct {
		name, chain, key, want string
	}{
		{"not PEM", "hello", leaf.keyPEM(t), "no certificate found"},
		{"a broken certificate", "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n", leaf.keyPEM(t), "does not read"},
		{"the key in the certificate field", leaf.certPEM() + leaf.keyPEM(t), leaf.keyPEM(t), "other than certificates"},
		{"no key", leaf.certPEM(), "", "no private key found"},
		{"a certificate as the key", leaf.certPEM(), leaf.certPEM(), "holds a certificate"},
		{"two keys", leaf.certPEM(), leaf.keyPEM(t) + other.keyPEM(t), "more than one private key"},
		{"a broken key", leaf.certPEM(), "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n", "does not read"},
		{"a legacy encrypted key", leaf.certPEM(), legacyEncrypted, "passphrase"},
		{"a PKCS#8 encrypted key", leaf.certPEM(), pkcs8Encrypted, "passphrase"},
		{"the key of another certificate", leaf.certPEM(), other.keyPEM(t), "does not belong"},
		{"the chain in reverse", root.certPEM() + inter.certPEM() + leaf.certPEM(), leaf.keyPEM(t), "was not signed by"},
		{"an issuer missing in the middle", leaf.certPEM() + root.certPEM(), leaf.keyPEM(t), "was not signed by"},
		{"an issuer that cannot sign", leaf.certPEM() + notCA.certPEM(), leaf.keyPEM(t), "does not check against its issuer"},
		{"an Ed25519 key", leaf.certPEM(), ed25519PEM, "browsers take"},
		{"a short RSA key", leaf.certPEM(), rsaSmallPEM, "browsers take"},
		{"expired", expired.certPEM(), expired.keyPEM(t), "expired on"},
		{"not valid yet", early.certPEM(), early.keyPEM(t), "not valid before"},
		{"no subject alternative name", nameless.certPEM(), nameless.keyPEM(t), "names no domain"},
		{"a client certificate", client.certPEM(), client.keyPEM(t), "not made for a web server"},
		{"too large", leaf.certPEM() + strings.Repeat(" ", ImportMax), leaf.keyPEM(t), "too large"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pair, _, err := ParseImport(tc.chain, tc.key, time.Now())
			if err == nil || pair != nil {
				t.Fatal("accepted")
			}
			if _, ok := err.(ImportError); !ok {
				t.Fatalf("not an ImportError: %T %v", err, err)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("%q does not say %q", err, tc.want)
			}
			if strings.Contains(err.Error(), "PRIVATE KEY") || strings.Contains(err.Error(), "AAAA") {
				t.Fatalf("the refusal quotes the key: %q", err)
			}
		})
	}
}
