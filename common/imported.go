package common

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// A certificate of the owner's own (CasaOS#176), imported from the dashboard and served on the
// HTTPS port for the names it covers. The chain and its key are kept in one file, so one rename
// replaces both at once. The directory can hold more pairs later; there is one for now.
const ImportedDir, ImportedFile = "imported", "default.pem"

// ImportMax caps each of the two PEM texts: a chain of a few certificates is a few KiB.
const ImportMax = 64 << 10

// chainMax caps the certificates of one chain: a leaf and its intermediates are rarely over four.
const chainMax = 10

// ImportError is a certificate or a key refused at import. Its text is shown to the owner as it
// is, and never holds any part of the key.
type ImportError string

func (e ImportError) Error() string { return string(e) }

// CertInfo is what the dashboard shows of an imported certificate. Never the key.
type CertInfo struct {
	Names    []string  `json:"names"`
	Issuer   string    `json:"issuer"`
	NotAfter time.Time `json:"not_after"`
	Expired  bool      `json:"expired"`
}

// ImportedPath is the file of the imported pair in dir, the gateway's tls directory.
func ImportedPath(dir string) string { return filepath.Join(dir, ImportedDir, ImportedFile) }

// ParseImport checks a chain and its private key as the owner pasted them, and returns the file
// to keep (the certificates, then the key, encoded again from what was parsed) and what it covers.
// The chain goes from the server certificate to its issuers, in order; the server certificate
// must be valid at now, name at least one domain or address, and be made for a web server.
func ParseImport(chainPEM, keyPEM string, now time.Time) ([]byte, CertInfo, error) {
	if len(chainPEM) > ImportMax || len(keyPEM) > ImportMax {
		return nil, CertInfo{}, ImportError("the certificate or the key is too large")
	}

	var certs []*x509.Certificate
	for rest := []byte(chainPEM); ; {
		var block *pem.Block
		if block, rest = pem.Decode(rest); block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			return nil, CertInfo{}, ImportError("the certificate field holds something other than certificates: the key goes in its own field")
		}
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, CertInfo{}, ImportError(fmt.Sprintf("certificate %d of the chain does not read", len(certs)+1))
		}
		certs = append(certs, c)
	}
	if len(certs) == 0 {
		return nil, CertInfo{}, ImportError("no certificate found: paste the PEM text, which starts with -----BEGIN CERTIFICATE-----")
	}
	if len(certs) > chainMax {
		return nil, CertInfo{}, ImportError(fmt.Sprintf("the chain holds more than %d certificates", chainMax))
	}

	key, err := parseKey(keyPEM)
	if err != nil {
		return nil, CertInfo{}, err
	}

	for i := 0; i+1 < len(certs); i++ {
		err := certs[i].CheckSignatureFrom(certs[i+1])
		switch {
		case err == nil:
		case !bytes.Equal(certs[i].RawIssuer, certs[i+1].RawSubject):
			return nil, CertInfo{}, ImportError(fmt.Sprintf("certificate %d was not signed by certificate %d: put the server certificate first, then each issuer in turn", i+1, i+2))
		default: // the right issuer, which cannot sign it (not a CA, or an algorithm refused): Go's reason holds no key
			return nil, CertInfo{}, ImportError(fmt.Sprintf("certificate %d does not check against its issuer, certificate %d: %v", i+1, i+2, err))
		}
	}

	if !browsersTake(key) {
		return nil, CertInfo{}, ImportError("browsers take RSA keys and ECDSA keys on P-256, P-384 or P-521 only")
	}

	leaf := certs[0]
	if pub, ok := key.Public().(interface{ Equal(crypto.PublicKey) bool }); !ok || !pub.Equal(leaf.PublicKey) {
		return nil, CertInfo{}, ImportError("the private key does not belong to the first certificate")
	}
	if now.Before(leaf.NotBefore) {
		return nil, CertInfo{}, ImportError("the certificate is not valid before " + leaf.NotBefore.UTC().Format(time.DateOnly))
	}
	if now.After(leaf.NotAfter) {
		return nil, CertInfo{}, ImportError("the certificate expired on " + leaf.NotAfter.UTC().Format(time.DateOnly))
	}
	for i, c := range issuers(certs) {
		if now.Before(c.NotBefore) || now.After(c.NotAfter) {
			return nil, CertInfo{}, ImportError(fmt.Sprintf("certificate %d of the chain, an issuer, is valid from %s to %s only: get the current chain from your certificate authority",
				i+2, c.NotBefore.UTC().Format(time.DateOnly), c.NotAfter.UTC().Format(time.DateOnly)))
		}
		if !forWebServer(c) {
			return nil, CertInfo{}, ImportError(fmt.Sprintf("certificate %d of the chain, an issuer, may not issue certificates for web servers (extended key usage)", i+2))
		}
		if c.BasicConstraintsValid && (c.MaxPathLen > 0 || c.MaxPathLenZero) && i > c.MaxPathLen { // i issuers lie between it and the server certificate
			return nil, CertInfo{}, ImportError(fmt.Sprintf("certificate %d of the chain, an issuer, allows %d intermediate certificates below it, the chain has %d (path length)", i+2, c.MaxPathLen, i))
		}
	}
	if len(leaf.DNSNames) == 0 && len(leaf.IPAddresses) == 0 {
		return nil, CertInfo{}, ImportError("the certificate names no domain or address (subject alternative name)")
	}
	if !forWebServer(leaf) {
		return nil, CertInfo{}, ImportError("the certificate is not made for a web server (extended key usage)")
	}

	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, CertInfo{}, ImportError("this kind of private key is not supported")
	}
	var out bytes.Buffer
	for _, c := range certs {
		_ = pem.Encode(&out, &pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})
	}
	_ = pem.Encode(&out, &pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})

	// the pair must load the way the certificate picker loads it
	if _, err := tls.X509KeyPair(out.Bytes(), out.Bytes()); err != nil {
		return nil, CertInfo{}, ImportError("the certificate and the private key do not load together")
	}

	return out.Bytes(), infoOf(certs, now), nil
}

// parseKey reads the one private key of keyPEM, unencrypted, in PKCS#8, PKCS#1 or SEC 1.
func parseKey(keyPEM string) (crypto.Signer, error) {
	var found *pem.Block
	for rest := []byte(keyPEM); ; {
		var block *pem.Block
		if block, rest = pem.Decode(rest); block == nil {
			break
		}
		switch {
		case block.Type == "ENCRYPTED PRIVATE KEY" || strings.Contains(block.Headers["Proc-Type"], "ENCRYPTED"):
			return nil, ImportError("the private key is protected by a passphrase: export it without one")
		case strings.HasSuffix(block.Type, "PRIVATE KEY"):
			if found != nil {
				return nil, ImportError("the key field holds more than one private key")
			}
			found = block
		case block.Type == "CERTIFICATE":
			return nil, ImportError("the key field holds a certificate: it goes in the certificate field")
		}
	}
	if found == nil {
		return nil, ImportError("no private key found in the key field")
	}

	var k any
	var err error
	if k, err = x509.ParsePKCS8PrivateKey(found.Bytes); err != nil {
		if k, err = x509.ParsePKCS1PrivateKey(found.Bytes); err != nil {
			k, err = x509.ParseECPrivateKey(found.Bytes)
		}
	}
	if err != nil {
		return nil, ImportError("the private key does not read")
	}
	signer, ok := k.(crypto.Signer)
	if !ok {
		return nil, ImportError("this kind of private key is not supported")
	}

	return signer, nil
}

// browsersTake is a key of a kind browsers accept for a web server: Ed25519 or P-224 parse, but no browser takes them.
func browsersTake(key crypto.Signer) bool {
	switch k := key.(type) {
	case *rsa.PrivateKey:
		return k.N.BitLen() >= 2048
	case *ecdsa.PrivateKey:
		return k.Curve == elliptic.P256() || k.Curve == elliptic.P384() || k.Curve == elliptic.P521()
	}

	return false
}

// forWebServer is a certificate with no extended key usage, or one that allows server authentication.
func forWebServer(c *x509.Certificate) bool {
	if len(c.ExtKeyUsage) == 0 && len(c.UnknownExtKeyUsage) == 0 {
		return true
	}
	for _, u := range c.ExtKeyUsage {
		if u == x509.ExtKeyUsageServerAuth || u == x509.ExtKeyUsageAny {
			return true
		}
	}

	return false
}

// issuers are the certificates sent above the server certificate whose dates count: all of them
// but a root at the end, signed by its own key, which browsers take from their own store.
func issuers(chain []*x509.Certificate) []*x509.Certificate {
	up := chain[1:]
	if n := len(up); n > 0 {
		root := up[n-1]
		if bytes.Equal(root.RawIssuer, root.RawSubject) && root.CheckSignature(root.SignatureAlgorithm, root.RawTBSCertificate, root.Signature) == nil {
			up = up[:n-1]
		}
	}

	return up
}

// Validity is when chain, the server certificate first, can be served: the server certificate and
// every issuer sent with it must be valid, except a root. An issuer can expire before the
// certificate it signed.
func Validity(chain []*x509.Certificate) (from, until time.Time) {
	from, until = chain[0].NotBefore, chain[0].NotAfter
	for _, c := range issuers(chain) {
		if c.NotBefore.After(from) {
			from = c.NotBefore
		}
		if c.NotAfter.Before(until) {
			until = c.NotAfter
		}
	}

	return from, until
}

// infoOf describes chain; its end date is the chain's, the server certificate's or an issuer's.
func infoOf(chain []*x509.Certificate, now time.Time) CertInfo {
	leaf := chain[0]
	_, until := Validity(chain)
	names := append([]string{}, leaf.DNSNames...)
	for _, ip := range leaf.IPAddresses {
		names = append(names, ip.String())
	}
	issuer := leaf.Issuer.CommonName
	if issuer == "" {
		issuer = leaf.Issuer.String()
	}

	return CertInfo{Names: names, Issuer: issuer, NotAfter: until.UTC(), Expired: now.After(until)}
}

// SaveImport writes the file ParseImport made into dir, readable by root alone, in one rename: the
// certificate picker never sees half of it.
func SaveImport(dir string, pair []byte) error {
	return WriteAtomic(ImportedPath(dir), pair)
}

// WriteAtomic writes data to path, readable by root alone, in one rename, and makes its directory (0700).
func WriteAtomic(path string, data []byte) error {
	d := filepath.Dir(path)
	if err := os.MkdirAll(d, 0o700); err != nil {
		return err
	}

	f, err := os.CreateTemp(d, ".import-*") // 0600
	if err != nil {
		return err
	}
	defer os.Remove(f.Name()) // gone after the rename; a leftover on failure

	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}

	if err := os.Rename(f.Name(), path); err != nil {
		return err
	}
	syncDir(d)

	return nil
}

// syncDir makes a rename in dir last through a power cut. Best effort: the rename is done, and
// some systems cannot sync a directory.
func syncDir(dir string) {
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
}

// ReadImport is the imported certificate in dir, or nil when there is none.
func ReadImport(dir string, now time.Time) (*CertInfo, error) {
	raw, err := os.ReadFile(ImportedPath(dir))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}

	var chain []*x509.Certificate // SaveImport put the server certificate first, its issuers, then the key
	for block, rest := pem.Decode(raw); block != nil && block.Type == "CERTIFICATE"; block, rest = pem.Decode(rest) {
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, err
		}
		chain = append(chain, c)
	}
	if len(chain) == 0 {
		return nil, errors.New("the imported certificate does not read")
	}

	info := infoOf(chain, now)

	return &info, nil
}

// RemoveImport deletes the imported certificate in dir, and a temporary file an interrupted
// SaveImport left; none is not an error.
func RemoveImport(dir string) error {
	leftovers, _ := filepath.Glob(filepath.Join(dir, ImportedDir, ".import-*"))
	for _, path := range append(leftovers, ImportedPath(dir)) {
		if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}

	return nil
}
