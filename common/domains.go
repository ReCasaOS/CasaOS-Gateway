package common

import "path/filepath"

// DomainsDir holds the certificates of the owner's domains (CasaOS#294), in the gateway's tls directory:
// <host>.acme.pem from Let's Encrypt, written by the core, and <host>.imported.pem from the owner, written by
// the gateway. Each is the chain then the key, readable by root alone. One file per source: an issuance in
// flight never overwrites an import, and an import left behind never hides the certificate of Let's Encrypt.
// The core also writes _wildcard.<parent>.acme.pem, the certificate of *.<parent> shared by the domains one
// label under it: "_" is in no domain name, so no domain's file takes that name.
const DomainsDir = "domains"

// DomainCertPath is the file of host's certificate in dir, the gateway's tls directory.
func DomainCertPath(dir, host string, imported bool) string {
	host = filepath.Base(host) // a listed host is a plain name already; anything else stays in dir
	if imported {
		return filepath.Join(dir, DomainsDir, host+".imported.pem")
	}
	return filepath.Join(dir, DomainsDir, host+".acme.pem")
}

// MaxWildcardParent is the longest parent whose certificate's file name fits in 255 bytes, most filesystems' limit.
const MaxWildcardParent = 255 - len("_wildcard.") - len(".acme.pem")

// WildcardCertPath is the file of the certificate of *.parent in dir, the gateway's tls directory.
func WildcardCertPath(dir, parent string) string {
	return filepath.Join(dir, DomainsDir, "_wildcard."+filepath.Base(parent)+".acme.pem")
}
