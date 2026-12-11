package common

import "path/filepath"

// DomainsDir holds the certificates of the owner's domains (CasaOS#294), in the gateway's tls directory:
// <host>.acme.pem from Let's Encrypt, written by the core, and <host>.imported.pem from the owner, written by
// the gateway. Each is the chain then the key, readable by root alone. One file per source: an issuance in
// flight never overwrites an import, and an import left behind never hides the certificate of Let's Encrypt.
const DomainsDir = "domains"

// DomainCertPath is the file of host's certificate in dir, the gateway's tls directory.
func DomainCertPath(dir, host string, imported bool) string {
	host = filepath.Base(host) // a listed host is a plain name already; anything else stays in dir
	if imported {
		return filepath.Join(dir, DomainsDir, host+".imported.pem")
	}
	return filepath.Join(dir, DomainsDir, host+".acme.pem")
}
