package route

import (
	"net/http/httptest"
	"strings"
	"testing"

	"gotest.tools/v3/assert"
)

// A reverse proxy on the box keeps the visitor's address whether it reaches the gateway over
// 127.0.0.1 or ::1; any other peer has its X-Forwarded-For dropped.
func TestRewriteRequestSourceIP(t *testing.T) {
	for _, c := range []struct {
		name, remote, xff, want string
	}{
		{"proxy on 127.0.0.1", "127.0.0.1:41000", "198.51.100.7", "198.51.100.7"},
		{"proxy on ::1", "[::1]:41000", "198.51.100.7", "198.51.100.7"},
		{"proxy on ::1 keeps the last hop", "[::1]:41000", "203.0.113.9, 198.51.100.7", "198.51.100.7"},
		{"LAN client over IPv4", "192.168.1.20:41000", "127.0.0.1", ""},
		{"LAN client over IPv6", "[fd00::20]:41000", "::1", ""},
		{"no header", "[::1]:41000", "", ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := httptest.NewRequest("GET", "/v1/sys/version/current", nil)
			r.RemoteAddr = c.remote
			if c.xff != "" {
				r.Header.Set("X-Forwarded-For", c.xff)
			}
			r.Header.Set("X-Real-IP", "10.0.0.1")
			rewriteRequestSourceIP(r)
			assert.Equal(t, strings.TrimSpace(r.Header.Get("X-Forwarded-For")), c.want)
			assert.Equal(t, r.Header.Get("X-Real-IP"), "")
		})
	}
}
