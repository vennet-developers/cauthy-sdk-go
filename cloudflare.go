package cauthy

import (
	"net/http"
	"net/netip"
	"strings"
)

// cloudflareRanges is https://www.cloudflare.com/ips-v4 and /ips-v6, read
// 2026-12-23. A range missing here only means the visitor's header is not
// read on requests that come through it.
var cloudflareRanges = func() []netip.Prefix {
	var out []netip.Prefix
	for _, c := range []string{
		"173.245.48.0/20",
		"103.21.244.0/22",
		"103.22.200.0/22",
		"103.31.4.0/22",
		"141.101.64.0/18",
		"108.162.192.0/18",
		"190.93.240.0/20",
		"188.114.96.0/20",
		"197.234.240.0/22",
		"198.41.128.0/17",
		"162.158.0.0/15",
		"104.16.0.0/13",
		"104.24.0.0/14",
		"172.64.0.0/13",
		"131.0.72.0/22",
		"2400:cb00::/32",
		"2606:4700::/32",
		"2803:f800::/32",
		"2405:b500::/32",
		"2405:8100::/32",
		"2a06:98c0::/29",
		"2c0f:f248::/32",
	} {
		out = append(out, netip.MustParsePrefix(c))
	}
	return out
}()

func isCloudflare(address string) bool {
	a, err := netip.ParseAddr(address)
	if err != nil {
		return false
	}
	a = a.Unmap()
	for _, p := range cloudflareRanges {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// visitorOf is forwardedFor for an application behind Cloudflare: when the
// last hop is Cloudflare's, the visitor it names. Anybody else writing the
// header is not believed.
func visitorOf(r *http.Request) string {
	hop := forwardedFor(r)
	if !isCloudflare(hop) {
		return hop
	}
	if a, err := netip.ParseAddr(strings.TrimSpace(r.Header.Get("CF-Connecting-IP"))); err == nil {
		return a.String()
	}
	return hop
}
