package cauthy

import (
	"net/http"
	"testing"

	"github.com/vennet-developers/cauthy-sdk-go/cauthytest"
)

func TestIsCloudflare(t *testing.T) {
	for address, want := range map[string]bool{
		"172.64.0.0": true, "172.71.255.255": true, "104.16.0.1": true, "::ffff:172.68.10.4": true, "2606:4700::1111": true, "2a06:98c7:ffff::1": true,
		"172.63.255.255": false, "172.72.0.0": false, "203.0.113.7": false, "2a06:98c8::1": false, "": false, "nope": false,
	} {
		if got := isCloudflare(address); got != want {
			t.Errorf("%q: %v, want %v", address, got, want)
		}
	}
}

// The visitor's header is read only when the application says it stands
// behind Cloudflare and the last hop is Cloudflare's.
func TestCloudflare_IsOptIn(t *testing.T) {
	own := func(*http.Request) string { return "198.51.100.77" }
	for name, tc := range map[string]struct {
		on          bool
		clientIP    func(*http.Request) string
		hop, header string
		want        string
	}{
		"on, through Cloudflare":    {true, nil, "172.68.10.4", "198.51.100.20", "198.51.100.20"},
		"on, over IPv6":             {true, nil, "2606:4700::1", "2001:db8::7", "2001:db8::7"},
		"on, around Cloudflare":     {true, nil, "203.0.113.4", "198.51.100.20", "203.0.113.4"},
		"on, with no header":        {true, nil, "172.68.10.4", "", "172.68.10.4"},
		"on, with no address in it": {true, nil, "172.68.10.4", "somebody", "172.68.10.4"},
		"off":                       {false, nil, "172.68.10.4", "198.51.100.20", "172.68.10.4"},
		"on, with ClientIP given":   {true, own, "172.68.10.4", "198.51.100.20", "198.51.100.77"},
	} {
		t.Run(name, func(t *testing.T) {
			a, f := ownAuth(t, func(o *Options) { o.ClientSecret, o.Cloudflare, o.ClientIP = "acme-crm-secret", tc.on, tc.clientIP })
			f.On("POST /v1/oauth/token", func(cauthytest.Call) cauthytest.Reply {
				return cauthytest.Reply{Status: 200, Body: map[string]any{"access_token": "the-system-token", "token_type": "Bearer", "expires_in": 600}}
			})
			b := cauthytest.NewBrowser("")
			r := b.Request("POST", "/api/auth/sign-in/email", map[string]any{"email": "member@example.com", "password": memberPassword})
			r.Header.Set("X-Forwarded-For", "6.6.6.6, "+tc.hop+", 10.0.0.2")
			if tc.header != "" {
				r.Header.Set("CF-Connecting-IP", tc.header)
			}
			b.Do(a, r)
			if got := f.Last("POST /v1/auth/login").Header.Get("X-Cauthy-Client-Ip"); got != tc.want {
				t.Errorf("passed on %q, want %q", got, tc.want)
			}
		})
	}
}
