package system

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vennet-developers/cauthy-sdk-go/internal/jose"
)

// cauthy is a token endpoint and a few routes, recording what it was sent.
type cauthy struct {
	*httptest.Server
	mu       sync.Mutex
	forms    []url.Values
	requests []*http.Request
	bodies   []string
	tokens   atomic.Int32
	reject   atomic.Bool // the next API call answers 401 once
	slow     time.Duration
}

// testLink is an invitation as Cauthy answers it.
const testLink = `{"url":"https://crm.example.com/accept-invite?token=t1","expires_at":"2027-01-01T00:00:00Z"}`

func newCauthy(t *testing.T) *cauthy {
	c := &cauthy{}
	c.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if c.slow > 0 {
			time.Sleep(c.slow)
		}
		w.Header().Set("Content-Type", "application/json")
		body, _ := io.ReadAll(r.Body)
		c.mu.Lock()
		c.requests = append(c.requests, r)
		c.bodies = append(c.bodies, string(body))
		c.mu.Unlock()
		if r.URL.Path == "/v1/oauth/token" {
			form, _ := url.ParseQuery(string(body))
			c.mu.Lock()
			c.forms = append(c.forms, form)
			c.mu.Unlock()
			if form.Get("client_secret") == "wrong" {
				w.WriteHeader(401)
				w.Write([]byte(`{"error":"invalid_client","error_description":"client authentication failed"}`))
				return
			}
			n := c.tokens.Add(1)
			w.Write([]byte(`{"access_token":"sys-` + string(rune('0'+n)) + `","expires_in":600}`))
			return
		}
		if c.reject.CompareAndSwap(true, false) {
			w.WriteHeader(401)
			return
		}
		switch {
		case r.URL.Path == "/v1/organizations" && r.Method == "GET":
			w.Write([]byte(`{"data":[{"id":"o1","system":"acme-crm","name":"Acme","kind":"customer","status":"active","metadata":{},"members":2}],"total_count":1}`))
		case strings.Contains(string(body), `"deliver":false`) && r.URL.Path == "/v1/organizations/o1/members":
			w.Write([]byte(`{"data":{"user_id":"u1","email":"ana@example.com","role":"owner","invited":true,"invitation":` + testLink + `}}`))
		case strings.Contains(string(body), `"deliver":false`) && (r.URL.Path == "/v1/users" || r.URL.Path == "/v1/users/u9/invite"):
			w.Write([]byte(`{"data":{"id":"u9","email":"bea@example.com","invitation":` + testLink + `}}`))
		case r.URL.Path == "/v1/users":
			w.Write([]byte(`{"data":{"id":"u9","email":"bea@example.com","invitation_sent":true}}`))
		case r.URL.Path == "/v1/organizations/o1/members" && r.Method == "POST":
			w.Write([]byte(`{"data":{"user_id":"u1","email":"ana@example.com","name":"Ana","status":"active","role":"owner","invited":true}}`))
		case r.URL.Path == "/v1/organizations/o1" && r.Method == "DELETE":
			w.WriteHeader(204)
		case r.URL.Path == "/v1/systems/acme-crm/check":
			w.Write([]byte(`{"data":{"allowed":true,"reason":"allowed by role owner","rule":{"source":"role","role":"owner","kind":"*","resource":"invoices","action":"approve","effect":"allow"}}}`))
		default:
			w.WriteHeader(404)
			w.Write([]byte(`{"errors":[{"code":"organization_not_found","message":"organization not found"}]}`))
		}
	}))
	t.Cleanup(c.Close)
	return c
}

func (c *cauthy) form(i int) url.Values { c.mu.Lock(); defer c.mu.Unlock(); return c.forms[i] }

func TestTokenWithTheSecretIsKeptUntilItRunsOut(t *testing.T) {
	cy := newCauthy(t)
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	c, _ := New(Options{Issuer: cy.URL + "/", ClientID: "acme-crm", ClientSecret: "s3cret", Now: func() time.Time { return now }})
	for range 3 {
		if tok, err := c.Token(context.Background()); err != nil || tok != "sys-1" {
			t.Fatalf("%q %v", tok, err)
		}
	}
	f := cy.form(0)
	if f.Get("grant_type") != "client_credentials" || f.Get("client_id") != "acme-crm" || f.Get("client_secret") != "s3cret" {
		t.Fatalf("%v", f)
	}
	now = now.Add(10*time.Minute - 29*time.Second)
	if tok, _ := c.Token(context.Background()); tok != "sys-2" {
		t.Fatalf("renewed 30 s before the end: %q", tok)
	}
}

func TestTokenWithAPEMKey(t *testing.T) {
	cy := newCauthy(t)
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	der, _ := x509.MarshalPKCS8PrivateKey(key)
	pemKey := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	c, _ := New(OptionsFromEnv(func(k string) string {
		return map[string]string{"CAUTHY_ISSUER": cy.URL, "CAUTHY_CLIENT_ID": "acme-crm", "CAUTHY_SYSTEM_KEY": pemKey, "CAUTHY_SYSTEM_KEY_ID": "k1"}[k]
	}))
	if _, err := c.Token(context.Background()); err != nil {
		t.Fatal(err)
	}
	a, _ := jose.ParseCompact(cy.form(0).Get("client_assertion"))
	if a.VerifyRS256(&key.PublicKey) != nil || string(a.Header["kid"]) != `"k1"` {
		t.Fatal("not signed with the PEM key")
	}
	set, _ := c.PublicJWKS(context.Background())
	if len(set.Keys) != 1 || set.Keys[0]["kid"] != "k1" || set.Keys[0]["e"] != "AQAB" {
		t.Fatalf("%+v", set)
	}
}

func TestRefusalsAndMissingCredentialsAreNamed(t *testing.T) {
	cy := newCauthy(t)
	c, _ := New(Options{Issuer: cy.URL, ClientID: "acme-crm", ClientSecret: "wrong"})
	_, err := c.Token(context.Background())
	var api *APIError
	if !errors.As(err, &api) || api.Status != 401 || api.Code != "invalid_client" || !strings.Contains(api.Message, "client authentication failed") {
		t.Fatalf("%v", err)
	}
	none, _ := New(Options{Issuer: cy.URL, ClientID: "acme-crm"})
	if _, err := none.Token(context.Background()); err == nil || !strings.Contains(err.Error(), "CAUTHY_CLIENT_SECRET") {
		t.Fatalf("%v", err)
	}
}

func TestADeadlineIs503(t *testing.T) {
	cy := newCauthy(t)
	cy.slow = 200 * time.Millisecond
	c, _ := New(Options{Issuer: cy.URL, ClientID: "acme-crm", ClientSecret: "s3cret", Timeout: 50 * time.Millisecond})
	_, err := c.Token(context.Background())
	var api *APIError
	if !errors.As(err, &api) || api.Status != 503 || api.Code != "unavailable" {
		t.Fatalf("%v", err)
	}
}

func TestOrganizationsMembersCheckAndStatus(t *testing.T) {
	cy := newCauthy(t)
	changes := 0
	c, _ := New(Options{Issuer: cy.URL, ClientID: "acme-crm", ClientSecret: "s3cret", System: "acme-crm", AcceptInviteURL: "https://crm.example.com/accept-invite",
		Changed: func() { changes++ }})
	ctx := context.Background()
	orgs, total, err := c.ListOrganizations(ctx, Query{Status: "active", Limit: 10})
	if err != nil || total != 1 || orgs[0].ID != "o1" || orgs[0].Members != 2 {
		t.Fatalf("%+v %d %v", orgs, total, err)
	}
	cy.reject.Store(true)
	m, err := c.AddMember(ctx, "o1", NewMember{Email: "ana@example.com", Role: "owner"})
	if err != nil || m.UserID != "u1" || !m.Invited {
		t.Fatalf("a 401 is retried once with a new token: %+v %v", m, err)
	}
	cy.mu.Lock()
	var add *http.Request
	var addBody string
	for i, r := range cy.requests {
		if r.URL.Path == "/v1/organizations/o1/members" {
			add, addBody = r, cy.bodies[i]
		}
	}
	cy.mu.Unlock()
	if add.Header.Get("X-Cauthy-Link-To") != "https://crm.example.com/accept-invite" || add.Header.Get("Authorization") != "Bearer sys-2" ||
		!strings.Contains(addBody, `"only_new":true`) || !strings.Contains(addBody, `"client_id":"acme-crm"`) {
		t.Fatalf("%v %s", add.Header, addBody)
	}
	if err := c.RemoveOrganization(ctx, "o1"); err != nil {
		t.Fatal(err)
	}
	if changes != 2 {
		t.Fatalf("a member added and an organization removed are two changes, got %d", changes)
	}
	if _, err := c.GetOrganization(ctx, "missing"); err == nil || err.(*APIError).Code != "organization_not_found" {
		t.Fatalf("%v", err)
	}
	r, err := c.Check(ctx, CheckQuestion{OrganizationID: "o1", UserID: "u1", Resource: "invoices", Action: "approve", Attributes: map[string]any{"amount": 500}})
	if err != nil || !r.Allowed || r.Rule == nil || r.Rule.Role != "owner" {
		t.Fatalf("%+v %v", r, err)
	}
}

// last is the body and the headers of the last call to a path.
func (c *cauthy) last(path string) (string, http.Header) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for i := len(c.requests) - 1; i >= 0; i-- {
		if c.requests[i].URL.Path == path {
			return c.bodies[i], c.requests[i].Header
		}
	}
	return "", nil
}

func TestAnInvitationTheApplicationSends(t *testing.T) {
	cy := newCauthy(t)
	c, _ := New(Options{Issuer: cy.URL, ClientID: "acme-crm", ClientSecret: "s3cret", AcceptInviteURL: "https://crm.example.com/accept-invite"})
	ctx := context.Background()
	want := InvitationLink{URL: "https://crm.example.com/accept-invite?token=t1", ExpiresAt: "2027-01-01T00:00:00Z"}

	m, err := c.AddMember(ctx, "o1", NewMember{Email: "ana@example.com", Role: "owner", NoEmail: true})
	if err != nil || m.Invitation == nil || *m.Invitation != want {
		t.Fatalf("%+v %v", m, err)
	}
	p, err := c.InvitePerson(ctx, Invitation{Email: "bea@example.com", Name: "Bea", Locale: "es", NoEmail: true})
	if err != nil || p.ID != "u9" || p.Email != "bea@example.com" || p.Invitation == nil || *p.Invitation != want {
		t.Fatalf("%+v %v", p, err)
	}
	if body, _ := cy.last("/v1/users"); !strings.Contains(body, `"name":"Bea"`) || !strings.Contains(body, `"locale":"es"`) {
		t.Fatal(body)
	}
	link, err := c.InvitationLink(ctx, "u9", "es")
	if err != nil || *link != want {
		t.Fatalf("%+v %v", link, err)
	}
	if _, h := cy.last("/v1/users/u9/invite"); h.Get("X-Cauthy-Link-To") != "https://crm.example.com/accept-invite" {
		t.Fatalf("%v", h)
	}
	if s := fmt.Sprintf("%v %+v %#v", *link, link, *link); strings.Contains(s, "t1") {
		t.Fatalf("printing a link shows its token: %s", s)
	}
}

func TestNoLogCarriesAnInvitationLink(t *testing.T) {
	l := &InvitationLink{URL: "https://crm.example.com/accept-invite?token=SECRET", ExpiresAt: "2027-01-01T00:00:00Z"}
	var out bytes.Buffer
	for _, h := range []slog.Handler{slog.NewJSONHandler(&out, nil), slog.NewTextHandler(&out, nil)} {
		slog.New(h).Info("x", "a", l, "b", *l, "c", Member{UserID: "u1", Invitation: l}, "d", &Member{Invitation: l}, "e", Invited{ID: "u9", Invitation: l}, "f", &Invited{Invitation: l})
	}
	if s := out.String(); strings.Contains(s, "SECRET") || !strings.Contains(s, "u9") {
		t.Fatal(s)
	}
}

func TestCauthyEmailsAnInvitationUnlessToldNotTo(t *testing.T) {
	cy := newCauthy(t)
	c, _ := New(Options{Issuer: cy.URL, ClientID: "acme-crm", ClientSecret: "s3cret"})
	ctx := context.Background()
	if m, err := c.AddMember(ctx, "o1", NewMember{Email: "ana@example.com", Role: "owner"}); err != nil || m.Invitation != nil {
		t.Fatalf("%+v %v", m, err)
	}
	if id, err := c.Invite(ctx, "bea@example.com", "", ""); err != nil || id != "u9" {
		t.Fatalf("%s %v", id, err)
	}
	for _, path := range []string{"/v1/organizations/o1/members", "/v1/users"} {
		if body, _ := cy.last(path); body == "" || strings.Contains(body, "deliver") {
			t.Fatalf("%s: %s", path, body)
		}
	}
	// A Cauthy that answers no link is an error, not an empty address to send.
	var api *APIError
	cy.Config.Handler = noLink(cy.Config.Handler)
	if p, err := c.InvitePerson(ctx, Invitation{Email: "nolink@example.com", NoEmail: true}); p == nil || p.ID != "u9" || !errors.As(err, &api) || api.Code != "no_invitation_link" {
		t.Fatalf("%+v %v", p, err)
	}
	if l, err := c.InvitationLink(ctx, "u9", ""); l != nil || !errors.As(err, &api) || api.Code != "no_invitation_link" {
		t.Fatalf("%+v %v", l, err)
	}
}

// noLink answers an invitation as a Cauthy that does not know deliver.
func noLink(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/invite") || r.URL.Path == "/v1/users" {
			w.Write([]byte(`{"data":{"id":"u9","invitation_sent":true}}`))
			return
		}
		next.ServeHTTP(w, r)
	})
}
