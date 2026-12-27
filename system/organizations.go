package system

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/vennet-developers/cauthy-sdk-go/internal/cfgerr"
	"github.com/vennet-developers/cauthy-sdk-go/internal/jose"
)

// Organization is an organization of the application's system. Moments are UTC.
type Organization struct {
	ID         string         `json:"id"`
	System     string         `json:"system"`
	Name       string         `json:"name"`
	Kind       string         `json:"kind"`
	ExternalID string         `json:"external_id,omitempty"`
	Status     string         `json:"status"`
	Metadata   map[string]any `json:"metadata"`
	Members    int            `json:"members"`
	CreatedAt  string         `json:"created_at"`
	UpdatedAt  string         `json:"updated_at"`
}

// Member is a person of an organization.
type Member struct {
	UserID  string `json:"user_id"`
	Email   string `json:"email"`
	Name    string `json:"name"`
	Status  string `json:"status"`
	Role    string `json:"role"`
	Invited bool   `json:"invited,omitempty"`
	// SecondStep is whether the account has a second step of its own,
	// confirmed: an authenticator app, a verified phone, or a phone that
	// approves sign-ins. Only ListMembers answers it, and nil is not "no":
	// Cauthy did not say. The system reads every organization of its own, so
	// who may see it of somebody else is for the application to check.
	SecondStep *bool `json:"second_step,omitempty"`
	// Invitation is the invitation's link, when NewMember.NoEmail was set
	// and an account was made: the application sends it.
	Invitation *InvitationLink `json:"invitation,omitempty"`
}

// InvitationLink is the link that makes an invited account the person's, as
// Cauthy's email would have carried it: the application's page for accepting
// invitations (Options.AcceptInviteURL) with its token, else Cauthy's own.
// It works once, and only the latest one does: issuing or mailing another
// spends it. It is a credential: keep it out of logs.
type InvitationLink struct {
	URL string `json:"url"`
	// ExpiresAt is when it stops working, in UTC (RFC 3339).
	ExpiresAt string `json:"expires_at"`
}

// String is the link's moment, never the link.
func (l InvitationLink) String() string {
	return "system.InvitationLink{ExpiresAt: " + l.ExpiresAt + "}"
}

// GoString is String.
func (l InvitationLink) GoString() string { return l.String() }

// LogValue is String: a structured log never carries the link, on its own or
// inside a Member or an Invited.
func (l InvitationLink) LogValue() slog.Value { return slog.StringValue(l.String()) }

// LogValue is the member, without the invitation's link.
func (m Member) LogValue() slog.Value {
	return slog.GroupValue(slog.String("user_id", m.UserID), slog.String("status", m.Status), slog.String("role", m.Role), slog.Bool("invited", m.Invited))
}

// LogValue is the account, without the invitation's link.
func (i Invited) LogValue() slog.Value { return slog.GroupValue(slog.String("id", i.ID)) }

// errNoLink: Cauthy answered no link where one was asked for.
func errNoLink() error {
	return &APIError{Status: 502, Code: "no_invitation_link", Message: "Cauthy answered no invitation link"}
}

// Invitation is a person to invite who has no account yet.
type Invitation struct {
	Email string
	Name  string
	// Locale is the language of the email and of the page (en, es).
	Locale string
	// NoEmail: Cauthy sends nothing and answers the link (Invited.Invitation)
	// for the application to send.
	NoEmail bool
}

// Invited is the account made for an invited person.
type Invited struct {
	ID    string `json:"id"`
	Email string `json:"email"`
	// Invitation is the link to send them, with Invitation.NoEmail.
	Invitation *InvitationLink `json:"invitation,omitempty"`
}

// NewMember is who to add: an account by UserID, or anybody by Email
// (invited when new). With AllowExisting false (the default) a person who
// already belongs keeps their role and the call fails with member_exists.
type NewMember struct {
	UserID        string
	Email         string
	Role          string
	Name          string
	Locale        string
	AllowExisting bool
	// NoEmail: a person invited (new) gets no email from Cauthy; the link
	// comes back as Member.Invitation, for the application to send. It is nil
	// for a person who had an account; for one ListMembers marks
	// Invited, InvitationLink issues it.
	NoEmail bool
}

// Query narrows ListOrganizations.
type Query struct {
	Q      string
	Status string
	Limit  int
	Offset int
}

// OrganizationPatch changes an organization; nil fields are left as they are.
type OrganizationPatch struct {
	Name     *string        `json:"name,omitempty"`
	Kind     *string        `json:"kind,omitempty"`
	Status   *string        `json:"status,omitempty"`
	Metadata map[string]any `json:"metadata,omitempty"`
}

// CheckQuestion asks whether a member may do an action on a resource.
type CheckQuestion struct {
	OrganizationID string
	UserID         string
	System         string // default: Options.System
	Resource       string
	Action         string
	Attributes     map[string]any
	ResourceID     string
	OwnerID        string
}

// CheckRule is the rule that decided a check.
type CheckRule struct {
	Source    string `json:"source"`
	Role      string `json:"role,omitempty"`
	Kind      string `json:"kind"`
	Resource  string `json:"resource"`
	Action    string `json:"action"`
	Effect    string `json:"effect"`
	Condition string `json:"condition,omitempty"`
}

// CheckResult is Cauthy's answer to a check. Anything but a plain yes is a no.
type CheckResult struct {
	Allowed bool       `json:"allowed"`
	Reason  string     `json:"reason"`
	Rule    *CheckRule `json:"rule,omitempty"`
}

func esc(s string) string { return url.PathEscape(s) }

// inviteClient is the client an invitation names: the one people sign in
// with, whose registered addresses the application's page is checked against.
func (c *Client) inviteClient(ctx context.Context) (string, error) {
	if c.o.SignInClient == nil {
		return c.o.ClientID, nil
	}
	id, err := c.o.SignInClient(ctx)
	if err == nil && id == "" {
		id = c.o.ClientID
	}
	return id, err
}

func (c *Client) inviteHeaders(client string) http.Header {
	if !strings.HasPrefix(c.o.AcceptInviteURL, "https://") && !strings.HasPrefix(c.o.AcceptInviteURL, "http://") {
		return http.Header{}
	}
	return http.Header{"X-Cauthy-Client-Id": {client}, "X-Cauthy-Link-To": {c.o.AcceptInviteURL}}
}

// ListOrganizations lists the system's organizations and their total.
func (c *Client) ListOrganizations(ctx context.Context, q Query) ([]Organization, int, error) {
	v := url.Values{}
	if q.Q != "" {
		v.Set("q", q.Q)
	}
	if q.Status != "" {
		v.Set("status", q.Status)
	}
	if q.Limit > 0 {
		v.Set("limit", strconv.Itoa(q.Limit))
	}
	if q.Offset > 0 {
		v.Set("offset", strconv.Itoa(q.Offset))
	}
	path := "/v1/organizations"
	if len(v) > 0 {
		path += "?" + v.Encode()
	}
	raw, err := c.send(ctx, http.MethodGet, path, nil)
	if err != nil {
		return nil, 0, err
	}
	var page struct {
		Data  []Organization `json:"data"`
		Total int            `json:"total_count"`
	}
	if err := json.Unmarshal(raw, &page); err != nil {
		return nil, 0, &APIError{Status: 502, Code: "unavailable", Message: "Cauthy's answer is not JSON"}
	}
	return page.Data, page.Total, nil
}

// CreateOrganization makes an organization of the system.
func (c *Client) CreateOrganization(ctx context.Context, name, kind, externalID string, metadata map[string]any) (*Organization, error) {
	var o Organization
	err := c.Request(ctx, http.MethodPost, "/v1/organizations", map[string]any{"name": name, "kind": kind, "external_id": externalID, "metadata": metadata}, &o)
	return &o, err
}

// GetOrganization reads one organization.
func (c *Client) GetOrganization(ctx context.Context, id string) (*Organization, error) {
	var o Organization
	err := c.Request(ctx, http.MethodGet, "/v1/organizations/"+esc(id), nil, &o)
	return &o, err
}

// changed tells Options.Changed that err is nil.
func (c *Client) changed(err error) error {
	if err == nil && c.o.Changed != nil {
		c.o.Changed()
	}
	return err
}

// UpdateOrganization changes an organization.
func (c *Client) UpdateOrganization(ctx context.Context, id string, p OrganizationPatch) (*Organization, error) {
	var o Organization
	err := c.changed(c.Request(ctx, http.MethodPatch, "/v1/organizations/"+esc(id), p, &o))
	return &o, err
}

// RemoveOrganization removes the organization and every membership of it.
func (c *Client) RemoveOrganization(ctx context.Context, id string) error {
	return c.changed(c.Request(ctx, http.MethodDelete, "/v1/organizations/"+esc(id), nil, nil))
}

// ListMembers lists an organization's people.
func (c *Client) ListMembers(ctx context.Context, organizationID string) ([]Member, error) {
	var out []Member
	err := c.Request(ctx, http.MethodGet, "/v1/organizations/"+esc(organizationID)+"/members", nil, &out)
	return out, err
}

// AddMember adds a person to an organization.
func (c *Client) AddMember(ctx context.Context, organizationID string, m NewMember) (*Member, error) {
	client, err := c.inviteClient(ctx)
	if err != nil {
		return nil, err
	}
	body := map[string]any{"role": m.Role, "client_id": client, "only_new": !m.AllowExisting}
	for k, v := range map[string]string{"user_id": m.UserID, "email": m.Email, "name": m.Name, "locale": m.Locale} {
		if v != "" {
			body[k] = v
		}
	}
	if m.NoEmail {
		body["deliver"] = false
	}
	var out Member
	err = c.changed(c.Request(ctx, http.MethodPost, "/v1/organizations/"+esc(organizationID)+"/members", body, &out, c.inviteHeaders(client)))
	return &out, err
}

// SetMemberRole changes a member's role.
func (c *Client) SetMemberRole(ctx context.Context, organizationID, userID, role string) (*Member, error) {
	var out Member
	err := c.changed(c.Request(ctx, http.MethodPut, "/v1/organizations/"+esc(organizationID)+"/members/"+esc(userID), map[string]any{"role": role}, &out))
	return &out, err
}

// RemoveMember takes a person out of an organization.
func (c *Client) RemoveMember(ctx context.Context, organizationID, userID string) error {
	return c.changed(c.Request(ctx, http.MethodDelete, "/v1/organizations/"+esc(organizationID)+"/members/"+esc(userID), nil, nil))
}

// Invite invites a person who has no account yet; it answers the account's
// id. InvitePerson does the same and can leave the email to the application.
func (c *Client) Invite(ctx context.Context, email, name, locale string) (string, error) {
	p, err := c.InvitePerson(ctx, Invitation{Email: email, Name: name, Locale: locale})
	if err != nil {
		return "", err
	}
	return p.ID, nil
}

// InvitePerson invites a person who has no account yet; it answers the
// account made for them and, with NoEmail, the link to send them. When the
// account was made and the link was not, it answers the account and
// no_invitation_link (502): ask for the link with InvitationLink.
func (c *Client) InvitePerson(ctx context.Context, i Invitation) (*Invited, error) {
	client, err := c.inviteClient(ctx)
	if err != nil {
		return nil, err
	}
	body := map[string]any{"email": i.Email, "client_id": client}
	if i.Name != "" {
		body["name"] = i.Name
	}
	if i.Locale != "" {
		body["locale"] = i.Locale
	}
	if i.NoEmail {
		body["deliver"] = false
	}
	var out Invited
	if err := c.Request(ctx, http.MethodPost, "/v1/users", body, &out, c.inviteHeaders(client)); err != nil {
		return nil, err
	}
	if i.NoEmail && out.Invitation == nil {
		return &out, errNoLink()
	}
	return &out, nil
}

// InvitationLink issues a fresh link for an account that was invited and has
// no password yet, mailed by nobody: the application sends it. The link
// issued or mailed before stops working. An account that has a password is
// refused with already_active (409), and one that is more than an invitation
// of this system (in use, with a role in the workspace, in another system)
// with invitation_not_yours (403): for those, Cauthy mails the person.
func (c *Client) InvitationLink(ctx context.Context, userID, locale string) (*InvitationLink, error) {
	client, err := c.inviteClient(ctx)
	if err != nil {
		return nil, err
	}
	body := map[string]any{"client_id": client, "deliver": false}
	if locale != "" {
		body["locale"] = locale
	}
	var out Invited
	if err := c.Request(ctx, http.MethodPost, "/v1/users/"+esc(userID)+"/invite", body, &out, c.inviteHeaders(client)); err != nil {
		return nil, err
	}
	if out.Invitation == nil {
		return nil, errNoLink()
	}
	return out.Invitation, nil
}

// Check asks whether a member of one of the system's organizations may do an
// action on a resource, conditions weighed.
func (c *Client) Check(ctx context.Context, q CheckQuestion) (CheckResult, error) {
	system := q.System
	if system == "" {
		system = c.o.System
	}
	if system == "" && c.o.SystemOf != nil {
		system = c.o.SystemOf()
	}
	if system == "" {
		return CheckResult{}, cfgerr.New("name the system to check in (CheckQuestion.System, or CAUTHY_SYSTEM)")
	}
	body := map[string]any{"organization_id": q.OrganizationID, "user_id": q.UserID, "resource": q.Resource, "action": q.Action}
	if q.ResourceID != "" {
		body["resource_id"] = q.ResourceID
	}
	if q.OwnerID != "" {
		body["owner_id"] = q.OwnerID
	}
	if q.Attributes != nil {
		body["attributes"] = q.Attributes
	}
	var r CheckResult
	err := c.Request(ctx, http.MethodPost, "/v1/systems/"+esc(system)+"/check", body, &r)
	return r, err
}

// JWKS is a published key set.
type JWKS struct {
	Keys []map[string]any `json:"keys"`
}

// PublicJWKS is the public half of the key the application proves itself
// with, to serve at the address Cauthy reads it from. Empty with a secret.
func (c *Client) PublicJWKS(ctx context.Context) (JWKS, error) {
	if c.o.Key == nil {
		return JWKS{Keys: []map[string]any{}}, nil
	}
	_, kid, key, err := c.self(ctx)
	if err != nil {
		return JWKS{}, err
	}
	jwk := map[string]any{"kty": "RSA", "kid": kid, "alg": "RS256", "use": "sig"}
	for k, v := range jose.PublicJWK(&key.PublicKey) {
		jwk[k] = v
	}
	return JWKS{Keys: []map[string]any{jwk}}, nil
}
