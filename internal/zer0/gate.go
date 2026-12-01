package zer0

import (
	"context"
	"log/slog"
	"strings"
)

// HeaderName is the header Zer0 adds to MCP calls.
const HeaderName = "X-Zer0-Identity"

// Refusal reasons shown to the model (plain text, no internals).
const (
	ReasonMissing       = "This router0 call carries no Zer0 identity, so it was refused. Ask a Zer0 admin."
	ReasonInvalid       = "Your Zer0 identity could not be verified, so router0 refused this call. Ask a Zer0 admin."
	ReasonNotConfigured = "router0 cannot verify Zer0 identities (not configured). Ask a Zer0 admin."
	ReasonNoAccess      = "You don't have access to router0. Ask a Zer0 admin."
)

// Decision is the outcome of an identity check for one MCP tool call.
type Decision struct {
	Allowed bool
	Reason  string // refusal text when !Allowed
	Sub     string
	Tenant  string
	Roles   []string
	Email   string // from the identity; never logged by the gate
	// SlackUserID is the identity's slack_user_id claim ("" when absent).
	SlackUserID string
}

// Gate enforces contract A for router0's MCP endpoint: every tool call needs a
// valid X-Zer0-Identity. A nil *Gate (or one without a Provider) refuses every call.
type Gate struct {
	Provider *Provider // nil = issuer not configured
	Config   Config
	// OrgID is the org the MCP bearer token is bound to (ROUTER0_MCP_ORG); the
	// caller's tenant must map to it.
	OrgID string
}

// Check verifies the X-Zer0-Identity header value (header = "" when absent) and
// requires at least minRole. It logs sub, tenant, tool and decision (never the token).
func (g *Gate) Check(ctx context.Context, header, tool, minRole string) Decision {
	d := g.check(ctx, strings.TrimSpace(header), minRole)
	decision := "allow"
	if !d.Allowed {
		decision = "deny"
	}
	attrs := []any{"tool", tool, "decision", decision, "sub", d.Sub, "tenant", d.Tenant}
	if !d.Allowed {
		attrs = append(attrs, "reason", d.Reason)
	}
	slog.Info("mcp: identity decision", attrs...)
	return d
}

func (g *Gate) check(ctx context.Context, header, minRole string) Decision {
	var cfg Config
	var prov *Provider
	orgID := ""
	if g != nil {
		cfg, prov, orgID = g.Config, g.Provider, g.OrgID
	}
	if header == "" {
		return Decision{Reason: ReasonMissing}
	}
	if prov == nil {
		return Decision{Reason: ReasonNotConfigured}
	}
	c, err := prov.VerifyIdentity(ctx, header)
	if err != nil {
		slog.Warn("mcp: identity token rejected", "error", err.Error())
		return Decision{Reason: ReasonInvalid}
	}
	d := Decision{Sub: c.Subject, Tenant: c.Tenant, Roles: c.Roles, Email: c.Email, SlackUserID: c.SlackUserID}
	org, ok := cfg.OrgForTenant(c.Tenant)
	if !ok || !strings.EqualFold(org, orgID) {
		d.Reason = "router0 is not set up for tenant " + c.Tenant + ". Ask a Zer0 admin."
		return d
	}
	if !HasAtLeast(c.Roles, minRole) {
		d.Reason = ReasonNoAccess
		return d
	}
	d.Allowed = true
	return d
}
