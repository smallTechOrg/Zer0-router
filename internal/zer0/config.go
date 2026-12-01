// Package zer0 implements router0's side of the Zer0 identity contract (v1):
// verifying the X-Zer0-Identity JWT on MCP calls (contract A) and "Sign in with
// Google" for the dashboard through Zer0's OIDC authorization-code + PKCE flow
// (contract B). Zer0 is the identity hub; router0 keeps its own users, orgs,
// roles and sessions and only trusts the verified claims.
package zer0

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// AgentName is router0's name at Zer0: the `aud` of X-Zer0-Identity tokens.
const AgentName = "router0"

// CallbackPath is the dashboard path Zer0 redirects to after sign-in.
const CallbackPath = "/auth/zer0/callback"

var (
	tenantRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,30}$`)
	uuidRe   = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
)

// Config is the Zer0 configuration read from the environment.
type Config struct {
	// Issuer is Zer0's public base URL (ROUTER0_ZER0_ISSUER). Empty = Zer0 off.
	Issuer string
	// ClientID / ClientSecret are router0's OIDC client credentials at Zer0.
	ClientID     string
	ClientSecret string
	// TenantOrgs maps a Zer0 tenant slug to a router0 org UUID (ROUTER0_ZER0_TENANT_ORGS).
	TenantOrgs map[string]string
	// RequireIdentity refuses MCP tool calls without a valid X-Zer0-Identity (ROUTER0_REQUIRE_IDENTITY).
	RequireIdentity bool
	// LegacyLogin keeps email/password login when web sign-in is on (ROUTER0_LEGACY_LOGIN).
	LegacyLogin bool
	// RedirectURL is the exact redirect_uri registered at Zer0: ROUTER0_ZER0_REDIRECT_URL,
	// else ROUTER0_DASHBOARD_URL + /auth/zer0/callback.
	RedirectURL string
}

// WebEnabled reports whether "Sign in with Google" via Zer0 is configured.
func (c Config) WebEnabled() bool {
	return c.Issuer != "" && c.ClientID != "" && c.ClientSecret != "" && c.RedirectURL != ""
}

// LegacyLoginAllowed reports whether email/password login (and invite registration) is open:
// always when web sign-in is off, otherwise only with ROUTER0_LEGACY_LOGIN=true.
func (c Config) LegacyLoginAllowed() bool { return !c.WebEnabled() || c.LegacyLogin }

// OrgForTenant returns the router0 org a Zer0 tenant maps to.
func (c Config) OrgForTenant(tenant string) (string, bool) {
	o, ok := c.TenantOrgs[tenant]
	return o, ok && o != ""
}

// SingleTenant returns the tenant slug when exactly one is mapped (sent as the
// optional `tenant` authorization parameter).
func (c Config) SingleTenant() string {
	if len(c.TenantOrgs) != 1 {
		return ""
	}
	for t := range c.TenantOrgs {
		return t
	}
	return ""
}

func truthy(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

// ParseTenantOrgs parses `smalltech=<org uuid>[,other=<org uuid>]` (`,`, `;` or
// whitespace separated).
func ParseTenantOrgs(s string) (map[string]string, error) {
	out := map[string]string{}
	fields := strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ';' || r == ' ' || r == '\n' || r == '\t' })
	for _, f := range fields {
		k, v, ok := strings.Cut(f, "=")
		k, v = strings.TrimSpace(k), strings.ToLower(strings.TrimSpace(v))
		if !ok || !tenantRe.MatchString(k) || !uuidRe.MatchString(v) {
			return nil, fmt.Errorf("ROUTER0_ZER0_TENANT_ORGS: bad entry %q (want tenant=<org uuid>)", f)
		}
		out[k] = v
	}
	return out, nil
}

// ConfigFromEnv reads the Zer0 settings. On a malformed setting it returns an
// error together with a config that has Zer0 switched off but keeps
// RequireIdentity (so a broken config never opens MCP to unidentified callers).
func ConfigFromEnv(getenv func(string) string) (Config, error) {
	c := Config{
		Issuer:          strings.TrimRight(strings.TrimSpace(getenv("ROUTER0_ZER0_ISSUER")), "/"),
		ClientID:        strings.TrimSpace(getenv("ROUTER0_ZER0_CLIENT_ID")),
		ClientSecret:    strings.TrimSpace(getenv("ROUTER0_ZER0_CLIENT_SECRET")),
		RequireIdentity: truthy(getenv("ROUTER0_REQUIRE_IDENTITY")),
		LegacyLogin:     truthy(getenv("ROUTER0_LEGACY_LOGIN")),
		RedirectURL:     strings.TrimSpace(getenv("ROUTER0_ZER0_REDIRECT_URL")),
	}
	if c.RedirectURL == "" {
		if d := strings.TrimRight(strings.TrimSpace(getenv("ROUTER0_DASHBOARD_URL")), "/"); d != "" {
			c.RedirectURL = d + CallbackPath
		}
	}
	m, err := ParseTenantOrgs(getenv("ROUTER0_ZER0_TENANT_ORGS"))
	if err != nil {
		return Config{RequireIdentity: c.RequireIdentity, LegacyLogin: c.LegacyLogin}, err
	}
	c.TenantOrgs = m
	if c.Issuer != "" && !strings.HasPrefix(c.Issuer, "https://") && !strings.HasPrefix(c.Issuer, "http://") {
		return Config{RequireIdentity: c.RequireIdentity, LegacyLogin: c.LegacyLogin}, errors.New("ROUTER0_ZER0_ISSUER must be an http(s) URL")
	}
	return c, nil
}
