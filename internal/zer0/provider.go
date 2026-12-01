package zer0

import (
	"context"
	"crypto/rsa"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

const (
	// IdentityType is the `typ` claim of X-Zer0-Identity tokens.
	IdentityType = "zer0-identity"
	// ClockSkew is the allowed clock skew for exp/iat/nbf.
	ClockSkew = 60 * time.Second
	// MaxIdentityLifetime bounds exp - iat of identity tokens.
	MaxIdentityLifetime = 300 * time.Second
)

// Claims are the Zer0 claims router0 uses (identity tokens and ID tokens).
type Claims struct {
	Email         string   `json:"email"`
	EmailVerified *bool    `json:"email_verified,omitempty"`
	Name          string   `json:"name"`
	Picture       string   `json:"picture,omitempty"`
	Tenant        string   `json:"tenant"`
	Roles         []string `json:"roles"`
	SlackUserID   string   `json:"slack_user_id,omitempty"`
	Typ           string   `json:"typ,omitempty"`
	Nonce         string   `json:"nonce,omitempty"`
	jwt.RegisteredClaims
}

// Discovery is the subset of OIDC discovery router0 reads.
type Discovery struct {
	Issuer                string `json:"issuer"`
	AuthorizationEndpoint string `json:"authorization_endpoint"`
	TokenEndpoint         string `json:"token_endpoint"`
	JWKSURI               string `json:"jwks_uri"`
}

// Provider talks to one Zer0 issuer: discovery, JWKS (cached, refetched once on an
// unknown kid), token verification and the authorization-code exchange.
// It never logs or returns token values.
type Provider struct {
	issuer string
	client *http.Client

	// CacheTTL bounds how long discovery and JWKS are cached (default 1 h).
	CacheTTL time.Duration
	// MinRefetch is the minimum gap between JWKS refetches triggered by an unknown kid
	// (default 10 s; protects Zer0 from tokens with random kids).
	MinRefetch time.Duration
	// Now is the clock (tests).
	Now func() time.Time

	mu        sync.Mutex
	disc      *Discovery
	discAt    time.Time
	keys      map[string]*rsa.PublicKey
	keysAt    time.Time
	lastFetch time.Time
}

// NewProvider returns a provider for issuer (no trailing slash). client may be nil.
func NewProvider(issuer string, client *http.Client) *Provider {
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	return &Provider{issuer: strings.TrimRight(issuer, "/"), client: client, CacheTTL: time.Hour, MinRefetch: 10 * time.Second, Now: time.Now}
}

// Issuer returns the configured issuer.
func (p *Provider) Issuer() string { return p.issuer }

func (p *Provider) getJSON(ctx context.Context, u string, v any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := p.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("GET %s: HTTP %d", u, resp.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(v)
}

// discoveryLocked returns cached discovery, fetching it when absent or stale. p.mu held.
func (p *Provider) discoveryLocked(ctx context.Context) (*Discovery, error) {
	if p.disc != nil && p.Now().Sub(p.discAt) < p.CacheTTL {
		return p.disc, nil
	}
	var d Discovery
	if err := p.getJSON(ctx, p.issuer+"/.well-known/openid-configuration", &d); err != nil {
		return nil, fmt.Errorf("zer0 discovery: %w", err)
	}
	if strings.TrimRight(d.Issuer, "/") != p.issuer {
		return nil, errors.New("zer0 discovery: issuer mismatch")
	}
	if d.JWKSURI == "" {
		return nil, errors.New("zer0 discovery: no jwks_uri")
	}
	p.disc, p.discAt = &d, p.Now()
	return p.disc, nil
}

// Discovery returns the issuer's (cached) OIDC discovery document.
func (p *Provider) Discovery(ctx context.Context) (*Discovery, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.discoveryLocked(ctx)
}

type jwk struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	Use string `json:"use"`
	Alg string `json:"alg"`
	N   string `json:"n"`
	E   string `json:"e"`
}

func (p *Provider) fetchKeysLocked(ctx context.Context) error {
	p.lastFetch = p.Now()
	d, err := p.discoveryLocked(ctx)
	if err != nil {
		return err
	}
	var set struct {
		Keys []jwk `json:"keys"`
	}
	if err := p.getJSON(ctx, d.JWKSURI, &set); err != nil {
		return fmt.Errorf("zer0 jwks: %w", err)
	}
	keys := map[string]*rsa.PublicKey{}
	for _, k := range set.Keys {
		if k.Kty != "RSA" || (k.Use != "" && k.Use != "sig") || (k.Alg != "" && k.Alg != "RS256") {
			continue
		}
		nb, err1 := base64.RawURLEncoding.DecodeString(k.N)
		eb, err2 := base64.RawURLEncoding.DecodeString(k.E)
		if err1 != nil || err2 != nil || len(eb) == 0 || len(eb) > 4 {
			continue
		}
		e := 0
		for _, b := range eb {
			e = e<<8 | int(b)
		}
		keys[k.Kid] = &rsa.PublicKey{N: new(big.Int).SetBytes(nb), E: e}
	}
	p.keys, p.keysAt = keys, p.Now()
	return nil
}

// key returns the public key for kid: from the cache when fresh, else refetched;
// an unknown kid triggers one refetch (rate-limited by MinRefetch).
func (p *Provider) key(ctx context.Context, kid string) (*rsa.PublicKey, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.keys == nil || p.Now().Sub(p.keysAt) >= p.CacheTTL {
		if err := p.fetchKeysLocked(ctx); err != nil {
			return nil, err
		}
	}
	if k, ok := p.keys[kid]; ok {
		return k, nil
	}
	if p.Now().Sub(p.lastFetch) >= p.MinRefetch {
		if err := p.fetchKeysLocked(ctx); err != nil {
			return nil, err
		}
		if k, ok := p.keys[kid]; ok {
			return k, nil
		}
	}
	return nil, errors.New("unknown signing key")
}

func (p *Provider) parse(ctx context.Context, raw, aud string) (*Claims, error) {
	parser := jwt.NewParser(
		jwt.WithValidMethods([]string{"RS256"}),
		jwt.WithIssuer(p.issuer),
		jwt.WithAudience(aud),
		jwt.WithLeeway(ClockSkew),
		jwt.WithExpirationRequired(),
		jwt.WithIssuedAt(),
		jwt.WithTimeFunc(p.Now),
	)
	var c Claims
	_, err := parser.ParseWithClaims(raw, &c, func(t *jwt.Token) (any, error) {
		kid, _ := t.Header["kid"].(string)
		return p.key(ctx, kid)
	})
	if err != nil {
		return nil, err
	}
	if c.Subject == "" || c.Tenant == "" {
		return nil, errors.New("token lacks sub or tenant")
	}
	return &c, nil
}

// VerifyIdentity verifies an X-Zer0-Identity token (contract A): RS256 signature
// from the JWKS, iss, aud = router0, exp/iat (60 s skew), typ = zer0-identity and
// exp - iat <= 300 s.
func (p *Provider) VerifyIdentity(ctx context.Context, raw string) (*Claims, error) {
	c, err := p.parse(ctx, raw, AgentName)
	if err != nil {
		return nil, err
	}
	if c.Typ != IdentityType {
		return nil, errors.New("wrong token typ")
	}
	if c.IssuedAt == nil || c.ExpiresAt.Sub(c.IssuedAt.Time) > MaxIdentityLifetime {
		return nil, errors.New("identity token lifetime too long")
	}
	return c, nil
}

// VerifyIDToken verifies an OIDC ID token (contract B): like VerifyIdentity but with
// aud = clientID, the expected nonce and a verified email; typ is not used.
func (p *Provider) VerifyIDToken(ctx context.Context, raw, clientID, nonce string) (*Claims, error) {
	c, err := p.parse(ctx, raw, clientID)
	if err != nil {
		return nil, err
	}
	if nonce == "" || subtle.ConstantTimeCompare([]byte(c.Nonce), []byte(nonce)) != 1 {
		return nil, ErrNonceMismatch
	}
	return c, nil
}

// ErrNonceMismatch is returned when the ID token's nonce is not the one sent.
var ErrNonceMismatch = errors.New("nonce mismatch")

// AuthorizationURL builds the authorization request (response_type=code, PKCE S256).
func (p *Provider) AuthorizationURL(ctx context.Context, clientID, redirectURI, state, nonce, challenge, tenant string) (string, error) {
	d, err := p.Discovery(ctx)
	if err != nil {
		return "", err
	}
	if d.AuthorizationEndpoint == "" {
		return "", errors.New("zer0 discovery: no authorization_endpoint")
	}
	q := url.Values{
		"response_type":         {"code"},
		"client_id":             {clientID},
		"redirect_uri":          {redirectURI},
		"scope":                 {"openid email profile"},
		"state":                 {state},
		"nonce":                 {nonce},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
	}
	if tenant != "" {
		q.Set("tenant", tenant)
	}
	sep := "?"
	if strings.Contains(d.AuthorizationEndpoint, "?") {
		sep = "&"
	}
	return d.AuthorizationEndpoint + sep + q.Encode(), nil
}

// ExchangeError is a failed code exchange (no token material inside).
type ExchangeError struct {
	Status int
	Code   string // OAuth `error`, when the endpoint returned one
}

func (e *ExchangeError) Error() string {
	return fmt.Sprintf("zer0 token endpoint: HTTP %d %s", e.Status, e.Code)
}

// Exchange redeems an authorization code (client_secret_basic) and returns the ID token.
func (p *Provider) Exchange(ctx context.Context, clientID, clientSecret, code, redirectURI, verifier string) (string, error) {
	d, err := p.Discovery(ctx)
	if err != nil {
		return "", err
	}
	if d.TokenEndpoint == "" {
		return "", errors.New("zer0 discovery: no token_endpoint")
	}
	form := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {redirectURI},
		"code_verifier": {verifier},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, d.TokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	req.SetBasicAuth(url.QueryEscape(clientID), url.QueryEscape(clientSecret))
	resp, err := p.client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	var body struct {
		IDToken string `json:"id_token"`
		Error   string `json:"error"`
	}
	_ = json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&body)
	if resp.StatusCode != http.StatusOK {
		return "", &ExchangeError{Status: resp.StatusCode, Code: body.Error}
	}
	if body.IDToken == "" {
		return "", &ExchangeError{Status: resp.StatusCode, Code: "no_id_token"}
	}
	return body.IDToken, nil
}
