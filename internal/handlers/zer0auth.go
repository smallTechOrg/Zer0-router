package handlers

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/zer0-router/zer0/internal/orgs"
	"github.com/zer0-router/zer0/internal/zer0"
)

// Zer0AuthHandler is "Sign in with Google" via Zer0 (identity contract B):
// OIDC authorization code + PKCE (S256), state and nonce. The gateway is
// stateless: /auth/zer0/start returns the authorization URL plus a sealed flow
// (state, nonce, PKCE verifier; AES-GCM under a key derived from JWT_SECRET) that
// the dashboard keeps until the callback and posts back to /auth/zer0/exchange,
// where the gateway checks state, redeems the code server-side with the client
// secret, verifies the ID token (signature, iss, aud, exp/iat, nonce), maps
// tenant -> org and Zer0 role -> org role, finds or creates the user, and returns
// router0's own session exactly like POST /auth/login.
type Zer0AuthHandler struct {
	pool *pgxpool.Pool
	auth *AuthHandler
	cfg  zer0.Config
	prov *zer0.Provider // nil when web sign-in is off
	now  func() time.Time
}

// NewZer0AuthHandler builds the handler; prov may be nil (web sign-in off).
func NewZer0AuthHandler(pool *pgxpool.Pool, authH *AuthHandler, cfg zer0.Config, prov *zer0.Provider) *Zer0AuthHandler {
	return &Zer0AuthHandler{pool: pool, auth: authH, cfg: cfg, prov: prov, now: time.Now}
}

func (h *Zer0AuthHandler) enabled() bool { return h.prov != nil && h.cfg.WebEnabled() }

// Config is GET /auth/config: which sign-in methods the login page offers.
func (h *Zer0AuthHandler) Config(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"google_sign_in": h.enabled(),
		"legacy_login":   !h.enabled() || h.cfg.LegacyLogin,
	})
}

// Start is POST /auth/zer0/start: {"authorization_url","flow"}.
func (h *Zer0AuthHandler) Start(w http.ResponseWriter, r *http.Request) {
	if !h.enabled() {
		writeError(w, http.StatusNotFound, "not_found", "zer0_disabled", "Sign in with Google is not configured")
		return
	}
	f := zer0.NewFlow(h.now())
	u, err := h.prov.AuthorizationURL(r.Context(), h.cfg.ClientID, h.cfg.RedirectURL, f.State, f.Nonce, f.Challenge(), h.cfg.SingleTenant())
	if err != nil {
		slog.Error("zer0: start failed", "error", err)
		writeError(w, http.StatusBadGateway, "upstream_error", "zer0_unavailable", "Zer0 is unavailable, try again")
		return
	}
	sealed, err := zer0.SealFlow(h.auth.jwtSecret, f)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "flow_failed", "Failed to start sign-in")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"authorization_url": u, "flow": sealed})
}

type zer0ExchangeReq struct {
	Code  string `json:"code"`
	State string `json:"state"`
	Flow  string `json:"flow"`
}

// Exchange is POST /auth/zer0/exchange {code, state, flow}: same response as /auth/login.
func (h *Zer0AuthHandler) Exchange(w http.ResponseWriter, r *http.Request) {
	if !h.enabled() {
		writeError(w, http.StatusNotFound, "not_found", "zer0_disabled", "Sign in with Google is not configured")
		return
	}
	var req zer0ExchangeReq
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil || req.Code == "" || req.State == "" || req.Flow == "" {
		writeError(w, http.StatusBadRequest, "validation_error", "missing_fields", "code, state and flow are required")
		return
	}
	ctx := r.Context()
	f, err := zer0.OpenFlow(h.auth.jwtSecret, req.Flow, h.now())
	if err != nil {
		writeError(w, http.StatusBadRequest, "auth_error", "invalid_flow", "Sign-in expired or was started elsewhere; try again")
		return
	}
	if !constantEq(f.State, req.State) {
		slog.Warn("zer0: state mismatch")
		writeError(w, http.StatusBadRequest, "auth_error", "state_mismatch", "Sign-in state did not match; try again")
		return
	}
	idToken, err := h.prov.Exchange(ctx, h.cfg.ClientID, h.cfg.ClientSecret, req.Code, h.cfg.RedirectURL, f.Verifier)
	if err != nil {
		slog.Warn("zer0: code exchange failed", "error", err.Error())
		writeError(w, http.StatusBadGateway, "auth_error", "code_exchange_failed", "Zer0 did not accept the sign-in; try again")
		return
	}
	c, err := h.prov.VerifyIDToken(ctx, idToken, h.cfg.ClientID, f.Nonce)
	if err != nil {
		slog.Warn("zer0: id token rejected", "error", err.Error())
		code := "invalid_id_token"
		if errors.Is(err, zer0.ErrNonceMismatch) {
			code = "nonce_mismatch"
		}
		writeError(w, http.StatusUnauthorized, "auth_error", code, "Your Zer0 sign-in could not be verified; try again")
		return
	}
	if c.Email == "" || c.EmailVerified == nil || !*c.EmailVerified {
		h.deny(w, c, http.StatusForbidden, "email_unverified", "Your Google email is not verified")
		return
	}
	orgID, ok := h.cfg.OrgForTenant(c.Tenant)
	if !ok {
		h.deny(w, c, http.StatusForbidden, "tenant_not_mapped", "router0 is not set up for "+c.Tenant+". Ask a Zer0 admin.")
		return
	}
	orgRole := zer0.OrgRoleFor(c.Roles)
	if orgRole == "" {
		h.deny(w, c, http.StatusForbidden, "no_access", "You don't have access to router0 in "+c.Tenant+". Ask a Zer0 admin.")
		return
	}
	u, err := orgs.ProvisionZer0User(ctx, h.pool, orgs.Zer0Identity{Tenant: c.Tenant, Sub: c.Subject, Email: c.Email, OrgID: orgID, OrgRole: orgRole})
	switch {
	case errors.Is(err, orgs.ErrUserDisabled):
		h.deny(w, c, http.StatusForbidden, "account_disabled", "Account is disabled")
		return
	case errors.Is(err, orgs.ErrOtherOrg):
		h.deny(w, c, http.StatusConflict, "org_conflict", "Your router0 account belongs to another org. Ask a router0 admin.")
		return
	case errors.Is(err, orgs.ErrIdentityConflict):
		h.deny(w, c, http.StatusConflict, "identity_conflict", "This email is linked to a different Zer0 account. Ask a router0 admin.")
		return
	case errors.Is(err, orgs.ErrOrgNotFound):
		slog.Error("zer0: mapped org does not exist", "tenant", c.Tenant, "org_id", orgID)
		h.deny(w, c, http.StatusForbidden, "tenant_not_mapped", "router0 is not set up for "+c.Tenant+". Ask a Zer0 admin.")
		return
	case err != nil:
		slog.Error("zer0: provision user failed", "error", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "db_error", "Failed to sign in")
		return
	}
	slog.Info("zer0: signed in", "sub", c.Subject, "tenant", c.Tenant, "user_id", u.ID, "org_id", u.Org.ID, "org_role", u.Org.Role, "created", u.Created)
	h.auth.writeSession(w, u.ID, u.Email, u.Role, u.Status, &orgJSON{ID: u.Org.ID, Name: u.Org.Name, Role: u.Org.Role})
}

func (h *Zer0AuthHandler) deny(w http.ResponseWriter, c *zer0.Claims, status int, code, msg string) {
	slog.Info("zer0: sign-in refused", "sub", c.Subject, "tenant", c.Tenant, "reason", code)
	writeError(w, status, "forbidden", code, msg)
}

func constantEq(a, b string) bool { return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1 }
