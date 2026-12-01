package handlers

import (
	"encoding/json"
	"errors"
	"net/http"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/zer0-router/zer0/internal/auth"
	"github.com/zer0-router/zer0/internal/orgs"
)

// AuthHandler serves router0's own dashboard session (refresh, logout, me). The
// only way to get a session is "Sign in with Google" via Zer0 (Zer0AuthHandler).
type AuthHandler struct {
	pool      *pgxpool.Pool
	orgs      *orgs.Repository
	jwtSecret string
}

func NewAuthHandler(pool *pgxpool.Pool, jwtSecret string) *AuthHandler {
	return &AuthHandler{pool: pool, orgs: orgs.NewRepository(pool), jwtSecret: jwtSecret}
}

type orgJSON struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Role string `json:"role"`
}

// writeSession issues router0's own access + refresh tokens after a Zer0 sign-in
// and writes the sign-in response.
func (h *AuthHandler) writeSession(w http.ResponseWriter, userID, email, role, status string, orgOut *orgJSON) {
	orgID := ""
	if orgOut != nil {
		orgID = orgOut.ID
	}
	accessToken, err := auth.IssueAccessToken(h.jwtSecret, userID, email, role, orgID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "jwt_failed", "Failed to issue token")
		return
	}
	refreshToken, err := auth.IssueRefreshToken(h.jwtSecret, userID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "jwt_failed", "Failed to issue refresh token")
		return
	}

	http.SetCookie(w, &http.Cookie{
		Name:     "refresh_token",
		Value:    refreshToken,
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		Path:     "/auth/refresh",
		MaxAge:   7 * 24 * 3600,
	})
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"access_token":  accessToken,
		"refresh_token": refreshToken,
		"user": map[string]interface{}{
			"id":     userID,
			"email":  email,
			"role":   role,
			"status": status,
		},
		"org": orgOut,
	})
}

func (h *AuthHandler) Logout(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{
		Name:     "refresh_token",
		Value:    "",
		HttpOnly: true,
		MaxAge:   -1,
		Path:     "/auth/refresh",
	})
	w.WriteHeader(http.StatusNoContent)
}

func (h *AuthHandler) Refresh(w http.ResponseWriter, r *http.Request) {
	cookie, err := r.Cookie("refresh_token")
	if err != nil {
		writeError(w, http.StatusUnauthorized, "auth_error", "missing_refresh_token", "Missing refresh token")
		return
	}
	userID, err := auth.ValidateRefreshToken(h.jwtSecret, cookie.Value)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "auth_error", "invalid_refresh_token", "Invalid or expired refresh token")
		return
	}
	var email, role, status string
	err = h.pool.QueryRow(r.Context(), `SELECT email, role, status FROM users WHERE id = $1`, userID).Scan(&email, &role, &status)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "auth_error", "user_not_found", "User not found")
		return
	}
	if status == "disabled" {
		writeError(w, http.StatusForbidden, "forbidden", "account_disabled", "Account is disabled")
		return
	}
	orgID := ""
	if o, err := h.orgs.GetForUser(r.Context(), userID); err == nil {
		orgID = o.ID
	}
	accessToken, err := auth.IssueAccessToken(h.jwtSecret, userID, email, role, orgID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "jwt_failed", "Failed to issue token")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{"access_token": accessToken})
}

func (h *AuthHandler) Me(w http.ResponseWriter, r *http.Request) {
	userID := auth.UserIDFromCtx(r.Context())
	var email, role, status string
	err := h.pool.QueryRow(r.Context(),
		`SELECT email, role, status FROM users WHERE id = $1`, userID,
	).Scan(&email, &role, &status)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "db_error", "Failed to fetch user")
		return
	}
	var orgOut *orgJSON
	if o, err := h.orgs.GetForUser(r.Context(), userID); err == nil {
		orgOut = &orgJSON{ID: o.ID, Name: o.Name, Role: o.Role}
	} else if !errors.Is(err, orgs.ErrNoOrg) {
		writeError(w, http.StatusInternalServerError, "internal_error", "db_error", "Failed to load org")
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"id":     userID,
		"email":  email,
		"role":   role,
		"status": status,
		"org":    orgOut,
	})
}
