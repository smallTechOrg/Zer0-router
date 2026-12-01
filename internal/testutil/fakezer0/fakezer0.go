// Package fakezer0 is a local fake Zer0 issuer for tests: an RSA key generated in
// the test, OIDC discovery, JWKS, a scriptable token endpoint and a token minter.
package fakezer0

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// TokenRequest is what the fake token endpoint received.
type TokenRequest struct {
	ClientID, ClientSecret                     string
	GrantType, Code, RedirectURI, CodeVerifier string
}

// Issuer is a running fake Zer0.
type Issuer struct {
	*httptest.Server
	URL string

	mu          sync.Mutex
	keys        map[string]*rsa.PrivateKey
	kid         string
	JWKSFetches atomic.Int64

	// TokenHandler answers POST /token. Default: 500.
	TokenHandler func(TokenRequest) (status int, body any)
}

// New starts a fake issuer with one RSA key ("k1").
func New(t testing.TB) *Issuer {
	t.Helper()
	is := &Issuer{keys: map[string]*rsa.PrivateKey{}}
	is.AddKey(t, "k1")
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]any{
			"issuer":                 is.URL,
			"authorization_endpoint": is.URL + "/authorize",
			"token_endpoint":         is.URL + "/token",
			"jwks_uri":               is.URL + "/.well-known/jwks.json",
		})
	})
	mux.HandleFunc("/.well-known/jwks.json", func(w http.ResponseWriter, r *http.Request) {
		is.JWKSFetches.Add(1)
		is.mu.Lock()
		defer is.mu.Unlock()
		var keys []map[string]any
		for kid, k := range is.keys {
			keys = append(keys, map[string]any{
				"kty": "RSA", "kid": kid, "use": "sig", "alg": "RS256",
				"n": base64.RawURLEncoding.EncodeToString(k.N.Bytes()),
				"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(k.E)).Bytes()),
			})
		}
		writeJSON(w, 200, map[string]any{"keys": keys})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.ParseForm() != nil {
			writeJSON(w, 400, map[string]any{"error": "invalid_request"})
			return
		}
		id, sec, _ := r.BasicAuth()
		req := TokenRequest{ClientID: id, ClientSecret: sec, GrantType: r.PostForm.Get("grant_type"), Code: r.PostForm.Get("code"),
			RedirectURI: r.PostForm.Get("redirect_uri"), CodeVerifier: r.PostForm.Get("code_verifier")}
		is.mu.Lock()
		h := is.TokenHandler
		is.mu.Unlock()
		if h == nil {
			writeJSON(w, 500, map[string]any{"error": "server_error"})
			return
		}
		status, body := h(req)
		writeJSON(w, status, body)
	})
	is.Server = httptest.NewServer(mux)
	is.URL = is.Server.URL
	t.Cleanup(is.Server.Close)
	return is
}

// SetTokenHandler replaces the token endpoint behaviour.
func (is *Issuer) SetTokenHandler(h func(TokenRequest) (int, any)) {
	is.mu.Lock()
	is.TokenHandler = h
	is.mu.Unlock()
}

// AddKey generates a key with kid, publishes it in the JWKS and makes it the signing key.
func (is *Issuer) AddKey(t testing.TB, kid string) *rsa.PrivateKey {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	is.mu.Lock()
	is.keys[kid], is.kid = k, kid
	is.mu.Unlock()
	return k
}

// Claims builds a claim set; override fields as needed before Sign.
func (is *Issuer) Claims(aud string, now time.Time) jwt.MapClaims {
	return jwt.MapClaims{
		"iss": is.URL, "aud": aud, "sub": "u_test", "email": "pat@smalltech.in", "name": "Pat",
		"tenant": "smalltech", "roles": []string{"viewer"}, "typ": "zer0-identity",
		"iat": now.Unix(), "exp": now.Add(300 * time.Second).Unix(), "jti": "j1",
	}
}

// Sign signs claims RS256 with the current key.
func (is *Issuer) Sign(t testing.TB, c jwt.MapClaims) string {
	is.mu.Lock()
	kid, k := is.kid, is.keys[is.kid]
	is.mu.Unlock()
	return SignWith(t, k, kid, c)
}

// SignWith signs claims with an arbitrary key and kid (bad-signature tests).
func SignWith(t testing.TB, k *rsa.PrivateKey, kid string, c jwt.MapClaims) string {
	t.Helper()
	tok := jwt.NewWithClaims(jwt.SigningMethodRS256, c)
	tok.Header["kid"] = kid
	s, err := tok.SignedString(k)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
