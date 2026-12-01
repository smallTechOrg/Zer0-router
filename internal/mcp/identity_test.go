package mcp

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/zer0-router/zer0/internal/testutil/fakezer0"
	"github.com/zer0-router/zer0/internal/zer0"
)

// postIdentity sends a tools/call (or other method) with the MCP bearer token and an optional X-Zer0-Identity.
func postIdentity(s *Server, identity, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer tok-a")
	if identity != "" {
		req.Header.Set(zer0.HeaderName, identity)
	}
	w := httptest.NewRecorder()
	s.ServeHTTP(w, req)
	return w
}

func TestIdentityOnToolCalls(t *testing.T) {
	is := fakezer0.New(t)
	prov := zer0.NewProvider(is.URL, nil)
	prov.MinRefetch = 0
	cfg := zer0.Config{Issuer: is.URL, TenantOrgs: map[string]string{"smalltech": org, "acme": "22222222-2222-2222-2222-222222222222"}}
	mk := func(require bool) (*Server, *fakeStore) {
		c := cfg
		c.RequireIdentity = require
		st := &fakeStore{}
		return New(Config{Tokens: []string{"tok-a"}, OrgID: org, Identity: &zer0.Gate{Provider: prov, Config: c, OrgID: org}}, st), st
	}
	now := time.Now()
	sign := func(mut func(map[string]any)) string {
		c := is.Claims(zer0.AgentName, now)
		if mut != nil {
			mut(c)
		}
		return is.Sign(t, c)
	}
	other, _ := rsa.GenerateKey(rand.Reader, 2048)
	callBody := `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"get_usage","arguments":{}}}`

	type tc struct {
		name     string
		require  bool
		identity string
		allowed  bool
		reason   string
	}
	cases := []tc{
		{"valid viewer", false, sign(nil), true, ""},
		{"valid admin", true, sign(func(c map[string]any) { c["roles"] = []string{"admin"} }), true, ""},
		{"wrong aud", false, sign(func(c map[string]any) { c["aud"] = "sales0" }), false, zer0.ReasonInvalid},
		{"wrong iss", false, sign(func(c map[string]any) { c["iss"] = "https://not-zer0.example" }), false, zer0.ReasonInvalid},
		{"expired", false, sign(func(c map[string]any) {
			c["iat"] = now.Add(-20 * time.Minute).Unix()
			c["exp"] = now.Add(-16 * time.Minute).Unix()
		}), false, zer0.ReasonInvalid},
		{"bad signature", false, fakezer0.SignWith(t, other, "k1", is.Claims(zer0.AgentName, now)), false, zer0.ReasonInvalid},
		{"wrong tenant", false, sign(func(c map[string]any) { c["tenant"] = "nobody" }), false, "router0 is not set up for tenant nobody. Ask a Zer0 admin."},
		{"tenant mapped to another org", false, sign(func(c map[string]any) { c["tenant"] = "acme" }), false, "router0 is not set up for tenant acme. Ask a Zer0 admin."},
		{"missing role", false, sign(func(c map[string]any) { c["roles"] = []string{} }), false, zer0.ReasonNoAccess},
		{"no header, not required", false, "", true, ""},
		{"no header, required", true, "", false, zer0.ReasonMissing},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s, st := mk(c.require)
			w := postIdentity(s, c.identity, callBody)
			if w.Code != 200 {
				t.Fatalf("HTTP %d", w.Code)
			}
			m := decodeBody(t, w)
			if m["error"] != nil {
				t.Fatalf("refusal must be a tool result, got JSON-RPC error %v", m["error"])
			}
			res := m["result"].(map[string]any)
			if c.allowed {
				if res["isError"] == true || st.storeCalls != 1 {
					t.Fatalf("want allowed: %v (store calls %d)", res, st.storeCalls)
				}
				return
			}
			if res["isError"] != true || st.storeCalls != 0 {
				t.Fatalf("want refused: %v (store calls %d)", res, st.storeCalls)
			}
			if txt := res["content"].([]any)[0].(map[string]any)["text"]; txt != c.reason {
				t.Fatalf("reason %q, want %q", txt, c.reason)
			}
		})
	}

	// Unknown kid after key rotation: refetched once, accepted.
	s, _ := mk(true)
	is.AddKey(t, "k-rotated")
	before := is.JWKSFetches.Load()
	if r := decodeBody(t, postIdentity(s, sign(nil), callBody))["result"].(map[string]any); r["isError"] == true {
		t.Fatalf("rotated kid refused: %v", r)
	}
	if is.JWKSFetches.Load() != before+1 {
		t.Fatalf("expected exactly one JWKS refetch, got %d", is.JWKSFetches.Load()-before)
	}

	// tools/list stays unfiltered even when identity is required and absent.
	s, _ = mk(true)
	if m := decodeBody(t, postIdentity(s, "", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)); m["result"] == nil {
		t.Fatalf("tools/list: %v", m)
	}
}

func TestIdentityNotConfigured(t *testing.T) {
	is := fakezer0.New(t)
	s := New(Config{Tokens: []string{"tok-a"}, OrgID: org}, &fakeStore{}) // Identity nil
	body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"list_models","arguments":{}}}`
	if r := decodeBody(t, postIdentity(s, "", body))["result"].(map[string]any); r["isError"] == true {
		t.Fatalf("legacy call refused: %v", r)
	}
	tok := is.Sign(t, is.Claims(zer0.AgentName, time.Now()))
	r := decodeBody(t, postIdentity(s, tok, body))["result"].(map[string]any)
	if r["isError"] != true || r["content"].([]any)[0].(map[string]any)["text"] != zer0.ReasonNotConfigured {
		t.Fatalf("header without issuer must be refused: %v", r)
	}
}

func TestIdentityNeverLogged(t *testing.T) {
	var buf bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&buf, nil)))
	t.Cleanup(func() { slog.SetDefault(old) })

	is := fakezer0.New(t)
	prov := zer0.NewProvider(is.URL, nil)
	gate := &zer0.Gate{Provider: prov, Config: zer0.Config{Issuer: is.URL, TenantOrgs: map[string]string{"smalltech": org}}, OrgID: org}
	s := New(Config{Tokens: []string{"tok-a"}, OrgID: org, Identity: gate}, &fakeStore{})
	good := is.Sign(t, is.Claims(zer0.AgentName, time.Now()))
	c := is.Claims("wrong", time.Now())
	bad := is.Sign(t, c)
	body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"list_models","arguments":{}}}`
	postIdentity(s, good, body)
	postIdentity(s, bad, body)
	logs := buf.String()
	for _, tok := range []string{good, bad} {
		if strings.Contains(logs, tok) || strings.Contains(logs, strings.Split(tok, ".")[2]) {
			t.Fatal("token appears in logs")
		}
	}
	var sawAllow, sawDeny bool
	for _, line := range strings.Split(strings.TrimSpace(logs), "\n") {
		var m map[string]any
		_ = json.Unmarshal([]byte(line), &m)
		if m["decision"] == "allow" && m["sub"] == "u_test" && m["tenant"] == "smalltech" && m["tool"] == "list_models" {
			sawAllow = true
		}
		if m["decision"] == "deny" {
			sawDeny = true
		}
	}
	if !sawAllow || !sawDeny {
		t.Fatalf("decision logs missing:\n%s", logs)
	}
}
