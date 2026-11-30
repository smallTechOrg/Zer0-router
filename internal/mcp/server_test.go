package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type fakeStore struct {
	gotOrg string
	err    error
}

func (f *fakeStore) Models(_ context.Context, org, q string) ([]ModelInfo, error) {
	f.gotOrg = org
	if f.err != nil {
		return nil, f.err
	}
	return []ModelInfo{{ID: "b-model", Providers: []string{"groq"}}, {ID: "a-model", Providers: []string{"openrouter"}}}, nil
}

func (f *fakeStore) Keys(_ context.Context, org string) ([]KeyInfo, error) {
	f.gotOrg = org
	rem := 4.5
	return []KeyInfo{
		{Provider: "openrouter", Label: "main", Status: "active", MonthSpendUSD: 1.5, BalanceStatus: "ok", RemainingUSD: &rem},
		{Provider: "openrouter", Label: "bad", Status: "error", MonthSpendUSD: 0.5},
		{Provider: "groq", Label: "g", Status: "active"},
	}, nil
}

func (f *fakeStore) Usage(_ context.Context, org string, from, to time.Time, groupBy string, limit int) (UsageResult, error) {
	f.gotOrg = org
	return UsageResult{Rows: []UsageRow{{Key: "m", Requests: 2, EstimatedCostUSD: 1}}, Total: UsageRow{Key: "total", Requests: 2, EstimatedCostUSD: 1}}, nil
}

const org = "11111111-1111-1111-1111-111111111111"

func newSrv(st *fakeStore) *Server {
	return New(Config{Tokens: []string{"tok-a", "tok-b"}, OrgID: org}, st)
}

func post(s *Server, token, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(body))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	w := httptest.NewRecorder()
	s.ServeHTTP(w, req)
	return w
}

func decodeBody(t *testing.T, w *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &m); err != nil {
		t.Fatalf("body %q: %v", w.Body.String(), err)
	}
	return m
}

func TestAuth(t *testing.T) {
	s := newSrv(&fakeStore{})
	body := `{"jsonrpc":"2.0","id":1,"method":"ping"}`
	for name, tok := range map[string]string{"missing": "", "wrong": "nope", "prefix": "tok-"} {
		w := post(s, tok, body)
		if w.Code != 401 {
			t.Errorf("%s: code %d", name, w.Code)
		}
		if m := decodeBody(t, w); m["error"] == nil || m["jsonrpc"] != "2.0" {
			t.Errorf("%s: want JSON-RPC error body, got %v", name, m)
		}
	}
	for _, tok := range []string{"tok-a", "tok-b"} {
		if w := post(s, tok, body); w.Code != 200 {
			t.Errorf("%s: code %d", tok, w.Code)
		}
	}
	// service tokens are not accepted
	if w := post(s, "r0-sk-abc", body); w.Code != 401 {
		t.Errorf("service token: %d", w.Code)
	}
}

func TestDisabledWhenNoToken(t *testing.T) {
	for _, cfg := range []Config{{}, {OrgID: org}, {Tokens: []string{"x"}}} {
		s := New(cfg, &fakeStore{})
		if w := post(s, "x", `{"jsonrpc":"2.0","id":1,"method":"ping"}`); w.Code != 401 {
			t.Errorf("cfg %+v: %d", cfg, w.Code)
		}
		if w := post(s, "", `{"jsonrpc":"2.0","id":1,"method":"ping"}`); w.Code != 401 {
			t.Errorf("cfg %+v empty bearer: %d", cfg, w.Code)
		}
	}
}

func TestConfigFromEnv(t *testing.T) {
	env := func(m map[string]string) func(string) string { return func(k string) string { return m[k] } }
	if c, err := ConfigFromEnv(env(nil)); err != nil || len(c.Tokens) != 0 {
		t.Fatalf("unset: %v %v", c, err)
	}
	if _, err := ConfigFromEnv(env(map[string]string{"ROUTER0_MCP_TOKEN": "a"})); err == nil {
		t.Fatal("token without org must error")
	}
	c, err := ConfigFromEnv(env(map[string]string{"ROUTER0_MCP_TOKEN": " a, b ,", "ROUTER0_MCP_ORG": org}))
	if err != nil || len(c.Tokens) != 2 || c.Tokens[1] != "b" {
		t.Fatalf("%v %v", c, err)
	}
}

func TestMethodNotAllowed(t *testing.T) {
	s := newSrv(&fakeStore{})
	w := httptest.NewRecorder()
	s.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/mcp", nil))
	if w.Code != 405 {
		t.Fatalf("%d", w.Code)
	}
}

func TestInitialize(t *testing.T) {
	s := newSrv(&fakeStore{})
	for in, want := range map[string]string{"2025-03-26": "2025-03-26", "2025-06-18": "2025-06-18", "1999-01-01": "2025-06-18"} {
		w := post(s, "tok-a", `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"`+in+`"}}`)
		res := decodeBody(t, w)["result"].(map[string]any)
		if res["protocolVersion"] != want {
			t.Errorf("%s -> %v", in, res["protocolVersion"])
		}
		if _, ok := res["capabilities"].(map[string]any)["tools"]; !ok {
			t.Error("no tools capability")
		}
		if res["serverInfo"].(map[string]any)["name"] != "router0" {
			t.Error("serverInfo")
		}
		if w.Header().Get("Mcp-Session-Id") != "" {
			t.Error("must be stateless")
		}
	}
	w := post(s, "tok-a", `{"jsonrpc":"2.0","method":"notifications/initialized"}`)
	if w.Code != 202 || w.Body.Len() != 0 {
		t.Fatalf("notification: %d %q", w.Code, w.Body.String())
	}
}

func TestBatchAndBadJSON(t *testing.T) {
	s := newSrv(&fakeStore{})
	if w := post(s, "tok-a", `[{"jsonrpc":"2.0","id":1,"method":"ping"}]`); w.Code != 400 {
		t.Errorf("batch: %d", w.Code)
	}
	if w := post(s, "tok-a", `{nope`); w.Code != 400 {
		t.Errorf("bad json: %d", w.Code)
	}
	w := post(s, "tok-a", `{"jsonrpc":"2.0","id":9,"method":"resources/list"}`)
	if e := decodeBody(t, w)["error"].(map[string]any); e["code"].(float64) != -32601 {
		t.Errorf("unknown method: %v", e)
	}
}

func TestToolsList(t *testing.T) {
	s := newSrv(&fakeStore{})
	res := decodeBody(t, post(s, "tok-a", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))["result"].(map[string]any)
	tools := res["tools"].([]any)
	names := map[string]bool{}
	for _, x := range tools {
		tl := x.(map[string]any)
		names[tl["name"].(string)] = true
		if tl["annotations"].(map[string]any)["readOnlyHint"] != true {
			t.Errorf("%v not readOnly", tl["name"])
		}
		sch := tl["inputSchema"].(map[string]any)
		if sch["type"] != "object" {
			t.Errorf("%v schema", tl["name"])
		}
		if tl["description"].(string) == "" {
			t.Errorf("%v no description", tl["name"])
		}
		props, _ := sch["properties"].(map[string]any)
		for _, injected := range []string{"audience", "conversation", "asker_slack_id", "org", "org_id"} {
			if _, bad := props[injected]; bad {
				t.Errorf("%v declares %s", tl["name"], injected)
			}
		}
	}
	for _, n := range []string{"list_models", "list_providers", "get_credits", "get_usage"} {
		if !names[n] {
			t.Errorf("missing %s", n)
		}
	}
}

func call(t *testing.T, s *Server, name, args string) map[string]any {
	t.Helper()
	w := post(s, "tok-a", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"`+name+`","arguments":`+args+`}}`)
	if w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
	m := decodeBody(t, w)
	if m["error"] != nil {
		return map[string]any{"rpcError": m["error"]}
	}
	return m["result"].(map[string]any)
}

func TestToolCallsHappy(t *testing.T) {
	st := &fakeStore{}
	s := newSrv(st)

	r := call(t, s, "list_models", `{}`)
	if r["isError"] == true {
		t.Fatal(r)
	}
	models := r["structuredContent"].(map[string]any)["models"].([]any)
	if models[0].(map[string]any)["id"] != "a-model" {
		t.Errorf("not sorted: %v", models)
	}
	if st.gotOrg != org {
		t.Errorf("org %q", st.gotOrg)
	}
	// text content equals structured JSON
	var fromText map[string]any
	_ = json.Unmarshal([]byte(r["content"].([]any)[0].(map[string]any)["text"].(string)), &fromText)
	if len(fromText["models"].([]any)) != 2 {
		t.Errorf("text: %v", fromText)
	}
	if got := call(t, s, "list_models", `{"limit":1}`)["structuredContent"].(map[string]any); got["truncated"] != true || got["total"].(float64) != 2 {
		t.Errorf("limit: %v", got)
	}

	p := call(t, s, "list_providers", `{}`)["structuredContent"].(map[string]any)["providers"].([]any)
	if len(p) != 2 || p[1].(map[string]any)["provider"] != "openrouter" || p[1].(map[string]any)["active_keys"].(float64) != 1 || p[1].(map[string]any)["month_spend_usd"].(float64) != 2 {
		t.Errorf("providers: %v", p)
	}
	if k := call(t, s, "get_credits", `{}`)["structuredContent"].(map[string]any)["keys"].([]any); len(k) != 3 {
		t.Errorf("credits: %v", k)
	}
	u := call(t, s, "get_usage", `{"period":"last_month","group_by":"token","limit":5}`)["structuredContent"].(map[string]any)
	if u["group_by"] != "token" || u["total"].(map[string]any)["requests"].(float64) != 2 {
		t.Errorf("usage: %v", u)
	}
	// no arguments at all is fine
	if r := call(t, s, "get_usage", `null`); r["isError"] == true {
		t.Errorf("defaults: %v", r)
	}
}

func TestToolCallErrors(t *testing.T) {
	st := &fakeStore{}
	s := newSrv(st)
	for name, c := range map[string][2]string{
		"bad period":  {"get_usage", `{"period":"forever"}`},
		"bad group":   {"get_usage", `{"group_by":"org"}`},
		"big limit":   {"get_usage", `{"limit":1000}`},
		"bad type":    {"list_models", `{"limit":"x"}`},
		"models big":  {"list_models", `{"limit":201}`},
		"unknown arg": {"list_models", `{"limit":3,"org_id":"x"}`},
	} {
		r := call(t, s, c[0], c[1])
		if name == "unknown arg" {
			// extra fields are ignored; org can never be chosen by the caller
			if r["isError"] == true || st.gotOrg != org {
				t.Errorf("%s: %v org=%s", name, r, st.gotOrg)
			}
			continue
		}
		if r["isError"] != true {
			t.Errorf("%s: want isError, got %v", name, r)
		}
	}
	if r := call(t, s, "nope", `{}`); r["rpcError"] == nil {
		t.Errorf("unknown tool: %v", r)
	}
	// store failure: isError, no internal detail leaked
	s = newSrv(&fakeStore{err: errors.New("pq: secret-host down")})
	r := call(t, s, "list_models", `{}`)
	if r["isError"] != true || strings.Contains(r["content"].([]any)[0].(map[string]any)["text"].(string), "secret-host") {
		t.Errorf("store error: %v", r)
	}
}

func TestPeriod(t *testing.T) {
	now := time.Date(2026, 3, 15, 10, 0, 0, 0, time.UTC)
	f, to, _ := period("last_month", now)
	if f.Month() != 2 || to.Month() != 3 || to.Day() != 1 {
		t.Errorf("%v %v", f, to)
	}
	f, _, _ = period("today", now)
	if f.Hour() != 0 || f.Day() != 15 {
		t.Errorf("%v", f)
	}
}
