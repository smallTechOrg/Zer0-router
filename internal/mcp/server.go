// Package mcp is router0's read-only Model Context Protocol server, used by the
// Zer0 master agent to ask about models, usage, spend and credits.
//
// Transport: Streamable HTTP, stateless, JSON responses only (POST /mcp). Auth is a
// dedicated bearer token (ROUTER0_MCP_TOKEN), separate from r0-sk-... service
// tokens, bound to exactly one org (ROUTER0_MCP_ORG). Nothing here mutates state
// and no tool ever returns provider keys or token values.
package mcp

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/zer0-router/zer0/internal/zer0"
)

const (
	defaultProtocol = "2025-06-18"
	maxBody         = 1 << 20
)

var knownProtocols = map[string]bool{"2025-06-18": true, "2025-03-26": true}

// Config is the server's static configuration.
type Config struct {
	// Tokens are the accepted bearer tokens. Empty = server disabled (401 always).
	Tokens []string
	// OrgID is the single org every tool call is scoped to.
	OrgID string
	// DashboardURL is the dashboard's public base URL (e.g. https://router0.example.com).
	// When set, every tool result carries an absolute `url` to the matching page.
	DashboardURL string
	// Identity checks the X-Zer0-Identity header on tool calls (Zer0 identity
	// contract A). Every tool call needs a valid identity; nil refuses them all.
	// Production uses *zer0.Gate.
	Identity IdentityChecker
}

// IdentityChecker decides whether one tool call may run (implemented by *zer0.Gate).
type IdentityChecker interface {
	Check(ctx context.Context, header, tool, minRole string) zer0.Decision
}

// ConfigFromEnv reads ROUTER0_MCP_TOKEN (comma-separated), ROUTER0_MCP_ORG and the
// optional ROUTER0_DASHBOARD_URL.
// No token means disabled with no error; a token without an org is an error.
func ConfigFromEnv(getenv func(string) string) (Config, error) {
	var c Config
	for _, t := range strings.Split(getenv("ROUTER0_MCP_TOKEN"), ",") {
		if t = strings.TrimSpace(t); t != "" {
			c.Tokens = append(c.Tokens, t)
		}
	}
	c.OrgID = strings.TrimSpace(getenv("ROUTER0_MCP_ORG"))
	c.DashboardURL = strings.TrimSpace(getenv("ROUTER0_DASHBOARD_URL"))
	if len(c.Tokens) > 0 && c.OrgID == "" {
		return Config{}, errors.New("ROUTER0_MCP_ORG is required when ROUTER0_MCP_TOKEN is set")
	}
	return c, nil
}

// Server is the http.Handler for /mcp.
type Server struct {
	cfg    Config
	tools  []tool
	hashes [][32]byte
}

// New builds the server over a data store.
func New(cfg Config, store Store) *Server {
	s := &Server{cfg: cfg, tools: buildTools(store, newLinks(cfg.DashboardURL))}
	for _, t := range cfg.Tokens {
		s.hashes = append(s.hashes, sha256.Sum256([]byte(t)))
	}
	return s
}

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeRPCError(w http.ResponseWriter, status int, id json.RawMessage, code int, msg string) {
	if len(id) == 0 {
		id = json.RawMessage("null")
	}
	writeJSON(w, status, map[string]any{"jsonrpc": "2.0", "id": id, "error": rpcError{code, msg}})
}

func (s *Server) authorized(r *http.Request) bool {
	if len(s.hashes) == 0 || s.cfg.OrgID == "" {
		return false
	}
	h := r.Header.Get("Authorization")
	if len(h) < 8 || !strings.EqualFold(h[:7], "bearer ") {
		return false
	}
	got := sha256.Sum256([]byte(strings.TrimSpace(h[7:])))
	ok := 0
	for _, want := range s.hashes { // hash both sides: constant time regardless of length; check all
		ok |= subtle.ConstantTimeCompare(got[:], want[:])
	}
	return ok == 1
}

// ServeHTTP handles POST /mcp.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		writeRPCError(w, http.StatusMethodNotAllowed, nil, -32601, "method not allowed; use POST")
		return
	}
	if !s.authorized(r) {
		w.Header().Set("WWW-Authenticate", `Bearer realm="router0-mcp"`)
		writeRPCError(w, http.StatusUnauthorized, nil, -32001, "unauthorized")
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxBody+1))
	if err != nil || len(body) > maxBody {
		writeRPCError(w, http.StatusBadRequest, nil, -32700, "unreadable or too large body")
		return
	}
	if t := strings.TrimSpace(string(body)); strings.HasPrefix(t, "[") {
		writeRPCError(w, http.StatusBadRequest, nil, -32600, "batches are not supported")
		return
	}
	var req rpcRequest
	if err := json.Unmarshal(body, &req); err != nil || req.Method == "" {
		writeRPCError(w, http.StatusBadRequest, nil, -32700, "invalid JSON-RPC request")
		return
	}
	isNotification := len(req.ID) == 0
	if isNotification {
		w.WriteHeader(http.StatusAccepted)
		return
	}
	switch req.Method {
	case "initialize":
		var p struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		_ = json.Unmarshal(req.Params, &p)
		pv := defaultProtocol
		if knownProtocols[p.ProtocolVersion] {
			pv = p.ProtocolVersion
		}
		s.result(w, req.ID, map[string]any{
			"protocolVersion": pv,
			"capabilities":    map[string]any{"tools": map[string]any{}},
			"serverInfo":      map[string]any{"name": "router0", "version": "1.0.0"},
			"instructions":    "router0 is the LLM gateway. Read-only: models, providers, usage and spend (by model, app/service-token name, provider, day or hour), errors, failovers, latency, credits and run-out estimates for one org. Results link to the router0 dashboard.",
		})
	case "ping":
		s.result(w, req.ID, map[string]any{})
	case "tools/list":
		list := make([]map[string]any, 0, len(s.tools))
		for _, t := range s.tools {
			list = append(list, map[string]any{
				"name": t.Name, "description": t.Description, "inputSchema": t.InputSchema,
				"annotations": map[string]any{"readOnlyHint": true},
			})
		}
		s.result(w, req.ID, map[string]any{"tools": list})
	case "tools/call":
		s.call(w, r, req)
	default:
		writeRPCError(w, http.StatusOK, req.ID, -32601, "method not found: "+req.Method)
	}
}

func (s *Server) result(w http.ResponseWriter, id json.RawMessage, result any) {
	writeJSON(w, http.StatusOK, map[string]any{"jsonrpc": "2.0", "id": id, "result": result})
}

func (s *Server) call(w http.ResponseWriter, r *http.Request, req rpcRequest) {
	var p struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
	}
	if err := json.Unmarshal(req.Params, &p); err != nil || p.Name == "" {
		writeRPCError(w, http.StatusOK, req.ID, -32602, "invalid params: name is required")
		return
	}
	var t *tool
	for i := range s.tools {
		if s.tools[i].Name == p.Name {
			t = &s.tools[i]
		}
	}
	if t == nil {
		writeRPCError(w, http.StatusOK, req.ID, -32602, "unknown tool: "+p.Name)
		return
	}
	// Every tool is read-only, so each needs at least the Zer0 role viewer.
	// A refusal is a tool result (isError), not a JSON-RPC error.
	identity := s.cfg.Identity
	if identity == nil {
		identity = (*zer0.Gate)(nil) // refuses every call
	}
	if d := identity.Check(r.Context(), r.Header.Get(zer0.HeaderName), t.Name, zer0.RoleViewer); !d.Allowed {
		s.result(w, req.ID, map[string]any{"isError": true, "content": []map[string]any{{"type": "text", "text": d.Reason}}})
		return
	}
	out, err := t.Run(r.Context(), s.cfg.OrgID, p.Arguments)
	if err != nil {
		var ue userError
		msg := "internal error"
		if errors.As(err, &ue) {
			msg = ue.Error()
		}
		s.result(w, req.ID, map[string]any{"isError": true, "content": []map[string]any{{"type": "text", "text": msg}}})
		return
	}
	text, _ := json.Marshal(out)
	s.result(w, req.ID, map[string]any{
		"content":           []map[string]any{{"type": "text", "text": string(text)}},
		"structuredContent": out,
	})
}

// userError is an error whose message is safe to show the model (bad arguments etc.).
type userError string

func (e userError) Error() string { return string(e) }
