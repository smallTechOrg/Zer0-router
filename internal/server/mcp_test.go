package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/zer0-router/zer0/internal/mcp"
	"github.com/zer0-router/zer0/internal/testutil/testdb"
)

func TestMCPRoute(t *testing.T) {
	dsn := os.Getenv("DATABASE_URL")
	if dsn == "" {
		t.Skip("DATABASE_URL not set")
	}
	testdb.Migrate(t, dsn)
	pool, err := pgxpool.New(context.Background(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	app := Build(Deps{Pool: pool, JWTSecret: "s", MCP: &mcp.Config{Tokens: []string{"t"}, OrgID: "00000000-0000-0000-0000-000000000001"}})
	t.Cleanup(func() { _ = app.Close(context.Background()) })

	do := func(method, tok string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
		if tok != "" {
			r.Header.Set("Authorization", "Bearer "+tok)
		}
		w := httptest.NewRecorder()
		app.Handler.ServeHTTP(w, r)
		return w
	}
	if w := do(http.MethodPost, ""); w.Code != 401 {
		t.Errorf("no token: %d", w.Code)
	}
	if w := do(http.MethodGet, "t"); w.Code != 405 {
		t.Errorf("GET: %d", w.Code)
	}
	if w := do(http.MethodPost, "t"); w.Code != 200 || !strings.Contains(w.Body.String(), "get_usage") {
		t.Errorf("list: %d %s", w.Code, w.Body.String())
	}
}
