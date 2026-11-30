package mcp

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/zer0-router/zer0/internal/catalog"
	"github.com/zer0-router/zer0/internal/keys"
	"github.com/zer0-router/zer0/internal/testutil/testdb"
)

func TestPGStoreUsageScopedToOrg(t *testing.T) {
	dsn := os.Getenv("DATABASE_URL")
	if dsn == "" {
		t.Skip("DATABASE_URL not set")
	}
	testdb.Migrate(t, dsn)
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)

	mk := func() (orgID, tokID string) {
		orgID, tokID = uuid.NewString(), uuid.NewString()
		must(t, pool, `INSERT INTO orgs (id, name) VALUES ($1,$2)`, orgID, "mcp-"+orgID)
		must(t, pool, `INSERT INTO service_tokens (id, org_id, name, token_prefix, token_hash) VALUES ($1,$2,'billing-app','p',$3)`, tokID, orgID, "h-"+tokID)
		t.Cleanup(func() { _, _ = pool.Exec(ctx, `DELETE FROM orgs WHERE id=$1`, orgID) })
		return
	}
	a, atok := mk()
	b, btok := mk()
	ins := func(org, tok, model, status string, cost float64) {
		must(t, pool, `INSERT INTO request_metadata (zer0_request_id, org_id, service_token_id, provider, model, canonical_model,
			status, input_tokens, output_tokens, estimated_cost_usd) VALUES ($1,$2,$3,'groq',$4,$4,$5,10,5,$6)`,
			uuid.NewString(), org, tok, model, status, cost)
	}
	ins(a, atok, "m1", "success", 1.5)
	ins(a, atok, "m1", "error", 0.5)
	ins(a, atok, "m2", "success", 0.25)
	ins(b, btok, "other", "success", 99)

	st := NewPGStore(pool, catalog.NewRepository(pool), keys.NewRepository(pool))
	now := time.Now().UTC()
	res, err := st.Usage(ctx, a, now.Add(-time.Hour), now.Add(time.Hour), "model", 1)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Rows) != 1 || res.Rows[0].Key != "m1" || res.Rows[0].Requests != 2 || res.Rows[0].Errors != 1 || !res.Truncated {
		t.Fatalf("rows: %+v", res)
	}
	if res.Total.Requests != 3 || res.Total.EstimatedCostUSD != 2.25 {
		t.Fatalf("total: %+v", res.Total)
	}
	res, err = st.Usage(ctx, a, now.Add(-time.Hour), now.Add(time.Hour), "token", 10)
	if err != nil || len(res.Rows) != 1 || res.Rows[0].Key != "billing-app" {
		t.Fatalf("token group: %+v %v", res, err)
	}
	if _, err := st.Keys(ctx, a); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Models(ctx, a, "x"); err != nil {
		t.Fatal(err)
	}
}

func must(t *testing.T, p *pgxpool.Pool, sql string, args ...any) {
	t.Helper()
	if _, err := p.Exec(context.Background(), sql, args...); err != nil {
		t.Fatal(err)
	}
}
