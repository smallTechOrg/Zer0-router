package mcp

import (
	"context"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/zer0-router/zer0/internal/catalog"
	"github.com/zer0-router/zer0/internal/keys"
)

// PGStore is the Postgres-backed Store. It reuses the catalog and key
// repositories and only ever runs SELECTs.
type PGStore struct {
	pool    *pgxpool.Pool
	catalog *catalog.Repository
	keys    *keys.Repository
}

func NewPGStore(pool *pgxpool.Pool, c *catalog.Repository, k *keys.Repository) *PGStore {
	return &PGStore{pool: pool, catalog: c, keys: k}
}

func (s *PGStore) Models(ctx context.Context, orgID, q string) ([]ModelInfo, error) {
	rows, err := s.catalog.List(ctx, orgID, q, catalog.KindChat, true)
	if err != nil {
		return nil, err
	}
	aliases, err := s.catalog.ListAliases(ctx, orgID)
	if err != nil {
		return nil, err
	}
	idx := map[string]int{}
	var out []ModelInfo
	for _, r := range rows {
		i, ok := idx[r.Canonical]
		if !ok {
			i = len(out)
			idx[r.Canonical] = i
			out = append(out, ModelInfo{ID: r.Canonical})
		}
		dup := false
		for _, p := range out[i].Providers {
			dup = dup || p == r.Provider
		}
		if !dup {
			out[i].Providers = append(out[i].Providers, r.Provider)
		}
	}
	real := len(out)
	for _, a := range aliases {
		ti, ok := idx[a.CanonicalModel]
		if !ok || ti >= real {
			continue
		}
		if _, clash := idx[a.Alias]; clash {
			continue
		}
		if q != "" && !strings.Contains(strings.ToLower(a.Alias), strings.ToLower(q)) {
			continue
		}
		out = append(out, ModelInfo{ID: a.Alias, AliasOf: a.CanonicalModel, Providers: out[ti].Providers})
	}
	return out, nil
}

func (s *PGStore) Keys(ctx context.Context, orgID string) ([]KeyInfo, error) {
	ks, err := s.keys.ListByOrg(ctx, orgID)
	if err != nil {
		return nil, err
	}
	ids := make([]string, len(ks))
	for i, k := range ks {
		ids[i] = k.ID
	}
	usage, err := keys.LoadUsage(ctx, s.pool, ids)
	if err != nil {
		return nil, err
	}
	out := make([]KeyInfo, 0, len(ks))
	for _, k := range ks {
		u := usage[k.ID]
		ki := KeyInfo{Provider: k.Provider, Label: k.Label, Status: k.Status,
			MonthSpendUSD: float64(u.MonthSpendMicroUSD) / 1e6, MonthlyBudgetUSD: k.MonthlyBudgetUSD}
		if b := u.Balance; b != nil {
			ki.BalanceStatus, ki.RemainingUSD, ki.LimitUSD = b.Status, b.RemainingUSD, b.LimitUSD
			if !b.PolledAt.IsZero() {
				ki.BalancePolledAt = b.PolledAt.UTC().Format(time.RFC3339)
			}
		}
		out = append(out, ki)
	}
	return out, nil
}

var usageGroupExpr = map[string]string{
	"model":    `COALESCE(rm.canonical_model, rm.model)`,
	"provider": `rm.provider`,
	"token":    `COALESCE(t.name, '(no token)')`,
}

func (s *PGStore) Usage(ctx context.Context, orgID string, from, to time.Time, groupBy string, limit int) (UsageResult, error) {
	expr, ok := usageGroupExpr[groupBy]
	if !ok {
		return UsageResult{}, userError("bad group_by")
	}
	// expr comes from the fixed map above, never from input.
	q := `
		SELECT ` + expr + ` AS k, COUNT(*), COUNT(*) FILTER (WHERE rm.status = 'error'),
		       COALESCE(SUM(rm.input_tokens),0)::bigint, COALESCE(SUM(rm.output_tokens),0)::bigint,
		       COALESCE(SUM(rm.estimated_cost_usd),0)::float8
		  FROM request_metadata rm
		  LEFT JOIN service_tokens t ON t.id = rm.service_token_id
		 WHERE rm.org_id = $1 AND rm.created_at >= $2 AND rm.created_at < $3
		 GROUP BY k ORDER BY 6 DESC, 2 DESC, 1`
	rows, err := s.pool.Query(ctx, q, orgID, from, to)
	if err != nil {
		return UsageResult{}, err
	}
	defer rows.Close()
	var res UsageResult
	res.Total.Key = "total"
	for rows.Next() {
		var r UsageRow
		if err := rows.Scan(&r.Key, &r.Requests, &r.Errors, &r.InputTokens, &r.OutputTokens, &r.EstimatedCostUSD); err != nil {
			return UsageResult{}, err
		}
		res.Total.Requests += r.Requests
		res.Total.Errors += r.Errors
		res.Total.InputTokens += r.InputTokens
		res.Total.OutputTokens += r.OutputTokens
		res.Total.EstimatedCostUSD += r.EstimatedCostUSD
		if len(res.Rows) < limit {
			res.Rows = append(res.Rows, r)
		} else {
			res.Truncated = true
		}
	}
	return res, rows.Err()
}
