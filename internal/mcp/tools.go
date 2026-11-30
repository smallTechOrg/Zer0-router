package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"time"
)

// Store is the read-only data the tools need. Every method is scoped to orgID.
type Store interface {
	// Models returns available chat models (canonical name -> providers) matching q, plus aliases.
	Models(ctx context.Context, orgID, q string) ([]ModelInfo, error)
	// Keys returns each provider key's non-secret state (never key material).
	Keys(ctx context.Context, orgID string) ([]KeyInfo, error)
	// Usage aggregates request_metadata in [from, to) grouped by "model", "token" or "provider".
	Usage(ctx context.Context, orgID string, from, to time.Time, groupBy string, limit int) (UsageResult, error)
}

type ModelInfo struct {
	ID        string   `json:"id"`
	Providers []string `json:"providers"`
	AliasOf   string   `json:"alias_of,omitempty"`
}

type KeyInfo struct {
	Provider         string   `json:"provider"`
	Label            string   `json:"label"`
	Status           string   `json:"status"`
	MonthSpendUSD    float64  `json:"month_spend_usd"`
	MonthlyBudgetUSD *float64 `json:"monthly_budget_usd"`
	BalanceStatus    string   `json:"balance_status,omitempty"` // ok | exhausted | error; empty = never polled / unsupported
	RemainingUSD     *float64 `json:"remaining_usd"`
	LimitUSD         *float64 `json:"limit_usd"`
	BalancePolledAt  string   `json:"balance_polled_at,omitempty"`
}

type UsageRow struct {
	Key              string  `json:"key"`
	Requests         int64   `json:"requests"`
	Errors           int64   `json:"errors"`
	InputTokens      int64   `json:"input_tokens"`
	OutputTokens     int64   `json:"output_tokens"`
	EstimatedCostUSD float64 `json:"estimated_cost_usd"`
}

type UsageResult struct {
	Rows      []UsageRow
	Total     UsageRow
	Truncated bool // more groups existed than limit
}

type tool struct {
	Name        string
	Description string
	InputSchema map[string]any
	Run         func(ctx context.Context, orgID string, args json.RawMessage) (any, error)
}

func obj(props map[string]any) map[string]any {
	return map[string]any{"type": "object", "properties": props, "additionalProperties": false}
}

func decode(args json.RawMessage, into any) error {
	if len(bytes.TrimSpace(args)) == 0 || string(bytes.TrimSpace(args)) == "null" {
		return nil
	}
	if err := json.Unmarshal(args, into); err != nil {
		return userError("invalid arguments: " + err.Error())
	}
	return nil
}

// failed logs the real error and returns a model-safe one.
func failed(name string, err error) error {
	slog.Error("mcp: tool failed", "tool", name, "error", err)
	return userError("router0 could not read this data right now; try again later")
}

const (
	maxModels   = 200
	maxUsageRow = 100
)

func buildTools(st Store) []tool {
	return []tool{
		{
			Name: "list_models",
			Description: "List the chat models router0 can currently serve for our org (canonical name, the providers behind it, and aliases). " +
				"Use for 'which models do we have / can we use X through router0'. Use router0 for LLM gateway, model access, usage, spend and credits questions; " +
				"it knows nothing about documentation (use the docs agent) or other systems. Returns at most 200 models; narrow with `query`.",
			InputSchema: obj(map[string]any{
				"query": map[string]any{"type": "string", "description": "Case-insensitive substring of the model name, e.g. 'claude' or 'llama'."},
				"limit": map[string]any{"type": "integer", "minimum": 1, "maximum": maxModels, "description": "Max models to return (default 50)."},
			}),
			Run: func(ctx context.Context, org string, raw json.RawMessage) (any, error) {
				var a struct {
					Query string `json:"query"`
					Limit int    `json:"limit"`
				}
				if err := decode(raw, &a); err != nil {
					return nil, err
				}
				if a.Limit == 0 {
					a.Limit = 50
				}
				if a.Limit < 1 || a.Limit > maxModels {
					return nil, userError(fmt.Sprintf("limit must be between 1 and %d", maxModels))
				}
				ms, err := st.Models(ctx, org, strings.TrimSpace(a.Query))
				if err != nil {
					return nil, failed("list_models", err)
				}
				sort.SliceStable(ms, func(i, j int) bool { return ms[i].ID < ms[j].ID })
				total := len(ms)
				if total > a.Limit {
					ms = ms[:a.Limit]
				}
				if ms == nil {
					ms = []ModelInfo{}
				}
				return map[string]any{"models": ms, "total": total, "truncated": total > len(ms)}, nil
			},
		},
		{
			Name: "list_providers",
			Description: "List the LLM providers configured in router0 for our org with how many keys each has, key status (active/error), " +
				"and this month's estimated spend per provider. Never returns key values. Use for 'which providers do we use / is a provider key failing'. " +
				"For per-key remaining balance use get_credits; for spend over a period use get_usage.",
			InputSchema: obj(map[string]any{}),
			Run: func(ctx context.Context, org string, _ json.RawMessage) (any, error) {
				ks, err := st.Keys(ctx, org)
				if err != nil {
					return nil, failed("list_providers", err)
				}
				type prov struct {
					Provider      string  `json:"provider"`
					Keys          int     `json:"keys"`
					ActiveKeys    int     `json:"active_keys"`
					MonthSpendUSD float64 `json:"month_spend_usd"`
				}
				idx := map[string]*prov{}
				var order []string
				for _, k := range ks {
					p := idx[k.Provider]
					if p == nil {
						p = &prov{Provider: k.Provider}
						idx[k.Provider] = p
						order = append(order, k.Provider)
					}
					p.Keys++
					if k.Status == "active" {
						p.ActiveKeys++
					}
					p.MonthSpendUSD += k.MonthSpendUSD
				}
				sort.Strings(order)
				out := make([]prov, 0, len(order))
				for _, n := range order {
					out = append(out, *idx[n])
				}
				return map[string]any{"providers": out, "month": time.Now().UTC().Format("2006-01")}, nil
			},
		},
		{
			Name: "get_credits",
			Description: "Remaining credits/balance per provider key (label only, never key values), plus each key's monthly budget and month-to-date spend. " +
				"Only OpenRouter reports a live balance; other providers show no balance (remaining_usd null) and only budget/spend. " +
				"Use for 'how many credits are left / are we about to run out'. Balances are polled periodically, see balance_polled_at for freshness.",
			InputSchema: obj(map[string]any{}),
			Run: func(ctx context.Context, org string, _ json.RawMessage) (any, error) {
				ks, err := st.Keys(ctx, org)
				if err != nil {
					return nil, failed("get_credits", err)
				}
				if ks == nil {
					ks = []KeyInfo{}
				}
				if len(ks) > 200 {
					ks = ks[:200]
				}
				return map[string]any{"keys": ks}, nil
			},
		},
		{
			Name: "get_usage",
			Description: "Usage and estimated spend (USD) from router0's request log for a period, grouped by model, service token (which app/team called) or provider. " +
				"Returns request/error counts, input/output tokens and estimated cost per group plus totals, top groups by cost (max 100). " +
				"Use for 'how much did we spend on X', 'which model/app costs most', 'how many requests this week'. Costs are router0's estimates, not provider invoices.",
			InputSchema: obj(map[string]any{
				"period": map[string]any{
					"type": "string", "enum": []string{"today", "7d", "30d", "this_month", "last_month"},
					"description": "Time window (UTC). Default 30d.",
				},
				"group_by": map[string]any{
					"type": "string", "enum": []string{"model", "token", "provider"},
					"description": "How to group rows. Default model. 'token' groups by service-token name.",
				},
				"limit": map[string]any{"type": "integer", "minimum": 1, "maximum": maxUsageRow, "description": "Max groups (default 20)."},
			}),
			Run: func(ctx context.Context, org string, raw json.RawMessage) (any, error) {
				var a struct {
					Period  string `json:"period"`
					GroupBy string `json:"group_by"`
					Limit   int    `json:"limit"`
				}
				if err := decode(raw, &a); err != nil {
					return nil, err
				}
				if a.Period == "" {
					a.Period = "30d"
				}
				if a.GroupBy == "" {
					a.GroupBy = "model"
				}
				if a.Limit == 0 {
					a.Limit = 20
				}
				if a.Limit < 1 || a.Limit > maxUsageRow {
					return nil, userError(fmt.Sprintf("limit must be between 1 and %d", maxUsageRow))
				}
				if a.GroupBy != "model" && a.GroupBy != "token" && a.GroupBy != "provider" {
					return nil, userError("group_by must be one of: model, token, provider")
				}
				from, to, err := period(a.Period, time.Now().UTC())
				if err != nil {
					return nil, err
				}
				res, err := st.Usage(ctx, org, from, to, a.GroupBy, a.Limit)
				if err != nil {
					return nil, failed("get_usage", err)
				}
				if res.Rows == nil {
					res.Rows = []UsageRow{}
				}
				return map[string]any{
					"period": a.Period, "from": from.Format(time.RFC3339), "to": to.Format(time.RFC3339),
					"group_by": a.GroupBy, "groups": res.Rows, "total": res.Total, "truncated": res.Truncated,
				}, nil
			},
		},
	}
}

// period resolves a named window to [from, to) in UTC.
func period(name string, now time.Time) (time.Time, time.Time, error) {
	day := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
	month := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC)
	switch name {
	case "today":
		return day, now, nil
	case "7d":
		return now.AddDate(0, 0, -7), now, nil
	case "30d":
		return now.AddDate(0, 0, -30), now, nil
	case "this_month":
		return month, now, nil
	case "last_month":
		return month.AddDate(0, -1, 0), month, nil
	}
	return time.Time{}, time.Time{}, userError("period must be one of: today, 7d, 30d, this_month, last_month")
}
