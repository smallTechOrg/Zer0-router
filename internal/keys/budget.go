package keys

import (
	"errors"
	"math"
)

// MaxBudgetUSD is the largest value a NUMERIC(12,4) budget column holds
// (provider_keys.monthly_budget_usd and service_tokens.monthly_budget_usd).
const MaxBudgetUSD = 99999999.9999

var (
	// ErrBudgetRange: the budget is negative or above MaxBudgetUSD.
	ErrBudgetRange = errors.New("budget must be from 0 to 99999999.9999")
	// ErrBudgetTooSmall: a positive budget that would round to $0.
	ErrBudgetTooSmall = errors.New("budget must be 0 or at least 0.0001")
)

// NormalizeBudget validates a monthly USD budget (key or service token) and
// rounds it to the column's 4 decimals: 0, or 0.0001..MaxBudgetUSD.
func NormalizeBudget(b float64) (float64, error) {
	if math.IsNaN(b) || b < 0 || b > MaxBudgetUSD {
		return 0, ErrBudgetRange
	}
	rounded := math.Round(b*1e4) / 1e4
	if b > 0 && rounded == 0 {
		return 0, ErrBudgetTooSmall
	}
	return rounded, nil
}
