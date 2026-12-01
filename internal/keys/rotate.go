package keys

import (
	"context"
	"fmt"
	"log/slog"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// EncryptedTables lists every table holding values encrypted with AES_KEY. Each
// stores the AES-GCM ciphertext and nonce in BYTEA columns `ciphertext` and
// `nonce`, keyed by UUID `id`. Add new encrypted tables here so key rotation
// covers them.
var EncryptedTables = []string{
	"provider_keys",       // user/org provider API keys
	"admin_provider_keys", // admin keys used for model discovery
}

// ReencryptResult holds counts for one table's re-encryption pass. It never
// carries values.
type ReencryptResult struct {
	Table         string
	Scanned       int // rows read
	Reencrypted   int // rows that were under AES_KEY_PREVIOUS and now use AES_KEY
	Current       int // rows already under AES_KEY (left untouched)
	Undecryptable int // rows neither key opens (left as-is)
}

// ReencryptAll rewrites every encrypted value that only AES_KEY_PREVIOUS can open
// so it is encrypted with AES_KEY. It is a no-op when AES_KEY_PREVIOUS is unset,
// is idempotent (rows already under AES_KEY are skipped), runs one transaction
// per table, and logs counts only. Undecryptable rows are left unchanged and
// counted. Results are returned for every table that completed.
func ReencryptAll(ctx context.Context, pool *pgxpool.Pool) ([]ReencryptResult, error) {
	prev, err := loadPreviousAESKey()
	if err != nil {
		return nil, err
	}
	if prev == nil {
		return nil, nil
	}
	if _, err := loadAESKey(); err != nil {
		return nil, err
	}
	var out []ReencryptResult
	for _, table := range EncryptedTables {
		res, err := reencryptTable(ctx, pool, table)
		if err != nil {
			slog.Error("aes rotation: table failed", "table", table, "error", err)
			return out, fmt.Errorf("re-encrypt %s: %w", table, err)
		}
		slog.Info("aes rotation: table done", "table", res.Table, "scanned", res.Scanned,
			"reencrypted", res.Reencrypted, "already_current", res.Current, "undecryptable", res.Undecryptable)
		out = append(out, res)
	}
	return out, nil
}

func reencryptTable(ctx context.Context, pool *pgxpool.Pool, table string) (ReencryptResult, error) {
	res := ReencryptResult{Table: table}
	tx, err := pool.Begin(ctx)
	if err != nil {
		return res, err
	}
	defer tx.Rollback(ctx) //nolint:errcheck // no-op after Commit

	// table comes from EncryptedTables (constants), never from input.
	rows, err := tx.Query(ctx, fmt.Sprintf(`SELECT id::text, ciphertext, nonce FROM %s FOR UPDATE`, pgx.Identifier{table}.Sanitize()))
	if err != nil {
		return res, err
	}
	type row struct {
		id                string
		ciphertext, nonce []byte
	}
	var all []row
	for rows.Next() {
		var r row
		if err := rows.Scan(&r.id, &r.ciphertext, &r.nonce); err != nil {
			rows.Close()
			return res, err
		}
		all = append(all, r)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return res, err
	}

	update := fmt.Sprintf(`UPDATE %s SET ciphertext=$2, nonce=$3 WHERE id=$1`, pgx.Identifier{table}.Sanitize())
	for _, r := range all {
		res.Scanned++
		plain, usedPrevious, err := decrypt(r.ciphertext, r.nonce)
		switch {
		case err != nil:
			res.Undecryptable++
			continue
		case !usedPrevious:
			res.Current++
			continue
		}
		ct, nonce, err := Encrypt(plain)
		if err != nil {
			return res, err
		}
		if _, err := tx.Exec(ctx, update, r.id, ct, nonce); err != nil {
			return res, err
		}
		res.Reencrypted++
	}
	if err := tx.Commit(ctx); err != nil {
		return res, err
	}
	return res, nil
}
