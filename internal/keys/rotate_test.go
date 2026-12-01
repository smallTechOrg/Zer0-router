package keys

import (
	"bytes"
	"context"
	"fmt"
	"testing"
	"time"
)

// Test-only keys (not used anywhere else).
const (
	testOldKey = "1111111111111111111111111111111111111111111111111111111111111111"
	testNewKey = "2222222222222222222222222222222222222222222222222222222222222222"
	testBadKey = "3333333333333333333333333333333333333333333333333333333333333333"
)

func encryptWith(t *testing.T, hexKey, plain string) (ct, nonce []byte) {
	t.Helper()
	t.Setenv(envAESKey, hexKey)
	ct, nonce, err := Encrypt(plain)
	if err != nil {
		t.Fatal(err)
	}
	return ct, nonce
}

func TestDecryptFallsBackToPreviousKey(t *testing.T) {
	t.Setenv(envAESKeyPrevious, "")
	oldCT, oldNonce := encryptWith(t, testOldKey, "sk-old")
	newCT, newNonce := encryptWith(t, testNewKey, "sk-new")

	// Current key only: old values fail, new values open.
	if _, err := Decrypt(oldCT, oldNonce); err == nil {
		t.Fatal("old value decrypted without AES_KEY_PREVIOUS")
	}
	// With the previous key set, both open.
	t.Setenv(envAESKeyPrevious, testOldKey)
	for _, c := range []struct {
		ct, nonce []byte
		want      string
		prev      bool
	}{
		{oldCT, oldNonce, "sk-old", true},
		{newCT, newNonce, "sk-new", false},
	} {
		got, usedPrev, err := decrypt(c.ct, c.nonce)
		if err != nil || got != c.want || usedPrev != c.prev {
			t.Fatalf("decrypt = %q, prev=%v, err=%v; want %q, prev=%v", got, usedPrev, err, c.want, c.prev)
		}
	}
	// Encrypt always uses the current key.
	ct, nonce, err := Encrypt("sk-x")
	if err != nil {
		t.Fatal(err)
	}
	if _, usedPrev, err := decrypt(ct, nonce); err != nil || usedPrev {
		t.Fatalf("Encrypt did not use AES_KEY (prev=%v, err=%v)", usedPrev, err)
	}
	// Neither key opens it.
	badCT, badNonce := encryptWith(t, testBadKey, "sk-bad")
	t.Setenv(envAESKey, testNewKey)
	if _, err := Decrypt(badCT, badNonce); err == nil {
		t.Fatal("value under an unknown key decrypted")
	}
}

func TestValidateKeyConfig(t *testing.T) {
	t.Setenv(envAESKey, testNewKey)
	t.Setenv(envAESKeyPrevious, "")
	if prev, err := ValidateKeyConfig(); err != nil || prev {
		t.Fatalf("no previous: prev=%v err=%v", prev, err)
	}
	t.Setenv(envAESKeyPrevious, testOldKey)
	if prev, err := ValidateKeyConfig(); err != nil || !prev {
		t.Fatalf("previous set: prev=%v err=%v", prev, err)
	}
	for _, bad := range []string{"abc", "zz" + testOldKey[2:]} {
		t.Setenv(envAESKeyPrevious, bad)
		_, err := ValidateKeyConfig()
		if err == nil {
			t.Fatalf("invalid AES_KEY_PREVIOUS accepted")
		}
		if bytes.Contains([]byte(err.Error()), []byte(bad)) {
			t.Fatal("error message contains key material")
		}
	}
}

func TestReencryptAllNoopWithoutPrevious(t *testing.T) {
	t.Setenv(envAESKey, testNewKey)
	t.Setenv(envAESKeyPrevious, "")
	res, err := ReencryptAll(context.Background(), nil) // pool unused when PREVIOUS is unset
	if err != nil || res != nil {
		t.Fatalf("res=%v err=%v", res, err)
	}
}

func readCipher(t *testing.T, ctx context.Context, q, id string) (ct, nonce []byte) {
	t.Helper()
	pool := testPool(t)
	if err := pool.QueryRow(ctx, q, id).Scan(&ct, &nonce); err != nil {
		t.Fatal(err)
	}
	return ct, nonce
}

func TestReencryptAll(t *testing.T) {
	pool := testPool(t)
	ctx := context.Background()
	t.Setenv(envAESKeyPrevious, "")
	orgID, userID := newOrg(t, pool)
	r := NewRepository(pool)

	// provider_keys: one row under the old key, one under the new key, one undecryptable.
	oldCT, oldNonce := encryptWith(t, testOldKey, "sk-user-old")
	oldRow, err := r.Create(ctx, orgID, userID, "groq", "rot-old", "hint", "", oldCT, oldNonce)
	if err != nil {
		t.Fatal(err)
	}
	newCT, newNonce := encryptWith(t, testNewKey, "sk-user-new")
	newRow, err := r.Create(ctx, orgID, userID, "groq", "rot-new", "hint", "", newCT, newNonce)
	if err != nil {
		t.Fatal(err)
	}
	badCT, badNonce := encryptWith(t, testBadKey, "sk-user-bad")
	badRow, err := r.Create(ctx, orgID, userID, "groq", "rot-bad", "hint", "", badCT, badNonce)
	if err != nil {
		t.Fatal(err)
	}

	// admin_provider_keys: one row under the old key.
	adminCT, adminNonce := encryptWith(t, testOldKey, "sk-admin-old")
	var adminID string
	adminProvider := fmt.Sprintf("rot-test-%d", time.Now().UnixNano())
	if err := pool.QueryRow(ctx,
		`INSERT INTO admin_provider_keys (provider, ciphertext, nonce) VALUES ($1,$2,$3) RETURNING id::text`,
		adminProvider, adminCT, adminNonce).Scan(&adminID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pool.Exec(context.Background(), `DELETE FROM admin_provider_keys WHERE id=$1`, adminID) })

	// Rotate: AES_KEY=new, AES_KEY_PREVIOUS=old.
	t.Setenv(envAESKey, testNewKey)
	t.Setenv(envAESKeyPrevious, testOldKey)
	res, err := ReencryptAll(ctx, pool)
	if err != nil {
		t.Fatal(err)
	}
	if len(res) != len(EncryptedTables) {
		t.Fatalf("results for %d tables, want %d", len(res), len(EncryptedTables))
	}
	byTable := map[string]ReencryptResult{}
	for _, x := range res {
		byTable[x.Table] = x
		if x.Scanned != x.Reencrypted+x.Current+x.Undecryptable {
			t.Fatalf("%s: counts do not add up: %+v", x.Table, x)
		}
	}
	if pk := byTable["provider_keys"]; pk.Reencrypted < 1 || pk.Current < 1 || pk.Undecryptable < 1 {
		t.Fatalf("provider_keys counts: %+v", pk)
	}
	if ak := byTable["admin_provider_keys"]; ak.Reencrypted < 1 {
		t.Fatalf("admin_provider_keys counts: %+v", ak)
	}

	const pkQ = `SELECT ciphertext, nonce FROM provider_keys WHERE id=$1`
	const akQ = `SELECT ciphertext, nonce FROM admin_provider_keys WHERE id=$1`

	// Without the previous key, rotated rows now open with AES_KEY alone.
	t.Setenv(envAESKeyPrevious, "")
	for _, c := range []struct{ q, id, want string }{
		{pkQ, oldRow.ID, "sk-user-old"},
		{pkQ, newRow.ID, "sk-user-new"},
		{akQ, adminID, "sk-admin-old"},
	} {
		ct, nonce := readCipher(t, ctx, c.q, c.id)
		if got, err := Decrypt(ct, nonce); err != nil || got != c.want {
			t.Fatalf("after rotation: got %q err=%v, want %q", got, err, c.want)
		}
	}
	// The already-current row and the undecryptable row are untouched.
	if ct, nonce := readCipher(t, ctx, pkQ, newRow.ID); !bytes.Equal(ct, newCT) || !bytes.Equal(nonce, newNonce) {
		t.Fatal("already-current row was rewritten")
	}
	if ct, nonce := readCipher(t, ctx, pkQ, badRow.ID); !bytes.Equal(ct, badCT) || !bytes.Equal(nonce, badNonce) {
		t.Fatal("undecryptable row was modified")
	}

	// Idempotent: a second pass rewrites nothing.
	before, beforeNonce := readCipher(t, ctx, pkQ, oldRow.ID)
	t.Setenv(envAESKeyPrevious, testOldKey)
	res, err = ReencryptAll(ctx, pool)
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range res {
		if x.Reencrypted != 0 {
			t.Fatalf("second pass re-encrypted rows: %+v", x)
		}
	}
	if ct, nonce := readCipher(t, ctx, pkQ, oldRow.ID); !bytes.Equal(ct, before) || !bytes.Equal(nonce, beforeNonce) {
		t.Fatal("second pass rewrote a row")
	}
}
