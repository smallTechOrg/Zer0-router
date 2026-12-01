package keys

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
)

// Key rotation: AES_KEY is the current key and is the only key used to encrypt.
// AES_KEY_PREVIOUS (optional, same format) is the key being rotated out: Decrypt
// falls back to it, and ReencryptAll rewrites values still under it with AES_KEY.
const (
	envAESKey         = "AES_KEY"
	envAESKeyPrevious = "AES_KEY_PREVIOUS"
)

func parseAESKey(name string) ([]byte, error) {
	hexKey := os.Getenv(name)
	if len(hexKey) != 64 {
		return nil, fmt.Errorf("%s must be 64 hex chars, got %d", name, len(hexKey))
	}
	key, err := hex.DecodeString(hexKey)
	if err != nil {
		return nil, fmt.Errorf("%s must be hex encoded", name)
	}
	return key, nil
}

// loadAESKey reads AES_KEY env var (64 hex chars = 32 bytes).
func loadAESKey() ([]byte, error) { return parseAESKey(envAESKey) }

// loadPreviousAESKey reads AES_KEY_PREVIOUS; (nil, nil) when it is unset.
func loadPreviousAESKey() ([]byte, error) {
	if os.Getenv(envAESKeyPrevious) == "" {
		return nil, nil
	}
	return parseAESKey(envAESKeyPrevious)
}

// ValidateKeyConfig checks AES_KEY and, when set, AES_KEY_PREVIOUS. It reports
// whether a previous key is configured. Error messages never include key material.
func ValidateKeyConfig() (previousSet bool, err error) {
	if _, err := loadAESKey(); err != nil {
		return false, err
	}
	prev, err := loadPreviousAESKey()
	if err != nil {
		return false, err
	}
	return prev != nil, nil
}

func newGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// Encrypt encrypts plaintext using AES-256-GCM with a random nonce under AES_KEY.
// Returns ciphertext and nonce as separate byte slices.
func Encrypt(plaintext string) (ciphertext, nonce []byte, err error) {
	key, err := loadAESKey()
	if err != nil {
		return nil, nil, err
	}
	gcm, err := newGCM(key)
	if err != nil {
		return nil, nil, err
	}
	nonce = make([]byte, gcm.NonceSize())
	if _, err = io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, nil, err
	}
	ciphertext = gcm.Seal(nil, nonce, []byte(plaintext), nil)
	return ciphertext, nonce, nil
}

func openWith(key, ciphertext, nonce []byte) (string, error) {
	gcm, err := newGCM(key)
	if err != nil {
		return "", err
	}
	if len(nonce) != gcm.NonceSize() {
		return "", errors.New("invalid nonce size")
	}
	plaintext, err := gcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return "", err
	}
	return string(plaintext), nil
}

// decrypt opens ciphertext with AES_KEY, then AES_KEY_PREVIOUS when set, and
// reports whether the previous key was the one that worked.
func decrypt(ciphertext, nonce []byte) (plain string, usedPrevious bool, err error) {
	key, err := loadAESKey()
	if err != nil {
		return "", false, err
	}
	plain, err = openWith(key, ciphertext, nonce)
	if err == nil {
		return plain, false, nil
	}
	prev, perr := loadPreviousAESKey()
	if perr != nil {
		return "", false, perr
	}
	if prev == nil {
		return "", false, err
	}
	plain, perr = openWith(prev, ciphertext, nonce)
	if perr != nil {
		return "", false, err
	}
	return plain, true, nil
}

// Decrypt decrypts ciphertext using AES-256-GCM, trying AES_KEY first and then
// AES_KEY_PREVIOUS (when set).
func Decrypt(ciphertext, nonce []byte) (string, error) {
	plain, _, err := decrypt(ciphertext, nonce)
	return plain, err
}
