package zer0

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"time"
)

// FlowTTL is how long a started sign-in may take.
const FlowTTL = 10 * time.Minute

// Flow is the per-sign-in secret state (state, nonce, PKCE verifier). The gateway
// is stateless: the flow travels sealed (AES-GCM, key derived from JWT_SECRET) via
// the browser and comes back with the callback.
type Flow struct {
	State    string `json:"s"`
	Nonce    string `json:"n"`
	Verifier string `json:"v"`
	Exp      int64  `json:"e"`
}

func randToken() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// NewFlow creates fresh random state, nonce and PKCE verifier.
func NewFlow(now time.Time) Flow {
	return Flow{State: randToken(), Nonce: randToken(), Verifier: randToken(), Exp: now.Add(FlowTTL).Unix()}
}

// Challenge is the PKCE S256 code_challenge for the flow's verifier.
func (f Flow) Challenge() string {
	sum := sha256.Sum256([]byte(f.Verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func flowAEAD(secret string) (cipher.AEAD, error) {
	key := sha256.Sum256([]byte("router0-zer0-flow\x00" + secret))
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// SealFlow encrypts and authenticates the flow.
func SealFlow(secret string, f Flow) (string, error) {
	aead, err := flowAEAD(secret)
	if err != nil {
		return "", err
	}
	pt, err := json.Marshal(f)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(aead.Seal(nonce, nonce, pt, []byte("zer0-flow-v1"))), nil
}

// ErrBadFlow is a missing, tampered or expired flow.
var ErrBadFlow = errors.New("invalid or expired sign-in flow")

// OpenFlow decrypts a sealed flow and checks its expiry.
func OpenFlow(secret, sealed string, now time.Time) (Flow, error) {
	aead, err := flowAEAD(secret)
	if err != nil {
		return Flow{}, err
	}
	raw, err := base64.RawURLEncoding.DecodeString(sealed)
	if err != nil || len(raw) < aead.NonceSize() {
		return Flow{}, ErrBadFlow
	}
	pt, err := aead.Open(nil, raw[:aead.NonceSize()], raw[aead.NonceSize():], []byte("zer0-flow-v1"))
	if err != nil {
		return Flow{}, ErrBadFlow
	}
	var f Flow
	if json.Unmarshal(pt, &f) != nil || f.State == "" || f.Nonce == "" || f.Verifier == "" || now.Unix() > f.Exp {
		return Flow{}, ErrBadFlow
	}
	return f, nil
}
