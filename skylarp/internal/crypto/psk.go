package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"sync"
)

const (
	pbkdf2Iterations = 100_000
	pskSaltPrefix    = "skylarp-psk-v1:"
)

// UserEntry holds pre-derived PSK and obfs cipher for a single authenticated user.
type UserEntry struct {
	ID       string
	PSK      [32]byte
	ObfsAES  cipher.Block // AES-256 ECB for plain/tls wire header masking
	ObfsKey  [32]byte
}

// DerivePSK derives a 32-byte pre-shared key from a user ID and password.
func DerivePSK(userID, password string) ([32]byte, error) {
	var out [32]byte
	if password == "" {
		return out, errors.New("skylarp: empty password")
	}
	key, err := pbkdf2.Key(sha256.New, password, []byte(pskSaltPrefix+userID), pbkdf2Iterations, 32)
	if err != nil {
		return out, err
	}
	copy(out[:], key)
	return out, nil
}

// NewUserEntry builds a cached UserEntry from userID and password.
func NewUserEntry(userID, password string) (*UserEntry, error) {
	psk, err := DerivePSK(userID, password)
	if err != nil {
		return nil, err
	}
	obfsKey, err := hkdfExpand32(psk[:], nil, "skylarp-obfs-v1")
	if err != nil {
		return nil, err
	}
	blk, err := aes.NewCipher(obfsKey[:])
	if err != nil {
		return nil, err
	}
	return &UserEntry{
		ID:      userID,
		PSK:     psk,
		ObfsAES: blk,
		ObfsKey: obfsKey,
	}, nil
}

// UserRegistry manages one or more authenticated users with thread-safe hot reload.
type UserRegistry struct {
	mu      sync.RWMutex
	entries []*UserEntry
}

// NewUserRegistry creates a registry from a map of userID -> password.
// For single-password deployments, pass map[string]string{"": password}.
func NewUserRegistry(users map[string]string) (*UserRegistry, error) {
	r := &UserRegistry{}
	if err := r.Replace(users); err != nil {
		return nil, err
	}
	return r, nil
}

// Replace atomically replaces the user table.
func (r *UserRegistry) Replace(users map[string]string) error {
	if len(users) == 0 {
		return errors.New("skylarp: at least one user password is required")
	}
	entries := make([]*UserEntry, 0, len(users))
	for id, pw := range users {
		e, err := NewUserEntry(id, pw)
		if err != nil {
			return err
		}
		entries = append(entries, e)
	}
	r.mu.Lock()
	r.entries = entries
	r.mu.Unlock()
	return nil
}

// Snapshot returns a copy of the current user entries slice.
func (r *UserRegistry) Snapshot() []*UserEntry {
	r.mu.RLock()
	out := r.entries
	r.mu.RUnlock()
	return out
}

// Authenticate finds the matching user entry for a handshake authTag in constant time per entry.
func (r *UserRegistry) Authenticate(nonce, msg, authTag []byte) *UserEntry {
	entries := r.Snapshot()
	var matched *UserEntry
	for _, e := range entries {
		tag, err := computeAuthTag(e.PSK[:], nonce, msg)
		if err != nil {
			continue
		}
		if subtle.ConstantTimeCompare(tag[:], authTag) == 1 {
			matched = e
		}
	}
	return matched
}

func computeAuthTag(psk, nonce, msg []byte) ([16]byte, error) {
	var out [16]byte
	authKey, err := hkdfExpand32(psk, nonce, "skylarp-auth-v1")
	if err != nil {
		return out, err
	}
	mac := hmac.New(sha256.New, authKey[:])
	mac.Write(msg)
	sum := mac.Sum(nil)
	copy(out[:], sum[:16])
	return out, nil
}
