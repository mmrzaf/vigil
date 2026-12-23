// Package identity names writers by their public keys.
package identity

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
)

// ID names a writer, and the journal it writes, by its public key.
type ID string

// Of returns the ID for a public key.
func Of(key ed25519.PublicKey) ID { return ID(base64.RawURLEncoding.EncodeToString(key)) }

// OfPrivate returns the ID of the writer that holds a private key.
func OfPrivate(key ed25519.PrivateKey) ID { return Of(key.Public().(ed25519.PublicKey)) }

// Key returns the public key in the ID.
func (id ID) Key() (ed25519.PublicKey, error) {
	key, err := base64.RawURLEncoding.Strict().DecodeString(string(id))
	if err != nil || len(key) != ed25519.PublicKeySize {
		return nil, errors.New("this is not a journal ID")
	}
	return key, nil
}

// Short is enough of the ID for a person to tell writers apart.
func (id ID) Short() string {
	if len(id) < 8 {
		return string(id)
	}
	return string(id[:8])
}
