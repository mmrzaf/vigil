// Package journal keeps append-only lists of entries that are signed by their
// writer and chained by hash, so that a copy elsewhere shows any later change.
package journal

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"
)

// Errors a reader of somebody else's journal acts on.
var (
	// ErrSignature means the entry was not written by the journal's owner.
	ErrSignature = errors.New("the signature is wrong")
	// ErrGap means entries are missing before this one.
	ErrGap = errors.New("entries are missing before this one")
	// ErrForked means the writer signed two different entries with one number.
	ErrForked = errors.New("the journal was rewritten")
	// ErrDuplicate means the entry is already known.
	ErrDuplicate = errors.New("the entry is already known")
)

// MaxLine is the size limit of one entry.
const MaxLine = 64 << 10

const (
	entryContext     = "vigil journal entry v1\x00"
	statementContext = "vigil journal statement v1\x00"
)

// ID names a journal by its writer's public key.
type ID string

// IDOf returns the journal ID for a public key.
func IDOf(key ed25519.PublicKey) ID { return ID(base64.RawURLEncoding.EncodeToString(key)) }

// Key returns the public key in the ID.
func (id ID) Key() (ed25519.PublicKey, error) {
	key, err := base64.RawURLEncoding.DecodeString(string(id))
	if err != nil || len(key) != ed25519.PublicKeySize {
		return nil, errors.New("not a journal ID")
	}
	return key, nil
}

// Short is enough of the ID for a person to tell journals apart.
func (id ID) Short() string {
	if len(id) < 8 {
		return string(id)
	}
	return string(id[:8])
}

// Hash is the digest of a signed entry.
type Hash [sha256.Size]byte

// MarshalText implements encoding.TextMarshaler.
func (h Hash) MarshalText() ([]byte, error) { return []byte(hex.EncodeToString(h[:])), nil }

// UnmarshalText implements encoding.TextUnmarshaler.
func (h *Hash) UnmarshalText(text []byte) error {
	raw, err := hex.DecodeString(string(text))
	if err != nil || len(raw) != len(h) {
		return errors.New("not a hash")
	}
	copy(h[:], raw)
	return nil
}

// Entry is what an entry says.
type Entry struct {
	Seq  uint64          `json:"seq"`
	Prev Hash            `json:"prev"`
	At   time.Time       `json:"at"`
	Body json.RawMessage `json:"body"`
}

// Signed is an entry as it is stored and sent: the exact bytes that were
// signed, and the signature.
type Signed struct {
	Payload   []byte `json:"payload"`
	Signature []byte `json:"signature"`
}

// Hash returns the digest the next entry refers to.
func (s Signed) Hash() Hash {
	sum := sha256.New()
	sum.Write(s.Signature)
	sum.Write(s.Payload)
	return Hash(sum.Sum(nil))
}

func (s Signed) line() []byte {
	line := make([]byte, 0, base64.RawStdEncoding.EncodedLen(len(s.Signature))+len(s.Payload)+2)
	line = base64.RawStdEncoding.AppendEncode(line, s.Signature)
	line = append(line, ' ')
	line = append(line, s.Payload...)
	return append(line, '\n')
}

func parseLine(line []byte) (Signed, error) {
	signature, payload, ok := bytes.Cut(bytes.TrimSuffix(line, []byte{'\n'}), []byte{' '})
	if !ok {
		return Signed{}, errors.New("not an entry")
	}
	raw, err := base64.RawStdEncoding.DecodeString(string(signature))
	if err != nil {
		return Signed{}, fmt.Errorf("read a signature: %w", err)
	}
	return Signed{Payload: payload, Signature: raw}, nil
}

func sign(key ed25519.PrivateKey, context string, payload []byte) []byte {
	return ed25519.Sign(key, append([]byte(context), payload...))
}

func verify(key ed25519.PublicKey, context string, payload, signature []byte) bool {
	return len(signature) == ed25519.SignatureSize &&
		ed25519.Verify(key, append([]byte(context), payload...), signature)
}

// Open checks an entry's signature and returns what it says. It says nothing
// about the entry's place in the chain.
func Open(id ID, s Signed) (Entry, error) {
	key, err := id.Key()
	if err != nil {
		return Entry{}, err
	}
	if len(s.Payload) > MaxLine || bytes.IndexByte(s.Payload, '\n') >= 0 {
		return Entry{}, errors.New("the entry has the wrong form")
	}
	if !verify(key, entryContext, s.Payload, s.Signature) {
		return Entry{}, ErrSignature
	}
	var entry Entry
	if err := json.Unmarshal(s.Payload, &entry); err != nil {
		return Entry{}, fmt.Errorf("read a signed entry: %w", err)
	}
	if entry.Seq == 0 {
		return Entry{}, errors.New("the entry has no number")
	}
	return entry, nil
}

// Head is the end of a journal.
type Head struct {
	Seq  uint64 `json:"seq"`
	Hash Hash   `json:"hash"`
}

// Follow checks that an entry continues a journal and returns the new end. A
// journal seen for the first time may start at any entry.
func Follow(id ID, head Head, s Signed) (Entry, Head, error) {
	entry, err := Open(id, s)
	if err != nil {
		return Entry{}, head, err
	}
	next := Head{Seq: entry.Seq, Hash: s.Hash()}
	switch {
	case head.Seq == 0:
		return entry, next, nil
	case entry.Seq == head.Seq && next.Hash != head.Hash:
		return entry, head, ErrForked
	case entry.Seq <= head.Seq:
		return entry, head, ErrDuplicate
	case entry.Seq > head.Seq+1:
		return entry, head, ErrGap
	case entry.Prev != head.Hash:
		return entry, head, ErrForked
	}
	return entry, next, nil
}

// Statement is a writer's word that it is alive and where its journal ends.
type Statement struct {
	Head Head      `json:"head"`
	At   time.Time `json:"at"`
	// Stopping is set by a writer that is shutting down on purpose.
	Stopping bool `json:"stopping,omitempty"`
}

// State signs a statement.
func State(key ed25519.PrivateKey, statement Statement) (Signed, error) {
	payload, err := json.Marshal(statement)
	if err != nil {
		return Signed{}, fmt.Errorf("encode a statement: %w", err)
	}
	return Signed{Payload: payload, Signature: sign(key, statementContext, payload)}, nil
}

// OpenStatement checks a statement's signature and returns it.
func OpenStatement(id ID, s Signed) (Statement, error) {
	key, err := id.Key()
	if err != nil {
		return Statement{}, err
	}
	if len(s.Payload) > MaxLine || !verify(key, statementContext, s.Payload, s.Signature) {
		return Statement{}, ErrSignature
	}
	var statement Statement
	if err := json.Unmarshal(s.Payload, &statement); err != nil {
		return Statement{}, fmt.Errorf("read a statement: %w", err)
	}
	return statement, nil
}

// LoadKey reads a signing key, or makes one when there is none.
func LoadKey(path string) (ed25519.PrivateKey, error) {
	raw, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return makeKey(path)
	}
	if err != nil {
		return nil, fmt.Errorf("read the signing key: %w", err)
	}
	seed, err := base64.StdEncoding.DecodeString(string(bytes.TrimSpace(raw)))
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("%s does not hold a signing key", path)
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

func makeKey(path string) (ed25519.PrivateKey, error) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("make a signing key: %w", err)
	}
	text := base64.StdEncoding.EncodeToString(key.Seed()) + "\n"
	if err := WriteFile(path, []byte(text), 0o600); err != nil {
		return nil, fmt.Errorf("store the signing key: %w", err)
	}
	return key, nil
}

// WriteFile replaces a file so that it always holds either the old content or
// the new, even after a power cut.
func WriteFile(path string, content []byte, mode fs.FileMode) error {
	folder := filepath.Dir(path)
	temporary, err := os.CreateTemp(folder, "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	defer os.Remove(temporary.Name())
	if err := temporary.Chmod(mode); err != nil {
		temporary.Close()
		return err
	}
	if _, err := temporary.Write(content); err != nil {
		temporary.Close()
		return err
	}
	if err := temporary.Sync(); err != nil {
		temporary.Close()
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	if err := os.Rename(temporary.Name(), path); err != nil {
		return err
	}
	return syncFolder(folder)
}

func syncFolder(path string) error {
	folder, err := os.Open(path)
	if err != nil {
		return err
	}
	defer folder.Close()
	return folder.Sync()
}
