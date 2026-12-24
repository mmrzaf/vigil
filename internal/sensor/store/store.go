// Package store keeps what the sensor has to remember: earlier versions of
// doors, and its own state.
package store

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"github.com/mmrzaf/vigil/internal/journal"
)

// Store is a folder only root can read. Earlier versions of doors include
// password files.
type Store struct{ folder string }

// Open opens or makes a store.
func Open(folder string) (*Store, error) {
	if err := os.MkdirAll(filepath.Join(folder, "versions"), 0o700); err != nil {
		return nil, fmt.Errorf("make the sensor's folder: %w", err)
	}
	return &Store{folder: folder}, nil
}

func (s *Store) version(digest string) (string, error) {
	if raw, err := hex.DecodeString(digest); err != nil || len(raw) != 32 {
		return "", fmt.Errorf("%q is not a digest", digest)
	}
	return filepath.Join(s.folder, "versions", digest[:2], digest), nil
}

// Keep keeps a version of a file. Keeping the same content again only renews
// it.
func (s *Store) Keep(digest string, content []byte) error {
	name, err := s.version(digest)
	if err != nil {
		return err
	}
	now := time.Now()
	if err := os.Chtimes(name, now, now); err == nil {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(name), 0o700); err != nil {
		return fmt.Errorf("keep a version: %w", err)
	}
	// Not flushed: there are thousands on the first day, and a version that
	// a power cut left incomplete is found out when it is read.
	temporary := name + ".new"
	if err := os.WriteFile(temporary, content, 0o600); err != nil {
		return fmt.Errorf("keep a version: %w", err)
	}
	if err := os.Rename(temporary, name); err != nil {
		return fmt.Errorf("keep a version: %w", err)
	}
	return nil
}

// ErrNotKept means a version was too large to keep, or is too old.
var ErrNotKept = errors.New("this version was not kept")

// Version returns a kept version. An empty digest stands for no file and
// gives nil.
func (s *Store) Version(digest string) ([]byte, error) {
	if digest == "" {
		return nil, nil
	}
	name, err := s.version(digest)
	if err != nil {
		return nil, err
	}
	content, err := os.ReadFile(name)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, ErrNotKept
	}
	if err != nil {
		return nil, fmt.Errorf("read a kept version: %w", err)
	}
	if sum := sha256.Sum256(content); hex.EncodeToString(sum[:]) != digest {
		return nil, ErrNotKept
	}
	return content, nil
}

// Prune removes versions that were neither kept nor renewed since a time and
// are not in use.
func (s *Store) Prune(before time.Time, inUse map[string]bool) (int, error) {
	removed := 0
	err := filepath.WalkDir(filepath.Join(s.folder, "versions"), func(name string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() || inUse[entry.Name()] {
			return err
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		if !info.ModTime().Before(before) {
			return nil
		}
		removed++
		return os.Remove(name) //nolint:gosec // Only root can write to this folder.
	})
	if err != nil {
		return removed, fmt.Errorf("remove old versions: %w", err)
	}
	return removed, nil
}

// Save writes a part of the sensor's state.
func (s *Store) Save(name string, value any) error {
	content, err := json.Marshal(value)
	if err != nil {
		return fmt.Errorf("encode %s: %w", name, err)
	}
	if err := journal.WriteFile(filepath.Join(s.folder, name+".json"), content, 0o600); err != nil {
		return fmt.Errorf("save %s: %w", name, err)
	}
	return nil
}

// Load reads a part of the sensor's state. It reports false when there is
// none yet.
func (s *Store) Load(name string, into any) (bool, error) {
	content, err := os.ReadFile(filepath.Join(s.folder, name+".json"))
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("load %s: %w", name, err)
	}
	if err := json.Unmarshal(content, into); err != nil {
		return false, fmt.Errorf("load %s: %w", name, err)
	}
	return true, nil
}
