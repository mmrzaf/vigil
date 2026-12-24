package store

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"testing"
	"time"
)

func digest(text string) string {
	sum := sha256.Sum256([]byte(text))
	return hex.EncodeToString(sum[:])
}

func TestVersions(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, text := range []string{"one", "two", "one"} {
		if err := s.Keep(digest(text), []byte(text)); err != nil {
			t.Fatal(err)
		}
	}
	if got, err := s.Version(digest("one")); err != nil || string(got) != "one" {
		t.Errorf("got %q, %v", got, err)
	}
	if got, err := s.Version(""); got != nil || err != nil {
		t.Errorf("no file gives %q, %v", got, err)
	}
	if _, err := s.Version(digest("three")); !errors.Is(err, ErrNotKept) {
		t.Errorf("an unknown version gives %v", err)
	}
	if _, err := s.Version("../../etc/shadow"); err == nil || errors.Is(err, ErrNotKept) {
		t.Errorf("a path passed for a digest: %v", err)
	}
	name, _ := s.version(digest("one"))
	info, err := os.Stat(name)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("a version has mode %v, %v", info.Mode(), err)
	}

	if err := os.WriteFile(name, []byte("on"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Version(digest("one")); !errors.Is(err, ErrNotKept) {
		t.Errorf("a version cut short by a crash gives %v", err)
	}

	removed, err := s.Prune(time.Now().Add(time.Hour), map[string]bool{digest("two"): true})
	if err != nil || removed != 1 {
		t.Errorf("removed %d, %v", removed, err)
	}
	if _, err := s.Version(digest("two")); err != nil {
		t.Errorf("a version in use was removed: %v", err)
	}
}

func TestState(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]int
	if found, err := s.Load("habits", &got); found || err != nil {
		t.Errorf("found %v, %v", found, err)
	}
	if err := s.Save("habits", map[string]int{"a": 1}); err != nil {
		t.Fatal(err)
	}
	if found, err := s.Load("habits", &got); !found || err != nil || got["a"] != 1 {
		t.Errorf("found %v, %v, %v", found, err, got)
	}
}
