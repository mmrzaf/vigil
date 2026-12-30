package store

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/mmrzaf/vigil/internal/identity"
	"github.com/mmrzaf/vigil/internal/journal"
	"github.com/mmrzaf/vigil/internal/story"
)

var (
	ctx = context.Background()
	day = time.Date(2026, 5, 4, 10, 0, 0, 0, time.UTC)
)

func open(t *testing.T) *Store {
	t.Helper()
	s, err := Open(ctx, filepath.Join(t.TempDir(), "node.db"), false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

// write returns the journal of a writer with n entries an hour apart. mark
// tells two journals of the same writer apart.
func write(t *testing.T, key ed25519.PrivateKey, n int, mark string) []journal.Signed {
	t.Helper()
	w, _, err := journal.OpenWriter(t.TempDir(), key, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	var all []journal.Signed
	for i := range n {
		signed, err := w.Append(day.Add(time.Duration(i)*time.Hour), json.RawMessage(fmt.Sprintf(`{"n":%d,"mark":%q}`, i, mark)))
		if err != nil {
			t.Fatal(err)
		}
		all = append(all, signed...)
	}
	return all
}

func newKey(t *testing.T) (ed25519.PrivateKey, identity.ID) {
	t.Helper()
	_, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	return key, identity.OfPrivate(key)
}

func take(t *testing.T, s *Store, id identity.ID, entries []journal.Signed, restart bool) Taken {
	t.Helper()
	taken, err := s.Take(ctx, id, entries, restart)
	if err != nil {
		t.Fatal(err)
	}
	return taken
}

func TestTakingEntries(t *testing.T) {
	s := open(t)
	key, id := newKey(t)
	entries := write(t, key, 10, "")

	if got := take(t, s, id, entries[:3], false); got.Added != 3 || got.Head.Seq != 3 {
		t.Errorf("first: %+v", got)
	}
	if got := take(t, s, id, entries[1:5], false); got.Added != 2 || got.Head.Seq != 5 || got.Forked != nil {
		t.Errorf("overlapping: %+v", got)
	}
	if got := take(t, s, id, entries[7:], false); !got.Missing || got.Added != 0 {
		t.Errorf("with a gap: %+v", got)
	}
	if got := take(t, s, id, entries[5:7], false); got.Head.Seq != 7 {
		t.Errorf("continued: %+v", got)
	}
	heads, err := s.Heads(ctx)
	if err != nil || heads[id] != 7 {
		t.Errorf("heads are %v, %v", heads, err)
	}
	if got := take(t, s, id, entries[9:], true); got.Head.Seq != 10 || got.Missing {
		t.Errorf("after the rest was lost everywhere: %+v", got)
	}
}

// A peer cannot make a range disappear by sending a later tail first and
// having the honest entries treated as already known.
func TestAGapCanBeFilledLater(t *testing.T) {
	s := open(t)
	key, id := newKey(t)
	entries := write(t, key, 30, "")
	if got := take(t, s, id, entries[:5], false); got.Added != 5 || got.Head.Seq != 5 {
		t.Fatalf("first: %+v", got)
	}
	if got := take(t, s, id, entries[19:], true); got.Added != 11 || got.Head.Seq != 30 {
		t.Fatalf("tail with a gap: %+v", got)
	}
	// Reading the tail advances the stored reader position; filling the gap
	// must rewind it so the node reads the restored entries.
	if err := s.Tell(ctx, id, 30, nil); err != nil {
		t.Fatalf("Tell() error = %v", err)
	}
	if got := take(t, s, id, entries[5:19], false); got.Added != 14 || got.Forked != nil || got.Head.Seq != 30 {
		t.Fatalf("filling the gap: %+v", got)
	}
	if pos, err := s.Position(ctx, id); err != nil || pos != 5 {
		t.Fatalf("Position() = %d, %v; want 5 after backfill", pos, err)
	}
	got, _, err := s.After(ctx, id, 0, 100)
	if err != nil || len(got) != 30 {
		t.Fatalf("store has %d entries, %v", len(got), err)
	}
	for i := range got {
		if got[i].Hash() != entries[i].Hash() {
			t.Fatalf("entry %d is not the original", i+1)
		}
	}
}

func TestARewrittenJournalIsProven(t *testing.T) {
	s := open(t)
	key, id := newKey(t)
	take(t, s, id, write(t, key, 5, ""), false)
	rewritten := write(t, key, 8, "other")
	// Offered from the start, the first entry already contradicts.
	if got := take(t, s, id, rewritten, false); got.Forked == nil || got.Added != 0 || got.Head.Seq != 5 {
		t.Errorf("from the start: %+v", got)
	}
	// Offered from where the copy ends, it does not fit.
	if got := take(t, s, id, rewritten[5:], false); got.Forked == nil || got.Added != 0 {
		t.Errorf("from the end: %+v", got)
	}
}

func TestAStrangersEntryIsRefused(t *testing.T) {
	s := open(t)
	_, id := newKey(t)
	other, _ := newKey(t)
	if _, err := s.Take(ctx, id, write(t, other, 1, ""), false); err == nil {
		t.Error("an entry signed by somebody else was taken")
	}
}

func TestAfter(t *testing.T) {
	s := open(t)
	key, id := newKey(t)
	entries := write(t, key, 5, "")
	take(t, s, id, entries[2:], false)
	got, earliest, err := s.After(ctx, id, 0, 2)
	if err != nil || len(got) != 2 || !earliest || got[0].Hash() != entries[2].Hash() {
		t.Errorf("%d entries, earliest %v, %v", len(got), earliest, err)
	}
	got, earliest, err = s.After(ctx, id, 3, 10)
	if err != nil || len(got) != 2 || earliest {
		t.Errorf("%d entries, earliest %v, %v", len(got), earliest, err)
	}
}

func TestChangesAreAnnounced(t *testing.T) {
	s := open(t)
	key, id := newKey(t)
	entries := write(t, key, 1, "")
	changed := s.Changed()
	take(t, s, id, entries, false)
	select {
	case <-changed:
	case <-time.After(time.Second):
		t.Fatal("nobody was told")
	}
	changed = s.Changed()
	take(t, s, id, entries, false)
	select {
	case <-changed:
		t.Error("nothing new was announced")
	default:
	}
}

func TestForgettingKeepsTheEnd(t *testing.T) {
	s := open(t)
	key, id := newKey(t)
	entries := write(t, key, 10, "")
	take(t, s, id, entries[:9], false)
	ownerKey, owner := newKey(t)
	take(t, s, owner, write(t, ownerKey, 4, ""), false)
	removed, err := s.Forget(ctx, day.Add(1000*time.Hour), owner)
	if err != nil || removed != 8 {
		t.Errorf("removed %d, %v", removed, err)
	}
	if got := take(t, s, id, entries[9:], false); got.Added != 1 || got.Forked != nil {
		t.Errorf("the journal cannot go on: %+v", got)
	}
}

func TestStoriesAndPositions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "node.db")
	s, err := Open(ctx, path, false)
	if err != nil {
		t.Fatal(err)
	}
	one := &story.Story{ID: "abcde", Host: "web-1", Last: day}
	if err := s.Tell(ctx, "journal", 5, []*story.Story{one}); err != nil {
		t.Fatal(err)
	}
	one.Last, one.Ended = day.Add(time.Hour), true
	if err := s.Tell(ctx, "journal", 9, []*story.Story{one}); err != nil {
		t.Fatal(err)
	}
	if err := s.SetNote(ctx, "digest", map[string]string{"day": "2026-05-04"}); err != nil {
		t.Fatal(err)
	}

	reader, err := Open(ctx, path, true)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	stories, err := reader.Stories(ctx, day.Add(time.Minute))
	if err != nil || len(stories) != 1 || !stories[0].Ended {
		t.Errorf("stories are %+v, %v", stories, err)
	}
	if seq, err := reader.Position(ctx, "journal"); err != nil || seq != 9 {
		t.Errorf("position is %d, %v", seq, err)
	}
	var note map[string]string
	if ok, err := reader.Note(ctx, "digest", &note); !ok || err != nil || note["day"] != "2026-05-04" {
		t.Errorf("note is %v, %v, %v", note, ok, err)
	}
	if ok, err := reader.Note(ctx, "none", &note); ok || err != nil {
		t.Errorf("a missing note: %v, %v", ok, err)
	}
	if err := reader.SetNote(ctx, "x", 1); err == nil {
		t.Error("a reader could write")
	}
	s.Close()
	if again, err := Open(ctx, path, false); err != nil {
		t.Errorf("cannot be opened again: %v", err)
	} else {
		again.Close()
	}
}

func TestBetween(t *testing.T) {
	s := open(t)
	key, id := newKey(t)
	take(t, s, id, write(t, key, 10, ""), false)
	var seen []uint64
	err := s.Between(ctx, id, day.Add(2*time.Hour), day.Add(6*time.Hour), func(e journal.Entry) (bool, error) {
		seen = append(seen, e.Seq)
		return len(seen) < 3, nil
	})
	if err != nil || len(seen) != 3 || seen[0] != 3 {
		t.Errorf("saw %v, %v", seen, err)
	}
}
