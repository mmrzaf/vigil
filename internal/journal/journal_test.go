package journal

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/mmrzaf/vigil/internal/identity"
)

var start = time.Date(2026, 5, 4, 10, 0, 0, 0, time.UTC)

func testKey(t testing.TB) ed25519.PrivateKey {
	t.Helper()
	key, err := LoadKey(filepath.Join(t.TempDir(), "key"))
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func body(n int) json.RawMessage { return json.RawMessage(fmt.Sprintf(`{"n":%d}`, n)) }

func open(t testing.TB, folder string, key ed25519.PrivateKey) *Writer {
	t.Helper()
	w, damage, err := OpenWriter(folder, key, 0)
	if err != nil {
		t.Fatal(err)
	}
	if damage != nil {
		t.Fatalf("damaged: %v", damage.Cause)
	}
	t.Cleanup(func() { w.Close() })
	return w
}

func readAll(t testing.TB, folder string) []Signed {
	t.Helper()
	r := OpenReader(folder, 0)
	defer r.Close()
	var all []Signed
	for {
		some, err := r.Next(7)
		if err != nil {
			t.Fatal(err)
		}
		if len(some) == 0 {
			return all
		}
		all = append(all, some...)
	}
}

// follow checks a whole chain and returns its end.
func follow(t testing.TB, id identity.ID, entries []Signed) Head {
	t.Helper()
	var head Head
	for _, s := range entries {
		var err error
		if _, head, err = Follow(id, head, s); err != nil {
			t.Fatalf("after entry %d: %v", head.Seq, err)
		}
	}
	return head
}

func idOf(key ed25519.PrivateKey) identity.ID { return identity.OfPrivate(key) }

func TestEntriesFormAChainAcrossRestarts(t *testing.T) {
	t.Parallel()
	folder, key := t.TempDir(), testKey(t)
	for run := range 4 {
		w := open(t, folder, key)
		for i := range 5 {
			if _, err := w.Append(start, body(run*10+i), body(run*10+i)); err != nil {
				t.Fatal(err)
			}
		}
		w.Close()
	}
	if head := follow(t, idOf(key), readAll(t, folder)); head.Seq != 40 {
		t.Errorf("the chain ends at %d, want 40", head.Seq)
	}
}

func TestSegmentsAreStartedPrunedAndStillVerify(t *testing.T) {
	t.Parallel()
	folder, key := t.TempDir(), testKey(t)
	w := open(t, folder, key)
	w.limit = 500
	for i := range 60 {
		if _, err := w.Append(start.Add(time.Duration(i)*time.Hour), body(i)); err != nil {
			t.Fatal(err)
		}
	}
	before, err := listSegments(folder)
	if err != nil {
		t.Fatal(err)
	}
	if len(before) < 5 {
		t.Fatalf("only %d segments", len(before))
	}
	removed, err := w.Prune(start.Add(30 * time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if removed == 0 {
		t.Fatal("nothing was removed")
	}
	left := readAll(t, folder)
	first, err := Open(idOf(key), left[0])
	if err != nil {
		t.Fatal(err)
	}
	if first.At.After(start.Add(30 * time.Hour)) {
		t.Errorf("an entry from %s should have been kept", first.At)
	}
	if head := follow(t, idOf(key), left); head.Seq != 60 {
		t.Errorf("the chain ends at %d", head.Seq)
	}
	w.Close()
	if again := open(t, folder, key); again.Head().Seq != 60 {
		t.Errorf("reopened at %d", again.Head().Seq)
	}
}

func TestPruningEverythingKeepsTheSegmentInUse(t *testing.T) {
	t.Parallel()
	folder, key := t.TempDir(), testKey(t)
	w := open(t, folder, key)
	if _, err := w.Append(start, body(1)); err != nil {
		t.Fatal(err)
	}
	if removed, err := w.Prune(start.Add(1000 * time.Hour)); err != nil || removed != 0 {
		t.Fatalf("removed %d, %v", removed, err)
	}
}

// Someone with root can change the file while it is being written. Nothing may
// be lost on the way to those who copy it, and it has to be noticed.
func TestTheNewestEntriesAreReplacedWhileInUse(t *testing.T) {
	t.Parallel()
	for name, meddle := range map[string]func(string) error{
		"a line taken out": func(path string) error {
			content, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			_, rest, _ := strings.Cut(string(content), "\n")
			return errors.Join(os.WriteFile(path+".x", []byte(rest), fileMode), os.Rename(path+".x", path))
		},
		"the file removed":   os.Remove,
		"the folder removed": func(path string) error { return os.RemoveAll(filepath.Dir(path)) },
		"cut short":          func(path string) error { return os.Truncate(path, 10) },
		"something added": func(path string) error {
			content, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			return os.WriteFile(path, append(content, "more"...), fileMode)
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			folder, key := filepath.Join(t.TempDir(), "journal"), testKey(t)
			if err := os.Mkdir(folder, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(folder, 0o750|os.ModeSetgid); err != nil {
				t.Fatal(err)
			}
			w := open(t, folder, key)
			if _, err := w.Append(start, body(1), body(2), body(3)); err != nil {
				t.Fatal(err)
			}
			r := OpenReader(folder, 0)
			defer r.Close()
			copied, err := r.Next(10)
			if err != nil || len(copied) != 3 {
				t.Fatalf("copied %d, %v", len(copied), err)
			}
			if err := meddle(filepath.Join(folder, segmentName(1))); err != nil {
				t.Fatal(err)
			}
			if _, err := w.Append(start, body(4)); err != nil {
				t.Fatal(err)
			}
			damage := w.TakeDamage()
			if damage == nil {
				t.Fatal("nobody noticed")
			}
			if w.TakeDamage() != nil {
				t.Error("the same damage is told twice")
			}
			for _, name := range []string{folder, damage.Moved} {
				if info, err := os.Stat(name); err != nil || info.Mode().Perm() != 0o750 || info.Mode()&os.ModeSetgid == 0 {
					t.Errorf("the rights of %s are %v, %v", name, info.Mode(), err)
				}
			}
			if _, err := w.Append(start, body(5)); err != nil {
				t.Fatal(err)
			}
			if w.TakeDamage() != nil {
				t.Error("repaired damage was found again")
			}
			// A reader that was there before goes on, whatever it held open.
			for range 3 {
				more, err := r.Next(10)
				if err == nil {
					copied = append(copied, more...)
				}
			}
			if head := follow(t, idOf(key), copied); head != w.Head() {
				t.Errorf("the copy ends at %d of %d", head.Seq, w.Head().Seq)
			}
			w.Close()
			if again := open(t, folder, key); again.Head().Seq != 5 {
				t.Errorf("opened again at %d", again.Head().Seq)
			}
		})
	}
}

func TestDamagedFilesLeaveTheFolderReadable(t *testing.T) {
	t.Parallel()
	folder, key := filepath.Join(t.TempDir(), "journal"), testKey(t)
	w := open(t, folder, key)
	if _, err := w.Append(start, body(1), body(2)); err != nil {
		t.Fatal(err)
	}
	w.Close()
	if err := os.Chmod(folder, 0o750|os.ModeSetgid); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(folder, segmentName(1)), []byte("nonsense\nand more\n"), fileMode); err != nil {
		t.Fatal(err)
	}
	again, damage, err := OpenWriter(folder, key, 0)
	if err != nil || damage == nil {
		t.Fatalf("damage is %v, %v", damage, err)
	}
	defer again.Close()
	if info, err := os.Stat(folder); err != nil || info.Mode()&os.ModeSetgid == 0 || info.Mode().Perm() != 0o750 {
		t.Errorf("the new folder has other rights: %v, %v", info.Mode(), err)
	}
}

// A power cut can leave any part of the last write on disk. What was
// acknowledged before it must survive, and the chain must go on.
func TestSurvivesAPowerCutAtEveryByte(t *testing.T) {
	t.Parallel()
	key := testKey(t)
	original := t.TempDir()
	w := open(t, original, key)
	if _, err := w.Append(start, body(1), body(2), body(3)); err != nil {
		t.Fatal(err)
	}
	name := filepath.Join(original, segmentName(1))
	acknowledged, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	head, err := os.ReadFile(filepath.Join(original, headFile))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Append(start, body(4), body(5)); err != nil {
		t.Fatal(err)
	}
	full, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	for size := len(acknowledged); size <= len(full); size++ {
		t.Run(fmt.Sprintf("byte %d", size), func(t *testing.T) {
			t.Parallel()
			folder := t.TempDir()
			if err := os.WriteFile(filepath.Join(folder, segmentName(1)), full[:size], fileMode); err != nil {
				t.Fatal(err)
			}
			// The published end was written before the power went.
			if err := os.WriteFile(filepath.Join(folder, headFile), head, fileMode); err != nil {
				t.Fatal(err)
			}
			again, damage, err := OpenWriter(folder, key, 0)
			if err != nil || damage != nil {
				t.Fatalf("cut at %d: %v %+v", size, err, damage)
			}
			if again.Head().Seq < 3 {
				t.Fatalf("cut at %d lost an acknowledged entry: ends at %d", size, again.Head().Seq)
			}
			if _, err := again.Append(start, body(9)); err != nil {
				t.Fatal(err)
			}
			again.Close()
			follow(t, idOf(key), readAll(t, folder))
		})
	}
}

// A full disk stops a write halfway. The journal must stay readable and go on
// once there is room. The limit on file size stands in for the disk, and is
// set in a process of its own.
func TestAFullDiskLeavesNoHalfEntry(t *testing.T) {
	t.Parallel()
	const variable = "VIGIL_TEST_FULL_DISK"
	if folder := os.Getenv(variable); folder != "" {
		fillDisk(t, folder)
		return
	}
	command := exec.Command(os.Args[0], "-test.run=^TestAFullDiskLeavesNoHalfEntry$", "-test.v")
	command.Env = append(os.Environ(), variable+"="+t.TempDir())
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, output)
	}
}

func fillDisk(t *testing.T, folder string) {
	key := testKey(t)
	w := open(t, folder, key)
	if _, err := w.Append(start, body(1)); err != nil {
		t.Fatal(err)
	}
	var before syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_FSIZE, &before); err != nil {
		t.Fatal(err)
	}
	full := before
	full.Cur = uint64(w.size) + 100
	if err := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &full); err != nil {
		t.Fatal(err)
	}
	_, failure := w.Append(start, body(2))
	if err := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &before); err != nil {
		t.Fatal(err)
	}
	if failure == nil {
		t.Fatal("the write should have failed")
	}
	if w.Head().Seq != 1 {
		t.Fatalf("the journal ends at %d after a failed write", w.Head().Seq)
	}
	if _, err := w.Append(start, body(3)); err != nil {
		t.Fatalf("cannot go on: %v", err)
	}
	if head := follow(t, idOf(key), readAll(t, folder)); head.Seq != 2 {
		t.Errorf("the chain ends at %d", head.Seq)
	}
}

func TestADamagedJournalGoesOnWhereCopiesExpectIt(t *testing.T) {
	t.Parallel()
	folder, key := filepath.Join(t.TempDir(), "journal"), testKey(t)
	w := open(t, folder, key)
	for i := range 5 {
		if _, err := w.Append(start, body(i)); err != nil {
			t.Fatal(err)
		}
	}
	copied := follow(t, idOf(key), readAll(t, folder))
	w.Close()

	name := filepath.Join(folder, segmentName(1))
	content, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(name, []byte(strings.Replace(string(content), `{"n":2}`, `{"n":7}`, 1)), fileMode); err != nil {
		t.Fatal(err)
	}
	again, damage, err := OpenWriter(folder, key, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer again.Close()
	if damage == nil {
		t.Fatal("the change was not noticed")
	}
	if _, err := os.Stat(filepath.Join(damage.Moved, segmentName(1))); err != nil {
		t.Errorf("the damaged entries were not kept: %v", err)
	}
	next, err := again.Append(start, body(100))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := Follow(idOf(key), copied, next[0]); err != nil {
		t.Errorf("a copy cannot continue: %v", err)
	}
}

// What was lost was perhaps copied, and perhaps not. Either way a copy goes on,
// and nothing that was signed before is signed again with other words.
func TestACopyGoesOnAfterDamage(t *testing.T) {
	t.Parallel()
	folder, key := filepath.Join(t.TempDir(), "journal"), testKey(t)
	w := open(t, folder, key)
	first, err := w.Append(start, body(1), body(2))
	if err != nil {
		t.Fatal(err)
	}
	// These never got to the copy.
	if _, err := w.Append(start, body(3), body(4)); err != nil {
		t.Fatal(err)
	}
	w.Close()
	if err := os.RemoveAll(folder); err != nil {
		t.Fatal(err)
	}
	if _, damage, err := OpenWriter(filepath.Join(t.TempDir(), "other"), key, 0); err != nil || damage != nil {
		t.Fatalf("a new journal is damaged: %v, %v", damage, err)
	}

	again, damage, err := OpenWriter(folder, key, 4)
	if err != nil || damage == nil {
		t.Fatalf("damage is %v, %v", damage, err)
	}
	defer again.Close()
	later, err := again.Append(start, body(5), body(6))
	if err != nil {
		t.Fatal(err)
	}
	var head Head
	for _, signed := range append(first, later...) {
		if _, head, err = Follow(idOf(key), head, signed); err != nil {
			t.Fatalf("after entry %d: %v", head.Seq, err)
		}
	}
	if head != again.Head() || head.Seq < 1<<30 {
		t.Errorf("the copy ends at %d, the journal at %d", head.Seq, again.Head().Seq)
	}
	// Only the first one may leave something out.
	entry, err := Open(idOf(key), later[1])
	if err != nil || entry.Resumes {
		t.Errorf("the second entry is %+v, %v", entry, err)
	}
}

// After a first damage the numbers follow the clock, and a busy host can get
// ahead of it. A second damage must not give out numbers that copies have.
func TestASecondDamageGoesOnBehindEveryCopy(t *testing.T) {
	t.Parallel()
	ahead := uint64(time.Now().Unix()) + 5000
	w, damage, err := OpenWriter(filepath.Join(t.TempDir(), "journal"), testKey(t), ahead)
	if err != nil || damage == nil {
		t.Fatalf("damage is %v, %v", damage, err)
	}
	defer w.Close()
	if got := w.Head().Seq; got < ahead+1000 {
		t.Errorf("goes on at %d, and copies may have more than %d", got, ahead)
	}
}

func TestLostEntriesAreNoticed(t *testing.T) {
	t.Parallel()
	folder, key := filepath.Join(t.TempDir(), "journal"), testKey(t)
	w := open(t, folder, key)
	if _, err := w.Append(start, body(1), body(2)); err != nil {
		t.Fatal(err)
	}
	w.Close()
	if err := os.Truncate(filepath.Join(folder, segmentName(1)), 0); err != nil {
		t.Fatal(err)
	}
	again, damage, err := OpenWriter(folder, key, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer again.Close()
	if damage == nil || again.Head().Seq < 1<<30 {
		t.Fatalf("damage %+v, ends at %d", damage, again.Head().Seq)
	}
}

func TestFollowTellsTheCasesApart(t *testing.T) {
	t.Parallel()
	key, other := testKey(t), testKey(t)
	id := idOf(key)
	w := open(t, t.TempDir(), key)
	entries, err := w.Append(start, body(1), body(2), body(3), body(4))
	if err != nil {
		t.Fatal(err)
	}
	head := follow(t, id, entries[:2])

	rewritten := open(t, t.TempDir(), key)
	rewrite, err := rewritten.Append(start, body(1), body(99), body(98))
	if err != nil {
		t.Fatal(err)
	}
	foreign, err := open(t, t.TempDir(), other).Append(start, body(1), body(2), body(3))
	if err != nil {
		t.Fatal(err)
	}
	changed := Signed{Payload: append([]byte(nil), entries[2].Payload...), Signature: entries[2].Signature}
	changed.Payload[len(changed.Payload)-3] ^= 1

	for name, c := range map[string]struct {
		entry Signed
		want  error
	}{
		"next":                       {entries[2], nil},
		"known already":              {entries[0], ErrDuplicate},
		"same as the end":            {entries[1], ErrDuplicate},
		"one missing":                {entries[3], ErrGap},
		"same number, other content": {rewrite[1], ErrForked},
		"built on another past":      {rewrite[2], ErrForked},
		"another writer":             {foreign[2], ErrSignature},
		"changed on the way":         {changed, ErrSignature},
		"no signature":               {Signed{Payload: entries[2].Payload}, ErrSignature},
	} {
		if _, _, err := Follow(id, head, c.entry); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", name, err, c.want)
		}
	}
}

func TestAStatementIsNotAnEntry(t *testing.T) {
	t.Parallel()
	key := testKey(t)
	signed, err := State(key, Statement{Head: Head{Seq: 5}, At: start})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := OpenStatement(idOf(key), signed); err != nil || got.Head.Seq != 5 {
		t.Fatalf("%+v, %v", got, err)
	}
	if _, err := Open(idOf(key), signed); !errors.Is(err, ErrSignature) {
		t.Errorf("a statement was accepted as an entry: %v", err)
	}
	entries, err := open(t, t.TempDir(), key).Append(start, body(1))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := OpenStatement(idOf(key), entries[0]); !errors.Is(err, ErrSignature) {
		t.Errorf("an entry was accepted as a statement: %v", err)
	}
}

func TestReadersNeverSeeAnUnfinishedEntry(t *testing.T) {
	t.Parallel()
	folder, key := t.TempDir(), testKey(t)
	w := open(t, folder, key)
	w.limit = 2000
	const total = 400
	var writing sync.WaitGroup
	writing.Go(func() {
		for i := 0; i < total; {
			batch := make([]json.RawMessage, 1+rand.IntN(5))
			for j := range batch {
				batch[j] = body(i)
				i++
			}
			if _, err := w.Append(start, batch...); err != nil {
				t.Error(err)
				return
			}
		}
	})
	for range 3 {
		writing.Go(func() {
			r := OpenReader(folder, 0)
			defer r.Close()
			var head Head
			deadline := time.Now().Add(20 * time.Second)
			for head.Seq < total && time.Now().Before(deadline) {
				some, err := r.Next(10)
				if err != nil {
					t.Error(err)
					return
				}
				for _, s := range some {
					if _, head, err = Follow(idOf(key), head, s); err != nil {
						t.Errorf("after %d: %v", head.Seq, err)
						return
					}
				}
			}
			if head.Seq < total {
				t.Errorf("read only %d entries", head.Seq)
			}
		})
	}
	writing.Wait()
}

func TestAReaderIgnoresWhatIsNotYetPublished(t *testing.T) {
	t.Parallel()
	folder, key := t.TempDir(), testKey(t)
	w := open(t, folder, key)
	if _, err := w.Append(start, body(1)); err != nil {
		t.Fatal(err)
	}
	published, err := os.ReadFile(filepath.Join(folder, headFile))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Append(start, body(2)); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(folder, headFile), published, fileMode); err != nil {
		t.Fatal(err)
	}
	if got := len(readAll(t, folder)); got != 1 {
		t.Errorf("read %d entries, want 1", got)
	}
}

func TestAReaderResumesAnywhere(t *testing.T) {
	t.Parallel()
	folder, key := t.TempDir(), testKey(t)
	w := open(t, folder, key)
	w.limit = 600
	for i := range 30 {
		if _, err := w.Append(start, body(i)); err != nil {
			t.Fatal(err)
		}
	}
	for after := range uint64(31) {
		r := OpenReader(folder, after)
		got, err := r.Next(1000)
		r.Close()
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != int(30-after) {
			t.Errorf("after %d: %d entries", after, len(got))
		}
	}
}

func TestAKeyIsPrivateAndStable(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "key")
	first, err := LoadKey(path)
	if err != nil {
		t.Fatal(err)
	}
	second, err := LoadKey(path)
	if err != nil {
		t.Fatal(err)
	}
	if !first.Equal(second) {
		t.Error("the key changed")
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("the key has mode %o", info.Mode().Perm())
	}
	if err := os.WriteFile(path, []byte("junk"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadKey(path); err == nil {
		t.Error("a damaged key was replaced without a word")
	}
}

func FuzzFollow(f *testing.F) {
	key := testKey(f)
	w, _, err := OpenWriter(f.TempDir(), key, 0)
	if err != nil {
		f.Fatal(err)
	}
	entries, err := w.Append(start, body(1))
	if err != nil {
		f.Fatal(err)
	}
	f.Add(entries[0].line())
	f.Add([]byte("AAAA {}"))
	f.Fuzz(func(t *testing.T, line []byte) {
		signed, err := parseLine(line)
		if err != nil {
			return
		}
		if entry, err := Open(idOf(key), signed); err == nil && string(entry.Body) != `{"n":1}` {
			t.Fatalf("accepted a forged entry: %s", line)
		}
	})
}
