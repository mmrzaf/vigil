package link

import (
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/mmrzaf/vigil/internal/identity"
	"github.com/mmrzaf/vigil/internal/journal"
	"github.com/mmrzaf/vigil/internal/node/store"
)

var day = time.Date(2026, 5, 4, 10, 0, 0, 0, time.UTC)

type node struct {
	t     *testing.T
	side  *Side
	store *store.Store

	mu      sync.Mutex
	known   map[identity.ID]bool
	changed chan struct{}
	forks   []identity.ID
}

type writer struct {
	key     ed25519.PrivateKey
	id      identity.ID
	journal *journal.Writer
	n       int
}

func newWriter(t *testing.T) *writer {
	t.Helper()
	_, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	return withKey(t, key)
}

func withKey(t *testing.T, key ed25519.PrivateKey) *writer {
	t.Helper()
	w, _, err := journal.OpenWriter(t.TempDir(), key, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { w.Close() })
	return &writer{key: key, id: identity.OfPrivate(key), journal: w}
}

func (w *writer) write(t *testing.T, count int) []journal.Signed {
	t.Helper()
	bodies := make([]json.RawMessage, count)
	for i := range bodies {
		w.n++
		bodies[i] = json.RawMessage(fmt.Sprintf(`{"n":%d}`, w.n))
	}
	signed, err := w.journal.Append(day, bodies...)
	if err != nil {
		t.Fatal(err)
	}
	return signed
}

func newNode(t *testing.T, owner identity.ID, known ...identity.ID) *node {
	t.Helper()
	s, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "node.db"), false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	n := &node{t: t, store: s, known: map[identity.ID]bool{owner: true}, changed: make(chan struct{})}
	for _, id := range known {
		n.known[id] = true
	}
	n.side = &Side{
		Owner: owner, Node: newWriter(t).id, Store: s, Board: NewBoard(), Now: time.Now,
		Known: func() (map[identity.ID]bool, <-chan struct{}) {
			n.mu.Lock()
			defer n.mu.Unlock()
			known := map[identity.ID]bool{}
			for id := range n.known {
				known[id] = true
			}
			return known, n.changed
		},
		Forked: func(id identity.ID, _ journal.Signed) {
			n.mu.Lock()
			defer n.mu.Unlock()
			n.forks = append(n.forks, id)
		},
	}
	return n
}

func (n *node) learn(id identity.ID) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.known[id] = true
	close(n.changed)
	n.changed = make(chan struct{})
}

func (n *node) take(id identity.ID, entries []journal.Signed) {
	n.t.Helper()
	if _, err := n.store.Take(context.Background(), id, entries, true); err != nil {
		n.t.Fatal(err)
	}
}

func (n *node) head(id identity.ID) uint64 {
	n.t.Helper()
	head, err := n.store.Head(context.Background(), id)
	if err != nil {
		n.t.Fatal(err)
	}
	return head.Seq
}

func (n *node) forkCount() int {
	n.mu.Lock()
	defer n.mu.Unlock()
	return len(n.forks)
}

func connect(t *testing.T, a, b *node) (stop func()) {
	t.Helper()
	left, right := net.Pipe()
	ctx, cancel := context.WithCancel(context.Background())
	var ends sync.WaitGroup
	ends.Go(func() { a.side.Run(ctx, left) })
	ends.Go(func() { b.side.Run(ctx, right) })
	stop = sync.OnceFunc(func() { cancel(); ends.Wait() })
	t.Cleanup(stop)
	return stop
}

func eventually(t *testing.T, what string, check func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !check() {
		if time.Now().After(deadline) {
			t.Fatalf("never happened: %s", what)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

func TestBothSidesEndUpWithEverything(t *testing.T) {
	owner, one, two := newWriter(t), newWriter(t), newWriter(t)
	a, b := newNode(t, owner.id, one.id, two.id), newNode(t, owner.id, one.id, two.id)
	a.take(owner.id, owner.write(t, 3))
	a.take(one.id, one.write(t, 350))
	b.take(two.id, two.write(t, 120))
	connect(t, a, b)
	eventually(t, "both have both journals", func() bool {
		return a.head(two.id) == 120 && b.head(one.id) == 350 && b.head(owner.id) == 3
	})

	// What is written while connected follows at once.
	a.take(one.id, one.write(t, 5))
	b.take(two.id, two.write(t, 5))
	eventually(t, "new entries crossed", func() bool { return b.head(one.id) == 355 && a.head(two.id) == 125 })
}

func TestCatchingUpAfterABreak(t *testing.T) {
	owner, one := newWriter(t), newWriter(t)
	a, b := newNode(t, owner.id, one.id), newNode(t, owner.id, one.id)
	a.take(one.id, one.write(t, 10))
	stop := connect(t, a, b)
	eventually(t, "the first entries crossed", func() bool { return b.head(one.id) == 10 })
	stop()
	a.take(one.id, one.write(t, 10))
	connect(t, a, b)
	eventually(t, "the rest crossed", func() bool { return b.head(one.id) == 20 })
}

func TestUnknownJournalsWaitForTheOwnersWord(t *testing.T) {
	owner, host := newWriter(t), newWriter(t)
	a, b := newNode(t, owner.id, host.id), newNode(t, owner.id)
	a.take(host.id, host.write(t, 150))
	connect(t, a, b)
	a.take(owner.id, owner.write(t, 1))
	eventually(t, "the owner's journal crossed", func() bool { return b.head(owner.id) == 1 })
	if b.head(host.id) != 0 {
		t.Fatal("a journal nobody vouched for was taken")
	}
	b.learn(host.id)
	eventually(t, "the host's journal followed", func() bool { return b.head(host.id) == 150 })
}

func TestAJournalWhoseBeginningIsGone(t *testing.T) {
	owner, host := newWriter(t), newWriter(t)
	a, b := newNode(t, owner.id, host.id), newNode(t, owner.id, host.id)
	entries := host.write(t, 300)
	b.take(host.id, entries[:10])
	a.take(host.id, entries[200:])
	connect(t, a, b)
	eventually(t, "the rest was taken all the same", func() bool { return b.head(host.id) == 300 })
	if b.forkCount() != 0 {
		t.Error("a gap was called a rewrite")
	}
}

func TestARewrittenJournalIsReported(t *testing.T) {
	owner, host := newWriter(t), newWriter(t)
	rewritten := withKey(t, host.key)
	a, b := newNode(t, owner.id, host.id), newNode(t, owner.id, host.id)
	b.take(host.id, host.write(t, 5))
	rewritten.n = 100
	a.take(host.id, rewritten.write(t, 8))
	connect(t, a, b)
	eventually(t, "the rewrite was noticed", func() bool { return b.forkCount() > 0 })
	if b.head(host.id) != 5 {
		t.Error("the rewritten entries were taken")
	}
}

func TestSignsOfLifeAreOnlyReplacedByNewerOnes(t *testing.T) {
	owner, host := newWriter(t), newWriter(t)
	a, b := newNode(t, owner.id, host.id), newNode(t, owner.id, host.id)
	now := time.Now()
	state := func(at time.Time) journal.Signed {
		signed, err := journal.State(host.key, journal.Statement{At: at})
		if err != nil {
			t.Fatal(err)
		}
		return signed
	}
	if ok, err := a.side.Board.Post(host.id, state(now), now); !ok || err != nil {
		t.Fatal(ok, err)
	}
	connect(t, a, b)
	eventually(t, "the statement crossed", func() bool { _, ok := b.side.Board.Latest(host.id); return ok })
	for name, at := range map[string]time.Time{"an old one": now.Add(-time.Minute), "the same one": now, "one from the future": now.Add(time.Hour)} {
		if ok, _ := b.side.Board.Post(host.id, state(at), now); ok {
			t.Errorf("%s was put up", name)
		}
	}
	if _, err := b.side.Board.Post(owner.id, state(now.Add(time.Second)), now); err == nil {
		t.Error("a statement signed by somebody else was put up")
	}
}

func TestAnotherOwnersNodeIsTurnedAway(t *testing.T) {
	a, b := newNode(t, newWriter(t).id), newNode(t, newWriter(t).id)
	left, right := net.Pipe()
	go b.side.Run(context.Background(), right)
	if err := a.side.Run(context.Background(), left); !errors.Is(err, ErrOtherOwner) {
		t.Errorf("got %v", err)
	}
}

// Whatever a hostile node sends, the session ends or goes on, and nothing
// unsigned gets in.
func TestAHostileNode(t *testing.T) {
	owner, host, evil := newWriter(t), newWriter(t), newWriter(t)
	greeting := func(owner identity.ID) string {
		body, err := json.Marshal(message{Hello: &hello{Version: version, Owner: owner, Heads: map[identity.ID]uint64{host.id: 1 << 60}}})
		if err != nil {
			t.Fatal(err)
		}
		return string(body)
	}
	forged, err := json.Marshal(message{Entries: &entries{Journal: host.id, Entries: evil.write(t, 2)}})
	if err != nil {
		t.Fatal(err)
	}
	for name, bodies := range map[string][]string{
		"nonsense":               {"not json"},
		"no greeting":            {`{"ping":true}`},
		"another version":        {`{"hello":{"version":99}}`},
		"entries by another key": {greeting(owner.id), string(forged)},
		"an empty batch":         {greeting(owner.id), `{"entries":{"journal":"` + string(host.id) + `"}}`},
		"entries that are not":   {greeting(owner.id), `{"entries":{"journal":"` + string(host.id) + `","entries":[{"payload":"e30=","signature":"AA=="}]}}`},
		"a forged statement":     {greeting(owner.id), `{"statement":{"journal":"` + string(host.id) + `","signed":{"payload":"e30=","signature":"AA=="}}}`},
	} {
		t.Run(name, func(t *testing.T) {
			n := newNode(t, owner.id, host.id)
			left, right := net.Pipe()
			ended := make(chan error, 1)
			go func() { ended <- n.side.Run(context.Background(), left) }()
			go func() {
				// Listen, as an attacker would, so that nothing blocks.
				buffer := make([]byte, 4096)
				for {
					if _, err := right.Read(buffer); err != nil {
						return
					}
				}
			}()
			for _, body := range bodies {
				frame := binary.BigEndian.AppendUint32(nil, uint32(len(body)))
				right.Write(append(frame, body...))
			}
			select {
			case err := <-ended:
				if err == nil {
					t.Error("the session ended without a word")
				}
			case <-time.After(5 * time.Second):
				t.Error("the session went on")
			}
			if n.head(host.id) != 0 {
				t.Error("something got in")
			}
		})
	}

	t.Run("a huge message", func(t *testing.T) {
		n := newNode(t, owner.id)
		left, right := net.Pipe()
		go func() {
			buffer := make([]byte, 4096)
			for {
				if _, err := right.Read(buffer); err != nil {
					return
				}
			}
		}()
		go right.Write([]byte{0xff, 0xff, 0xff, 0xff})
		if err := n.side.Run(context.Background(), left); err == nil {
			t.Error("the session went on")
		}
	})

	t.Run("too many wants", func(t *testing.T) {
		n := newNode(t, owner.id, host.id)
		left, right := net.Pipe()
		ended := make(chan error, 1)
		go func() { ended <- n.side.Run(context.Background(), left) }()
		go func() {
			buffer := make([]byte, 4096)
			for {
				if _, err := right.Read(buffer); err != nil {
					return
				}
			}
		}()
		_ = right.SetDeadline(time.Now().Add(5 * time.Second))
		write := func(body string) error {
			frame := binary.BigEndian.AppendUint32(nil, uint32(len(body)))
			_, err := right.Write(append(frame, body...))
			return err
		}
		if err := write(greeting(owner.id)); err != nil {
			t.Fatal(err)
		}
		for i := 0; i <= maxHeads; i++ {
			var raw [32]byte
			binary.BigEndian.PutUint64(raw[:], uint64(i+1))
			id := identity.Of(raw[:])
			if err := write(fmt.Sprintf(`{"want":{"journal":%q,"after":1}}`, id)); err != nil {
				break
			}
		}
		select {
		case err := <-ended:
			if err == nil {
				t.Error("the session went on")
			}
		case <-time.After(5 * time.Second):
			t.Error("the session went on")
		}
	})
}
