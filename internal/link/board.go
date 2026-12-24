package link

import (
	"sync"
	"time"

	"github.com/mmrzaf/vigil/internal/identity"
	"github.com/mmrzaf/vigil/internal/journal"
)

// Board holds the latest sign of life of every writer a node knows.
type Board struct {
	mu      sync.Mutex
	posted  map[identity.ID]Posted
	changed chan struct{}
}

// Posted is a statement and when it got here.
type Posted struct {
	Signed    journal.Signed
	Statement journal.Statement
	Arrived   time.Time
}

// NewBoard returns an empty board.
func NewBoard() *Board {
	return &Board{posted: map[identity.ID]Posted{}, changed: make(chan struct{})}
}

// maxAhead is how far a writer's clock may be ahead of ours. A statement from
// the future would hide the silence that follows it.
const maxAhead = 2 * time.Minute

// Post puts up a statement if it is genuine and newer than what is there. It
// reports whether it was.
func (b *Board) Post(id identity.ID, signed journal.Signed, now time.Time) (bool, error) {
	statement, err := journal.OpenStatement(id, signed)
	if err != nil {
		return false, err
	}
	if statement.At.After(now.Add(maxAhead)) {
		return false, nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if old, ok := b.posted[id]; ok && !statement.At.After(old.Statement.At) {
		return false, nil
	}
	b.posted[id] = Posted{Signed: signed, Statement: statement, Arrived: now}
	close(b.changed)
	b.changed = make(chan struct{})
	return true, nil
}

// Latest returns a writer's last statement.
func (b *Board) Latest(id identity.ID) (Posted, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	posted, ok := b.posted[id]
	return posted, ok
}

func (b *Board) all() (map[identity.ID]Posted, <-chan struct{}) {
	b.mu.Lock()
	defer b.mu.Unlock()
	posted := make(map[identity.ID]Posted, len(b.posted))
	for id, p := range b.posted {
		posted[id] = p
	}
	return posted, b.changed
}
