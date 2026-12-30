// Package link copies journals between two nodes over any connection. Neither
// side trusts the other: whatever arrives is checked against the key of the
// writer who signed it.
package link

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/mmrzaf/vigil/internal/identity"
	"github.com/mmrzaf/vigil/internal/journal"
	"github.com/mmrzaf/vigil/internal/node/store"
)

const (
	version  = 1
	maxFrame = 8 << 20
	// batch is how many entries go into one message.
	batch    = 100
	maxHeads = 1000
	// pingEvery and silentAfter find out that the other side is gone when the
	// connection does not say so.
	pingEvery   = 15 * time.Second
	silentAfter = 50 * time.Second
)

type message struct {
	Hello     *hello     `json:"hello,omitempty"`
	Entries   *entries   `json:"entries,omitempty"`
	Want      *want      `json:"want,omitempty"`
	Statement *statement `json:"statement,omitempty"`
	Ping      bool       `json:"ping,omitempty"`
}

type hello struct {
	Version int                    `json:"version"`
	Owner   identity.ID            `json:"owner"`
	Node    identity.ID            `json:"node"`
	Heads   map[identity.ID]uint64 `json:"heads"`
}

type entries struct {
	Journal identity.ID      `json:"journal"`
	Entries []journal.Signed `json:"entries"`
	// Earliest is set when the sender has nothing before these.
	Earliest bool `json:"earliest,omitempty"`
}

type want struct {
	Journal identity.ID `json:"journal"`
	After   uint64      `json:"after"`
}

type statement struct {
	Journal identity.ID    `json:"journal"`
	Signed  journal.Signed `json:"signed"`
}

// Side is one end of a link.
type Side struct {
	Owner identity.ID
	Node  identity.ID
	Store *store.Store
	Board *Board
	// Known returns the journals to believe, and a channel that is closed
	// when that changes.
	Known func() (map[identity.ID]bool, <-chan struct{})
	// Forked is told about proof that a journal was rewritten.
	Forked func(id identity.ID, proof journal.Signed)
	// Met is told which node the other side says it is.
	Met func(node identity.ID)
	Now func() time.Time
}

type session struct {
	*Side
	conn   io.ReadWriter
	writes sync.Mutex

	mu sync.Mutex
	// has is how much of each journal the other side is known to have.
	has map[identity.ID]uint64
	// offers is how much of each journal the other side said it has, for
	// journals that may become known later.
	offers map[identity.ID]uint64
	wake   chan struct{}
	heard  time.Time
}

// ErrOtherOwner means the nodes belong to different people.
var ErrOtherOwner = errors.New("the other node belongs to somebody else")

// Run copies journals both ways until the connection or the context ends.
// The caller closes the connection, which also ends a read that is waiting.
func (s *Side) Run(ctx context.Context, conn io.ReadWriteCloser) error {
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()

	run := &session{
		Side: s, conn: conn, has: map[identity.ID]uint64{}, offers: map[identity.ID]uint64{}, wake: make(chan struct{}, 1), heard: s.Now(),
	}
	heads, err := s.Store.Heads(ctx)
	if err != nil {
		return err
	}
	// Both sides speak first, so this must not wait for the other to listen.
	greeted := make(chan error, 1)
	go func() {
		greeted <- run.send(message{Hello: &hello{Version: version, Owner: s.Owner, Node: s.Node, Heads: heads}})
	}()
	first, err := run.receive()
	if err != nil {
		return fmt.Errorf("greet the other node: %w", err)
	}
	if err := <-greeted; err != nil {
		return fmt.Errorf("greet the other node: %w", err)
	}
	switch {
	case first.Hello == nil:
		return errors.New("the other node did not say hello")
	case first.Hello.Version != version:
		return fmt.Errorf("the other node speaks version %d and this one %d; upgrade the older one", first.Hello.Version, version)
	case first.Hello.Owner != s.Owner:
		return ErrOtherOwner
	case len(first.Hello.Heads) > maxHeads:
		return errors.New("the other node claims too many journals")
	}
	if s.Met != nil {
		s.Met(first.Hello.Node)
	}
	for id, seq := range first.Hello.Heads {
		if _, err := id.Key(); err != nil {
			return errors.New("the other node named a bad journal")
		}
		run.has[id], run.offers[id] = seq, seq
	}

	var tasks sync.WaitGroup
	task := func(work func(context.Context) error) {
		tasks.Go(func() {
			if err := work(ctx); err != nil {
				cancel(err)
			}
		})
	}
	task(run.listen)
	task(run.tell)
	task(run.post)
	task(run.follow)
	task(run.watch)
	tasks.Wait()
	return context.Cause(ctx)
}

func (s *session) send(m message) error {
	body, err := json.Marshal(m)
	if err != nil {
		return fmt.Errorf("encode a message: %w", err)
	}
	if len(body) > maxFrame {
		return fmt.Errorf("a message of %d bytes is too large to send", len(body))
	}
	frame := binary.BigEndian.AppendUint32(make([]byte, 0, len(body)+4), uint32(len(body)))
	s.writes.Lock()
	defer s.writes.Unlock()
	if _, err := s.conn.Write(append(frame, body...)); err != nil {
		return fmt.Errorf("send to the other node: %w", err)
	}
	return nil
}

func (s *session) receive() (message, error) {
	var size [4]byte
	if _, err := io.ReadFull(s.conn, size[:]); err != nil {
		return message{}, fmt.Errorf("hear from the other node: %w", err)
	}
	length := binary.BigEndian.Uint32(size[:])
	if length > maxFrame {
		return message{}, errors.New("the other node sent a message that is too large")
	}
	body := make([]byte, length)
	if _, err := io.ReadFull(s.conn, body); err != nil {
		return message{}, fmt.Errorf("hear from the other node: %w", err)
	}
	var m message
	if err := json.Unmarshal(body, &m); err != nil {
		return message{}, fmt.Errorf("the other node sent something unreadable: %w", err)
	}
	return m, nil
}

// listen handles what the other side sends.
func (s *session) listen(ctx context.Context) error {
	for {
		m, err := s.receive()
		if err != nil {
			return err
		}
		s.mu.Lock()
		s.heard = s.Now()
		s.mu.Unlock()
		switch {
		case m.Entries != nil:
			if err := s.take(ctx, *m.Entries); err != nil {
				return err
			}
		case m.Want != nil:
			if _, err := m.Want.Journal.Key(); err != nil {
				return errors.New("the other node named a bad journal")
			}
			s.mu.Lock()
			if _, known := s.has[m.Want.Journal]; !known && len(s.has) >= maxHeads {
				s.mu.Unlock()
				return errors.New("the other node asked about too many journals")
			}
			s.has[m.Want.Journal] = m.Want.After
			s.mu.Unlock()
			s.nudge()
		case m.Statement != nil:
			if known, _ := s.Known(); known[m.Statement.Journal] {
				if _, err := s.Board.Post(m.Statement.Journal, m.Statement.Signed, s.Now()); err != nil {
					return fmt.Errorf("a statement from the other node: %w", err)
				}
			}
		}
	}
}

func (s *session) take(ctx context.Context, e entries) error {
	if len(e.Entries) == 0 || len(e.Entries) > batch {
		return errors.New("the other node sent a batch of the wrong size")
	}
	if known, _ := s.Known(); !known[e.Journal] {
		// It may become known when the owner's journal gets here.
		s.mu.Lock()
		_, offered := s.offers[e.Journal]
		count := len(s.offers)
		s.mu.Unlock()
		if !offered && count >= maxHeads {
			return errors.New("the other node offered too many journals")
		}
		if entry, err := journal.Open(e.Journal, e.Entries[len(e.Entries)-1]); err == nil {
			s.mu.Lock()
			s.offers[e.Journal] = max(s.offers[e.Journal], entry.Seq)
			s.mu.Unlock()
		}
		return nil
	}
	taken, err := s.Store.Take(ctx, e.Journal, e.Entries, e.Earliest)
	if err != nil {
		return fmt.Errorf("entries from the other node: %w", err)
	}
	if taken.Forked != nil {
		s.Forked(e.Journal, *taken.Forked)
		return nil
	}
	s.mu.Lock()
	if _, known := s.has[e.Journal]; !known && len(s.has) >= maxHeads {
		s.mu.Unlock()
		return errors.New("the other node used too many journals")
	}
	if _, offered := s.offers[e.Journal]; !offered && len(s.offers) >= maxHeads {
		s.mu.Unlock()
		return errors.New("the other node used too many journals")
	}
	s.has[e.Journal] = max(s.has[e.Journal], taken.Head.Seq)
	s.offers[e.Journal] = max(s.offers[e.Journal], taken.Head.Seq)
	s.mu.Unlock()
	if taken.Missing {
		return s.send(message{Want: &want{Journal: e.Journal, After: taken.Head.Seq}})
	}
	return nil
}

func (s *session) nudge() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

// tell sends what the other side does not have, and goes on as entries come
// in.
func (s *session) tell(ctx context.Context) error {
	for {
		changed := s.Store.Changed()
		heads, err := s.Store.Heads(ctx)
		if err != nil {
			return err
		}
		ids := make([]identity.ID, 0, len(heads))
		for id := range heads {
			ids = append(ids, id)
		}
		// The owner's journal first: it says which others to believe.
		slices.SortFunc(ids, func(a, b identity.ID) int {
			switch {
			case a == s.Owner:
				return -1
			case b == s.Owner:
				return 1
			}
			return strings.Compare(string(a), string(b))
		})
		for _, id := range ids {
			if err := s.tellJournal(ctx, id, heads[id]); err != nil {
				return err
			}
		}
		select {
		case <-ctx.Done():
			return nil
		case <-changed:
		case <-s.wake:
		}
	}
}

func (s *session) tellJournal(ctx context.Context, id identity.ID, head uint64) error {
	for {
		s.mu.Lock()
		from := s.has[id]
		s.mu.Unlock()
		if from >= head {
			return nil
		}
		found, earliest, err := s.Store.After(ctx, id, from, batch)
		if err != nil {
			return err
		}
		if len(found) == 0 {
			return nil
		}
		last, err := journal.Open(id, found[len(found)-1])
		if err != nil {
			return err
		}
		if err := s.send(message{Entries: &entries{Journal: id, Entries: found, Earliest: earliest}}); err != nil {
			return err
		}
		s.mu.Lock()
		// The other side may have asked for older ones in the meantime.
		if s.has[id] == from {
			s.has[id] = last.Seq
		}
		s.mu.Unlock()
	}
}

// post passes on signs of life.
func (s *session) post(ctx context.Context) error {
	sent := map[identity.ID]time.Time{}
	for {
		posted, changed := s.Board.all()
		for id, p := range posted {
			if !p.Statement.At.After(sent[id]) {
				continue
			}
			if err := s.send(message{Statement: &statement{Journal: id, Signed: p.Signed}}); err != nil {
				return err
			}
			sent[id] = p.Statement.At
		}
		select {
		case <-ctx.Done():
			return nil
		case <-changed:
		}
	}
}

// follow asks for journals that became known after the greeting.
func (s *session) follow(ctx context.Context) error {
	asked := map[identity.ID]uint64{}
	for {
		known, changed := s.Known()
		heads, err := s.Store.Heads(ctx)
		if err != nil {
			return err
		}
		s.mu.Lock()
		offers := make(map[identity.ID]uint64, len(s.offers))
		for id, seq := range s.offers {
			offers[id] = seq
		}
		s.mu.Unlock()
		for id, seq := range offers {
			if !known[id] || heads[id] >= seq || asked[id] >= seq {
				continue
			}
			asked[id] = seq
			if err := s.send(message{Want: &want{Journal: id, After: heads[id]}}); err != nil {
				return err
			}
		}
		select {
		case <-ctx.Done():
			return nil
		case <-changed:
		}
	}
}

// watch ends the session when the other side has gone quiet.
func (s *session) watch(ctx context.Context) error {
	ping := time.NewTicker(pingEvery)
	defer ping.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ping.C:
		}
		s.mu.Lock()
		quiet := s.Now().Sub(s.heard)
		s.mu.Unlock()
		if quiet > silentAfter {
			return errors.New("the other node went quiet")
		}
		if err := s.send(message{Ping: true}); err != nil {
			return err
		}
	}
}
