// Package node is the part of Vigil that has network and no privileges. It
// copies journals, builds stories from them and tells the owner.
package node

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"path/filepath"
	"sync"
	"time"

	"github.com/mmrzaf/vigil/internal/answer"
	"github.com/mmrzaf/vigil/internal/config"
	"github.com/mmrzaf/vigil/internal/fact"
	"github.com/mmrzaf/vigil/internal/identity"
	"github.com/mmrzaf/vigil/internal/journal"
	"github.com/mmrzaf/vigil/internal/link"
	"github.com/mmrzaf/vigil/internal/node/store"
	"github.com/mmrzaf/vigil/internal/pager"
	"github.com/mmrzaf/vigil/internal/story"
	"github.com/mmrzaf/vigil/internal/view"
)

// Options are what a node works with.
type Options struct {
	Config config.Config
	Store  *store.Store
	Key    ed25519.PrivateKey
	// Folder holds this node's own journal.
	Folder   string
	Channels []pager.Channel
	// Phraser is nil when no model is configured.
	Phraser Phraser
	Log     *slog.Logger
	Now     func() time.Time
}

// Node is a running node. Think and what it calls run in one goroutine; the
// rest only carries entries and messages.
type Node struct {
	Options
	id      identity.ID
	journal *journal.Writer
	board   *link.Board
	started time.Time

	engine *story.Engine
	// receipts are the nodes' words that they told the owner, by subject.
	receipts map[string][]pager.Receipt
	records  map[string]*pager.Record
	// readUpTo is the store's state that has been read, and reached how far
	// the sensors' journals go in it.
	readUpTo <-chan struct{}
	reached  map[identity.ID]uint64
	// nodePositions is how far the nodes' journals were read for receipts,
	// which starts anew with the node.
	nodePositions map[identity.ID]uint64
	digests       map[string]bool
	silences      map[string]*silence
	behind        map[string]missing
	proven        map[identity.ID]bool
	noted         time.Time
	digestDay     string
	digestSeen    time.Time
	digestTries   int
	digestAfter   time.Time

	words        map[string]view.Words
	phraseTries  map[string]phrasing
	phrases      chan phrased
	phrasing     bool
	phraseDay    string
	phrasesToday int
	tasks        sync.WaitGroup

	mu      sync.Mutex
	book    *answer.Book
	known   map[identity.ID]bool
	changed chan struct{}
	links   map[string]LinkState
	forks   []fork
}

type fork struct {
	id    identity.ID
	proof journal.Signed
}

// LinkState says how a link to another node is doing.
type LinkState struct {
	Up    bool      `json:"up"`
	Since time.Time `json:"since"`
	Error string    `json:"error,omitempty"`
}

// remembered is how far back a node looks when it starts.
const remembered = 30 * 24 * time.Hour

// New prepares a node from what its store holds.
func New(ctx context.Context, options Options) (*Node, error) {
	own, err := options.Store.Head(ctx, identity.OfPrivate(options.Key))
	if err != nil {
		return nil, err
	}
	writer, damage, err := journal.OpenWriterAfter(filepath.Join(options.Folder, "journal"), options.Key, own.Seq)
	if err != nil {
		return nil, err
	}
	if damage != nil {
		options.Log.Warn("the node's own journal was damaged and goes on", "cause", damage.Cause, "moved", damage.Moved)
	}
	n := &Node{
		Options: options, id: identity.OfPrivate(options.Key), journal: writer, board: link.NewBoard(), started: options.Now(),
		receipts: map[string][]pager.Receipt{}, records: map[string]*pager.Record{}, digests: map[string]bool{}, silences: map[string]*silence{},
		behind:  map[string]missing{},
		reached: map[identity.ID]uint64{},
		words:   map[string]view.Words{}, phraseTries: map[string]phrasing{}, phrases: make(chan phrased, 1),
		nodePositions: map[identity.ID]uint64{}, proven: map[identity.ID]bool{},
		book: answer.NewBook(), changed: make(chan struct{}), links: map[string]LinkState{},
	}
	n.known = map[identity.ID]bool{options.Config.Owner: true, n.id: true}
	stories, err := options.Store.Stories(ctx, options.Now().Add(-remembered))
	if err != nil {
		return nil, err
	}
	n.engine = story.NewEngine(stories)
	for name, into := range map[string]any{recordsNote: &n.records, view.WordsNote: &n.words} {
		if _, err := options.Store.Note(ctx, name, into); err != nil {
			return nil, err
		}
	}
	return n, nil
}

// Close waits for what goes on beside the loop, whose context has to have
// ended, and closes the node's journal.
func (n *Node) Close() error {
	n.tasks.Wait()
	return n.journal.Close()
}

// Book returns the owner's decisions as this node knows them. It is replaced
// and never changed, so it can be read without a lock.
func (n *Node) Book() *answer.Book {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.book
}

// Known returns the journals to believe, for links.
func (n *Node) Known() (map[identity.ID]bool, <-chan struct{}) {
	n.mu.Lock()
	defer n.mu.Unlock()
	return maps.Clone(n.known), n.changed
}

func (n *Node) setBook(book *answer.Book) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.book = book
	n.known = map[identity.ID]bool{n.Config.Owner: true, n.id: true}
	for id := range book.Journals() {
		n.known[id] = true
	}
	close(n.changed)
	n.changed = make(chan struct{})
}

// Think goes over everything that is new, once.
func (n *Node) Think(ctx context.Context) error {
	// Most of the time nothing is new, and only the clock has moved.
	if changed := n.Store.Changed(); changed != n.readUpTo {
		if err := errors.Join(n.readOwner(ctx), n.readNodes(ctx)); err != nil {
			return err
		}
		if err := n.readSensors(ctx); err != nil {
			return err
		}
		n.readUpTo = changed
	}
	if err := n.tellForks(ctx); err != nil {
		return err
	}
	n.listen()
	if err := n.takeWords(ctx); err != nil {
		return err
	}
	if err := n.tell(ctx); err != nil {
		return err
	}
	n.wantWords(ctx)
	return n.sendDigest(ctx)
}

const readAtOnce = 500

// read calls visit for the entries of a journal that were not read before.
func (n *Node) read(ctx context.Context, id identity.ID, from uint64, visit func(journal.Entry) error) (uint64, error) {
	for {
		entries, _, err := n.Store.After(ctx, id, from, readAtOnce)
		if err != nil || len(entries) == 0 {
			return from, err
		}
		for _, signed := range entries {
			var entry journal.Entry
			if err := json.Unmarshal(signed.Payload, &entry); err != nil {
				return from, fmt.Errorf("read an entry: %w", err)
			}
			if err := visit(entry); err != nil {
				return from, err
			}
			from = entry.Seq
		}
	}
}

// readOwner adds up the owner's decisions. There are few, so they are added
// up anew each time something was added.
func (n *Node) readOwner(ctx context.Context) error {
	head, err := n.Store.Head(ctx, n.Config.Owner)
	if err != nil {
		return err
	}
	position, err := n.Store.Position(ctx, n.Config.Owner)
	if err != nil {
		return err
	}
	if head.Seq == position && len(n.Book().Hosts)+len(n.Book().Laptops) > 0 {
		return nil
	}
	if head.Seq == 0 {
		return nil
	}
	book := answer.NewBook()
	if _, err := n.read(ctx, n.Config.Owner, 0, func(entry journal.Entry) error {
		a, err := answer.Decode(entry.Body)
		if err != nil {
			n.Log.Warn("an answer cannot be used; is this node older than the others?", "entry", entry.Seq, "error", err)
			return nil
		}
		book.Apply(entry.At, a)
		return nil
	}); err != nil {
		return err
	}
	n.setBook(book)
	var changed []*story.Story
	for _, s := range n.engine.All() {
		changed = append(changed, n.reply(s)...)
	}
	return n.Store.Tell(ctx, n.Config.Owner, head.Seq, changed)
}

// reply gives a story the owner's answer, if there is one it does not have,
// and returns the stories that changed.
func (n *Node) reply(s *story.Story) []*story.Story {
	reply, ok := n.Book().Replies[answer.StoryKey(s.Host, s.ID)]
	if !ok || s.Reply == reply.Kind {
		return nil
	}
	return n.engine.Answer(s.Host, s.ID, reply.Kind, reply.At)
}

// note is an entry of a node's journal.
type note struct {
	Kind    string         `json:"kind"`
	Receipt *pager.Receipt `json:"receipt,omitempty"`
	Day     string         `json:"day,omitempty"`
}

const (
	toldNote    = "told"
	digestNote  = "digest"
	recordsNote = "records"
)

// readNodes collects the receipts of every node, this one's too.
func (n *Node) readNodes(ctx context.Context) error {
	nodes := []identity.ID{n.id}
	for _, host := range n.Book().Hosts {
		if host.Node != n.id {
			nodes = append(nodes, host.Node)
		}
	}
	for _, laptop := range n.Book().Laptops {
		if laptop != n.id {
			nodes = append(nodes, laptop)
		}
	}
	for _, id := range nodes {
		reached, err := n.read(ctx, id, n.nodePositions[id], func(entry journal.Entry) error {
			var got note
			if json.Unmarshal(entry.Body, &got) != nil {
				return nil //nolint:nilerr // Written by a newer version. The rest still counts.
			}
			switch {
			case got.Kind == toldNote && got.Receipt != nil:
				n.receipts[got.Receipt.Key] = append(n.receipts[got.Receipt.Key], *got.Receipt)
			case got.Kind == digestNote:
				n.digests[got.Day] = true
			}
			return nil
		})
		if err != nil {
			return err
		}
		n.nodePositions[id] = reached
	}
	return nil
}

// write adds to this node's own journal.
func (n *Node) write(ctx context.Context, entry note) error {
	body, err := json.Marshal(entry)
	if err != nil {
		return fmt.Errorf("encode a note: %w", err)
	}
	signed, err := n.journal.Append(n.Now(), body)
	if err != nil {
		return err
	}
	if _, err := n.Store.Take(ctx, n.id, signed, true); err != nil {
		return err
	}
	return nil
}

// readSensors turns new facts into stories.
func (n *Node) readSensors(ctx context.Context) error {
	for _, name := range n.Book().HostNames() {
		host := n.Book().Hosts[name]
		position, err := n.Store.Position(ctx, host.Sensor)
		if err != nil {
			return err
		}
		changed := map[*story.Story]bool{}
		reached, err := n.read(ctx, host.Sensor, position, func(entry journal.Entry) error {
			f, err := fact.Decode(entry.Body)
			if err != nil {
				n.Log.Warn("a fact cannot be read", "host", name, "entry", entry.Seq, "error", err)
				return nil
			}
			if s := n.engine.Add(name, entry.Seq, entry.At, f); s != nil {
				changed[s] = true
				for _, one := range n.reply(s) {
					changed[one] = true
				}
			}
			return nil
		})
		if err != nil {
			return err
		}
		n.reached[host.Sensor] = reached
		if reached == position {
			continue
		}
		stories := make([]*story.Story, 0, len(changed))
		for s := range changed {
			stories = append(stories, s)
		}
		if err := n.Store.Tell(ctx, host.Sensor, reached, stories); err != nil {
			// The engine is ahead of the store now. Starting again brings
			// them together.
			return errors.Join(errOutOfStep, err)
		}
	}
	return nil
}

var errOutOfStep = errors.New("the stories and the store are out of step")

// Forked takes proof that a journal was rewritten, from a link.
func (n *Node) Forked(id identity.ID, proof journal.Signed) {
	n.mu.Lock()
	defer n.mu.Unlock()
	const most = 100
	if len(n.forks) < most {
		n.forks = append(n.forks, fork{id: id, proof: proof})
	}
}

// tellForks makes a story of a rewritten journal. The journal itself would
// hardly mention it.
func (n *Node) tellForks(ctx context.Context) error {
	n.mu.Lock()
	forks := n.forks
	n.forks = nil
	n.mu.Unlock()
	for _, f := range forks {
		host := n.Book().Journals()[f.id]
		if host == "" {
			n.Log.Error("a journal of the owner's or of a laptop was rewritten", "journal", f.id.Short())
			host = "the owner's laptop"
		}
		if n.proven[f.id] {
			continue
		}
		n.proven[f.id] = true
		s := n.engine.Add(host, 0, n.Now(), fact.Fact{
			Kind: fact.JournalDamaged, Outcome: fact.Seen, Author: fact.Author{Kind: fact.System, Name: "Vigil"},
			Text: "it now says something else than it did before; this node has the first version and the proof",
		})
		if err := n.Store.SetNote(ctx, "proof "+string(f.id), f.proof); err != nil {
			return err
		}
		position, err := n.Store.Position(ctx, f.id)
		if err != nil {
			return err
		}
		if err := n.Store.Tell(ctx, f.id, position, []*story.Story{s}); err != nil {
			return err
		}
	}
	return nil
}
