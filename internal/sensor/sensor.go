// Package sensor is the part of Vigil that has root and no network. It labels
// logins, learns habits, finds out what changed and who changed it, and
// writes the host's journal.
package sensor

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/mmrzaf/vigil/internal/answer"
	"github.com/mmrzaf/vigil/internal/fact"
	"github.com/mmrzaf/vigil/internal/habit"
	"github.com/mmrzaf/vigil/internal/identity"
	"github.com/mmrzaf/vigil/internal/journal"
	"github.com/mmrzaf/vigil/internal/sensor/docker"
	"github.com/mmrzaf/vigil/internal/sensor/kernel"
	"github.com/mmrzaf/vigil/internal/sensor/scan"
	"github.com/mmrzaf/vigil/internal/sensor/sshd"
	"github.com/mmrzaf/vigil/internal/sensor/store"
)

// Kernel is what the sensor needs from the kernel part.
type Kernel interface {
	SetAuthor(pid int, author kernel.Author) error
	SetOwnAuthor(author kernel.Author) error
	SetEntered(group uint64) error
	AuthorOf(pid int) (kernel.Author, error)
	Relabel(from uint64, to kernel.Author) error
	LabelRunning() error
	SetLogin(group uint64, author kernel.Author) error
	ForgetLogin(group uint64) error
	SetService(group uint64, service kernel.Service) error
	ForgetService(group uint64) error
	SetPrograms(programs map[kernel.ProgramKey]uint32) error
	AllowProgram(key kernel.ProgramKey, accepted uint32) error
	SetDoors(doors map[kernel.InodeKey]uint32) error
	SetNamedDoors(doors map[kernel.NameKey]uint32) error
	SetSockets(sockets map[kernel.InodeKey]uint32) error
	SetTemporary(folders map[kernel.InodeKey]uint32) error
	SetTrees(trees map[kernel.InodeKey]uint32) error
	SetAbove(folders map[kernel.InodeKey]uint32) error
	SetShells(names []string) error
	SetRule(rule kernel.Rule, mode kernel.Mode) error
	Beat() error
	LetGo() error
	Keep() (removed bool, err error)
	ReportAgain(origin uint64) error
	Dropped() (uint64, error)
	Skipped() (map[uint64]uint64, error)
	Askers() ([]kernel.Asker, error)
}

// Docker is what the sensor needs from Docker.
type Docker interface {
	Inspect(ctx context.Context, id string) (docker.Container, error)
	Running(ctx context.Context) ([]docker.Container, error)
}

// Config is what a sensor works with.
type Config struct {
	// Name is the host's name in the owner's words.
	Name string
	// Owner is whose answers count.
	Owner identity.ID
	Key   ed25519.PrivateKey

	// JournalFolder is read by the node; StateFolder only by root.
	JournalFolder string
	StateFolder   string
	GroupsFolder  string

	Host   scan.Host
	Kernel Kernel
	Docker Docker
	Log    *slog.Logger

	Now       func() time.Time
	SinceBoot func() time.Duration
	// Keep is how long journal entries and earlier versions stay.
	Keep time.Duration
}

// Sensor holds all of the sensor's state. Its methods are called from one
// goroutine; Do hands work to it from others.
type Sensor struct {
	Config
	journal *journal.Writer
	store   *store.Store
	out     []fact.Fact
	// outChanges ties recorded door changes to their journal entries.
	outChanges []*changeRef
	// unsaved counts facts that could not be written.
	unsaved int
	// waiting is set while the sensor waits for the disk.
	waiting  atomic.Bool
	requests chan func()
	// tasks are the ones that go on beside the loop.
	tasks sync.WaitGroup
	// stopping closes when the loop stops, so work waiting to hand a request
	// to it can return instead of blocking shutdown.
	stopping chan struct{}
	stopOnce sync.Once

	book      *answer.Book
	ownerHead journal.Head

	state    state
	dirty    bool
	running  map[uint64]*running
	doors    []scan.Door
	settings map[string][]string
	byInode  map[scanInode]string

	touched map[string]*touch
	// again has the doors that are looked at a second time.
	again    map[string]*touch
	suspects map[string]time.Time
	listens  map[uint16]listen
	recent   map[string]*repeat
	attempts sshd.Attempts
	dropped  uint64
	skipped  map[uint64]uint64
	due      map[string]time.Time
	// first is set on the day the sensor comes to this host.
	first bool
	// missed has the logins that came while the sensor was away, by the
	// number of their session.
	missed map[string]fact.Author
	// lifted is until when a recovery code keeps every rule from refusing.
	lifted time.Time
	// expected is where the laptop was before the sensor went away, which
	// counts until backBy.
	expected []netip.Addr
	backBy   time.Time
}

// state is what survives a restart.
type state struct {
	// Seq is the journal's end when the state was saved. What the journal
	// says after it has already been told.
	Seq uint64 `json:"seq"`
	// Since is when the sensor first looked at this host.
	Since     time.Time         `json:"since"`
	Ledger    habit.Ledger      `json:"habits"`
	Numbers   map[string]uint32 `json:"numbers"`
	Logins    map[uint64]*login `json:"logins"`
	LastLogin uint64            `json:"last_login"`
	// Departed has the logins that ended a short while ago.
	Departed map[uint64]departed `json:"departed"`
	// Beside has where the owner's laptop was connected from, and when last.
	Beside     map[netip.Addr]time.Time `json:"beside"`
	Files      scan.Snapshot            `json:"files"`
	Setuid     scan.Snapshot            `json:"setuid"`
	Settings   map[string][]string      `json:"settings"`
	Packages   map[string]string        `json:"packages"`
	Ports      map[string]openPort      `json:"ports"`
	Containers map[string]known         `json:"containers"`
	Changes    map[string][]versioned   `json:"changes"`
	Surveyed   surveyed                 `json:"surveyed"`
	// Runs has the services that run a program from an unusual place, by its
	// path.
	Runs map[string][]string `json:"runs"`
	// Alive is when the sensor last saved this.
	Alive time.Time `json:"alive"`
	// Unlabelled is why logins cannot be labelled now, or empty.
	Unlabelled string `json:"unlabelled,omitempty"`
	// Resting has the armed rules that refuse nothing for now.
	Resting []fact.Rule `json:"resting,omitempty"`
	// Answered is the last of the owner's answers that was acted on.
	Answered uint64 `json:"answered"`
}

type scanInode struct{ device, inode uint64 }

const stateName = "state"

// New opens the sensor's files. It does not touch the kernel yet.
func New(cfg Config) (*Sensor, error) {
	kept, err := store.Open(cfg.StateFolder)
	if err != nil {
		return nil, err
	}
	var before state
	if _, err := kept.Load(stateName, &before); err != nil {
		// Without it the sensor starts over, which is loud and safe.
		cfg.Log.Error("the sensor's state cannot be read; starting over", "error", err)
		before = state{}
	}
	writer, damage, err := journal.OpenWriter(cfg.JournalFolder, cfg.Key, before.Seq)
	if err != nil {
		return nil, err
	}
	s := &Sensor{
		Config: cfg, state: before, journal: writer, store: kept, book: answer.NewBook(), requests: make(chan func(), 64),
		stopping: make(chan struct{}),
		running:  map[uint64]*running{}, touched: map[string]*touch{}, again: map[string]*touch{}, suspects: map[string]time.Time{},
		listens: map[uint16]listen{}, recent: map[string]*repeat{}, skipped: map[uint64]uint64{}, due: map[string]time.Time{},
		missed: map[string]fact.Author{},
	}
	s.state.fill()
	// Changes remembered before journal positions were recorded cannot be
	// dated; treat them as older than every later entry so a new undo can
	// still put them back.
	for _, changes := range s.state.Changes {
		for i := range changes {
			if changes[i].Seq == 0 {
				changes[i].Seq = 1
				s.dirty = true
			}
		}
	}
	if damage != nil {
		s.record(damaged(damage))
	}
	if err := s.loadAnswers(); err != nil {
		return nil, err
	}
	return s, nil
}

func damaged(d *journal.Damage) fact.Fact {
	return fact.Fact{Kind: fact.JournalDamaged, Author: vigil, Outcome: fact.Seen, Text: fmt.Sprintf("%v; what was found is in %s", d.Cause, d.Moved)}
}

func (st *state) fill() {
	if st.Numbers == nil {
		st.Numbers = map[string]uint32{}
	}
	if st.Logins == nil {
		st.Logins = map[uint64]*login{}
	}
	if st.Departed == nil {
		st.Departed = map[uint64]departed{}
	}
	if st.Beside == nil {
		st.Beside = map[netip.Addr]time.Time{}
	}
	if st.Ports == nil {
		st.Ports = map[string]openPort{}
	}
	if st.Containers == nil {
		st.Containers = map[string]known{}
	}
	if st.Runs == nil {
		st.Runs = map[string][]string{}
	}
	if st.Changes == nil {
		st.Changes = map[string][]versioned{}
	}
}

var vigil = fact.Author{Kind: fact.System, Name: "Vigil"}

// firstDay is when everything already in place counts as normal. A service
// that needs Docker to do its work needs it on the day Vigil arrives too.
const firstDay = 24 * time.Hour

func (s *Sensor) isFirstDay() bool { return s.Now().Sub(s.state.Since) < firstDay }

// Start brings the kernel up to date. When it returns, logins are labelled
// and the rules count. LookAround is due next.
func (s *Sensor) Start(ctx context.Context) error {
	if err := s.Kernel.SetOwnAuthor(kernel.Author{Kind: kernel.AuthorSystem, Flags: kernel.AuthorVigil}); err != nil {
		return err
	}
	s.first = s.state.Since.IsZero()
	if s.first {
		s.state.Since = s.Now()
	}
	if err := s.Kernel.SetShells(fact.Shells); err != nil {
		return err
	}
	if err := s.Kernel.SetPrograms(s.programs()); err != nil {
		return err
	}
	if err := s.refreshGroups(ctx); err != nil {
		return err
	}
	if err := s.noteContainers(); err != nil {
		return err
	}
	s.expectLaptop()
	// Whoever installs Vigil is logged in, and the owner has said nothing yet.
	if err := s.restoreLogins(ctx, s.first && s.book.Hosts[s.Name] == nil); err != nil {
		return err
	}
	if err := s.Kernel.LabelRunning(); err != nil {
		return err
	}
	if err := s.pushSockets(); err != nil {
		return err
	}
	if err := errors.Join(s.pushTemporary(), s.pushTrees()); err != nil {
		return err
	}
	// The doors as they were known, until they have been looked at.
	if !s.first {
		doors, err := s.Host.Doors(ctx, s.deployFolders(), s.unusualPrograms())
		if err != nil {
			return err
		}
		s.doors = doors
		s.indexInodes()
		if err := s.pushDoors(); err != nil {
			return err
		}
	}
	if err := errors.Join(s.checkHelper(), s.pushRules()); err != nil {
		return err
	}
	return s.Kernel.Beat()
}

// LookAround finds out what happened while the sensor was away. The first
// time it takes stock of the whole host.
func (s *Sensor) LookAround(ctx context.Context) error {
	if err := s.lookAround(ctx, s.first); err != nil {
		return err
	}
	if err := s.Kernel.Beat(); err != nil {
		return err
	}
	if !s.first {
		s.record(fact.Fact{Kind: fact.SensorStarted, Author: vigil, Outcome: fact.Seen})
	}
	s.catchUp(ctx)
	s.flush()
	return s.save()
}

// Run handles what comes in until the context ends.
func (s *Sensor) Run(ctx context.Context, facts <-chan kernel.Fact, events <-chan docker.Event) error {
	tick := time.NewTicker(200 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return s.stop()
		case f, ok := <-facts:
			if !ok {
				err := errors.New("the kernel stopped reporting")
				if ctx.Err() == nil {
					return errors.Join(err, s.stop())
				}
				return s.stop()
			}
			s.OnFact(ctx, f)
		case e := <-events:
			s.OnContainer(ctx, e)
		case work := <-s.requests:
			work()
		case <-tick.C:
			s.Tick(ctx)
		}
		s.flush()
	}
}

// Do runs work inside the sensor's loop and waits for it.
func (s *Sensor) Do(ctx context.Context, work func()) error {
	done := make(chan struct{})
	select {
	case s.requests <- func() { defer close(done); work() }:
	case <-ctx.Done():
		return ctx.Err()
	case <-s.stopping:
		return errors.New("the sensor is stopping")
	}
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	case <-s.stopping:
		return errors.New("the sensor is stopping")
	}
}

func (s *Sensor) stop() error {
	// Wake work waiting to hand something to the loop before waiting for it.
	s.stopOnce.Do(func() { close(s.stopping) })
	// Logins cannot be labelled from here on. Whoever stopped the sensor had
	// the right to, and must not be kept out by what it leaves behind.
	s.try("let the rules go", s.Kernel.LetGo())
	s.tasks.Wait()
	s.settleNow(context.Background())
	s.flushRepeats(true)
	s.record(fact.Fact{Kind: fact.SensorStopping, Author: vigil, Outcome: fact.Seen})
	s.flush()
	return errors.Join(s.signEnd(true), s.save(), s.journal.Close())
}

// every reports whether it is time again for something.
func (s *Sensor) every(name string, period time.Duration) bool {
	now := s.Now()
	if now.Before(s.due[name]) {
		return false
	}
	s.due[name] = now.Add(period)
	return true
}

// Tick does what is due.
func (s *Sensor) Tick(ctx context.Context) {
	s.settleDoors(ctx)
	if s.every("beat", 5*time.Second) {
		s.try("give a sign of life", s.Kernel.Beat())
	}
	if !s.lifted.IsZero() && s.Now().After(s.lifted) {
		s.lifted = time.Time{}
		s.try("let the rules refuse again", s.pushRules())
		s.record(fact.Fact{Kind: fact.RuleSet, Outcome: fact.Seen, Author: vigil, Text: "the recovery code's hour is over"})
	}
	if s.every("groups", 2*time.Second) {
		s.try("look at the control groups", s.refreshGroups(ctx))
	}
	if s.every("helper", 2*time.Second) {
		s.try("see whether logins are labelled", s.checkHelper())
	}
	if s.every("sockets", 10*time.Minute) {
		s.try("find the local sockets", s.pushSockets())
	}
	if s.every("state", 15*time.Second) {
		s.try("sign the journal's end", s.signEnd(false))
	}
	if s.every("logins", 5*time.Second) {
		s.checkLogins(ctx)
	}
	if s.every("ports", 20*time.Second) {
		s.try("look at the ports", s.scanPorts(ctx))
	}
	if s.every("blind", 10*time.Second) {
		s.checkBlind()
	}
	if s.every("settling", time.Minute) {
		s.try("update the services", s.pushServices())
		s.flushRepeats(false)
	}
	if s.every("doors", 10*time.Minute) {
		s.try("look at the doors", s.scanDoors(ctx))
	}
	if s.every("survey", time.Minute) {
		s.try("look over who can get in", s.survey(ctx))
	}
	if s.every("attempts", time.Hour) {
		s.reportAttempts()
	}
	if s.every("daily", 24*time.Hour) {
		s.try("look for setuid files", s.scanSetuid())
		s.prune()
	}
	if s.dirty && s.every("save", 10*time.Second) {
		s.try("save the state", s.save())
	}
}

func (s *Sensor) try(what string, err error) {
	if err != nil {
		s.Log.Error("cannot "+what, "error", err)
	}
}

// record puts a fact into the next batch for the journal.
func (s *Sensor) record(f fact.Fact) {
	s.recordWith(f, nil)
}

func (s *Sensor) recordWith(f fact.Fact, ref *changeRef) {
	f.Deploying = s.isDeployWork(f)
	s.out = append(s.out, f)
	s.outChanges = append(s.outChanges, ref)
}

// maxUnsaved bounds what is kept in memory while the disk is full.
const maxUnsaved = 1000

// flush writes the batch. A full disk keeps it for the next time.
func (s *Sensor) flush() {
	if len(s.out) == 0 {
		return
	}
	batch := len(s.out)
	bodies := make([]json.RawMessage, 0, len(s.out))
	refs := make([]*changeRef, 0, len(s.out))
	for i, f := range s.out {
		body, err := f.Encode()
		if err != nil {
			s.Log.Error("a fact was too large to record", "kind", string(f.Kind), "error", err)
			continue
		}
		bodies = append(bodies, body)
		refs = append(refs, s.outChanges[i])
	}
	var signed []journal.Signed
	if err := s.onDisk(func() error {
		var err error
		signed, err = s.journal.Append(s.Now(), bodies...)
		return err
	}); err != nil {
		s.Log.Error("cannot write the journal", "error", err)
		if over := len(s.out) - maxUnsaved; over > 0 {
			s.unsaved += over
			s.out = slices.Delete(s.out, 0, over)
			s.outChanges = slices.Delete(s.outChanges, 0, over)
		}
		return
	}
	for i, ref := range refs {
		if ref == nil || i >= len(signed) {
			continue
		}
		var entry journal.Entry
		if json.Unmarshal(signed[i].Payload, &entry) != nil {
			continue
		}
		changes := s.state.Changes[ref.origin]
		if ref.index >= 0 && ref.index < len(changes) && changes[ref.index].Seq == 0 {
			changes[ref.index].Seq = entry.Seq
			s.dirty = true
		}
	}
	// Writing it may have been news by itself.
	s.out = slices.Delete(s.out, 0, batch)
	s.outChanges = slices.Delete(s.outChanges, 0, batch)
	s.dirty = true
	if damage := s.journal.TakeDamage(); damage != nil {
		s.record(damaged(damage))
	}
	if s.unsaved > 0 {
		missed := s.unsaved
		s.unsaved = 0
		s.record(fact.Fact{Kind: fact.SensorBlind, Author: vigil, Outcome: fact.Seen, Count: missed, Text: "the disk was full"})
	}
}

// save stores the state together with the journal's end, so that after a
// crash the sensor can tell what it had already written down.
func (s *Sensor) save() error {
	s.state.Seq, s.state.Alive = s.journal.Head().Seq, s.Now()
	if err := s.onDisk(func() error { return s.store.Save(stateName, s.state) }); err != nil {
		return err
	}
	s.dirty = false
	return nil
}

// StatementFile is where the node finds the sensor's latest sign of life.
const StatementFile = "statement.json"

// signEnd signs where the journal ends.
func (s *Sensor) signEnd(stopping bool) error {
	statement := journal.Statement{Head: s.journal.Head(), At: s.Now().UTC(), Stopping: stopping}
	for _, rule := range s.state.Resting {
		statement.Resting = append(statement.Resting, string(rule))
	}
	signed, err := journal.State(s.Key, statement)
	if err != nil {
		return err
	}
	content, err := json.Marshal(signed)
	if err != nil {
		return fmt.Errorf("encode a statement: %w", err)
	}
	name := filepath.Join(s.JournalFolder, StatementFile)
	// This is written often and matters only while it is fresh.
	if err := os.WriteFile(name+".new", content, 0o640); err != nil { //nolint:gosec // The node reads it through its group.
		return fmt.Errorf("write a statement: %w", err)
	}
	if err := os.Rename(name+".new", name); err != nil {
		return fmt.Errorf("write a statement: %w", err)
	}
	return nil
}

// told returns what the journal says after the state was saved, so that it is
// not told twice after a crash.
func (s *Sensor) told() ([]fact.Fact, error) {
	reader := journal.OpenReader(s.JournalFolder, s.state.Seq)
	defer reader.Close()
	var facts []fact.Fact
	for {
		entries, err := reader.Next(500)
		if err != nil {
			return nil, err
		}
		if len(entries) == 0 {
			return facts, nil
		}
		for _, signed := range entries {
			entry, err := journal.Open(identity.OfPrivate(s.Key), signed)
			if err != nil {
				return nil, fmt.Errorf("read the journal: %w", err)
			}
			if f, err := fact.Decode(entry.Body); err == nil {
				facts = append(facts, f)
			}
		}
	}
}

// checkBlind records when facts were lost.
func (s *Sensor) checkBlind() {
	dropped, err := s.Kernel.Dropped()
	if err != nil {
		s.try("count lost facts", err)
		return
	}
	if dropped > s.dropped {
		s.record(fact.Fact{
			Kind: fact.SensorBlind, Author: vigil, Outcome: fact.Seen, Count: int(dropped - s.dropped),
			Text: "more happened at once than the buffer holds",
		})
		// What was missed may have been a door.
		delete(s.due, "doors")
	}
	s.dropped = dropped

	removed, err := s.Kernel.Keep()
	s.try("keep the kernel programs in place", err)
	if removed {
		s.record(fact.Fact{
			Kind: fact.DoorChanged, Author: fact.Author{Kind: fact.Unknown}, Outcome: fact.Seen, Loose: true,
			Door: &fact.Door{Class: fact.Self, Change: fact.Untouched, Path: kernel.PinFolder},
		})
	}

	skipped, err := s.Kernel.Skipped()
	if err != nil {
		s.try("count left-out facts", err)
		return
	}
	newSkipped := 0
	for origin, count := range skipped {
		if count > s.skipped[origin] {
			newSkipped += int(count - s.skipped[origin])
			delete(s.due, "doors")
		}
	}
	if newSkipped > 0 {
		s.record(fact.Fact{
			Kind: fact.SensorBlind, Author: vigil, Outcome: fact.Seen, Count: newSkipped,
			Text: "one author did more than Vigil reports at once",
		})
	}
	s.skipped = skipped
}

// Failed counts a failed login.
func (s *Sensor) Failed(address netip.Addr) { s.attempts.Add(address, s.Now()) }

func (s *Sensor) reportAttempts() {
	s.attempts.Expire(s.Now())
	total, addresses := s.attempts.Report()
	if total == 0 {
		return
	}
	s.record(fact.Fact{
		Kind: fact.LoginsFailed, Author: fact.Author{Kind: fact.Unknown}, Outcome: fact.Refused, Count: total,
		Text: fmt.Sprintf("from %d addresses", addresses),
	})
}

func (s *Sensor) prune() {
	before := s.Now().Add(-s.Keep)
	if _, err := s.journal.Prune(before); err != nil {
		s.try("remove old entries", err)
	}
	inUse := map[string]bool{}
	for _, file := range s.state.Files {
		inUse[file.Digest] = true
	}
	for origin, changes := range s.state.Changes {
		if len(changes) == 0 || changes[len(changes)-1].At.Before(before) {
			delete(s.state.Changes, origin)
			continue
		}
		for _, change := range changes {
			for _, file := range []*scan.File{change.Before, change.After} {
				if file != nil {
					inUse[file.Digest] = true
				}
			}
		}
	}
	if _, err := s.store.Prune(before, inUse); err != nil {
		s.try("remove old versions", err)
	}
	maps.DeleteFunc(s.state.Ledger.Services, func(_ string, service *habit.Service) bool {
		return service.Since.Before(before) && len(service.Uses) == 0
	})
	s.dirty = true
}

// repeat holds back the same news from the same author.
type repeat struct {
	fact  fact.Fact
	since time.Time
	more  int
}

const (
	repeatSeen    = time.Hour
	repeatRefused = 10 * time.Minute
)

// recordOnce records a fact, and what follows like it only as a count.
func (s *Sensor) recordOnce(key string, f fact.Fact) {
	if r := s.recent[key]; r != nil {
		r.more++
		return
	}
	s.recent[key] = &repeat{fact: f, since: s.Now()}
	s.record(f)
}

// flushRepeats writes the counts of repetitions whose time has come.
func (s *Sensor) flushRepeats(all bool) {
	for key, r := range s.recent {
		window := repeatSeen
		if r.fact.Outcome != fact.Seen {
			window = repeatRefused
		}
		if !all && s.Now().Sub(r.since) < window {
			continue
		}
		delete(s.recent, key)
		if r.more > 0 {
			f := r.fact
			f.Count = r.more
			s.record(f)
		}
	}
}
