package node

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mmrzaf/vigil/internal/answer"
	"github.com/mmrzaf/vigil/internal/config"
	"github.com/mmrzaf/vigil/internal/fact"
	"github.com/mmrzaf/vigil/internal/identity"
	"github.com/mmrzaf/vigil/internal/journal"
	"github.com/mmrzaf/vigil/internal/judge"
	"github.com/mmrzaf/vigil/internal/node/store"
	"github.com/mmrzaf/vigil/internal/pager"
	"github.com/mmrzaf/vigil/internal/story"
)

// chat stands in for a message service. It is the same chat for every node.
type chat struct {
	mu       sync.Mutex
	messages []pager.Message
	senders  []string
	edits    int
}

type phone struct {
	chat   *chat
	name   string
	broken bool
}

func (p *phone) Name() string { return "chat" }

func (p *phone) Send(_ context.Context, m pager.Message) (string, error) {
	p.chat.mu.Lock()
	defer p.chat.mu.Unlock()
	if p.broken {
		return "", errors.New("no route")
	}
	p.chat.messages, p.chat.senders = append(p.chat.messages, m), append(p.chat.senders, p.name)
	return strconv.Itoa(len(p.chat.messages) - 1), nil
}

func (p *phone) Edit(_ context.Context, ref string, m pager.Message) error {
	p.chat.mu.Lock()
	defer p.chat.mu.Unlock()
	i, err := strconv.Atoi(ref)
	if err != nil || i >= len(p.chat.messages) {
		return &pager.Refused{Why: "no such message"}
	}
	p.chat.messages[i].Text = m.Text
	p.chat.edits++
	return nil
}

func (c *chat) texts() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	var texts []string
	for i, m := range c.messages {
		mark := "loud"
		if m.Silent {
			mark = "silent"
		}
		texts = append(texts, c.senders[i]+" "+mark+": "+strings.SplitN(m.Text, "\n", 2)[0])
	}
	return texts
}

// member is one machine of the fleet.
type member struct {
	name   string
	node   *Node
	phone  *phone
	key    ed25519.PrivateKey
	folder string
	sensor ed25519.PrivateKey
	facts  *journal.Writer
}

type fleet struct {
	t       *testing.T
	now     time.Time
	owner   ed25519.PrivateKey
	answers *journal.Writer
	chat    *chat
	members []*member
	cut     map[string]bool
	// copied is what both ends of a link held when nothing was left to copy.
	copied map[[2]string][2]<-chan struct{}
}

func key(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, k, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func writerFor(t *testing.T, k ed25519.PrivateKey) *journal.Writer {
	t.Helper()
	w, _, err := journal.OpenWriter(filepath.Join(t.TempDir(), "journal"), k, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { w.Close() })
	return w
}

func newFleet(t *testing.T, names ...string) *fleet {
	t.Helper()
	f := &fleet{t: t, now: time.Date(2026, 5, 5, 15, 0, 0, 0, time.UTC), owner: key(t), chat: &chat{}, cut: map[string]bool{}, copied: map[[2]string][2]<-chan struct{}{}}
	f.answers = writerFor(t, f.owner)
	for _, name := range names {
		m := &member{name: name, key: key(t), folder: t.TempDir(), phone: &phone{chat: f.chat, name: name}}
		if name != "laptop" {
			m.sensor = key(t)
			m.facts = writerFor(t, m.sensor)
		}
		f.members = append(f.members, m)
		f.start(m)
	}
	for _, m := range f.members {
		if m.sensor == nil {
			f.answer(answer.Answer{Kind: answer.AddLaptop, Node: identity.OfPrivate(m.key)})
			continue
		}
		f.answer(answer.Answer{Kind: answer.AddHost, Host: m.name, Sensor: identity.OfPrivate(m.sensor), Node: identity.OfPrivate(m.key)})
	}
	f.live(time.Second)
	return f
}

func (f *fleet) start(m *member) {
	f.t.Helper()
	file, _ := ReadFolders(m.folder)
	s, err := store.Open(context.Background(), file, false)
	if err != nil {
		f.t.Fatal(err)
	}
	c := config.Config{Zone: time.UTC, DigestAt: 8 * time.Hour, Keep: 180 * 24 * time.Hour}
	c.Owner = identity.OfPrivate(f.owner)
	if m.sensor != nil {
		c.Name = m.name
	}
	m.node, err = New(context.Background(), Options{
		Config: c, Store: s, Key: m.key, Folder: m.folder, Channels: []pager.Channel{m.phone}, Log: slog.New(slog.DiscardHandler),
		Now: func() time.Time { return f.now },
	})
	if err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(func() { s.Close(); m.node.Close() })
}

func (f *fleet) restart(m *member) {
	m.node.Close()
	m.node.Store.Close()
	f.start(m)
}

func (f *fleet) member(name string) *member {
	for _, m := range f.members {
		if m.name == name {
			return m
		}
	}
	f.t.Fatalf("no member %s", name)
	return nil
}

func (f *fleet) must(err error) {
	f.t.Helper()
	if err != nil {
		f.t.Fatal(err)
	}
}

func (f *fleet) answer(a answer.Answer) {
	f.t.Helper()
	body, err := a.Encode()
	f.must(err)
	signed, err := f.answers.Append(f.now, body)
	f.must(err)
	// The owner's word starts out on the laptop, or on the first member.
	at := f.members[0]
	for _, m := range f.members {
		if m.name == "laptop" {
			at = m
		}
	}
	_, err = at.node.Store.Take(context.Background(), identity.OfPrivate(f.owner), signed, false)
	f.must(err)
}

func (f *fleet) happens(host string, facts ...fact.Fact) {
	f.t.Helper()
	m := f.member(host)
	for _, one := range facts {
		body, err := one.Encode()
		f.must(err)
		signed, err := m.facts.Append(f.now, body)
		f.must(err)
		_, err = m.node.Store.Take(context.Background(), identity.OfPrivate(m.sensor), signed, false)
		f.must(err)
	}
}

func (f *fleet) copy(ctx context.Context, from, to *member) {
	f.t.Helper()
	known, _ := to.node.Known()
	heads, err := from.node.Store.Heads(ctx)
	f.must(err)
	for id := range heads {
		if !known[id] {
			continue
		}
		head, err := to.node.Store.Head(ctx, id)
		f.must(err)
		entries, earliest, err := from.node.Store.After(ctx, id, head.Seq, 1000)
		f.must(err)
		_, err = to.node.Store.Take(ctx, id, entries, earliest)
		f.must(err)
	}
}

// copyAll is what links do, without the waiting.
func (f *fleet) copyAll() {
	ctx := context.Background()
	for _, from := range f.members {
		for _, to := range f.members {
			if from == to || f.cut[from.name] || f.cut[to.name] {
				continue
			}
			link, held := [2]string{from.name, to.name}, [2]<-chan struct{}{from.node.Store.Changed(), to.node.Store.Changed()}
			if f.copied[link] != held {
				f.copy(ctx, from, to)
				if to.node.Store.Changed() == held[1] {
					f.copied[link] = held
				}
			}
			for _, m := range f.members {
				if m.sensor == nil {
					continue
				}
				if posted, ok := from.node.board.Latest(identity.OfPrivate(m.sensor)); ok {
					_, err := to.node.board.Post(identity.OfPrivate(m.sensor), posted.Signed, f.now)
					f.must(err)
				}
			}
			to.node.setLink(from.name, true, nil)
		}
	}
	for _, m := range f.members {
		if f.cut[m.name] {
			for _, other := range f.members {
				other.node.setLink(m.name, false, errors.New("cut"))
				m.node.setLink(other.name, false, errors.New("cut"))
			}
		}
	}
}

// live lets time go by for everyone. Sensors in quiet say nothing.
func (f *fleet) live(d time.Duration, quiet ...string) {
	f.t.Helper()
	step := 5 * time.Second
	if d > time.Hour {
		step = time.Minute
	}
	for end := f.now.Add(d); f.now.Before(end); f.now = f.now.Add(step) {
		for _, m := range f.members {
			if m.sensor == nil || contains(quiet, m.name) {
				continue
			}
			signed, err := journal.State(m.sensor, journal.Statement{Head: m.facts.Head(), At: f.now})
			f.must(err)
			_, err = m.node.board.Post(identity.OfPrivate(m.sensor), signed, f.now)
			f.must(err)
		}
		f.copyAll()
		for _, m := range f.members {
			f.must(m.node.Think(context.Background()))
		}
	}
}

func contains(list []string, text string) bool {
	for _, one := range list {
		if one == text {
			return true
		}
	}
	return false
}

func (f *fleet) expect(want ...string) {
	f.t.Helper()
	got := f.chat.texts()
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		f.t.Errorf("the owner got\n  %s\nwant\n  %s", strings.Join(got, "\n  "), strings.Join(want, "\n  "))
	}
}

var intruder = fact.Fact{
	Kind: fact.LoginStarted, Author: fact.Author{Kind: fact.Stranger, Origin: "9"}, Outcome: fact.Seen,
	Login: &fact.Login{User: "deploy", Address: "203.0.113.9", Method: "publickey", Key: "SHA256:x", Why: fact.UnknownKey},
}

func TestTheHostTellsTheOwnerOnce(t *testing.T) {
	t.Parallel()
	f := newFleet(t, "web-1", "db-1", "laptop")
	f.happens("web-1", intruder)
	f.live(10 * time.Minute)
	f.expect("web-1 loud: 🔴 web-1 · A stranger logged in")
}

func TestAnotherNodeStepsIn(t *testing.T) {
	t.Parallel()
	f := newFleet(t, "web-1", "db-1", "laptop")
	f.member("web-1").phone.broken = true
	f.happens("web-1", intruder)
	f.live(40 * time.Second)
	f.expect()
	f.live(10 * time.Minute)
	f.expect("db-1 loud: 🔴 web-1 · A stranger logged in")
	// When the way is free again, the host does not repeat it.
	f.member("web-1").phone.broken = false
	f.live(30 * time.Minute)
	f.expect("db-1 loud: 🔴 web-1 · A stranger logged in")
}

func TestTheOwnersAnswerEndsIt(t *testing.T) {
	t.Parallel()
	f := newFleet(t, "web-1", "laptop")
	f.happens("web-1", intruder)
	f.live(time.Minute)
	s := f.member("laptop").node.engine.All()[0]
	f.answer(answer.Answer{Kind: answer.Mine, Host: "web-1", Story: s.ID, Origin: s.Author.Origin, Seen: s.LastSeq})
	// Long enough for a repetition, and not until the digest.
	f.live(12 * time.Hour)
	if got := f.chat.texts(); len(got) != 1 || !strings.Contains(got[0], "✅ web-1 · A stranger logged in") {
		t.Errorf("the owner has %q", got)
	}
	if !strings.HasSuffix(f.chat.messages[0].Text, "You said: that was me.") {
		t.Errorf("the message is %q", f.chat.messages[0].Text)
	}
}

func TestAnAnswerThatOvertakesTheStory(t *testing.T) {
	t.Parallel()
	f := newFleet(t, "web-1", "laptop")
	f.happens("web-1", intruder)
	f.live(time.Minute)
	s := f.member("laptop").node.engine.All()[0]
	late := &member{name: "late", key: key(t), folder: t.TempDir(), phone: &phone{chat: &chat{}, name: "late"}}
	f.start(late)
	f.answer(answer.Answer{Kind: answer.Intruder, Host: "web-1", Story: s.ID, Origin: s.Author.Origin, Seen: s.LastSeq})
	f.members = append(f.members, late)
	f.live(time.Minute)
	if got := late.node.engine.All(); len(got) != 1 || got[0].Reply != answer.Intruder {
		t.Errorf("the late node has %+v", got)
	}
}

func TestANodeRemembersAfterARestart(t *testing.T) {
	t.Parallel()
	f := newFleet(t, "web-1", "laptop")
	f.happens("web-1", intruder)
	f.live(time.Minute)
	f.restart(f.member("web-1"))
	f.restart(f.member("laptop"))
	f.live(10 * time.Minute)
	f.expect("web-1 loud: 🔴 web-1 · A stranger logged in")
	// The same login goes on in the same story, and the same message.
	f.happens("web-1", fact.Fact{
		Kind: fact.ProgramStarted, Author: intruder.Author, Outcome: fact.Refused, Rule: fact.RuleStranger,
		Program: &fact.Program{Path: "/usr/bin/sudo", Reasons: []fact.Reason{fact.GainsRoot}},
	})
	f.live(time.Minute)
	if n := len(f.member("web-1").node.engine.All()); n != 1 {
		t.Errorf("one login is %d stories", n)
	}
	if got := f.chat.texts(); len(got) != 2 || !strings.Contains(got[1], "A stranger is in and held back") {
		t.Errorf("the owner has %q", got)
	}
}

func TestASensorThatWasSilenced(t *testing.T) {
	t.Parallel()
	f := newFleet(t, "web-1", "db-1")
	f.live(time.Minute)
	f.live(4*time.Minute, "web-1")
	f.expect("web-1 loud: 🔴 web-1 · Vigil was silenced")
	f.live(20*time.Minute, "web-1")
	f.live(time.Minute)
	f.expect("web-1 loud: ✅ web-1 · Back")
	f.live(2 * time.Hour)
	f.live(5*time.Minute, "web-1")
	f.expect("web-1 loud: ✅ web-1 · Back", "web-1 loud: 🔴 web-1 · Vigil was silenced")
}

// A receipt from an earlier silence on another node with a clock far ahead
// says nothing about the next silence.
func TestAnOldSilenceReceiptDoesNotCoverANewSilence(t *testing.T) {
	t.Parallel()
	f := newFleet(t, "web-1", "db-1")
	f.live(time.Minute)
	f.live(4*time.Minute, "web-1")
	f.expect("web-1 loud: 🔴 web-1 · Vigil was silenced")
	db := f.member("db-1").node
	quiet := db.silences["web-1"]
	if quiet == nil {
		t.Fatal("there is no silence to remember")
	}
	db.receipts[quiet.key] = append(db.receipts[quiet.key], pager.Receipt{
		Key: quiet.key, Level: judge.Page, Alarms: []string{"silent"}, At: f.now.Add(24 * time.Hour),
	})
	f.live(20*time.Minute, "web-1")
	f.live(time.Minute)
	f.expect("web-1 loud: ✅ web-1 · Back")
	f.live(5*time.Minute, "web-1")
	f.expect("web-1 loud: ✅ web-1 · Back", "web-1 loud: 🔴 web-1 · Vigil was silenced")
}

// words stands in for a model.
type words struct {
	mu    sync.Mutex
	asked int
	fails bool
}

func (w *words) Phrase(context.Context, *story.Story) (string, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.asked++
	if w.fails {
		return "", errors.New("the model does not answer")
	}
	return "Somebody without a key of yours got in.", nil
}

func (w *words) times() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.asked
}

// The message goes out at once. The words follow when there are any.
func TestWordsComeAfterTheMessage(t *testing.T) {
	t.Parallel()
	f := newFleet(t, "web-1")
	model := &words{}
	f.member("web-1").node.Phraser = model
	f.happens("web-1", intruder)
	f.live(10 * time.Second)
	if n := len(f.chat.messages); n != 1 || strings.Contains(f.chat.messages[0].Text, "got in") {
		t.Fatalf("%d messages, the first is %q", n, f.chat.messages[0].Text)
	}
	f.live(30 * time.Second)
	f.member("web-1").node.tasks.Wait()
	f.live(30 * time.Second)
	got := f.chat.messages[0].Text
	if len(f.chat.messages) != 1 || !strings.Contains(got, "Somebody without a key of yours got in.") || !strings.Contains(got, "203.0.113.9") {
		t.Errorf("the owner reads %q", got)
	}
	f.live(10 * time.Minute)
	if n := model.times(); n != 1 {
		t.Errorf("the model was asked %d times about the same story", n)
	}
	// More happened, so the words no longer tell it all.
	f.happens("web-1", fact.Fact{
		Kind: fact.ProgramStarted, Author: intruder.Author, Outcome: fact.Refused, Rule: fact.RuleStranger,
		Program: &fact.Program{Path: "/usr/bin/sudo", Reasons: []fact.Reason{fact.GainsRoot}},
	})
	f.live(10 * time.Second)
	if n := len(f.chat.messages); n != 2 || strings.Contains(f.chat.messages[1].Text, "Somebody without") {
		t.Errorf("%d messages, the last with old words: %q", n, f.chat.messages[n-1].Text)
	}
}

func TestAModelThatFailsChangesNothing(t *testing.T) {
	t.Parallel()
	f := newFleet(t, "web-1")
	model := &words{fails: true}
	f.member("web-1").node.Phraser = model
	f.happens("web-1", intruder)
	for range 8 {
		f.live(11 * time.Minute)
		f.member("web-1").node.tasks.Wait()
	}
	f.expect("web-1 loud: 🔴 web-1 · A stranger logged in")
	if n := model.times(); n != phraseTries {
		t.Errorf("asked %d times", n)
	}
}

// The sensor gives signs of life, and what it writes reaches nobody.
func TestAHostThatHidesItsJournal(t *testing.T) {
	t.Parallel()
	f := newFleet(t, "web-1", "db-1")
	f.live(time.Minute)
	m := f.member("web-1")
	body, err := intruder.Encode()
	f.must(err)
	hidden, err := m.facts.Append(f.now, body)
	f.must(err)
	f.live(time.Minute)
	f.expect()
	f.live(3 * time.Minute)
	f.expect("web-1 loud: 🔴 web-1 · Something is missing")
	_, err = m.node.Store.Take(context.Background(), identity.OfPrivate(m.sensor), hidden, false)
	f.must(err)
	f.live(time.Minute)
	f.expect("web-1 loud: ✅ web-1 · Back", "web-1 loud: 🔴 web-1 · A stranger logged in")
}

func TestAServerThatWentAway(t *testing.T) {
	t.Parallel()
	f := newFleet(t, "web-1", "db-1", "laptop")
	f.live(time.Minute)
	f.cut["web-1"] = true
	f.member("web-1").phone.broken = true
	f.live(10*time.Minute, "web-1")
	f.expect("db-1 loud: 🔴 web-1 · No sign of life")
}

func TestALaptopAloneSaysNothing(t *testing.T) {
	t.Parallel()
	f := newFleet(t, "web-1", "laptop")
	f.live(time.Minute)
	f.cut["laptop"] = true
	f.member("web-1").phone.broken = true
	f.live(time.Hour)
	f.expect()
}

func TestNodesThatStartTogetherSendOneDigest(t *testing.T) {
	t.Parallel()
	f := newFleet(t, "web-1", "db-1", "laptop")
	f.now = time.Date(2026, 5, 11, 10, 0, 0, 0, time.UTC)
	f.live(20 * time.Minute)
	f.expect("db-1 silent: ☀️ Yesterday on 2 servers")
}

func TestAnOrderlyStopIsNotAnAlarm(t *testing.T) {
	t.Parallel()
	f := newFleet(t, "web-1", "db-1")
	f.live(time.Minute)
	m := f.member("web-1")
	signed, err := journal.State(m.sensor, journal.Statement{At: f.now.Add(time.Second), Stopping: true})
	f.must(err)
	_, err = m.node.board.Post(identity.OfPrivate(m.sensor), signed, f.now)
	f.must(err)
	f.live(8*time.Minute, "web-1")
	f.expect()
	f.live(10*time.Minute, "web-1")
	f.expect("web-1 silent: 🟠 web-1 · Vigil is switched off")
}

func TestWhatNobodyAnsweredComesBackOnceADay(t *testing.T) {
	t.Parallel()
	f := newFleet(t, "web-1", "laptop")
	f.happens("web-1", intruder)
	f.live(2 * 24 * time.Hour)
	f.expect("web-1 loud: 🔴 web-1 · A stranger logged in", "web-1 loud: 🟠 Yesterday on 1 server", "web-1 loud: 🟠 Yesterday on 1 server")
}

func TestTheOwnerInANewPlace(t *testing.T) {
	t.Parallel()
	author := fact.Author{Kind: fact.Stranger, Name: "laptop", Origin: "9"}
	arrives := fact.Fact{
		Kind: fact.LoginStarted, Author: author, Outcome: fact.Seen,
		Login: &fact.Login{User: "deploy", Address: "203.0.113.9", Method: "publickey", Key: "SHA256:x", KeyName: "laptop", Why: fact.UnknownPlace},
	}
	confirmed := arrives
	confirmed.Author.Kind = fact.Owner
	confirmed.Login = &fact.Login{User: "deploy", Address: "203.0.113.9", Method: "publickey", Key: "SHA256:x", KeyName: "laptop", Why: fact.BesideLaptop}

	f := newFleet(t, "web-1", "laptop")
	f.happens("web-1", arrives)
	f.live(time.Minute)
	f.happens("web-1", confirmed)
	f.live(time.Hour)
	f.expect()

	alone := newFleet(t, "web-1", "laptop")
	alone.happens("web-1", arrives)
	alone.live(time.Hour)
	alone.expect("web-1 silent: 🟠 web-1 · Was this you?")

	root := newFleet(t, "web-1", "laptop")
	root.happens("web-1", arrives, fact.Fact{
		Kind: fact.ProgramStarted, Author: author, Outcome: fact.WouldRefuse, Rule: fact.RuleStranger,
		Program: &fact.Program{Path: "/usr/bin/sudo", Reasons: []fact.Reason{fact.GainsRoot}},
	})
	root.live(10 * time.Second)
	root.expect("web-1 loud: 🔴 web-1 · Your key is being used to take over")
}

func TestOneDigestADay(t *testing.T) {
	t.Parallel()
	f := newFleet(t, "web-1", "db-1", "laptop")
	f.happens("web-1", fact.Fact{Kind: fact.LoginsFailed, Author: fact.Author{Kind: fact.Unknown}, Outcome: fact.Refused, Count: 1204})
	f.happens("db-1", fact.Fact{Kind: fact.LoginStarted, Author: fact.Author{Kind: fact.Owner, Origin: "1"}, Outcome: fact.Seen, Login: &fact.Login{User: "deploy", Why: fact.KnownPlace}})
	f.now = time.Date(2026, 5, 6, 7, 59, 0, 0, time.UTC)
	f.live(30 * time.Minute)
	f.expect("db-1 silent: ☀️ Yesterday on 2 servers")
	if text := f.chat.messages[0].Text; !strings.Contains(text, "1,204 failed logins, none got in.") || !strings.Contains(text, "You logged in once.") {
		t.Errorf("the digest is\n%s", text)
	}
	// Nothing happened on Wednesday, so Thursday brings none.
	f.now = time.Date(2026, 5, 7, 7, 59, 0, 0, time.UTC)
	f.live(30 * time.Minute)
	if n := len(f.chat.messages); n != 1 {
		t.Errorf("%d messages", n)
	}
	// On Monday one comes all the same.
	f.now = time.Date(2026, 5, 11, 7, 59, 0, 0, time.UTC)
	f.live(30 * time.Minute)
	if n := len(f.chat.messages); n != 2 || !strings.Contains(f.chat.messages[1].Text, "Nobody changed anything.") {
		t.Errorf("%d messages, the last %+v", n, f.chat.messages[n-1])
	}
}

func TestARewrittenJournalPages(t *testing.T) {
	t.Parallel()
	f := newFleet(t, "web-1", "db-1")
	f.happens("web-1", intruder)
	f.live(time.Minute)
	other := writerFor(t, f.member("web-1").sensor)
	body, err := fact.Fact{Kind: fact.SensorStarted, Author: fact.Author{Kind: fact.System}}.Encode()
	f.must(err)
	rewritten, err := other.Append(f.now, body)
	f.must(err)
	taken, err := f.member("db-1").node.Store.Take(context.Background(), identity.OfPrivate(f.member("web-1").sensor), rewritten, false)
	f.must(err)
	if taken.Forked == nil {
		t.Fatal("the rewrite went unnoticed")
	}
	f.member("db-1").node.Forked(identity.OfPrivate(f.member("web-1").sensor), *taken.Forked)
	f.member("db-1").node.Forked(identity.OfPrivate(f.member("web-1").sensor), *taken.Forked)
	f.live(5 * time.Minute)
	got := f.chat.texts()
	if len(got) != 2 || got[1] != "db-1 loud: 🔴 web-1 · The record was damaged" {
		t.Errorf("the owner has %q", got)
	}
}

// Everything really connected: a sensor's journal on disk, two nodes, a link
// between them, and the owner's answer on its way to the sensor.
func TestARealRun(t *testing.T) {
	t.Parallel()
	f := newFleet(t, "web-1", "laptop")
	now := time.Now
	web, laptop := f.member("web-1"), f.member("laptop")
	for _, m := range f.members {
		m.node.Now = now
		m.node.started = now()
	}
	sensorFolder := filepath.Join(t.TempDir(), "sensor")
	sensorKey := key(t)
	sensor, _, err := journal.OpenWriter(sensorFolder, sensorKey, 0)
	f.must(err)
	defer sensor.Close()
	f.answer(answer.Answer{Kind: answer.AddHost, Host: "web-1", Sensor: identity.OfPrivate(sensorKey), Node: identity.OfPrivate(web.key)})

	listener, err := net.Listen("unix", filepath.Join(t.TempDir(), "node.sock"))
	f.must(err)
	laptop.node.Config.Links = []config.Link{{Name: "web-1", SSH: "web-1"}}
	given := make(chan journal.Signed, 100)
	ctx, cancel := context.WithCancel(context.Background())
	var running sync.WaitGroup
	running.Go(func() {
		if err := web.node.Run(ctx, Around{
			Journals: map[identity.ID]string{identity.OfPrivate(sensorKey): sensorFolder}, Links: listener,
			Answers: func(_ context.Context, entries []journal.Signed) (journal.Head, error) {
				head := journal.Head{}
				for _, signed := range entries {
					entry, err := journal.Open(identity.OfPrivate(f.owner), signed)
					if err != nil {
						return head, err
					}
					head.Seq = entry.Seq
					given <- signed
				}
				return head, nil
			},
		}); err != nil {
			t.Error(err)
		}
	})
	running.Go(func() {
		if err := laptop.node.Run(ctx, Around{Dial: func(ctx context.Context, _ string) (io.ReadWriteCloser, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", listener.Addr().String())
		}}); err != nil {
			t.Error(err)
		}
	})
	defer func() { cancel(); running.Wait() }()

	body, err := intruder.Encode()
	f.must(err)
	began := now()
	_, err = sensor.Append(now(), body)
	f.must(err)
	deadline := time.After(15 * time.Second)
	for len(f.chat.texts()) == 0 {
		select {
		case <-deadline:
			t.Fatal("the owner heard nothing")
		case <-time.After(5 * time.Millisecond):
		}
	}
	t.Logf("the owner heard after %s", now().Sub(began))
	var last answer.Answer
	for last.Sensor != identity.OfPrivate(sensorKey) {
		select {
		case signed := <-given:
			var entry journal.Entry
			f.must(json.Unmarshal(signed.Payload, &entry))
			last, err = answer.Decode(entry.Body)
			f.must(err)
		case <-deadline:
			t.Fatal("the owner's word did not reach the sensor")
		}
	}
	if !web.node.isUp("") && !laptop.node.isUp("web-1") {
		t.Error("the link is not up")
	}
}

// The store can be busy for longer than a write waits, as when the disk hangs.
// What was read from a journal then must not be skipped.
func TestABusyStoreLosesNothing(t *testing.T) {
	t.Parallel()
	f := newFleet(t, "web-1")
	web := f.member("web-1")
	web.node.Now = time.Now
	folder, key := filepath.Join(t.TempDir(), "sensor"), key(t)
	id := identity.OfPrivate(key)
	sensor, _, err := journal.OpenWriter(folder, key, 0)
	f.must(err)
	defer sensor.Close()
	add := func() {
		body, err := fact.Fact{Kind: fact.SensorStarted, Author: fact.Author{Kind: fact.System}, Outcome: fact.Seen}.Encode()
		f.must(err)
		_, err = sensor.Append(time.Now(), body)
		f.must(err)
	}
	add()
	ctx, cancel := context.WithCancel(t.Context())
	var running sync.WaitGroup
	running.Go(func() {
		if err := web.node.feed(ctx, id, folder); err != nil {
			t.Error(err)
		}
	})
	defer func() { cancel(); running.Wait() }()
	arrived := func(want uint64) bool {
		for limit := time.Now().Add(10 * time.Second); time.Now().Before(limit); time.Sleep(10 * time.Millisecond) {
			if head, err := web.node.Store.Head(ctx, id); err == nil && head.Seq == want {
				return true
			}
		}
		return false
	}
	if !arrived(1) {
		t.Fatal("the first entry does not arrive")
	}

	file, _ := ReadFolders(web.folder)
	other, err := sql.Open("sqlite", file)
	f.must(err)
	defer other.Close()
	conn, err := other.Conn(ctx)
	f.must(err)
	_, err = conn.ExecContext(ctx, "BEGIN IMMEDIATE")
	f.must(err)
	add()
	time.Sleep(6 * time.Second)
	_, err = conn.ExecContext(ctx, "ROLLBACK")
	f.must(err)
	add()
	if !arrived(3) {
		t.Fatal("the entries after a busy time do not arrive")
	}
	entries, _, err := web.node.Store.After(ctx, id, 0, 10)
	f.must(err)
	if len(entries) != 3 {
		t.Errorf("%d of 3 entries are in the store", len(entries))
	}
}
