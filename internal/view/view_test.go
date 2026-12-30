package view

import (
	"context"
	"crypto/ed25519"
	"maps"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mmrzaf/vigil/internal/answer"
	"github.com/mmrzaf/vigil/internal/fact"
	"github.com/mmrzaf/vigil/internal/habit"
	"github.com/mmrzaf/vigil/internal/identity"
	"github.com/mmrzaf/vigil/internal/journal"
	"github.com/mmrzaf/vigil/internal/node/store"
	"github.com/mmrzaf/vigil/internal/story"
)

var monday = time.Date(2026, 5, 4, 10, 0, 0, 0, time.UTC)

// desk is a store with an owner and one host in it.
type desk struct {
	t                   *testing.T
	store               *store.Store
	owner, sensor, node ed25519.PrivateKey
	answers, facts      *journal.Writer
	now                 time.Time
	engine              *story.Engine
}

func newDesk(t *testing.T) *desk {
	t.Helper()
	d := &desk{t: t, now: monday, engine: story.NewEngine(nil)}
	s, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "node.db"), false)
	d.must(err)
	d.store = s
	t.Cleanup(func() { s.Close() })
	for _, key := range []*ed25519.PrivateKey{&d.owner, &d.sensor, &d.node} {
		_, *key, err = ed25519.GenerateKey(nil)
		d.must(err)
	}
	for writer, key := range map[**journal.Writer]ed25519.PrivateKey{&d.answers: d.owner, &d.facts: d.sensor} {
		w, _, err := journal.OpenWriter(filepath.Join(t.TempDir(), "journal"), key, 0)
		d.must(err)
		*writer = w
		t.Cleanup(func() { w.Close() })
	}
	d.answer(answer.Answer{Kind: answer.AddHost, Host: "web-1", Sensor: identity.OfPrivate(d.sensor), Node: identity.OfPrivate(d.node)})
	return d
}

func (d *desk) must(err error) {
	d.t.Helper()
	if err != nil {
		d.t.Fatal(err)
	}
}

func (d *desk) answer(answers ...answer.Answer) {
	d.t.Helper()
	for _, a := range answers {
		body, err := a.Encode()
		d.must(err)
		signed, err := d.answers.Append(d.now, body)
		d.must(err)
		_, err = d.store.Take(context.Background(), identity.OfPrivate(d.owner), signed, false)
		d.must(err)
	}
}

func (d *desk) happens(facts ...fact.Fact) {
	d.t.Helper()
	for _, f := range facts {
		body, err := f.Encode()
		d.must(err)
		signed, err := d.facts.Append(d.now, body)
		d.must(err)
		_, err = d.store.Take(context.Background(), identity.OfPrivate(d.sensor), signed, false)
		d.must(err)
		if s := d.engine.Add("web-1", d.facts.Head().Seq, d.now, f); s != nil {
			d.must(d.store.Tell(context.Background(), identity.OfPrivate(d.sensor), d.facts.Head().Seq, []*story.Story{s}))
		}
		d.now = d.now.Add(time.Minute)
	}
}

func (d *desk) view() *View {
	d.t.Helper()
	v, err := New(context.Background(), d.store, identity.OfPrivate(d.owner))
	d.must(err)
	return v
}

var (
	owner   = fact.Author{Kind: fact.Owner, Name: "laptop", Origin: "1"}
	shop    = fact.Author{Kind: fact.Service, Name: "shop", Origin: "2"}
	unknown = fact.Author{Kind: fact.Unknown}
)

func changed(author fact.Author, class fact.DoorClass, name, digest string, details ...fact.Detail) fact.Fact {
	return fact.Fact{
		Kind: fact.DoorChanged, Outcome: fact.Seen, Author: author,
		Door: &fact.Door{Class: class, Change: fact.Modified, Path: name, After: digest, Details: details},
	}
}

func TestWhyFindsWhatAPersonWouldAskFor(t *testing.T) {
	d := newDesk(t)
	d.happens(
		changed(owner, fact.Config, "/etc/nginx/nginx.conf", "a"),
		changed(owner, fact.Accounts, "/etc/passwd", "b", fact.Detail{Change: fact.Added, What: fact.AccountDetail, Name: "support"}),
		fact.Fact{Kind: fact.PortOpened, Author: shop, Outcome: fact.Seen, Network: &fact.Network{Port: 8080, Protocol: "tcp", Public: true}},
		fact.Fact{Kind: fact.ContainerStarted, Author: owner, Outcome: fact.Seen, Container: &fact.Container{Name: "shop/web", Image: "shop:1", Ports: []string{"0.0.0.0:443/tcp"}}},
		fact.Fact{Kind: fact.PackagesChanged, Author: owner, Outcome: fact.Seen, Packages: []fact.Package{{Name: "libssl3:amd64", After: "3"}}},
		fact.Fact{Kind: fact.LoginStarted, Author: owner, Outcome: fact.Seen, Login: &fact.Login{User: "deploy", KeyName: "laptop", Address: "198.51.100.7"}},
	)
	v := d.view()
	for what, want := range map[string]int{
		"/etc/nginx/nginx.conf": 1, "/etc/nginx": 1, "/etc/nginx/": 1, "/etc/ng": 0, "support": 1, ":8080": 1, ":443": 1, ":80": 0, ":x": 0,
		"web": 1, "shop/web": 1, "libssl3": 1, "deploy": 1, "198.51.100.7": 1, "nothing": 0,
	} {
		lines, err := v.Why(context.Background(), "web-1", what)
		d.must(err)
		if len(lines) != want {
			t.Errorf("why %s finds %d entries, want %d", what, len(lines), want)
		}
	}
}

func TestDoorsJoinsWhatTheHostHasWithWhatTheOwnerSaid(t *testing.T) {
	d := newDesk(t)
	if _, err := d.view().Doors(context.Background(), "web-1"); err == nil {
		t.Error("a host nobody looked over has doors")
	}
	d.answer(answer.Answer{Kind: answer.ApproveKey, Key: "SHA256:mine", Name: "laptop", Role: answer.Person})
	d.happens(
		fact.Fact{Kind: fact.HostSurveyed, Author: owner, Outcome: fact.Seen, Inventory: &fact.Inventory{Keys: []fact.HeldKey{{Account: "old", Name: "old", Fingerprint: "SHA256:old"}}}},
		fact.Fact{Kind: fact.HostSurveyed, Author: owner, Outcome: fact.Seen, Inventory: &fact.Inventory{
			Keys:  []fact.HeldKey{{Account: "root", Name: "me", Fingerprint: "SHA256:mine"}, {Account: "root", Name: "who", Fingerprint: "SHA256:other"}},
			Sudo:  []fact.Held{{Name: "deploy ALL=(ALL) ALL", About: "/etc/sudoers"}},
			Ports: []fact.Held{{Name: "TCP port 22", About: "sshd"}},
		}},
		fact.Fact{Kind: fact.HabitLearned, Author: shop, Outcome: fact.Seen, Text: "reach:docker"},
		fact.Fact{Kind: fact.HabitLearned, Author: shop, Outcome: fact.Seen, Text: "program:/usr/bin/id"},
		changed(unknown, fact.Units, "/etc/systemd/system/x.service", "c"),
	)
	doors, err := d.view().Doors(context.Background(), "web-1")
	d.must(err)
	if len(doors.Keys) != 2 || doors.Keys[0].Odd != "" || !strings.Contains(doors.Keys[0].About, "laptop") || doors.Keys[1].Odd == "" {
		t.Errorf("keys are %+v", doors.Keys)
	}
	if len(doors.Sudo) != 1 || len(doors.Ports) != 1 {
		t.Errorf("doors are %+v", doors)
	}
	if len(doors.Strong) != 1 || doors.Strong[0].Name != "shop" {
		t.Errorf("services with control are %+v", doors.Strong)
	}
	if len(doors.Loose) != 1 {
		t.Errorf("unexplained changes are %+v", doors.Loose)
	}
}

func TestHabitsFollowTheOwnersWord(t *testing.T) {
	d := newDesk(t)
	d.happens(
		fact.Fact{Kind: fact.HabitLearned, Author: shop, Outcome: fact.Seen, Text: "program:/usr/bin/id"},
		fact.Fact{Kind: fact.HabitLearned, Author: shop, Outcome: fact.WouldRefuse, Text: "reach:docker"},
		fact.Fact{Kind: fact.HabitLearned, Author: shop, Outcome: fact.WouldRefuse, Text: "door:units"},
		fact.Fact{Kind: fact.HabitLearned, Author: fact.Author{Kind: fact.Robot, Name: "tunnel"}, Outcome: fact.Seen, Text: "outbound"},
	)
	d.answer(answer.Answer{Kind: answer.AllowHabit, Host: "web-1", Service: "shop", Habit: "reach:docker"})
	v := d.view()
	items, err := v.Habits(context.Background(), "web-1")
	d.must(err)
	got := map[string]habit.State{}
	for _, item := range items {
		got[item.Service+" "+item.Habit.String()] = item.State
	}
	want := map[string]habit.State{
		"shop program:/usr/bin/id": habit.Learned, "shop reach:docker": habit.Allowed, "shop door:units": habit.Waiting, "robot tunnel outbound": habit.Learned,
	}
	for name, state := range want {
		if got[name] != state {
			t.Errorf("%s is %q, want %q", name, got[name], state)
		}
	}
	if items[0].State != habit.Waiting {
		t.Errorf("what needs a word is not first: %+v", items[0])
	}
	if n, err := v.Waiting(context.Background(), "web-1"); err != nil || n != 1 {
		t.Errorf("%d are waiting, %v", n, err)
	}
}

func TestHabitsThatNoLongerCount(t *testing.T) {
	d := newDesk(t)
	learned := func(text string, outcome fact.Outcome) fact.Fact {
		return fact.Fact{Kind: fact.HabitLearned, Author: shop, Outcome: outcome, Text: text}
	}
	d.happens(
		learned("program:/usr/bin/id", fact.Seen), learned("program@on-request:/usr/bin/id", fact.Seen), learned("outbound", fact.Seen),
		fact.Fact{Kind: fact.AnswerApplied, Author: fact.Author{Kind: fact.Owner}, Outcome: fact.Seen, Text: "habit.forget shop program:/usr/bin/id"},
		fact.Fact{Kind: fact.AnswerApplied, Author: fact.Author{Kind: fact.Owner}, Outcome: fact.Seen, Text: "habit.forget shop outbound"},
		learned("outbound", fact.Seen), learned("reach:docker", fact.WouldRefuse), learned("door:units", fact.WouldRefuse),
	)
	d.answer(answer.Answer{Kind: answer.AddDeployer, Host: "web-1", Service: "shop"})
	items, err := d.view().Habits(context.Background(), "web-1")
	d.must(err)
	got := map[string]habit.State{}
	for _, item := range items {
		got[item.Habit.String()] = item.State
	}
	want := map[string]habit.State{"outbound": habit.Learned, "reach:docker": habit.Allowed, "door:units": habit.Waiting}
	if !maps.Equal(got, want) {
		t.Errorf("the habits are %v, want %v", got, want)
	}
}

func TestAProofIsExplainedByTheJournal(t *testing.T) {
	d := newDesk(t)
	found := func(name string, doubt fact.Doubt, digest, service string) fact.Finding {
		return fact.Finding{Path: name, Doubt: doubt, Digest: digest, Service: service}
	}
	d.happens(
		changed(owner, fact.Programs, "/usr/local/bin/backup", "mine"),
		changed(owner, fact.Programs, "/usr/local/bin/swapped", "mine"),
		changed(shop, fact.Programs, "/usr/local/bin/dropped", "theirs"),
	)
	v := d.view()
	if proof, err := v.Proof(context.Background(), "web-1", 0); err != nil || proof != nil {
		t.Fatalf("a proof nobody made: %+v, %v", proof, err)
	}
	first := fact.Fact{Kind: fact.HostProved, Author: owner, Outcome: fact.Seen, Proof: &fact.Proof{ID: 7, Part: 1, Parts: 2, Files: 100, Matching: 93, Running: 40}}
	second := fact.Fact{Kind: fact.HostProved, Author: owner, Outcome: fact.Seen, Proof: &fact.Proof{ID: 7, Part: 2, Parts: 2, Findings: []fact.Finding{
		found("/usr/local/bin/backup", fact.NoPackage, "mine", ""),
		found("/usr/local/bin/swapped", fact.NoPackage, "other", ""),
		found("/usr/local/bin/dropped", fact.NoPackage, "theirs", ""),
		found("/usr/local/bin/old", fact.NoPackage, "old", ""),
		found("/usr/local/bin/kept", fact.NoPackage, "kept", ""),
		found("/usr/bin/ls", fact.Differs, "bad", ""),
		found("/usr/bin/gone", fact.Missing, "", ""),
		found("/usr/sbin/nginx", fact.Replaced, "", "nginx"),
	}}}
	d.happens(first)
	if proof, err := v.Proof(context.Background(), "web-1", 7); err != nil || proof != nil {
		t.Fatalf("half a proof was shown: %+v, %v", proof, err)
	}
	d.happens(second)
	d.answer(answer.Answer{Kind: answer.Vouch, Host: "web-1", Files: map[string]string{"/usr/local/bin/kept": "kept", "/usr/local/bin/old": "another"}})

	proof, err := d.view().Proof(context.Background(), "web-1", 0)
	d.must(err)
	if proof == nil || proof.ID != 7 || proof.Files != 100 || proof.Running != 40 {
		t.Fatalf("the proof is %+v", proof)
	}
	names := func(list []Finding) string {
		var all []string
		for _, f := range list {
			all = append(all, filepath.Base(f.Path))
		}
		return strings.Join(all, " ")
	}
	// What looks like a break-in comes first, then by path.
	if got := names(proof.Unexplained); got != "gone ls dropped old swapped" {
		t.Errorf("unexplained: %s", got)
	}
	if got := names(proof.Explained); got != "backup kept" {
		t.Errorf("explained: %s", got)
	}
	if got := names(proof.Stale); got != "nginx" {
		t.Errorf("stale: %s", got)
	}

	for _, a := range proof.Vouch("web-1") {
		d.answer(a)
	}
	proof, err = d.view().Proof(context.Background(), "web-1", 0)
	d.must(err)
	if len(proof.Unexplained) != 0 {
		t.Errorf("after the owner's word, unexplained: %s", names(proof.Unexplained))
	}
}

func TestStatusCountsWhatWaits(t *testing.T) {
	d := newDesk(t)
	d.must(d.store.SetNote(context.Background(), StatusNote, NodeStatus{At: monday, Hosts: map[string]Heard{"web-1": {At: monday, Linked: true}}}))
	d.happens(
		fact.Fact{Kind: fact.HabitLearned, Author: shop, Outcome: fact.WouldRefuse, Text: "reach:docker"},
		fact.Fact{Kind: fact.LoginStarted, Author: fact.Author{Kind: fact.Stranger, Origin: "9"}, Outcome: fact.Seen, Login: &fact.Login{User: "root", Why: fact.UnknownKey}},
	)
	status, err := d.view().Status(context.Background(), monday.Add(time.Minute))
	d.must(err)
	if h := status.Hosts[0]; h.Silent || h.Undecided != 1 || len(h.Waiting) != 1 {
		t.Errorf("the host is %+v", h)
	}
	status, err = d.view().Status(context.Background(), monday.Add(time.Hour))
	d.must(err)
	if !status.Hosts[0].Silent {
		t.Error("a host nobody heard for an hour is not silent")
	}
	// The node has not gone over the answer yet, and the owner sees it.
	waiting := status.Hosts[0].Waiting[0]
	d.answer(answer.Answer{Kind: answer.Mine, Host: "web-1", Story: waiting.ID, Origin: "9", Seen: waiting.LastSeq - 1})
	status, err = d.view().Status(context.Background(), monday)
	d.must(err)
	if len(status.Hosts[0].Waiting) != 1 {
		t.Error("a story that went on after the answer does not wait")
	}
	d.answer(answer.Answer{Kind: answer.Mine, Host: "web-1", Story: waiting.ID, Origin: "9", Seen: waiting.LastSeq})
	status, err = d.view().Status(context.Background(), monday)
	d.must(err)
	if len(status.Hosts[0].Waiting) != 0 {
		t.Error("an answered story still waits")
	}
	d.answer(answer.Answer{Kind: answer.SetRule, Host: "web-1", Mode: answer.Armed})
	status, err = d.view().Status(context.Background(), monday)
	d.must(err)
	if h := status.Hosts[0]; h.Undecided != 0 || h.Rules["doors"] != "armed" {
		t.Errorf("an armed host is %+v", h)
	}
	// Armed is not said of a rule that lets everything through.
	d.must(d.store.SetNote(context.Background(), StatusNote, NodeStatus{At: monday, Hosts: map[string]Heard{"web-1": {At: monday, Linked: true, Resting: []string{"stranger"}}}}))
	status, err = d.view().Status(context.Background(), monday)
	d.must(err)
	if h := status.Hosts[0]; h.Rules["doors"] != "armed" || h.Rules["stranger"] != Resting {
		t.Errorf("a host with a rule that rests is %+v", h)
	}
}

func TestShellWord(t *testing.T) {
	for in, want := range map[string]string{"shop": "shop", "user manager (user 1000)": "'user manager (user 1000)'", "a'b": `'a'\''b'`, "x;y": "'x;y'"} {
		if got := ShellWord(in); got != want {
			t.Errorf("%s became %s", in, got)
		}
	}
	for _, in := range []string{"a\nb", "a\x1b[2Jb", "a\x00b", "a\u202eb"} {
		got := ShellWord(in)
		if strings.ContainsAny(got, "\n\x1b\x00") || strings.Contains(got, "\u202e") {
			t.Errorf("%q became %q", in, got)
		}
	}
}
