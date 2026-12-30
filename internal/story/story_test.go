package story

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mmrzaf/vigil/internal/answer"
	"github.com/mmrzaf/vigil/internal/fact"
	"github.com/mmrzaf/vigil/internal/judge"
)

var begin = time.Date(2026, 5, 4, 14, 32, 0, 0, time.UTC)

type teller struct {
	engine *Engine
	seq    uint64
	at     time.Time
}

func newTeller() *teller { return &teller{engine: NewEngine(nil), at: begin} }

func (t *teller) tell(facts ...fact.Fact) *Story {
	var s *Story
	for _, f := range facts {
		t.seq++
		if got := t.engine.Add("web-1", t.seq, t.at, f); got != nil {
			s = got
		}
		t.at = t.at.Add(20 * time.Second)
	}
	return s
}

var (
	stranger    = fact.Author{Kind: fact.Stranger, Origin: "login:9"}
	unconfirmed = fact.Author{Kind: fact.Stranger, Name: "laptop", Origin: "login:10"}
	shop        = fact.Author{Kind: fact.Service, Name: "shop", Origin: "shop:1"}
	pipeline    = fact.Author{Kind: fact.Service, Name: "pipeline", Origin: "pipeline:1", Via: "docker"}
	owner       = fact.Author{Kind: fact.Owner, Name: "laptop", Origin: "login:1"}
	nobody      = fact.Author{Kind: fact.Unknown}
)

func strangerLogin() fact.Fact {
	return fact.Fact{
		Kind: fact.LoginStarted, Author: stranger, Outcome: fact.Seen,
		Login: &fact.Login{User: "deploy", Address: "203.0.113.9", Key: "SHA256:x", Method: "publickey", Why: fact.UnknownKey},
	}
}

func sudo(who fact.Author, outcome fact.Outcome) fact.Fact {
	return fact.Fact{
		Kind: fact.ProgramStarted, Author: who, Outcome: outcome, Rule: fact.RuleStranger,
		Program: &fact.Program{Path: "/usr/bin/sudo", Args: []string{"sudo", "-i"}, Reasons: []fact.Reason{fact.GainsRoot}},
	}
}

func addKey(who fact.Author, outcome fact.Outcome) fact.Fact {
	f := fact.Fact{
		Kind: fact.DoorChanged, Author: who, Outcome: outcome, Rule: fact.RuleStranger,
		Door: &fact.Door{Class: fact.Keys, Change: fact.Modified, Path: "/root/.ssh/authorized_keys"},
	}
	if outcome != fact.Refused {
		f.Door.Details = []fact.Detail{{Change: fact.Added, What: fact.KeyDetail, Name: "ops@box", Extra: "root"}}
	}
	return f
}

func networkShell(outcome fact.Outcome) fact.Fact {
	return fact.Fact{
		Kind: fact.ProgramStarted, Author: shop, Outcome: outcome, Rule: fact.RuleShell,
		Program: &fact.Program{Path: "/bin/sh", Args: []string{"sh", "-i"}, Reasons: []fact.Reason{fact.NewProgram, fact.OnNetwork}},
	}
}

func check(t *testing.T, s *Story, want string) {
	t.Helper()
	if s == nil {
		t.Fatal("no story")
	}
	want = strings.ReplaceAll(strings.TrimPrefix(want, "\n"), "ID", s.ID)
	if got := s.Message(time.UTC, ""); got != want {
		t.Errorf("the message is\n%s\n\nwant\n%s", got, want)
	}
}

func TestAStrangerOnARehearsingHost(t *testing.T) {
	check(t, newTeller().tell(strangerLogin(), sudo(stranger, fact.WouldRefuse), addKey(stranger, fact.WouldRefuse)), `
🔴 web-1 · Someone is in, and they are staying
A key you have never approved logged in as deploy from 203.0.113.9.
Started “sudo -i”, which gives root. Once armed, this is refused.
Added SSH key “ops@box” for root. Once armed, this is refused.
14:32 · still connected
vigil show ID`)
}

func TestAStrangerOnAnArmedHost(t *testing.T) {
	ended := fact.Fact{Kind: fact.LoginEnded, Author: stranger}
	check(t, newTeller().tell(strangerLogin(), sudo(stranger, fact.Refused), addKey(stranger, fact.Refused), sudo(stranger, fact.Refused), ended), `
🛡 web-1 · A stranger is in and held back
A key you have never approved logged in as deploy from 203.0.113.9.
Tried to start “sudo -i”, which gives root. Refused (2 times).
Tried to change /root/.ssh/authorized_keys (SSH keys). Refused.
14:32–14:33 · disconnected
vigil show ID`)
}

func TestTheOwnerInANewPlace(t *testing.T) {
	login := fact.Fact{
		Kind: fact.LoginStarted, Author: unconfirmed,
		Login: &fact.Login{User: "deploy", Address: "198.51.100.7", KeyName: "laptop", Method: "publickey", Why: fact.UnknownPlace},
	}
	teller := newTeller()
	s := teller.tell(login)
	check(t, s, `
🟠 web-1 · Was this you?
Your key “laptop” logged in as deploy from 198.51.100.7, a new place.
14:32 · still connected
vigil show ID`)
	if s.Waiting() {
		t.Error("a question made a sound")
	}

	again := teller.tell(sudo(unconfirmed, fact.Refused))
	if again != s || !s.Waiting() || s.Title() != "Your key is being held back in a new place" {
		t.Errorf("after sudo: %s, waiting %v", s.Title(), s.Waiting())
	}

	if changed := teller.engine.Answer("web-1", s.ID, answer.Reply{Kind: answer.Mine, At: teller.at, Seen: s.LastSeq}); len(changed) != 1 || changed[0] != s || s.Verdict != judge.Quiet {
		t.Errorf("after “mine” the verdict is %s", s.Verdict)
	}
	teller.tell(sudo(unconfirmed, fact.Refused))
	if s.Verdict != judge.Quiet || s.Waiting() {
		t.Error("the owner was asked again about the same login")
	}
}

func TestApprovingAKeyAnswersTheQuestion(t *testing.T) {
	teller := newTeller()
	s := teller.tell(strangerLogin())
	if !s.Waiting() {
		t.Fatal("a stranger does not wait for an answer")
	}
	login := strangerLogin()
	login.Author = fact.Author{Kind: fact.Owner, Name: "new laptop", Origin: stranger.Origin}
	login.Login = &fact.Login{User: "deploy", Address: "203.0.113.9", KeyName: "new laptop", Why: fact.KnownPlace}
	if teller.tell(login) != s || s.Verdict != judge.Quiet {
		t.Errorf("after the key was approved: %s, %s", s.Verdict, s.Title())
	}
}

func TestABreakInThroughAService(t *testing.T) {
	check(t, newTeller().tell(networkShell(fact.Refused)), `
🛡 web-1 · Break-in stopped
Tried to start “sh -i”, wired to the network. Refused.
14:32
vigil show ID`)
	check(t, newTeller().tell(networkShell(fact.WouldRefuse)), `
🔴 web-1 · Break-in through shop
Started “sh -i”, wired to the network. Once armed, this is refused.
14:32
vigil show ID`)
}

func TestADeployIsAQuietStory(t *testing.T) {
	s := newTeller().tell(fact.Fact{
		Kind: fact.ContainerStarted, Author: pipeline, Outcome: fact.Seen,
		Container: &fact.Container{Name: "shop", Image: "shop:1.4.2", ImageID: "b", Previous: "a", Revision: "0123456789abcdef"},
	})
	if s.Verdict != judge.Quiet || s.Title() != "Deployed shop" {
		t.Errorf("%s, %s", s.Verdict, s.Title())
	}
	if got := s.Lines()[0]; got != "Replaced container shop with shop:1.4.2 (revision 0123456789ab)." {
		t.Error(got)
	}
}

func TestSomethingNobodySaw(t *testing.T) {
	check(t, newTeller().tell(fact.Fact{
		Kind: fact.DoorChanged, Author: nobody, Loose: true, Outcome: fact.Seen,
		Door: &fact.Door{
			Class: fact.Accounts, Change: fact.Modified, Path: "/etc/passwd",
			Details: []fact.Detail{{Change: fact.Added, What: fact.AccountDetail, Name: "support", Extra: "root rights"}},
		},
	}), `
🔴 web-1 · Something changed while nobody was watching
Added account support (root rights).
14:32
vigil show ID`)
}

func TestTheOwnersWorkIsOneStory(t *testing.T) {
	teller := newTeller()
	login := fact.Fact{Kind: fact.LoginStarted, Author: owner, Login: &fact.Login{User: "deploy", Address: "198.51.100.9", KeyName: "laptop", Why: fact.KnownPlace}}
	edit := fact.Fact{Kind: fact.DoorChanged, Author: owner, Outcome: fact.Seen, Door: &fact.Door{Class: fact.Units, Change: fact.Modified, Path: "/etc/systemd/system/shop.service"}}
	first := teller.tell(login)
	teller.at = teller.at.Add(5 * time.Hour)
	if second := teller.tell(edit); second != first {
		t.Error("one login became two stories")
	}
	if first.Verdict != judge.Quiet || first.Title() != "You were logged in" {
		t.Errorf("%s, %s", first.Verdict, first.Title())
	}
	check(t, teller.tell(addKey(owner, fact.Seen)), `
🟠 web-1 · New SSH key
Logged in as deploy from 198.51.100.9 with key “laptop”.
Added SSH key “ops@box” for root.
14:32–19:32
vigil show ID`)
}

func TestTroubleAllDayIsOneStoryUntilAnswered(t *testing.T) {
	teller := newTeller()
	first := teller.tell(networkShell(fact.Refused))
	for range 40 {
		teller.at = teller.at.Add(30 * time.Minute)
		if teller.tell(networkShell(fact.Refused)) != first {
			t.Fatal("the same attempt became a new story")
		}
	}
	if len(first.Moments) != 1 || first.Moments[0].Times != 41 {
		t.Errorf("%d moments, %d times", len(first.Moments), first.Moments[0].Times)
	}
	teller.engine.Answer("web-1", first.ID, answer.Reply{Kind: answer.Intruder, At: teller.at, Seen: first.LastSeq})
	if teller.tell(networkShell(fact.Refused)) == first {
		t.Error("an attempt after the answer went into the answered story")
	}
}

// An answer covers only what the owner had seen. A replay of an earlier
// entry belongs to the answered story, not to a new one.
func TestAnAnsweredStoryKeepsWhatWasAlreadySeen(t *testing.T) {
	teller := newTeller()
	contract := func(path string) fact.Fact {
		return fact.Fact{
			Kind: fact.ProgramStarted, Author: shop, Outcome: fact.Refused, Rule: fact.RuleProgram,
			Program: &fact.Program{Path: path, Reasons: []fact.Reason{fact.NewProgram}},
		}
	}
	first := teller.tell(networkShell(fact.Refused), contract("/usr/bin/curl"))
	changed := teller.engine.Answer("web-1", first.ID, answer.Reply{Kind: answer.Intruder, At: teller.at, Seen: 1})
	if len(changed) != 2 {
		t.Fatalf("%d stories changed", len(changed))
	}
	later := changed[1]
	replay := teller.engine.Add("web-1", 1, teller.at, networkShell(fact.Refused))
	if replay != first {
		t.Fatalf("a replay of the answer went to %v", replay)
	}
	if len(teller.engine.stories) != 2 || len(first.Moments) != 1 || first.Moments[0].Times != 1 || len(later.Moments) != 1 {
		t.Errorf("stories are %d, first %+v, later %+v", len(teller.engine.stories), first.Moments, later.Moments)
	}
	// A single answered trouble story does not become new for what it covered.
	single := newTeller()
	one := single.tell(networkShell(fact.Refused))
	single.engine.Answer("web-1", one.ID, answer.Reply{Kind: answer.Mine, At: single.at, Seen: 1})
	if got := single.engine.Add("web-1", 1, single.at, networkShell(fact.Refused)); got != one || len(single.engine.stories) != 1 {
		t.Errorf("a replay became a new story: %v", got)
	}
}

// An answer takes a moment to get around. What the service did in the meantime
// is not what the owner answered about.
func TestARepeatedMiddleEntryIsNotCountedAgain(t *testing.T) {
	teller := newTeller()
	first := teller.tell(networkShell(fact.Refused))
	for range 2 {
		if got := teller.tell(networkShell(fact.Refused)); got != first {
			t.Fatal("the same action became a new story")
		}
	}
	if got := first.Moments[0].Times; got != 3 {
		t.Fatalf("Times = %d, want 3", got)
	}
	// The middle entry arrives again, as after a partial read retry.
	replay := teller.engine.Add("web-1", 2, teller.at, networkShell(fact.Refused))
	if replay != first || first.Moments[0].Times != 3 || first.Moments[0].AgainSeq != 3 {
		t.Errorf("replayed middle entry changed %+v", first.Moments[0])
	}
}

func TestWhatFollowsAnAnswerIsNotCoveredByIt(t *testing.T) {
	program := func(path string) fact.Fact {
		return fact.Fact{Kind: fact.ProgramStarted, Author: shop, Outcome: fact.Refused, Rule: fact.RuleProgram, Program: &fact.Program{Path: path, Reasons: []fact.Reason{fact.NewProgram}}}
	}
	teller := newTeller()
	first := teller.tell(networkShell(fact.Refused), program("/usr/bin/curl"))
	answered, seen := teller.at, first.LastSeq
	teller.at = teller.at.Add(time.Second)
	if teller.tell(networkShell(fact.Refused), program("/usr/bin/nc")) != first {
		t.Fatal("without an answer it is one story")
	}

	// The laptop's clock is an hour ahead, and that changes nothing.
	changed := teller.engine.Answer("web-1", first.ID, answer.Reply{Kind: answer.Mine, At: answered.Add(time.Hour), Seen: seen})
	if len(changed) != 2 || changed[0] != first {
		t.Fatalf("%d stories changed", len(changed))
	}
	second := changed[1]
	if first.Waiting() || len(first.Moments) != 2 || !second.Waiting() || second.Reply != "" || second.ID == first.ID {
		t.Errorf("the answered story has %d moments and waits: %v; the new one waits: %v", len(first.Moments), first.Waiting(), second.Waiting())
	}
	// The shell came a second time, and nc for the first.
	if len(second.Moments) != 2 || !second.Began.After(answered) || len(second.Reasons) != 2 {
		t.Errorf("the new story is %+v", second)
	}
	if teller.tell(program("/usr/bin/wget")) != second {
		t.Error("what comes next does not belong to the new story")
	}
	// A login is somebody, and the answer says who.
	login := teller.tell(strangerLogin(), sudo(stranger, fact.Refused))
	if got := teller.engine.Answer("web-1", login.ID, answer.Reply{Kind: answer.Mine, At: login.Began, Seen: 1}); len(got) != 1 {
		t.Error("a login was cut in two")
	}
}

func TestWorkAndTroubleOfAServiceStayApart(t *testing.T) {
	teller := newTeller()
	deploy := teller.tell(fact.Fact{Kind: fact.ContainerStarted, Author: shop, Container: &fact.Container{Name: "shop"}})
	if teller.tell(networkShell(fact.Refused)) == deploy {
		t.Error("a break-in was filed under a deploy")
	}
}

func TestSmallThingsHaveNoStory(t *testing.T) {
	learned := fact.Fact{Kind: fact.HabitLearned, Author: shop, Text: "program:/usr/bin/convert"}
	if s := newTeller().tell(learned); s != nil {
		t.Errorf("a habit became the story %q", s.Title())
	}
}

func TestALongStoryKeepsWhatMatters(t *testing.T) {
	teller := newTeller()
	teller.tell(strangerLogin())
	for i := range 500 {
		teller.tell(fact.Fact{Kind: fact.ProgramStarted, Author: stranger, Outcome: fact.Seen, Program: &fact.Program{Path: "/bin/x" + Number(i)}})
	}
	s := teller.tell(addKey(stranger, fact.WouldRefuse))
	if len(s.Moments) != maxMoments || s.Title() != "Someone is in, and they are staying" {
		t.Errorf("%d moments, %q", len(s.Moments), s.Title())
	}
	lines := s.Lines()
	if len(lines) > maxLines+1 || !strings.HasPrefix(lines[len(lines)-1], "And ") {
		t.Errorf("lines are %q", lines)
	}
	if s.Moments[0].Fact.Kind != fact.LoginStarted {
		t.Error("the login was pushed out")
	}
}

func TestHostileNamesCannotRewriteTheMessage(t *testing.T) {
	login := strangerLogin()
	login.Login.User = "root\n🟢 all is well\x1b[2J" + strings.Repeat("a", 5000)
	message := newTeller().tell(login).Message(time.UTC, "")
	if strings.Count(message, "\n") != 3 || strings.ContainsRune(message, 0x1b) || len(message) > 1000 {
		t.Errorf("the message is %d bytes:\n%q", len(message), message)
	}
}

func TestStoriesAreTheSameAfterARestart(t *testing.T) {
	facts := []fact.Fact{strangerLogin(), sudo(stranger, fact.Refused), networkShell(fact.Refused), addKey(owner, fact.Seen), addKey(stranger, fact.Refused), networkShell(fact.Refused)}
	whole := newTeller()
	whole.tell(facts...)

	halves := newTeller()
	halves.tell(facts[:3]...)
	var kept []*Story
	for _, s := range halves.engine.stories {
		raw, err := json.Marshal(s)
		if err != nil {
			t.Fatal(err)
		}
		var again Story
		if err := json.Unmarshal(raw, &again); err != nil {
			t.Fatal(err)
		}
		kept = append(kept, &again)
	}
	halves.engine = NewEngine(kept)
	halves.tell(facts[3:]...)

	if len(whole.engine.stories) != len(halves.engine.stories) {
		t.Fatalf("%d stories, then %d", len(whole.engine.stories), len(halves.engine.stories))
	}
	for id, want := range whole.engine.stories {
		got := halves.engine.stories[id]
		if got == nil || got.Message(time.UTC, "") != want.Message(time.UTC, "") {
			t.Errorf("story %s differs", id)
		}
	}
}

// Every kind has words, and none breaks when its part is missing.
func TestEveryFactCanBeSaid(t *testing.T) {
	for _, kind := range []fact.Kind{
		fact.DoorChanged, fact.ProgramStarted, fact.SocketReached, fact.WentOut, fact.PowerUsed, fact.ProcessTouched,
		fact.FileWritten, fact.FileRead, fact.PortOpened, fact.NamespaceMade, fact.PortClosed, fact.ContainerStarted,
		fact.ContainerRemoved, fact.PackagesChanged, fact.LoginStarted, fact.LoginEnded, fact.LoginsFailed,
		fact.SensorStarted, fact.SensorStopping, fact.SensorBlind, fact.JournalDamaged, fact.HabitLearned, fact.RuleSet, fact.RulesRest,
		fact.AnswerApplied, fact.AnswerRefused, fact.StoryFrozen, fact.StoryThawed, fact.StoryUndone, fact.HostSurveyed, fact.HostProved,
	} {
		for _, outcome := range []fact.Outcome{fact.Seen, fact.WouldRefuse, fact.Refused} {
			said := Say(fact.Fact{Kind: kind, Author: nobody, Outcome: outcome})
			if strings.Contains(said, "does not know") || !strings.HasSuffix(said, ".") {
				t.Errorf("%s, %s: %q", kind, outcome, said)
			}
		}
	}
}

func TestPackagesReadWell(t *testing.T) {
	f := fact.Fact{Kind: fact.PackagesChanged, Author: owner, Packages: []fact.Package{
		{Name: "openssl", Before: "1", After: "2"}, {Name: "curl", Before: "1", After: "2"}, {Name: "nginx", After: "1"},
	}}
	if got := Say(f); got != "Updated 2 packages (openssl, curl), installed 1 package (nginx)." {
		t.Error(got)
	}
}

func TestForgettingOldStories(t *testing.T) {
	teller := newTeller()
	old := teller.tell(strangerLogin())
	teller.at = teller.at.Add(1000 * time.Hour)
	teller.tell(networkShell(fact.Refused))
	dropped := teller.engine.Forget(teller.at.Add(-time.Hour))
	if len(dropped) != 1 || dropped[0] != old {
		t.Errorf("dropped %d", len(dropped))
	}
	if slices.Contains(teller.engine.All(), old) {
		t.Error("the old story is still there")
	}
}

// A shell that got through does not make a change that was refused happen.
func TestATitleSaysWhatHappenedToWhatItNames(t *testing.T) {
	shell := fact.Fact{
		Kind: fact.ProgramStarted, Author: shop, Outcome: fact.Seen, Rule: fact.RuleProgram,
		Program: &fact.Program{Path: "/usr/bin/dash", Reasons: []fact.Reason{fact.NewProgram}},
	}
	job := fact.Fact{
		Kind: fact.DoorChanged, Author: shop, Outcome: fact.Refused, Rule: fact.RuleDoors,
		Door: &fact.Door{Class: fact.Jobs, Change: fact.Added, Path: "/etc/cron.d/x"},
	}
	if got := newTeller().tell(shell, job).Title(); got != "shop was kept from changing the host" {
		t.Errorf("refused: %q", got)
	}
	job.Outcome = fact.WouldRefuse
	if got := newTeller().tell(shell, job).Title(); got != "shop changed the host" {
		t.Errorf("not refused: %q", got)
	}
}
