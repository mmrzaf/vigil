package sensor

import (
	"context"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/mmrzaf/vigil/internal/answer"
	"github.com/mmrzaf/vigil/internal/fact"
	"github.com/mmrzaf/vigil/internal/journal"
	"github.com/mmrzaf/vigil/internal/judge"
	"github.com/mmrzaf/vigil/internal/sensor/docker"
	"github.com/mmrzaf/vigil/internal/sensor/kernel"
)

func TestALoginIsLabelledBeforeItsFirstProgram(t *testing.T) {
	w := newWorld(t).start()
	w.enrol()
	known, _ := publicKey("laptop")
	other, _ := publicKey("intruder")
	for name, c := range map[string]struct {
		leader     int
		from, auth string
		label      kernel.AuthorKind
		why        fact.LoginReason
	}{
		"the owner":        {601, "198.51.100.9", known, kernel.AuthorOwner, fact.KnownPlace},
		"an unknown key":   {602, "203.0.113.9", other, kernel.AuthorStranger, fact.UnknownKey},
		"a password":       {603, "203.0.113.9", "password\n", kernel.AuthorStranger, fact.NoKey},
		"a new place":      {604, "203.0.113.9", known, kernel.AuthorStranger, fact.UnknownPlace},
		"nothing to go by": {605, "", "", kernel.AuthorStranger, fact.NoKey},
	} {
		before := len(w.of(fact.LoginStarted))
		w.must(w.login(c.leader, "deploy", c.from, c.auth))
		label := w.kernel.authors[c.leader]
		if label.Kind != c.label || label.Flags != kernel.AuthorArriving || label.Origin&loginBit == 0 {
			t.Errorf("%s: the label is %+v", name, label)
		}
		logins := w.of(fact.LoginStarted)
		if len(logins) != before+1 || logins[before].Login.Why != c.why {
			t.Errorf("%s: recorded %+v", name, logins[before:])
		}
	}
}

// Root inside a service can run the helper and say anything. Only the
// system's own SSH server is believed.
func TestOnlyTheSSHServerCanAskForALabel(t *testing.T) {
	w := newWorld(t).start()
	w.enrol()
	auth, _ := publicKey("laptop")
	shop := w.group("system.slice/shop.service")
	ask := func(helper int) error {
		return w.sensor.Arrive(context.Background(), Arrival{Helper: helper, User: "root", Address: "198.51.100.9", Auth: auth})
	}
	w.process(700, 1, "/usr/bin/shop", "/system.slice/shop.service")
	w.process(701, 700, "/usr/bin/vigil", "/system.slice/shop.service")
	if ask(701) == nil {
		t.Error("a service got a label")
	}
	w.process(710, 1, "/usr/sbin/sshd", "/system.slice/shop.service")
	w.process(711, 710, "/usr/lib/openssh/sshd-session", "/system.slice/shop.service")
	w.process(712, 711, "/usr/bin/vigil", "/system.slice/shop.service")
	w.kernel.authors[710] = kernel.Author{Kind: kernel.AuthorService, Origin: shop}
	if ask(712) == nil {
		t.Error("an SSH server started by a service got a label")
	}
	if ask(99999) == nil {
		t.Error("a process that does not exist got a label")
	}
	if n := len(w.of(fact.LoginStarted)); n != 0 {
		t.Errorf("%d logins were recorded", n)
	}
}

func TestTheLaptopVouchesForWhereItIs(t *testing.T) {
	w := newWorld(t).start()
	w.enrol()
	link, fingerprint := publicKey("link")
	known, _ := publicKey("laptop")
	w.answer(answer.Answer{Kind: answer.ApproveKey, Key: fingerprint, Name: "laptop link", Role: answer.Laptop})
	w.must(w.login(610, "vigil", "203.0.113.50", link))
	w.must(w.login(611, "deploy", "203.0.113.50", known))
	if got := w.kernel.authors[611].Kind; got != kernel.AuthorOwner {
		t.Errorf("beside the laptop the owner is %d", got)
	}
	// The link itself is a robot with habits of its own.
	if a := w.kernel.authors[610]; a.Kind != kernel.AuthorService || a.Flags != kernel.AuthorFixed|kernel.AuthorArriving ||
		w.kernel.services[a.Origin].ID == 0 || w.kernel.services[a.Origin].Reach&(1<<socketNumbers[fact.NodeSock]) == 0 {
		t.Errorf("the link is %+v", a)
	}
	w.exit(610)
	w.pass(6 * time.Second)
	w.must(w.login(612, "deploy", "203.0.113.50", known))
	if got := w.kernel.authors[612].Kind; got != kernel.AuthorStranger {
		t.Error("the laptop left and still vouches")
	}
}

func door(author kernel.Author, op, class uint32, outcome kernel.Outcome, path, name string) kernel.Fact {
	return kernel.Fact{Kind: kernel.FactDoor, Author: author, Detail: op, Class: class, Outcome: outcome, Path: path, Name: name}
}

func (w *world) stranger() kernel.Author {
	w.t.Helper()
	if w.sensor.book.Hosts["web-1"] == nil {
		w.enrol()
	}
	auth, _ := publicKey("intruder")
	w.must(w.login(650, "deploy", "203.0.113.9", auth))
	a := w.kernel.authors[650]
	a.Flags = 0
	return a
}

func TestLoginsDuringSetupAreJudgedWhenTheOwnerSpeaks(t *testing.T) {
	w := newWorld(t).start()
	known, _ := publicKey("laptop")
	other, _ := publicKey("intruder")
	w.must(w.login(640, "deploy", "198.51.100.9", known))
	w.must(w.login(641, "deploy", "203.0.113.9", other))
	for _, f := range w.of(fact.LoginStarted) {
		if f.Login.Why != fact.BeforeOwner || judge.Of(f).Verdict != judge.Quiet {
			t.Errorf("during setup: %+v", f.Login)
		}
	}
	w.enrol()
	kinds := map[string]fact.Fact{}
	for _, f := range w.of(fact.LoginStarted) {
		kinds[f.Login.Address] = f
	}
	if f := kinds["198.51.100.9"]; f.Author.Kind != fact.Owner || f.Author.Name != "laptop" || f.Login.KeyName != "laptop" {
		t.Errorf("the owner is %+v, %+v", f.Author, f.Login)
	}
	if f := kinds["203.0.113.9"]; f.Author.Kind != fact.Stranger || judge.Of(f).Verdict != judge.Page {
		t.Errorf("the other is %+v", f.Author)
	}
}

func TestAKeyAddedByAStranger(t *testing.T) {
	w := newWorld(t).start()
	intruder := w.stranger()
	auth, fingerprint := publicKey("second key")
	w.write("/root/.ssh/authorized_keys", strings.TrimPrefix(strings.TrimSpace(auth), "publickey ")+" ops@box\n")
	w.saw(door(intruder, kernel.DoorOpened, 2, kernel.OutcomeWouldRefuse, "/root/.ssh/authorized_keys", ""))
	w.pass(time.Second)
	f := w.one(fact.DoorChanged)
	if f.Author.Kind != fact.Stranger || f.Outcome != fact.WouldRefuse || f.Door.Class != fact.Keys || f.Loose {
		t.Errorf("recorded %+v", f)
	}
	if len(f.Door.Details) != 1 || f.Door.Details[0].Name != "ops@box" || !strings.Contains(f.Door.Details[0].Extra, fingerprint) {
		t.Errorf("details are %+v", f.Door.Details)
	}
	if judge.Of(f).Verdict != judge.Page {
		t.Error("this does not page")
	}
}

func TestAKeyAddedAndRemovedAtOnce(t *testing.T) {
	w := newWorld(t).start()
	intruder := w.stranger()
	w.saw(door(intruder, kernel.DoorOpened, 2, kernel.OutcomeWouldRefuse, "/root/.ssh/authorized_keys", ""))
	w.saw(door(intruder, kernel.DoorOpened, 2, kernel.OutcomeWouldRefuse, "/root/.ssh/authorized_keys", ""))
	w.pass(time.Second)
	if f := w.one(fact.DoorChanged); f.Door.Change != fact.Untouched || judge.Of(f).Verdict != judge.Page {
		t.Errorf("recorded %+v", f)
	}
}

func TestARefusalIsToldAtOnce(t *testing.T) {
	w := newWorld(t).start()
	w.saw(door(w.stranger(), kernel.DoorCreated, 7, kernel.OutcomeRefused, "/etc/cron.d", "job"))
	if f := w.one(fact.DoorChanged); f.Outcome != fact.Refused || f.Door.Path != "/etc/cron.d/job" || f.Door.Class != fact.Jobs {
		t.Errorf("recorded %+v", f)
	}
}

func TestTheOwnersEditIsQuietAndHasAnAuthor(t *testing.T) {
	w := newWorld(t).start()
	w.enrol()
	auth, _ := publicKey("laptop")
	w.must(w.login(620, "deploy", "198.51.100.9", auth))
	w.write("/etc/nginx/nginx.conf", "worker_processes 2;")
	w.saw(door(w.kernel.authors[620], kernel.DoorCreated, 1, kernel.OutcomeSeen, "/etc/nginx", "nginx.conf"))
	w.pass(time.Second)
	f := w.one(fact.DoorChanged)
	if f.Author.Kind != fact.Owner || f.Author.Name != "laptop" || judge.Of(f).Verdict != judge.Quiet {
		t.Errorf("recorded %+v", f)
	}
}

func TestAChangeWhileTheSensorWasOff(t *testing.T) {
	w := newWorld(t).start()
	w.pass(time.Second)
	w.stop()
	w.write("/etc/passwd", passwd+"support:x:0:0::/root:/bin/bash\n")
	w.start()
	w.pass(4 * time.Second)
	f := w.one(fact.DoorChanged)
	if f.Author.Kind != fact.Unknown || !f.Loose || judge.Of(f).Verdict != judge.Page {
		t.Errorf("recorded %+v", f)
	}
	w.stop()
	w.start()
	if n := len(w.of(fact.DoorChanged)); n != 1 {
		t.Errorf("told %d times", n)
	}
}

// The journal is written before the state. A crash in between must not turn
// a known change into one nobody saw.
func TestACrashDoesNotTellTwice(t *testing.T) {
	w := newWorld(t).start()
	w.enrol()
	auth, _ := publicKey("laptop")
	w.must(w.login(620, "deploy", "198.51.100.9", auth))
	w.pass(20 * time.Second)
	w.write("/etc/sudoers.d/deploy", "deploy ALL=(ALL) ALL\n")
	w.write("/usr/bin/tool", "a new program")
	w.saw(door(w.kernel.authors[620], kernel.DoorCreated, 4, kernel.OutcomeSeen, "/etc/sudoers.d", "deploy"))
	w.saw(door(w.kernel.authors[620], kernel.DoorCreated, 8, kernel.OutcomeSeen, "/usr/bin", "tool"))
	w.sensor.due["save"] = w.now.Add(time.Hour)
	w.pass(time.Second)
	before := len(w.of(fact.DoorChanged))
	if before != 2 {
		t.Fatalf("recorded %d changes", before)
	}
	w.crash()
	w.now = w.now.Add(time.Minute)
	w.start()
	w.pass(4 * time.Second)
	if after := w.of(fact.DoorChanged); len(after) != before {
		t.Errorf("told again: %+v", after[before:])
	}
	if w.sensor.state.Files["/etc/sudoers.d/deploy"].Digest == "" {
		t.Error("the change was not taken into the state")
	}
}

func TestARescanFindsWhatNobodyReported(t *testing.T) {
	w := newWorld(t).start()
	w.pass(time.Second)
	w.write("/etc/cron.d/job", "* * * * * root /tmp/x\n")
	w.pass(11 * time.Minute)
	if f := w.one(fact.DoorChanged); f.Author.Kind != fact.Unknown || !f.Loose {
		t.Errorf("recorded %+v", f)
	}
}

func TestLostEventsBringARescan(t *testing.T) {
	w := newWorld(t).start()
	w.pass(time.Second)
	w.write("/etc/cron.d/job", "* * * * * root /tmp/x\n")
	w.kernel.dropped = 40
	w.pass(20 * time.Second)
	if f := w.one(fact.SensorBlind); f.Count != 40 {
		t.Errorf("recorded %+v", f)
	}
	w.one(fact.DoorChanged)
}

func TestAnUpgradeIsOnePieceOfNews(t *testing.T) {
	w := newWorld(t)
	w.write("/usr/sbin/nginx", "one")
	w.write("/etc/logrotate.d/nginx", "one")
	w.start()
	w.enrol()
	auth, _ := publicKey("laptop")
	w.must(w.login(620, "deploy", "198.51.100.9", auth))
	owner := w.kernel.authors[620]
	w.write("/usr/sbin/nginx", "two two")
	w.write("/etc/logrotate.d/nginx", "two two")
	w.write("/etc/passwd", passwd+"nginx:x:101:101::/var/lib/nginx:/usr/sbin/nologin\nhelper:x:1001:1001::/home/helper:/bin/bash\n")
	w.write("/var/lib/dpkg/status", "Package: nginx\nStatus: install ok installed\nVersion: 2\nArchitecture: amd64\n\n")
	for _, c := range [][2]string{{"/usr/sbin", "nginx"}, {"/etc/logrotate.d", "nginx"}, {"/etc", "passwd"}} {
		f := door(owner, kernel.DoorCreated, 8, kernel.OutcomeSeen, c[0], c[1])
		f.Steps = []kernel.Step{{PID: 9, Program: "/usr/bin/dpkg"}, {PID: 8, Program: "/usr/bin/apt-get"}}
		w.saw(f)
	}
	w.pass(5 * time.Second)
	upgrade := w.one(fact.PackagesChanged)
	if len(upgrade.Packages) != 1 || upgrade.Packages[0] != (fact.Package{Name: "nginx", Before: "1", After: "2"}) || upgrade.Author.Kind != fact.Owner {
		t.Errorf("recorded %+v", upgrade)
	}
	// An account that can log in is told even when a package brought it.
	if f := w.one(fact.DoorChanged); f.Door.Path != "/etc/passwd" || judge.Of(f).Verdict != judge.Notice {
		t.Errorf("recorded %+v", f)
	}
}

func TestADeployHasAnAuthor(t *testing.T) {
	w := newWorld(t)
	id := strings.Repeat("a", 64)
	shop := docker.Container{ID: id, Name: "shop-web-1", Project: "shop", Service: "web", Lasting: true, Image: "shop:1", ImageID: "sha256:1"}
	w.docker.containers[id] = shop
	w.start()
	w.enrol()
	auth, _ := publicKey("laptop")
	w.must(w.login(620, "deploy", "198.51.100.9", auth))

	event := func() {
		w.sensor.OnContainer(context.Background(), docker.Event{Action: "start", ID: id, At: w.now})
		w.sensor.flush()
	}
	event()
	if n := len(w.of(fact.ContainerStarted)); n != 0 {
		t.Fatalf("a restart became %d pieces of news", n)
	}

	shop.Image, shop.ImageID, shop.Access = "shop:2", "sha256:2", []string{"privileged"}
	w.docker.containers[id] = shop
	w.kernel.askers = []kernel.Asker{{At: w.now.Sub(w.booted) - 2*time.Second, Author: w.kernel.authors[620], Class: kernel.SocketDocker}}
	event()
	f := w.one(fact.ContainerStarted)
	if f.Author.Kind != fact.Owner || f.Author.Via != "docker" || f.Author.Probably || f.Container.Previous != "sha256:1" || len(f.Container.Gained) != 1 {
		t.Errorf("recorded %+v by %+v", f.Container, f.Author)
	}

	shop.ImageID = "sha256:3"
	w.docker.containers[id] = shop
	w.pass(5 * time.Minute)
	event()
	changes := w.of(fact.ContainerStarted)
	if last := changes[len(changes)-1]; last.Author.Kind != fact.Unknown || judge.Of(last).Verdict != judge.Page {
		t.Errorf("nobody asked, yet it was %+v", last.Author)
	}
}

func TestADeployFolderIsTakenAsItIs(t *testing.T) {
	w := newWorld(t).start()
	w.enrol()
	w.write("/srv/apps/shop/compose.yaml", "one")
	id := strings.Repeat("b", 64)
	w.docker.containers[id] = docker.Container{ID: id, Service: "shop", Lasting: true, ImageID: "sha256:1", Folder: "/srv/apps/shop"}
	w.sensor.OnContainer(context.Background(), docker.Event{Action: "start", ID: id, At: w.now})
	w.pass(11 * time.Minute)
	if n := len(w.of(fact.DoorChanged)); n != 0 {
		t.Errorf("what was there before is %d pieces of news", n)
	}
	w.write("/srv/apps/shop/compose.yaml", "two")
	w.pass(11 * time.Minute)
	if f := w.one(fact.DoorChanged); f.Door.Class != fact.Deploys {
		t.Errorf("recorded %+v", f.Door)
	}
}

// The home of a new account may hold a key already. It was no door when the
// key was put there, and it is one now.
func TestAKeyThatWaitsForItsAccount(t *testing.T) {
	w := newWorld(t).start()
	intruder := w.stranger()
	auth, _ := publicKey("second key")
	w.write("/home/support/.ssh/authorized_keys", strings.TrimPrefix(auth, "publickey "))
	w.write("/etc/passwd", passwd+"support:x:1002:1002::/home/support:/bin/bash\n")
	w.saw(door(intruder, kernel.DoorOpened, 3, kernel.OutcomeWouldRefuse, "/etc/passwd", ""))
	w.pass(time.Second)
	var classes []fact.DoorClass
	for _, f := range w.of(fact.DoorChanged) {
		classes = append(classes, f.Door.Class)
		if f.Author.Kind != fact.Stranger {
			t.Errorf("%s was changed by %+v", f.Door.Path, f.Author)
		}
	}
	if len(classes) != 2 || classes[0] == classes[1] {
		t.Errorf("recorded %v", classes)
	}
}

func TestTwoWhoCouldHaveAskedMakeItProbable(t *testing.T) {
	w := newWorld(t).start()
	one, two := w.group("system.slice/one.service"), w.group("system.slice/two.service")
	at := w.now.Sub(w.booted)
	w.kernel.askers = []kernel.Asker{
		{At: at - time.Second, Author: kernel.Author{Kind: kernel.AuthorService, Origin: two}},
		{At: at - 2*time.Second, Author: kernel.Author{Kind: kernel.AuthorService, Origin: one}},
	}
	author, ok := w.sensor.askerAt(at, askedWithin)
	if !ok || author.Name != "two" || !author.Probably {
		t.Errorf("the author is %+v", author)
	}
}

func (w *world) service(name string) kernel.Author {
	return kernel.Author{Kind: kernel.AuthorService, Origin: w.group("system.slice/" + name + ".service")}
}

func program(author kernel.Author, path string, reasons uint32, outcome kernel.Outcome) kernel.Fact {
	return kernel.Fact{Kind: kernel.FactProgram, Rule: kernel.RuleProgram, Author: author, Path: path, Detail: reasons, Outcome: outcome}
}

func TestHabitsReachTheKernel(t *testing.T) {
	w := newWorld(t).start()
	shop := w.service("shop")
	w.saw(program(shop, "/usr/bin/convert", kernel.ProgramNew, kernel.OutcomeWouldRefuse))
	key, _ := kernel.NewProgramKey(w.sensor.number("shop"), "/usr/bin/convert")
	if _, ok := w.kernel.programs[key]; !ok {
		t.Error("the kernel was not told about a program")
	}
	w.saw(kernel.Fact{
		Kind: kernel.FactOutbound, Rule: kernel.RuleOutbound, Author: shop, Outcome: kernel.OutcomeWouldRefuse,
		Address: netip.MustParseAddrPort("203.0.113.9:443"),
	})
	if w.kernel.services[shop.Origin].Flags&kernel.ServiceGoesOut == 0 {
		t.Error("the kernel was not told that the service goes out")
	}
	learned := w.of(fact.HabitLearned)
	if len(learned) != 2 || learned[0].Text != "program:/usr/bin/convert" || learned[1].Text != "outbound" {
		t.Errorf("recorded %+v", learned)
	}
}

// programsOf counts the programs a service may start.
func (w *world) programsOf(name string) int {
	number, count := w.sensor.number(name), 0
	for key := range w.kernel.programs {
		if key.Service&^(kernel.HabitStartup|kernel.HabitViaRuntime) == number {
			count++
		}
	}
	return count
}

// The SSH server hands every connection to a program of its own. Before this
// was built in, arming a host would have kept everybody out.
func TestAnArmedHostLetsTheSSHServerWork(t *testing.T) {
	w := newWorld(t).start()
	for _, name := range []string{"/usr/lib/openssh/sshd-session", "/usr/lib/openssh/sshd-auth", "/usr/bin/vigil"} {
		key, _ := kernel.NewProgramKey(w.sensor.number("ssh"), name)
		if accepted, ok := w.kernel.programs[key]; !ok || accepted&kernel.ProgramOnNetwork == 0 {
			t.Errorf("the SSH server may not start %s for a connection", name)
		}
	}
	if w.kernel.services[w.service("ssh").Origin].Reach&(1<<kernel.SocketVigil) == 0 {
		t.Error("the login helper cannot reach the sensor")
	}
}

func TestABreakInIsNeverLearned(t *testing.T) {
	w := newWorld(t).start()
	shop := w.service("shop")
	shell := program(shop, "/usr/bin/dash", kernel.ProgramNew|kernel.ProgramOnNetwork, kernel.OutcomeWouldRefuse)
	shell.Rule = kernel.RuleShell
	w.saw(shell)
	w.saw(program(shop, "/tmp/x", kernel.ProgramNew|kernel.ProgramInMemory, kernel.OutcomeWouldRefuse))
	if n := w.programsOf("shop"); n != 0 {
		t.Errorf("learned %d programs", n)
	}
	for _, f := range w.of(fact.ProgramStarted) {
		if judge.Of(f).Verdict != judge.Page {
			t.Errorf("does not page: %+v", f.Program)
		}
	}
}

func TestDockerIsAHabitOnTheFirstDayOnly(t *testing.T) {
	w := newWorld(t).start()
	reach := func(name string) kernel.Fact {
		return kernel.Fact{Kind: kernel.FactReach, Rule: kernel.RuleReach, Class: kernel.SocketDocker, Author: w.service(name), Outcome: kernel.OutcomeWouldRefuse}
	}
	w.saw(reach("pipeline"))
	if w.kernel.services[w.service("pipeline").Origin].Reach == 0 {
		t.Error("what a service always needed was not learned on the first day")
	}
	w.now = w.now.Add(48 * time.Hour)
	w.saw(reach("shop"))
	if w.kernel.services[w.service("shop").Origin].Reach != 0 {
		t.Error("a service got Docker by itself")
	}
}

func TestArmingAndLearningEnd(t *testing.T) {
	w := newWorld(t).start()
	w.enrol()
	if w.kernel.rules[kernel.RuleShell] != kernel.ModeRehearsing {
		t.Fatal("a new host does not rehearse")
	}
	shop := w.service("shop")
	w.saw(program(shop, "/usr/bin/shop", kernel.ProgramNew, kernel.OutcomeWouldRefuse))
	w.answer(answer.Answer{Kind: answer.SetRule, Host: "web-1", Mode: answer.Armed})
	for rule, mode := range w.kernel.rules {
		if mode != kernel.ModeArmed {
			t.Errorf("rule %d is %d", rule, mode)
		}
	}
	w.now = w.now.Add(48 * time.Hour)
	w.saw(program(shop, "/usr/bin/id", kernel.ProgramNew, kernel.OutcomeRefused))
	// Its own program, while it runs and while it starts.
	if n := w.programsOf("shop"); n != 2 {
		t.Errorf("an armed service learned: %d programs", n)
	}
	w.answer(answer.Answer{Kind: answer.AllowHabit, Host: "web-1", Service: "shop", Habit: "program:/usr/bin/id"})
	key, _ := kernel.NewProgramKey(w.sensor.number("shop"), "/usr/bin/id")
	if _, ok := w.kernel.programs[key]; !ok {
		t.Error("the owner's word did not reach the kernel")
	}
	w.stop()
	w.kernel.rules, w.kernel.programs = map[kernel.Rule]kernel.Mode{}, nil
	w.start()
	// And the allowed one, which may also be asked for from outside.
	if w.kernel.rules[kernel.RuleShell] != kernel.ModeArmed || w.programsOf("shop") != 5 {
		t.Errorf("after a restart: rule %d, %d programs", w.kernel.rules[kernel.RuleShell], w.programsOf("shop"))
	}
}

func TestAForgedAnswerChangesNothing(t *testing.T) {
	w := newWorld(t).start()
	forger, _, err := journal.OpenWriter(t.TempDir(), testKey(t), 0)
	w.must(err)
	body, err := answer.Answer{Kind: answer.SetRule, Host: "web-1", Mode: answer.Off}.Encode()
	w.must(err)
	forged, err := forger.Append(w.now, body)
	w.must(err)
	if _, err := w.sensor.Answers(context.Background(), forged); err == nil {
		t.Error("a forged answer was accepted")
	}
	w.sensor.flush()
	if w.kernel.rules[kernel.RuleShell] != kernel.ModeRehearsing {
		t.Error("a forged answer turned the rules off")
	}
	if f := w.one(fact.AnswerRefused); judge.Of(f).Verdict != judge.Page {
		t.Error("a forged answer does not page")
	}
}

func TestAnswersKeptOnTheHostAreCheckedAgain(t *testing.T) {
	w := newWorld(t).start()
	w.enrol()
	w.answer(answer.Answer{Kind: answer.SetRule, Host: "web-1", Mode: answer.Armed})
	w.stop()
	name := filepath.Join(w.folder, "sensor", answersName)
	content, err := os.ReadFile(name)
	w.must(err)
	lines := strings.SplitAfter(string(content), "\n")
	lines[1] = strings.Replace(lines[1], `"signature":"`, `"signature":"AAAA`, 1)
	w.must(os.WriteFile(name, []byte(strings.Join(lines, "")), 0o600))
	w.start()
	w.one(fact.AnswerRefused)
	// The node brings the answers again, and all is well.
	_, err = w.sensor.Answers(context.Background(), w.replies)
	w.must(err)
	if w.kernel.rules[kernel.RuleShell] != kernel.ModeArmed {
		t.Error("the answers did not come back")
	}
}

func TestThatWasMe(t *testing.T) {
	w := newWorld(t).start()
	w.enrol()
	auth, _ := publicKey("laptop")
	w.must(w.login(630, "deploy", "203.0.113.9", auth))
	origin := w.one(fact.LoginStarted).Author.Origin
	w.answer(answer.Answer{Kind: answer.Mine, Host: "web-1", Story: "abcde", Origin: origin, Seen: 1})
	if len(w.kernel.relabels) != 1 {
		t.Fatal("the running session kept its label")
	}
	for _, label := range w.kernel.relabels {
		if label.Kind != kernel.AuthorOwner || label.Flags != 0 {
			t.Errorf("the new label is %+v", label)
		}
	}
	logins := w.of(fact.LoginStarted)
	if last := logins[len(logins)-1]; last.Author.Kind != fact.Owner || last.Author.Origin != origin || last.Login.Why != fact.ConfirmedLater {
		t.Errorf("recorded %+v", last)
	}
	// The next answer does not take it back.
	w.answer(answer.Answer{Kind: answer.SharePlace, Place: netip.MustParsePrefix("192.0.2.1/32")})
	if n := len(w.of(fact.LoginStarted)); n != 2 {
		t.Errorf("the login was judged again: %d entries", n)
	}
}

func TestRevokingAKeyReachesWhoIsLoggedIn(t *testing.T) {
	w := newWorld(t).start()
	w.enrol()
	auth, fingerprint := publicKey("laptop")
	w.must(w.login(630, "deploy", "198.51.100.9", auth))
	w.answer(answer.Answer{Kind: answer.RevokeKey, Key: fingerprint})
	for _, label := range w.kernel.relabels {
		if label.Kind != kernel.AuthorStranger {
			t.Errorf("the label is %+v", label)
		}
	}
	if len(w.kernel.relabels) != 1 {
		t.Error("a revoked key keeps its session")
	}
}

func TestUndo(t *testing.T) {
	w := newWorld(t).start()
	w.enrol()
	intruder := w.stranger()
	auth, _ := publicKey("second key")
	w.must(os.Chmod(filepath.Join(w.root, "/root/.ssh/authorized_keys"), 0o600))
	w.pass(11 * time.Minute)
	change := func(name, content string) {
		w.write(name, content)
		w.saw(door(intruder, kernel.DoorOpened, 2, kernel.OutcomeWouldRefuse, name, ""))
		w.pass(time.Second)
	}
	change("/root/.ssh/authorized_keys", auth)
	change("/etc/cron.d/job", "* * * * * root /tmp/x\n")
	change("/etc/systemd/system/shop.service", "[Service]\nExecStart=/tmp/evil\n")
	change("/etc/passwd", passwd+"x:x:0:0::/:/bin/sh\n")
	// The owner has already looked after this one.
	w.write("/etc/passwd", passwd+"y:x:5:5::/:/bin/false\n")

	origin := originName(intruder.Origin)
	seen := w.sensor.journal.Head().Seq
	w.answer(answer.Answer{Kind: answer.Undo, Host: "web-1", Story: "abcde", Origin: origin, Seen: seen, Until: w.now.Add(-time.Minute)})
	if w.read("/etc/cron.d/job") == "" {
		t.Fatal("an answer that came too late was carried out")
	}
	w.answer(answer.Answer{Kind: answer.Undo, Host: "web-1", Story: "abcde", Origin: origin, Seen: seen, Until: w.now.Add(time.Hour)})
	if got := w.read("/root/.ssh/authorized_keys"); got != "" {
		t.Errorf("the key is still there: %q", got)
	}
	if info, err := os.Stat(filepath.Join(w.root, "/root/.ssh/authorized_keys")); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("the rights are %v, %v", info.Mode(), err)
	}
	if _, err := os.Stat(filepath.Join(w.root, "/etc/cron.d/job")); err == nil {
		t.Error("the job is still there")
	}
	if got := w.read("/etc/systemd/system/shop.service"); !strings.Contains(got, "/usr/bin/shop") {
		t.Errorf("the unit is %q", got)
	}
	if got := w.read("/etc/passwd"); !strings.Contains(got, "y:x:5:5") {
		t.Error("a later change was overwritten")
	}
	if f := w.one(fact.StoryUndone); !strings.Contains(f.Text, "/etc/passwd (changed again since)") || f.Author.Origin != origin {
		t.Errorf("recorded %q by %+v", f.Text, f.Author)
	}
}

func TestUndoOnlyPutsBackWhatWasSeen(t *testing.T) {
	w := newWorld(t).start()
	w.enrol()
	intruder := w.stranger()
	w.pass(11 * time.Minute)
	change := func(name string) {
		w.write(name, "* * * * * root /tmp/x\n")
		w.saw(door(intruder, kernel.DoorOpened, 2, kernel.OutcomeWouldRefuse, name, ""))
		w.pass(time.Second)
	}
	change("/etc/cron.d/seen")
	seen := w.sensor.journal.Head().Seq
	change("/etc/cron.d/later")
	origin := originName(intruder.Origin)
	w.answer(answer.Answer{Kind: answer.Undo, Host: "web-1", Story: "abcde", Origin: origin, Seen: seen, Until: w.now.Add(time.Hour)})
	if _, err := os.Stat(filepath.Join(w.root, "/etc/cron.d/seen")); err == nil {
		t.Error("a change the owner saw was not put back")
	}
	if _, err := os.Stat(filepath.Join(w.root, "/etc/cron.d/later")); err != nil {
		t.Error("a change the owner had not seen was put back")
	}
}

func TestLegacyUndoWithoutSeenPutsBackAll(t *testing.T) {
	w := newWorld(t).start()
	w.enrol()
	intruder := w.stranger()
	w.pass(11 * time.Minute)
	change := func(name string) {
		w.write(name, "* * * * * root /tmp/x\n")
		w.saw(door(intruder, kernel.DoorOpened, 2, kernel.OutcomeWouldRefuse, name, ""))
		w.pass(time.Second)
	}
	change("/etc/cron.d/first")
	change("/etc/cron.d/second")
	origin := originName(intruder.Origin)
	w.answer(answer.Answer{Kind: answer.Undo, Host: "web-1", Story: "abcde", Origin: origin, Until: w.now.Add(time.Hour)})
	for _, name := range []string{"/etc/cron.d/first", "/etc/cron.d/second"} {
		if _, err := os.Stat(filepath.Join(w.root, name)); err == nil {
			t.Errorf("%s was not put back by an undo from before 0.3.0", name)
		}
	}
}

func TestFreeze(t *testing.T) {
	w := newWorld(t).start()
	w.enrol()
	intruder := w.stranger()
	origin := originName(intruder.Origin)
	freeze := answer.Answer{Kind: answer.Freeze, Host: "web-1", Story: "abcde", Origin: origin, Until: w.now.Add(time.Hour)}
	w.answer(freeze)
	if f := w.one(fact.AnswerApplied); f.Outcome != fact.Refused {
		t.Errorf("a login without a session was paused: %+v", f)
	}

	session := w.group("user.slice/user-1000.slice/session-7.scope")
	w.process(650, 500, "/usr/lib/openssh/sshd-session", "/user.slice/user-1000.slice/session-7.scope")
	w.write("sys/fs/cgroup/user.slice/user-1000.slice/session-7.scope/cgroup.freeze", "0")
	w.pass(10 * time.Second)
	if w.kernel.logins[session].Kind != kernel.AuthorStranger {
		t.Error("the session's group has no author")
	}
	w.answer(freeze)
	state := "sys/fs/cgroup/user.slice/user-1000.slice/session-7.scope/cgroup.freeze"
	if w.read(state) != "1" {
		t.Error("the session is not paused")
	}
	freeze.Kind = answer.Thaw
	w.answer(freeze)
	if w.read(state) != "0" {
		t.Error("the session was not resumed")
	}
	if len(w.of(fact.StoryFrozen)) != 1 || len(w.of(fact.StoryThawed)) != 1 {
		t.Error("pausing or resuming was not recorded")
	}
}

func TestTheHostsOwnServicesAreNotPaused(t *testing.T) {
	w := newWorld(t).start()
	w.enrol()
	ssh := w.service("ssh")
	w.answer(answer.Answer{Kind: answer.Freeze, Host: "web-1", Story: "abcde", Origin: originName(ssh.Origin), Until: w.now.Add(time.Hour)})
	if f := w.one(fact.AnswerApplied); f.Outcome != fact.Refused {
		t.Error("the SSH server was paused")
	}
}

func TestRecovery(t *testing.T) {
	w := newWorld(t).start()
	w.enrol()
	w.answer(answer.Answer{Kind: answer.SetRule, Host: "web-1", Mode: answer.Armed})
	w.answer(answer.Answer{Kind: answer.SetRecovery, Host: "web-1", Recovery: DigestOfCode("abcd-efgh-1234")})
	intruder := w.stranger()
	w.group("user.slice/user-1000.slice/session-7.scope")
	w.process(650, 500, "/usr/lib/openssh/sshd-session", "/user.slice/user-1000.slice/session-7.scope")
	w.process(651, 650, "/usr/bin/bash", "/user.slice/user-1000.slice/session-7.scope")
	w.pass(10 * time.Second)

	if w.sensor.Recover(651, "wrong") == nil {
		t.Error("a wrong code was accepted")
	}
	if w.sensor.Recover(651, "ABCD EFGH 1234") == nil {
		t.Error("codes can be tried without a pause")
	}
	w.pass(5 * time.Second)
	w.must(w.sensor.Recover(651, "ABCD EFGH 1234\n"))
	if w.kernel.relabels[intruder.Origin].Kind != kernel.AuthorOwner {
		t.Error("the login did not become the owner's")
	}
	if w.kernel.rules[kernel.RuleShell] != kernel.ModeRehearsing {
		t.Error("the rules still refuse")
	}
}

func TestRulesRefuseAgainAfterRecovery(t *testing.T) {
	w := newWorld(t).start()
	w.enrol()
	w.answer(answer.Answer{Kind: answer.SetRule, Host: "web-1", Mode: answer.Armed})
	w.answer(answer.Answer{Kind: answer.SetRecovery, Host: "web-1", Recovery: DigestOfCode("code")})
	w.must(w.sensor.Recover(500, "code"))
	w.now = w.now.Add(liftFor + time.Minute)
	w.pass(2 * time.Minute)
	if w.kernel.rules[kernel.RuleShell] != kernel.ModeArmed {
		t.Error("the rules stay lifted")
	}
}

func TestRepetitionBecomesACount(t *testing.T) {
	w := newWorld(t).start()
	shop := w.service("shop")
	shell := program(shop, "/usr/bin/dash", kernel.ProgramOnNetwork, kernel.OutcomeRefused)
	shell.Rule = kernel.RuleShell
	for range 100 {
		w.saw(shell)
	}
	if n := len(w.of(fact.ProgramStarted)); n != 1 {
		t.Fatalf("recorded %d times", n)
	}
	w.pass(12 * time.Minute)
	if found := w.of(fact.ProgramStarted); len(found) != 2 || found[1].Count != 99 {
		t.Errorf("recorded %d, then %d more", len(found), found[len(found)-1].Count)
	}
}

func TestSessionsFromBeforeVigil(t *testing.T) {
	w := newWorld(t)
	w.group("user.slice/user-1000.slice/session-3.scope")
	w.process(660, 500, "/usr/lib/openssh/sshd-session", "/user.slice/user-1000.slice/session-3.scope")
	w.runs["/usr/bin/journalctl"] = `{"MESSAGE":"Accepted publickey for deploy from 198.51.100.9 port 5 ssh2: ED25519 SHA256:abc"}`
	w.start()
	f := w.one(fact.LoginStarted)
	if f.Author.Kind != fact.Owner || f.Login.Why != fact.BeforeVigil || f.Login.User != "deploy" || judge.Of(f).Verdict != judge.Notice {
		t.Errorf("recorded %+v by %+v", f.Login, f.Author)
	}
}

func TestASessionThatWasNotLabelledIsFound(t *testing.T) {
	w := newWorld(t).start()
	w.enrol()
	w.pass(time.Second)
	id := w.group("user.slice/user-1000.slice/session-4.scope")
	w.process(670, 500, "/usr/lib/openssh/sshd-session", "/user.slice/user-1000.slice/session-4.scope")
	w.process(671, 670, "/usr/bin/bash", "/user.slice/user-1000.slice/session-4.scope")
	w.runs["/usr/bin/journalctl"] = `{"MESSAGE":"Accepted password for deploy from 203.0.113.9 port 5 ssh2"}`
	w.pass(10 * time.Second)
	if f := w.one(fact.LoginStarted); f.Author.Kind != fact.Stranger || f.Login.Why != fact.NoKey {
		t.Errorf("recorded %+v", f)
	}
	if w.kernel.relabels[id].Kind != kernel.AuthorStranger || w.kernel.logins[id].Kind != kernel.AuthorStranger {
		t.Error("the session is not restricted")
	}
	if a := w.kernel.authors[670]; a.Flags != kernel.AuthorArriving {
		t.Errorf("the SSH server cannot go on serving the session: %+v", a)
	}
}

func TestTheConsoleIsTheOwners(t *testing.T) {
	w := newWorld(t).start()
	console := kernel.Author{Kind: kernel.AuthorService, Origin: w.group("system.slice/system-getty.slice/getty@tty1.service")}
	w.pass(3 * time.Second)
	if w.kernel.services[console.Origin].Flags&kernel.ServiceConsole == 0 {
		t.Error("the kernel restricts the console")
	}
	w.write("/etc/sudoers.d/x", "x ALL=(ALL) ALL\n")
	w.saw(door(console, kernel.DoorCreated, 4, kernel.OutcomeSeen, "/etc/sudoers.d", "x"))
	w.pass(time.Second)
	if f := w.one(fact.DoorChanged); f.Author.Kind != fact.Owner || f.Author.Name != "console" {
		t.Errorf("recorded %+v", f.Author)
	}
}

func TestPorts(t *testing.T) {
	const header = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
	w := newWorld(t)
	line := "   0: 00000000:%s 00000000:0000 0A 0:0 00:0 0 0 0 %s 1\n"
	add := func(port, inode string) {
		content := w.read("/proc/net/tcp")
		if content == "" {
			content = header
		}
		w.write("/proc/net/tcp", content+strings.Replace(strings.Replace(line, "%s", port, 1), "%s", inode, 1))
	}
	add("0016", "100")
	w.start()
	w.now = w.now.Add(48 * time.Hour)
	shop := w.service("shop")
	w.sensor.state.Ledger.Service("shop", w.now.Add(-24*time.Hour))
	w.enrol()
	w.answer(answer.Answer{Kind: answer.SetRule, Host: "web-1", Mode: answer.Armed})
	add("1F90", "101")
	w.saw(kernel.Fact{Kind: kernel.FactListen, Author: shop, Outcome: kernel.OutcomeSeen, Address: netip.MustParseAddrPort("0.0.0.0:8080")})
	w.pass(time.Second)
	f := w.one(fact.PortOpened)
	if f.Author.Name != "shop" || !f.Network.Public || judge.Of(f).Verdict != judge.Page {
		t.Errorf("recorded %+v by %+v", f.Network, f.Author)
	}
}

func TestDoorsReachTheKernelByNameToo(t *testing.T) {
	w := newWorld(t).start()
	etc, ok := w.sensor.inodeOf("/etc")
	if !ok {
		t.Fatal("no /etc")
	}
	for name, class := range map[string]fact.DoorClass{"passwd": fact.Accounts, "ld.so.preload": fact.Libraries, "sudoers.d": fact.Sudo} {
		key, _ := kernel.NewNameKey(etc, name)
		if w.kernel.named[key] != doorNumbers[class] {
			t.Errorf("/etc/%s is %d by name", name, w.kernel.named[key])
		}
	}
	if w.kernel.doors[etc] != kernel.DoorConfig {
		t.Errorf("/etc is %d", w.kernel.doors[etc])
	}
	units, _ := w.sensor.inodeOf("/etc/systemd/system")
	if w.kernel.doors[units] != doorNumbers[fact.Units] {
		t.Errorf("the units' folder is %d", w.kernel.doors[units])
	}
}

func TestAnOrderlyStopIsSignedAndSaved(t *testing.T) {
	w := newWorld(t).start()
	w.stop()
	w.one(fact.SensorStopping)
	content, err := os.ReadFile(filepath.Join(w.folder, "journal", StatementFile))
	if err != nil || !strings.Contains(string(content), "payload") {
		t.Errorf("no statement was left: %v", err)
	}
}

func TestAClosedKernelFeedStopsCleanly(t *testing.T) {
	w := newWorld(t).start()
	facts := make(chan kernel.Fact)
	done := make(chan error, 1)
	go func() {
		done <- w.sensor.Run(context.Background(), facts, make(chan docker.Event))
	}()
	close(facts)
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "kernel stopped reporting") {
			t.Errorf("Run returned %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the sensor did not stop")
	}
	if w.kernel.beats != 0 {
		t.Error("the rules were not let go")
	}
	w.one(fact.SensorStopping)
}

func TestDoReturnsWithoutWaitingForTheLoopWhileStopping(t *testing.T) {
	w := newWorld(t).start()
	w.sensor.stopOnce.Do(func() { close(w.sensor.stopping) })
	done := make(chan error, 1)
	go func() { done <- w.sensor.Do(context.Background(), func() {}) }()
	select {
	case err := <-done:
		if err == nil {
			t.Error("Do() succeeded while stopping")
		}
	case <-time.After(time.Second):
		t.Fatal("Do() blocked while the sensor was stopping")
	}
}

func TestSkippedFactsAreReported(t *testing.T) {
	w := newWorld(t).start()
	w.pass(time.Second)
	w.kernel.skipped = map[uint64]uint64{42: 5}
	w.pass(11 * time.Second)
	blind := w.of(fact.SensorBlind)
	if len(blind) != 1 || blind[0].Count != 5 || !strings.Contains(blind[0].Text, "reports at once") {
		t.Fatalf("recorded %+v", blind)
	}
	w.pass(11 * time.Second)
	if len(w.of(fact.SensorBlind)) != 1 {
		t.Error("the same skipped facts were reported twice")
	}
	w.kernel.skipped = map[uint64]uint64{42: 8}
	w.pass(11 * time.Second)
	blind = w.of(fact.SensorBlind)
	if len(blind) != 2 || blind[1].Count != 3 {
		t.Errorf("recorded %+v", blind)
	}
}

func TestASocketKeepsItsClassWhenRenamed(t *testing.T) {
	w := newWorld(t)
	w.must(os.MkdirAll(filepath.Join(w.root, "run"), 0o755))
	path := filepath.Join(w.root, "run", "docker.sock")
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	w.start()
	key, ok := w.sensor.inodeOf("/run/docker.sock")
	if !ok {
		t.Fatal("the socket has no inode")
	}
	if got := w.kernel.sockets[key]; got != socketNumbers[fact.Docker] {
		t.Fatalf("the socket is class %d", got)
	}
	w.must(os.Rename(path, filepath.Join(w.root, "run", "moved.sock")))
	w.must(w.sensor.pushSockets())
	if got := w.kernel.sockets[key]; got != socketNumbers[fact.Docker] {
		t.Errorf("after a rename the socket is class %d", got)
	}
}

func TestSocketsKnowWhoCalls(t *testing.T) {
	name := filepath.Join(t.TempDir(), "s.sock")
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: name, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	w := newWorld(t).start()
	ctx, cancel := context.WithCancel(context.Background())
	served := make(chan error, 1)
	go func() { served <- Serve(listener, w.sensor.OnLogin(ctx)) }()
	run := make(chan error, 1)
	go func() { run <- w.sensor.Run(ctx, make(chan kernel.Fact), make(chan docker.Event)) }()

	var reply Reply
	if err := Ask(ctx, name, LoginRequest{User: "deploy"}, &reply); err != nil {
		t.Fatal(err)
	}
	// This test is no SSH server, and the host in the test does not even have
	// this process.
	if reply.ErrOf() == nil {
		t.Error("a caller that is no SSH server got a label")
	}
	listener.Close()
	if err := <-served; err != nil {
		t.Error(err)
	}
	cancel()
	if err := <-run; err != nil {
		t.Error(err)
	}
}

func TestTheInventoryIsWrittenWhenItChanges(t *testing.T) {
	w := newWorld(t)
	auth, print := publicKey("phone")
	w.write("/home/deploy/.ssh/authorized_keys", `restrict,command="/usr/bin/backup --token=abc123456789" `+strings.TrimSpace(strings.TrimPrefix(auth, "publickey "))+" phone")
	w.write("/etc/passwd", passwd+"games:x:5:60::/usr/games:/usr/sbin/nologin\ntoor:x:0:0::/root:/bin/sh\n")
	w.write("/etc/shadow", "root:*:1::::::\ndeploy:$y$j9T$abc:1::::::\ntoor::1::::::\n")
	w.write("/etc/group", "sudo:x:27:deploy\ngames:x:60:deploy\n")
	w.write("/etc/sudoers", "Defaults env_reset\nUser_Alias ADMINS = deploy\n%sudo ALL=(ALL:ALL) ALL\n@includedir /etc/sudoers.d\n")
	w.write("/etc/sudoers.d/deploy", "deploy ALL=(ALL) NOPASSWD: ALL\n")
	w.write("/etc/sudoers.d/old.bak", "old ALL=(ALL) ALL\n")
	w.start()

	got := w.one(fact.HostSurveyed).Inventory
	if got == nil {
		t.Fatal("no inventory was written")
	}
	if len(got.Keys) != 1 || got.Keys[0].Account != "deploy" || got.Keys[0].Name != "phone" || got.Keys[0].Fingerprint != print {
		t.Errorf("keys are %+v", got.Keys)
	}
	if limited := got.Keys[0].Limited; !strings.HasPrefix(limited, "/usr/bin/backup") || strings.Contains(limited, "abc123456789") {
		t.Errorf("the key is limited to %q", limited)
	}
	odd := map[string]string{}
	for _, a := range got.Accounts {
		odd[a.Name] = a.Odd
	}
	if len(odd) != 3 || odd["toor"] == "" || odd["root"] != "" {
		t.Errorf("accounts are %+v", got.Accounts)
	}
	if len(got.Sudo) != 2 {
		t.Errorf("sudo rules are %+v", got.Sudo)
	}

	w.pass(3 * time.Minute)
	if n := len(w.of(fact.HostSurveyed)); n != 1 {
		t.Errorf("an inventory that did not change was written %d times", n)
	}
	w.write("/etc/sudoers.d/deploy", "")
	w.pass(11 * time.Minute)
	if n := len(w.of(fact.HostSurveyed)); n != 2 {
		t.Errorf("a changed inventory made %d entries", n)
	}
	w.now = w.now.Add(8 * 24 * time.Hour)
	w.pass(time.Second)
	if n := len(w.of(fact.HostSurveyed)); n != 3 {
		t.Errorf("after a week there are %d entries, so the last could be pruned", n)
	}
}

func start(author kernel.Author, program string, reasons, phase uint32) kernel.Fact {
	return kernel.Fact{
		Kind: kernel.FactProgram, Author: author, Path: program, Detail: reasons, Service: phase, Rule: kernel.RuleProgram,
		Outcome: kernel.OutcomeWouldRefuse,
	}
}

// A service that never needed a shell while it ran is how most break-ins are
// noticed. One it uses while it starts is another matter.
func TestTheFirstShellOfARunningServiceNeedsTheOwnersWord(t *testing.T) {
	w := newWorld(t).start()
	w.enrol()
	shop := kernel.Author{Kind: kernel.AuthorService, Origin: w.group("system.slice/shop.service")}
	w.pass(3 * time.Second)
	w.now = w.now.Add(2 * firstDay)

	w.saw(start(shop, "/usr/bin/dash", kernel.ProgramNew, kernel.HabitStartup))
	if f := w.of(fact.HabitLearned); len(f) != 1 || f[0].Outcome != fact.Seen {
		t.Fatalf("a shell at startup: %+v", f)
	}
	w.saw(start(shop, "/usr/bin/convert", kernel.ProgramNew, 0))
	w.saw(start(shop, "/usr/bin/dash", kernel.ProgramNew, 0))
	learned := w.of(fact.HabitLearned)
	if len(learned) != 3 || learned[1].Outcome != fact.Seen || learned[2].Outcome != fact.WouldRefuse {
		t.Fatalf("learned %+v", learned)
	}
	if f := w.one(fact.ProgramStarted); judge.Of(f).Verdict != judge.Page {
		t.Errorf("the owner does not hear of %+v", f)
	}
}

func TestAProgramSetuidAnywhereIsTold(t *testing.T) {
	w := newWorld(t).start()
	w.enrol()
	shop := kernel.Author{Kind: kernel.AuthorService, Origin: w.group("system.slice/shop.service")}
	w.pass(3 * time.Second)
	w.saw(kernel.Fact{
		Kind: kernel.FactDoor, Author: shop, Outcome: kernel.OutcomeWouldRefuse, Rule: kernel.RuleDoors,
		Detail: kernel.DoorMode, Path: "/var/lib", Name: "tool",
	})
	w.pass(time.Second)
	f := w.one(fact.DoorChanged)
	if f.Door.Class != fact.Setuid || f.Door.Path != "/var/lib/tool" || judge.Of(f).Verdict != judge.Page {
		t.Errorf("recorded %+v", f.Door)
	}
}

// Once the owner has dealt with a story, the same thing is news again.
func TestAnAnswerEndsTheRepetition(t *testing.T) {
	w := newWorld(t).start()
	w.enrol()
	shop := kernel.Author{Kind: kernel.AuthorService, Origin: w.group("system.slice/shop.service")}
	w.pass(3 * time.Second)
	reach := kernel.Fact{Kind: kernel.FactReach, Author: shop, Outcome: kernel.OutcomeRefused, Rule: kernel.RuleReach, Class: kernel.SocketDocker, Name: "/run/docker.sock"}
	w.saw(reach)
	w.saw(reach)
	if n := len(w.of(fact.SocketReached)); n != 1 {
		t.Fatalf("a repetition is told %d times", n)
	}
	w.answer(answer.Answer{Kind: answer.Intruder, Host: "web-1", Story: "abcde", Origin: w.one(fact.SocketReached).Author.Origin, Seen: 1})
	w.saw(reach)
	if n := len(w.of(fact.SocketReached)); n != 2 {
		t.Errorf("after the answer it is told %d times", n)
	}
}

// The systemd of an account that logs in for the first time on an armed host
// has to work as it does for everyone else.
func TestTheUserManagerNeedsNoLearning(t *testing.T) {
	w := newWorld(t)
	w.write("/usr/lib/systemd/user-generators/desktop", "x")
	w.write("/etc/passwd", passwd)
	w.start()
	manager := w.group("user.slice/user-1000.slice/user@1000.service/init.scope")
	unit := w.group("user.slice/user-1000.slice/user@1000.service/app.slice/sync.service")
	w.pass(3 * time.Second)

	service := w.kernel.services[manager]
	if service.Flags&kernel.ServiceManager == 0 || service.Reach&(1<<kernel.SocketBus) == 0 || service.Powers == 0 {
		t.Errorf("the kernel was told %+v", service)
	}
	for _, name := range []string{"/usr/lib/systemd/systemd", "/usr/lib/systemd/user-generators/desktop"} {
		for _, phase := range []uint32{0, kernel.HabitStartup, kernel.HabitViaRuntime} {
			key, _ := kernel.NewProgramKey(service.ID|phase, name)
			if _, ok := w.kernel.programs[key]; !ok {
				t.Errorf("%s may not run in phase %x", name, phase)
			}
		}
	}
	if name := w.sensor.running[unit].name; name != "sync of deploy" {
		t.Errorf("a unit of the account is called %q", name)
	}
}

func TestAProof(t *testing.T) {
	w := newWorld(t)
	w.write("/usr/bin/helper", "x")
	w.write("/usr/sbin/nginx", "nginx")
	w.write("/var/lib/dpkg/info/nginx.md5sums", "ee434023cf89d7dfb21f63d64f0f9d74  usr/sbin/nginx\n")
	shop := "/system.slice/docker-" + strings.Repeat("c", 64) + ".scope"
	w.docker.containers[strings.Repeat("c", 64)] = docker.Container{
		ID: strings.Repeat("c", 64), Service: "shop", Lasting: true, Image: "shop:1",
		ImageID: "sha256:1", Started: w.now.Add(-time.Hour),
	}
	w.group(shop)
	w.start()
	w.enrol()
	w.process(700, 1, "/usr/bin/helper", "/system.slice/ssh.service")
	w.process(701, 1, "/tmp/.x (deleted)", shop)
	w.process(702, 1, "/memfd:x (deleted)", "/system.slice/ssh.service")
	w.process(703, 1, "/usr/sbin/nginx", "/system.slice/ssh.service")
	w.pass(3 * time.Second)

	w.answer(answer.Answer{Kind: answer.Prove, Host: "web-1", Contents: true, Until: w.now.Add(time.Hour)})
	(<-w.sensor.requests)()
	w.sensor.flush()
	proofs := w.of(fact.HostProved)
	if len(proofs) != 3 {
		t.Fatalf("a proof has %d parts", len(proofs))
	}
	first, found, contents := proofs[0].Proof, proofs[1].Proof, proofs[2].Proof
	if first.Parts != 3 || first.Files == 0 || first.Matching == 0 || first.ID != found.ID || len(contents.Contents) != 1 {
		t.Errorf("the proof is %+v, %+v", first, contents)
	}
	got := map[string]fact.Finding{}
	for _, f := range found.Findings {
		got[f.Path] = f
	}
	if f := got["/usr/bin/helper"]; f.Doubt != fact.NoPackage || f.Service != "ssh" {
		t.Errorf("a program of no package that runs: %+v", f)
	}
	if f := got["/tmp/.x"]; f.Doubt != fact.Replaced || f.Service != "shop" {
		t.Errorf("a program whose file is gone: %+v", f)
	}
	if f := got["/memfd:x"]; f.Doubt != fact.NoFile {
		t.Errorf("a program without a file: %+v", f)
	}
	if f, ok := got["/usr/sbin/nginx"]; ok {
		t.Errorf("a program as its package has it: %+v", f)
	}
}

// What happened while the sensor was away waits in the kernel, with its
// author. Only what the kernel did not see was seen by nobody.
func TestTheKernelsWordOnWhatHappenedMeanwhile(t *testing.T) {
	w := newWorld(t).start()
	w.enrol()
	auth, _ := publicKey("laptop")
	w.must(w.login(620, "deploy", "198.51.100.9", auth))
	w.pass(time.Second)
	w.stop()
	w.write("/etc/cron.d/job", "0 3 * * * root /usr/local/bin/backup\n")
	w.start()
	w.saw(door(w.kernel.authors[620], kernel.DoorCreated, 7, kernel.OutcomeSeen, "/etc/cron.d", "job"))
	w.pass(4 * time.Second)
	if f := w.one(fact.DoorChanged); f.Author.Kind != fact.Owner || f.Loose {
		t.Errorf("recorded %+v", f)
	}
}

func TestALoginWhileTheSensorWasAway(t *testing.T) {
	w := newWorld(t).start()
	w.enrol()
	w.pass(time.Second)
	w.stop()
	w.now = w.now.Add(time.Minute)
	_, print := publicKey("intruder")
	at := strconv.FormatInt(w.now.UnixMicro(), 10)
	w.runs["/usr/bin/journalctl"] = `{"MESSAGE":"Accepted publickey for root from 203.0.113.9 port 2 ssh2: ED25519 ` + print + `","_PID":"900","__REALTIME_TIMESTAMP":"` + at + `","_AUDIT_SESSION":"4294967295"}
{"MESSAGE":"pam_unix(sshd:session): session opened for user root(uid=0) by root(uid=0)","_PID":"900","__REALTIME_TIMESTAMP":"` + at + `","_AUDIT_SESSION":"83"}
`
	w.write("/etc/cron.d/job", "* * * * * root /tmp/x\n")
	w.start()
	// Its session is gone, and all the kernel has is the session's name.
	seen := door(kernel.Author{Kind: kernel.AuthorService, Origin: 4711}, kernel.DoorCreated, 7, kernel.OutcomeSeen, "/etc/cron.d", "job")
	seen.GroupName = "session-83.scope"
	w.saw(seen)
	w.pass(4 * time.Second)

	var login fact.Fact
	for _, f := range w.of(fact.LoginStarted) {
		if f.Loose {
			login = f
		}
	}
	if login.Login == nil || login.Author.Kind != fact.Stranger || login.Login.Why != fact.UnknownKey || judge.Of(login).Verdict != judge.Page {
		t.Fatalf("the login is %+v", login)
	}
	if f := w.one(fact.DoorChanged); f.Author.Origin != login.Author.Origin || judge.Of(f).Verdict != judge.Page {
		t.Errorf("the change is by %+v, not by %+v", f.Author, login.Author)
	}
}

func TestStoppingLetsEverybodyIn(t *testing.T) {
	w := newWorld(t).start()
	w.enrol()
	w.pass(time.Second)
	if w.kernel.beats == 0 {
		t.Fatal("the sensor gave no sign of life")
	}
	w.stop()
	if w.kernel.beats != 0 {
		t.Error("the rules go on refusing after the sensor was stopped")
	}
}

func TestTheKernelKnowsWhatServicesHaveNoBusinessIn(t *testing.T) {
	w := newWorld(t)
	for _, folder := range []string{"/usr/bin", "/run/systemd", "/home/deploy", "/root"} {
		w.write(folder+"/x", "")
	}
	w.start()
	class := func(name string) uint32 {
		key, ok := w.sensor.inodeOf(name)
		if !ok {
			t.Fatalf("there is no %s", name)
		}
		return w.kernel.trees[key]
	}
	if class("/usr") != doorNumbers[fact.Programs] || class("/run/systemd") != doorNumbers[fact.Units]|kernel.TreeArranged {
		t.Errorf("the trees are %+v", w.kernel.trees)
	}
	for _, home := range []string{"/root", "/home/deploy"} {
		if class(home) != doorNumbers[fact.Home]|kernel.TreeHidden {
			t.Errorf("%s is guarded as %x", home, class(home))
		}
	}
	// The kernel's word on something no scan looks at is told as it is.
	w.enrol()
	shop := kernel.Author{Kind: kernel.AuthorService, Origin: w.group("system.slice/shop.service")}
	w.pass(3 * time.Second)
	w.saw(door(shop, kernel.DoorCreated, doorNumbers[fact.Home], kernel.OutcomeRefused, "/root/.vim/plugin", "x.vim"))
	if f := w.one(fact.DoorChanged); f.Door.Class != fact.Home || f.Door.Path != "/root/.vim/plugin/x.vim" || judge.Of(f).Verdict != judge.Page {
		t.Errorf("recorded %+v", f.Door)
	}
}

// A script that one service runs is a way into it for every other.
func TestProgramsFromUnusualPlacesAreDoors(t *testing.T) {
	w := newWorld(t)
	w.write("/srv/jobs/nightly", "#!/bin/sh\n")
	w.write("/srv/jobs/shared", "#!/bin/sh\n")
	w.start()
	w.enrol()
	job := kernel.Author{Kind: kernel.AuthorService, Origin: w.group("system.slice/nightly.service")}
	other := kernel.Author{Kind: kernel.AuthorService, Origin: w.group("system.slice/panel.service")}
	w.pass(3 * time.Second)
	// It is over before anybody looked at its group.
	brief := start(kernel.Author{Kind: kernel.AuthorService, Origin: 4712}, "/srv/jobs/nightly", kernel.ProgramNew, 0)
	brief.GroupName = "nightly.service"
	w.saw(brief)
	w.saw(start(job, "/srv/jobs/shared", kernel.ProgramNew, 0))
	w.saw(start(other, "/srv/jobs/shared", kernel.ProgramNew, 0))
	w.saw(start(other, "/usr/bin/id", kernel.ProgramNew, 0))

	folder, _ := w.sensor.inodeOf("/srv/jobs")
	value := func(name string) uint32 {
		key, _ := kernel.NewNameKey(folder, name)
		return w.kernel.named[key]
	}
	if want := kernel.OnlyFor(doorNumbers[fact.Programs], w.sensor.number("nightly")); value("nightly") != want {
		t.Errorf("a program of one service is guarded as %x, want %x", value("nightly"), want)
	}
	if value("shared") != doorNumbers[fact.Programs] {
		t.Errorf("a shared program is guarded as %x", value("shared"))
	}
	if len(w.sensor.state.Runs) != 2 {
		t.Errorf("remembered %v", w.sensor.state.Runs)
	}
}

func TestTheSensorNoticesThatItWasTakenOutOfTheKernel(t *testing.T) {
	w := newWorld(t).start()
	w.enrol()
	w.pass(time.Second)
	w.kernel.unpinned = true
	w.pass(11 * time.Second)
	if f := w.one(fact.DoorChanged); f.Door.Class != fact.Self || judge.Of(f).Verdict != judge.Page {
		t.Errorf("recorded %+v", f)
	}
}

// On an armed host the links are the only way to hear of anything, and the
// only way for the owner to take a rule back. Nothing about them is up to
// habits.
func TestALinkIsNeverHeldBackByHabits(t *testing.T) {
	w := newWorld(t).start()
	w.enrol()
	auth, print := publicKey("laptop link")
	tunnel, other := publicKey("tunnel")
	w.answer(answer.Answer{Kind: answer.ApproveKey, Key: print, Name: "laptop link", Role: answer.Laptop},
		answer.Answer{Kind: answer.ApproveKey, Key: other, Name: "tunnel", Role: answer.RobotRole})
	// It came once, long ago, and was seen to do something.
	w.must(w.login(620, "vigil", "198.51.100.9", auth))
	w.must(w.login(621, "tunnel", "198.51.100.9", tunnel))
	w.pass(time.Second)
	for _, leader := range []int{620, 621} {
		w.saw(start(w.kernel.authors[leader], "/usr/bin/env", kernel.ProgramNew, kernel.HabitStartup))
	}
	w.now = w.now.Add(30 * 24 * time.Hour)
	w.answer(answer.Answer{Kind: answer.SetRule, Host: "web-1", Mode: answer.Armed})

	w.must(w.login(630, "vigil", "198.51.100.9", auth))
	w.must(w.login(631, "tunnel", "198.51.100.9", tunnel))
	link, robot := w.kernel.authors[630], w.kernel.authors[631]
	if w.kernel.services[link.Origin].Flags&kernel.ServiceSettling == 0 {
		t.Error("a link may only run what it ran before")
	}
	if w.kernel.services[robot.Origin].Flags&kernel.ServiceSettling != 0 {
		t.Error("another robot may run anything")
	}
	for _, a := range []kernel.Author{link, robot} {
		if a.Kind != kernel.AuthorService || a.Flags&kernel.AuthorFixed == 0 || a.Flags&kernel.AuthorArriving == 0 {
			t.Errorf("a robot is labelled %+v while sshd sets its session up", a)
		}
	}
	w.saw(start(link, "/usr/bin/dash", kernel.ProgramNew, kernel.HabitStartup))
	for _, f := range w.of(fact.HabitLearned) {
		if strings.Contains(f.Text, "dash") && f.Outcome != fact.Seen {
			t.Errorf("the owner is asked about the link: %+v", f)
		}
		// Its kind says that it is a robot already.
		if strings.HasPrefix(f.Author.Name, "robot") {
			t.Errorf("a robot is called %q", f.Author.Name)
		}
	}
}

func TestTheNodeMayAlwaysTellTheOwner(t *testing.T) {
	w := newWorld(t).start()
	w.enrol()
	node := w.group("system.slice/vigil-node.service")
	w.pass(3 * time.Second)
	if w.kernel.services[node].Flags&kernel.ServiceGoesOut == 0 {
		t.Error("the node may not reach the internet until it was seen to")
	}
}

// The SSH server's process outlives the first judgement of its login, and has
// to be able to close the session.
func TestTheServerKeepsItsMarkWhenALoginIsJudgedAgain(t *testing.T) {
	w := newWorld(t).start()
	auth, print := publicKey("laptop link")
	w.must(w.login(620, "vigil", "198.51.100.9", auth))
	w.enrol()
	w.answer(answer.Answer{Kind: answer.ApproveKey, Key: print, Name: "laptop link", Role: answer.Laptop})
	if a := w.kernel.authors[620]; a.Kind != kernel.AuthorService || a.Flags != kernel.AuthorFixed|kernel.AuthorArriving {
		t.Errorf("the server's process is %+v", a)
	}
}

// Somebody who starts something in the background and leaves at once is gone
// before anybody looks, and can still be paused.
func TestALoginThatLeavesSomethingRunning(t *testing.T) {
	w := newWorld(t).start()
	w.enrol()
	auth, _ := publicKey("intruder")
	w.must(w.login(640, "root", "203.0.113.9", auth))
	author := w.kernel.authors[640]
	session := "/user.slice/user-0.slice/session-9.scope"
	id := w.group(session)
	w.write("/sys/fs/cgroup"+session+"/cgroup.freeze", "0")
	started := kernel.Fact{Kind: kernel.FactProgram, Author: author, Path: "/usr/bin/nohup", Outcome: kernel.OutcomeSeen, Group: id, GroupName: "session-9.scope"}
	w.saw(started)
	w.exit(640)
	w.pass(6 * time.Second)

	w.answer(answer.Answer{Kind: answer.Freeze, Host: "web-1", Story: "abcde", Origin: originName(author.Origin), Until: w.now.Add(time.Hour)})
	if len(w.of(fact.StoryFrozen)) != 1 || w.read("/sys/fs/cgroup"+session+"/cgroup.freeze") != "1" {
		t.Errorf("not paused: %+v", w.of(fact.AnswerApplied))
	}
}

// A file that is replaced leaves a number behind that the next file may get.
func TestAReplacedDoorIsNotGuardedByItsOldNumber(t *testing.T) {
	w := newWorld(t)
	w.write("/etc/sudoers", "root ALL=(ALL:ALL) ALL\n")
	w.start()
	old, _ := w.sensor.inodeOf("/etc/sudoers")
	if w.kernel.doors[old] == 0 {
		t.Fatal("a door is not known by its number")
	}
	w.write("/etc/sudoers.new", "root ALL=(ALL:ALL) ALL\n")
	w.must(os.Rename(filepath.Join(w.root, "/etc/sudoers.new"), filepath.Join(w.root, "/etc/sudoers")))
	// The sensor hands over its doors before it has heard of the change.
	w.must(w.sensor.pushDoors())
	if w.kernel.doors[old] != 0 {
		t.Error("the old number is still a door")
	}
	folder, _ := w.sensor.inodeOf("/etc")
	name, _ := kernel.NewNameKey(folder, "sudoers")
	if w.kernel.named[name] == 0 {
		t.Error("the new file is not a door by its name")
	}
}

// On its first day a service gets what it needs without a question. Once the
// owner has armed the host, trying twice is no way to get it.
func TestOnceArmedTheFirstDayTeachesNothing(t *testing.T) {
	w := newWorld(t).start()
	w.enrol()
	w.answer(answer.Answer{Kind: answer.SetRule, Host: "web-1", Mode: answer.Armed})
	w.saw(kernel.Fact{Kind: kernel.FactReach, Rule: kernel.RuleReach, Class: kernel.SocketDocker, Author: w.service("panel"), Outcome: kernel.OutcomeRefused})
	if w.kernel.services[w.service("panel").Origin].Reach != 0 {
		t.Error("a service got Docker by trying twice")
	}
}

// The kernel reports the same change by the same author once in ten seconds.
// What comes after the report is still the author's.
func TestWhatFollowsAReportIsNotLost(t *testing.T) {
	const name = "/etc/sudoers.d/deploy"
	edit := func(w *world) {
		w.write("/etc/sudoers.d/other", "")
		w.write(name, "# 0\n")
		w.start()
		w.enrol()
		known, _ := publicKey("laptop")
		w.must(w.login(620, "deploy", "198.51.100.9", known))
		w.write(name, "# 1\n")
		w.saw(door(w.kernel.authors[620], kernel.DoorOpened, 4, kernel.OutcomeSeen, "/etc/sudoers.d", "deploy"))
		w.pass(2 * time.Second)
		if n := len(w.of(fact.DoorChanged)); n != 1 {
			t.Fatalf("%d changes after the first", n)
		}
		w.write(name, "# 2, and the kernel is silent\n")
	}
	both := func(w *world) {
		t.Helper()
		changes := w.of(fact.DoorChanged)
		if len(changes) != 2 {
			t.Fatalf("%d changes were told", len(changes))
		}
		for _, f := range changes {
			if f.Author.Kind != fact.Owner {
				t.Errorf("changed by %+v", f.Author)
			}
		}
	}
	t.Run("the sensor goes on", func(t *testing.T) {
		w := newWorld(t)
		edit(w)
		// Looking at everything in between does not make it somebody else's.
		w.must(w.sensor.scanDoors(t.Context()))
		w.pass(30 * time.Second)
		both(w)
	})
	t.Run("the host stops", func(t *testing.T) {
		w := newWorld(t)
		edit(w)
		w.stop()
		w.start()
		w.pass(30 * time.Second)
		both(w)
	})
}

// A host that restarts loses the laptop's link. Its owner often comes to look
// before the laptop has found its way back.
func TestAfterARestartTheLaptopIsExpectedBack(t *testing.T) {
	link, fingerprint := publicKey("link")
	known, _ := publicKey("laptop")
	for name, c := range map[string]struct {
		away, after time.Duration
		from        string
		want        kernel.AuthorKind
	}{
		"at once":               {time.Minute, time.Second, "203.0.113.50", kernel.AuthorOwner},
		"from somewhere else":   {time.Minute, time.Second, "203.0.113.51", kernel.AuthorStranger},
		"when it does not come": {time.Minute, 3 * time.Minute, "203.0.113.50", kernel.AuthorStranger},
		"after a long time":     {time.Hour, time.Second, "203.0.113.50", kernel.AuthorStranger},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t).start()
			w.enrol()
			w.answer(answer.Answer{Kind: answer.ApproveKey, Key: fingerprint, Name: "laptop link", Role: answer.Laptop})
			w.must(w.login(610, "vigil", "203.0.113.50", link))
			w.pass(6 * time.Second)
			w.stop()
			w.exit(610)
			w.now = w.now.Add(c.away)
			w.start()
			w.pass(c.after)
			w.must(w.login(611, "deploy", c.from, known))
			if got := w.kernel.authors[611].Kind; got != c.want {
				t.Errorf("the owner is %d", got)
			}
		})
	}
}

// What somebody did just before their login was confirmed is written down
// after it, under the name they have by then.
func TestALateFactHasTheAuthorAsKnownNow(t *testing.T) {
	w := newWorld(t)
	w.write("/etc/sudoers.d/deploy", "# 0\n")
	w.start()
	w.enrol()
	known, _ := publicKey("laptop")
	w.must(w.login(620, "deploy", "203.0.113.50", known))
	if w.kernel.authors[620].Kind != kernel.AuthorStranger {
		t.Fatal("a login from an unknown place is the owner's")
	}
	w.write("/etc/sudoers.d/deploy", "# 1\n")
	label := w.kernel.authors[620]
	label.Flags = 0
	w.saw(door(label, kernel.DoorOpened, 4, kernel.OutcomeWouldRefuse, "/etc/sudoers.d", "deploy"))
	w.answer(answer.Answer{Kind: answer.ApprovePlace, Place: netip.MustParsePrefix("203.0.113.0/24")})
	w.pass(2 * time.Second)
	if f := w.one(fact.DoorChanged); f.Author.Kind != fact.Owner || f.Outcome != fact.Seen || f.Rule != "" {
		t.Errorf("written down as %+v, %s by %s", f.Author, f.Outcome, f.Rule)
	}
}

// In its first moments the kernel does not know whose control group it is,
// and reports things that are habits too.
func TestWhatANewUnitDoesIsLearnedAndNotToldAgain(t *testing.T) {
	w := newWorld(t).start()
	w.enrol()
	reach := kernel.Fact{Kind: kernel.FactReach, Class: kernel.SocketSystemd, Author: w.service("renew"), Outcome: kernel.OutcomeSeen}
	w.saw(reach)
	if f := w.one(fact.HabitLearned); f.Text != "reach:systemd" {
		t.Errorf("learned %+v", f)
	}
	told := len(w.facts())
	w.pass(time.Minute)
	before := len(w.facts())
	w.saw(reach)
	if got := len(w.facts()); got != before {
		t.Errorf("a habit is news: %+v", w.facts()[told:])
	}
	// The system's own units need no habits.
	trusted := reach
	trusted.Author = w.service("apt-daily")
	w.saw(trusted)
	if got := len(w.facts()); got != before {
		t.Errorf("the system's own work is news: %+v", w.facts()[before:])
	}
}

// A command over SSH is over before its last change is written down.
func TestALoginThatEndedKeepsItsName(t *testing.T) {
	w := newWorld(t)
	w.write("/etc/sudoers.d/deploy", "# 0\n")
	w.start()
	w.enrol()
	known, _ := publicKey("laptop")
	w.must(w.login(620, "deploy", "198.51.100.9", known))
	label := w.kernel.authors[620]
	label.Flags = 0
	w.exit(620)
	w.pass(6 * time.Second)
	w.one(fact.LoginEnded)
	w.write("/etc/sudoers.d/deploy", "# 1\n")
	w.saw(door(label, kernel.DoorOpened, 4, kernel.OutcomeSeen, "/etc/sudoers.d", "deploy"))
	w.pass(2 * time.Second)
	if f := w.one(fact.DoorChanged); f.Author.Kind != fact.Owner || f.Author.Name != "laptop" {
		t.Errorf("changed by %+v", f.Author)
	}
	w.pass(rememberedFor + time.Minute)
	if len(w.sensor.state.Departed) != 0 {
		t.Error("logins that ended are kept for good")
	}
}

// The folder of Vigil's own files is a door, and so is each folder in it. Only
// the sensor writes to its own, and only the node to the node's.
func TestVigilsOwnFoldersAreGuarded(t *testing.T) {
	w := newWorld(t)
	for _, file := range []string{"journal/x", "sensor/x", "node/x", "node/journal/x"} {
		w.write("/var/lib/vigil/"+file, "")
	}
	node := w.service("vigil-node")
	w.start()
	self := doorNumbers[fact.Self]
	nodes := kernel.OnlyFor(self, w.kernel.services[node.Origin].ID)
	for folder, want := range map[string]uint32{
		"/var/lib/vigil": self, "/var/lib/vigil/journal": self, "/var/lib/vigil/sensor": self,
		"/var/lib/vigil/node": nodes, "/var/lib/vigil/node/journal": nodes,
	} {
		key, ok := w.sensor.inodeOf(folder)
		if !ok || w.kernel.doors[key] != want {
			t.Errorf("%s is guarded as %x, want %x", folder, w.kernel.doors[key], want)
		}
	}
	if nodes == self || w.kernel.services[node.Origin].Flags&kernel.ServiceGuarded == 0 {
		t.Error("the node itself is not guarded")
	}

	// When the host has just started, the kernel does not know the node yet.
	before := len(w.facts())
	w.saw(door(node, kernel.DoorCreated, self, kernel.OutcomeSeen, "/var/lib/vigil/node", "node.db-wal"))
	if got := w.facts()[before:]; len(got) != 0 {
		t.Errorf("the node's own work is news: %+v", got)
	}
	w.saw(door(w.service("panel"), kernel.DoorCreated, self, kernel.OutcomeSeen, "/var/lib/vigil/node", "node.db-wal"))
	w.pass(time.Second)
	if len(w.facts()) == before {
		t.Error("nothing is said of another service in the node's folder")
	}
}

// When one of its files is replaced, the old file's number goes to the next
// new one. Whoever writes to that did not touch the door.
func TestAnOldNumberDoesNotAccuseAnyone(t *testing.T) {
	w := newWorld(t)
	w.write("/var/lib/vigil/node/x", "")
	w.write("/etc/vigil/link.pub", "key\n")
	w.start()
	number, _ := w.sensor.inodeOf("/etc/vigil/link.pub")
	w.write("/etc/vigil/link.new", "key\n")
	w.must(os.Rename(filepath.Join(w.root, "/etc/vigil/link.new"), filepath.Join(w.root, "/etc/vigil/link.pub")))
	before := len(w.facts())
	opened := door(w.service("vigil-node"), kernel.DoorOpened, doorNumbers[fact.Self], kernel.OutcomeSeen, "/var/lib/vigil/node/known_hosts", "")
	opened.Inode = number
	w.saw(opened)
	w.pass(time.Second)
	for _, f := range w.facts()[before:] {
		if f.Author.Name == "vigil-node" {
			t.Errorf("the node is said to have touched %+v", f.Door)
		}
	}
}

// Docker does not list the containers of a build. What they run is new by its
// nature, and what they fetch comes from anywhere.
func TestAnImageBuildMayRunAnything(t *testing.T) {
	w := newWorld(t)
	step := w.group("system.slice/system.slice:docker:5lkbtsmnb292pasklgeqbf05j")
	foreign := w.group("system.slice/cri-containerd-" + strings.Repeat("0a1b2c3d", 8) + ".scope")
	w.start()
	const free = kernel.ServiceBuilds | kernel.ServiceGoesOut
	if got := w.kernel.services[step].Flags; got&free != free || got&kernel.ServiceContainer == 0 || got&kernel.ServiceTrusted != 0 {
		t.Errorf("a step of a build has the flags %b", got)
	}
	if got := w.kernel.services[foreign].Flags; got&free != 0 || got&kernel.ServiceContainer == 0 {
		t.Errorf("a container of another runtime has the flags %b", got)
	}
}

// The kernel part has not seen the containers start that ran before it came.
func TestContainersThatRunAlreadyAreKnown(t *testing.T) {
	w := newWorld(t)
	name := func(digit string) string {
		return "system.slice/docker-" + strings.Repeat(digit, 64) + ".scope"
	}
	runs, starts := w.group(name("a")), w.group(name("b"))
	w.write("/sys/fs/cgroup/"+name("a")+"/cgroup.procs", "1200\n")
	w.write("/sys/fs/cgroup/system.slice/ssh.service/cgroup.procs", "500\n")
	w.start()
	// One without a process is only being made, and its first is its own.
	if got := w.kernel.entered; !slices.Equal(got, []uint64{runs}) {
		t.Errorf("known to run are %v, want %d and not %d", got, runs, starts)
	}
}

// An intruder starts something and leaves within a moment, before anybody saw
// which session was theirs. It can still be paused.
func TestWhatALoginLeavesRunningCanBePaused(t *testing.T) {
	w := newWorld(t).start()
	stranger := w.stranger()
	const session = "user.slice/user-0.slice/session-4.scope"
	w.group(session)
	w.process(700, 1, "/usr/bin/dash", "/"+session)
	w.write("/sys/fs/cgroup/"+session+"/cgroup.procs", "700\n")
	w.kernel.authors[700] = stranger
	w.exit(650)
	w.pass(6 * time.Second)
	if n := len(w.of(fact.LoginEnded)); n != 0 {
		t.Errorf("a login with something running ended %d times", n)
	}
	path, author, err := w.sensor.findAuthor(originName(stranger.Origin))
	if err != nil || path != "/"+session || author.Kind != fact.Stranger {
		t.Fatalf("to pause: %q of %+v, %v", path, author, err)
	}
	w.must(os.RemoveAll(filepath.Join(w.groups, session)))
	w.pass(12 * time.Second)
	w.one(fact.LoginEnded)
}
