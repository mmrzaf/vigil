package habit

import (
	"testing"
	"time"

	"github.com/mmrzaf/vigil/internal/fact"
)

var (
	day    = time.Date(2026, 5, 4, 10, 0, 0, 0, time.UTC)
	later  = day.Add(48 * time.Hour)
	author = fact.Author{Kind: fact.Service, Name: "shop"}
)

func program(path string, reasons ...fact.Reason) fact.Fact {
	return fact.Fact{Kind: fact.ProgramStarted, Author: author, Rule: fact.RuleProgram,
		Program: &fact.Program{Path: path, Reasons: reasons}}
}

func reach(class fact.SocketClass) fact.Fact {
	return fact.Fact{Kind: fact.SocketReached, Author: author, Socket: &fact.Socket{Class: class}}
}

func door(class fact.DoorClass) fact.Fact {
	return fact.Fact{Kind: fact.DoorChanged, Author: author, Door: &fact.Door{Class: class}}
}

func has(l *Ledger, text string) bool {
	h, err := Parse(text)
	if err != nil {
		panic(err)
	}
	return l.Services["shop"] != nil && l.Services["shop"].Has(h)
}

func TestWhatIsLearnedAlone(t *testing.T) {
	shell := program("/bin/sh", fact.NewProgram, fact.OnNetwork)
	shell.Rule = fact.RuleShell
	for name, c := range map[string]struct {
		fact  fact.Fact
		habit string
		want  bool
	}{
		"a program":                  {program("/usr/bin/convert", fact.NewProgram), "program:/usr/bin/convert", true},
		"going out":                  {fact.Fact{Kind: fact.WentOut, Author: author}, "outbound", true},
		"the system bus":             {reach(fact.Bus), "reach:bus", true},
		"a program run from memory":  {program("/dev/shm/x", fact.NewProgram, fact.InMemory), "program:/dev/shm/x", false},
		"a program not in its image": {program("/app/x", fact.NewProgram, fact.NotInImage), "program:/app/x", false},
		"Docker":                     {reach(fact.Docker), "reach:docker", false},
		"systemd":                    {reach(fact.Systemd), "reach:systemd", false},
		"units":                      {door(fact.Units), "door:units", false},
		"inspecting other processes": {fact.Fact{Kind: fact.PowerUsed, Author: author, Power: "sys_ptrace"}, "power:sys_ptrace", false},
	} {
		t.Run(name, func(t *testing.T) {
			var l Ledger
			l.Observe(c.fact, later, true)
			if got := has(&l, c.habit); got != c.want {
				t.Errorf("a habit: %v, want %v", got, c.want)
			}
		})
	}
	var l Ledger
	if news := l.Observe(shell, later, true); news != Nothing || len(l.Services) != 0 {
		t.Error("a shell on the network left a trace in the habits")
	}
}

func TestAnArmedServiceLearnsOnlyAfterADeploy(t *testing.T) {
	var l Ledger
	l.Started("shop", "sha256:one", day)
	l.Observe(program("/app/shop", fact.NewProgram), day, false)
	if !has(&l, "program:/app/shop") {
		t.Fatal("a new service could not learn its own program")
	}
	if news := l.Observe(program("/usr/bin/id", fact.NewProgram), later, false); news != NowWaiting {
		t.Errorf("a late program is %q", news)
	}
	if has(&l, "program:/usr/bin/id") {
		t.Fatal("an armed service learned a program by itself")
	}

	if !l.Started("shop", "sha256:two", later) {
		t.Fatal("a new image was not noticed")
	}
	l.Observe(program("/app/migrate", fact.NewProgram), later.Add(time.Minute), false)
	if !has(&l, "program:/app/migrate") {
		t.Error("the new image could not learn")
	}
	l.Observe(program("/app/evil", fact.NewProgram), later.Add(2*time.Hour), false)
	if has(&l, "program:/app/evil") {
		t.Error("the settling time did not end")
	}
	l.Observe(reach(fact.Docker), later.Add(time.Minute), false)
	if has(&l, "reach:docker") {
		t.Error("a deploy gave a service Docker")
	}
}

func TestRestartingTheSameImageIsNotADeploy(t *testing.T) {
	var l Ledger
	l.Started("shop", "sha256:one", day)
	if l.Started("shop", "sha256:one", later) || l.Services["shop"].Settling(later) {
		t.Error("a restart began a new settling time")
	}
}

func TestAStartupShellIsNotARunningShell(t *testing.T) {
	var l Ledger
	l.Observe(program("/bin/sh", fact.NewProgram, fact.AtStartup), day, true)
	l.Observe(program("/bin/sh", fact.NewProgram, fact.OnRequest), day, true)
	if has(&l, "program:/bin/sh") {
		t.Error("a startup script or a health check made a shell normal")
	}
	if !has(&l, "program@at-startup:/bin/sh") || !has(&l, "program@on-request:/bin/sh") {
		t.Error("the shell is not known where it belongs")
	}
}

// A job that comes every night comes right after a restart, now and then.
func TestWhatAServiceDoesWhileItRunsItMayDoWhileItStarts(t *testing.T) {
	var l Ledger
	l.Observe(program("/usr/local/bin/backup"), day, true)
	if !has(&l, "program@at-startup:/usr/local/bin/backup") {
		t.Error("a nightly job may not run in the first minute")
	}
	if news := l.Observe(program("/usr/local/bin/backup", fact.NewProgram, fact.AtStartup), later, false); news != Nothing {
		t.Errorf("it is news: %s", news)
	}
	if news := l.Observe(program("/usr/local/bin/backup", fact.AtStartup, fact.InMemory), later, false); news != NowWaiting {
		t.Errorf("from memory it is %q", news)
	}
}

func TestAKnownProgramFromMemoryIsNewsOnce(t *testing.T) {
	var l Ledger
	l.Observe(program("/tmp/tool", fact.NewProgram), day, true)
	if news := l.Observe(program("/tmp/tool", fact.InMemory), later, true); news != NowWaiting {
		t.Fatalf("news is %q", news)
	}
	if has(&l, "program:/tmp/tool") {
		t.Error("the program is still let through")
	}
	if news := l.Observe(program("/tmp/tool", fact.InMemory), later, true); news != Nothing {
		t.Errorf("the second time is news again: %q", news)
	}
	h, _ := Parse("program:/tmp/tool")
	l.Allow("shop", h, later)
	if news := l.Observe(program("/tmp/tool", fact.InMemory), later, true); news != Nothing || !has(&l, "program:/tmp/tool") {
		t.Errorf("the owner's word did not hold: %q", news)
	}
}

func TestAllowAndForget(t *testing.T) {
	var l Ledger
	h, _ := Parse("program:/usr/bin/curl")
	l.Allow("shop", h, day)
	for _, text := range []string{"program:/usr/bin/curl", "program@at-startup:/usr/bin/curl", "program@on-request:/usr/bin/curl"} {
		if !has(&l, text) {
			t.Errorf("%s is not allowed", text)
		}
	}
	l.Forget("shop", h)
	if len(l.Services["shop"].Uses) != 0 {
		t.Errorf("still knows %v", l.Services["shop"].Uses)
	}
	l.Forget("nobody", h)
}

func TestParse(t *testing.T) {
	for _, text := range []string{"program:/usr/bin/a:b", "program@at-startup:/bin/sh", "reach:docker", "outbound", "power:sys_ptrace", "door:units", "port:8080/tcp"} {
		h, err := Parse(text)
		if err != nil || h.String() != text {
			t.Errorf("%s became %s, %v", text, h, err)
		}
	}
	for _, text := range []string{"", "program", "program:curl", "reach", "outbound:x", "fun:x", "program@later:/x", "reach@at-startup:docker"} {
		if h, err := Parse(text); err == nil {
			t.Errorf("accepted %q as %s", text, h)
		}
	}
}

func TestOnlyServicesAndRobotsHaveHabits(t *testing.T) {
	f := program("/usr/bin/vim", fact.NewProgram)
	f.Author = fact.Author{Kind: fact.Owner, Name: "laptop"}
	if _, ok := Of(f); ok {
		t.Error("the owner has habits")
	}
	f.Author = fact.Author{Kind: fact.Robot, Name: "tunnel"}
	if _, ok := Of(f); !ok {
		t.Error("a robot has none")
	}
}

func FuzzParse(f *testing.F) {
	f.Add("program@at-startup:/bin/sh")
	f.Fuzz(func(t *testing.T, text string) {
		h, err := Parse(text)
		if err != nil {
			return
		}
		again, err := Parse(h.String())
		if err != nil || again != h {
			t.Fatalf("%q became %v, then %v (%v)", text, h, again, err)
		}
	})
}
