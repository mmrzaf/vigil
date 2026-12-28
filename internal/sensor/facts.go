package sensor

import (
	"context"
	"errors"
	"maps"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/mmrzaf/vigil/internal/fact"
	"github.com/mmrzaf/vigil/internal/habit"
	"github.com/mmrzaf/vigil/internal/redact"
	"github.com/mmrzaf/vigil/internal/sensor/groups"
	"github.com/mmrzaf/vigil/internal/sensor/kernel"
	"github.com/mmrzaf/vigil/internal/story"
)

// OnFact handles a report from the kernel.
func (s *Sensor) OnFact(ctx context.Context, k kernel.Fact) {
	s.noteSession(ctx, k)
	f := fact.Fact{
		Outcome: outcomes[k.Outcome], Rule: ruleNames[k.Rule], Author: s.authorOf(ctx, k.Author, k.GroupName), Steps: steps(k.Steps),
	}
	if f.Outcome == "" {
		f.Outcome = fact.Seen
	}
	switch k.Kind {
	case kernel.FactDoor:
		s.onDoor(k, f)
		return
	case kernel.FactListen:
		s.onListen(k, f)
		return
	case kernel.FactProgram:
		s.onProgram(k, f)
		return
	case kernel.FactReach:
		f.Kind = fact.SocketReached
		f.Socket = &fact.Socket{Class: socketClass(k.Class), Path: k.Name}
	case kernel.FactOutbound:
		f.Kind = fact.WentOut
		f.Network = &fact.Network{Address: k.Address.Addr().String(), Port: k.Address.Port(), Protocol: "tcp"}
	case kernel.FactPower:
		f.Kind, f.Power = fact.PowerUsed, powerName(k.Detail)
	case kernel.FactSignal:
		f.Kind = fact.ProcessTouched
		f.Target = &fact.Target{Program: orElse(k.Path, k.Name), Signal: signalName(k.Detail)}
	case kernel.FactInspect:
		f.Kind = fact.ProcessTouched
		f.Target = &fact.Target{Program: orElse(k.Path, k.Name)}
	case kernel.FactWrite:
		f.Kind, f.Path = fact.FileWritten, path.Join(k.Path, k.Name)
		if slices.Contains(greetings, f.Path) {
			return
		}
	case kernel.FactRead:
		f.Kind, f.Path = fact.FileRead, k.Path
	case kernel.FactNamespace:
		f.Kind = fact.NamespaceMade
	default:
		s.Log.Warn("the kernel reported something unknown", "kind", uint32(k.Kind))
		return
	}
	if s.isExpected(ctx, k, f) || s.observe(ctx, k, f) == habit.NowLearned {
		return
	}
	s.recordOnce(repeatKey(f), f)
}

// isExpected reports whether the kernel would have let this through without a
// word, had it known the service. It does not know a control group in its
// first moments, and reports what happens there.
func (s *Sensor) isExpected(ctx context.Context, k kernel.Fact, f fact.Fact) bool {
	if k.Author.Kind != kernel.AuthorService || k.Service != 0 || f.Outcome != fact.Seen {
		return false
	}
	r := s.running[k.Author.Origin]
	if r == nil {
		r = s.identify(ctx, groups.Gone(k.GroupName))
	}
	service := s.describe(r.name, r.flags, r.started)
	if service.Flags&(kernel.ServiceTrusted|kernel.ServiceConsole) != 0 {
		return true
	}
	switch k.Kind {
	case kernel.FactReach:
		return service.Reach&(1<<k.Class) != 0
	case kernel.FactOutbound:
		return service.Flags&kernel.ServiceGoesOut != 0
	case kernel.FactPower:
		return service.Powers&(1<<k.Detail) != 0
	}
	return false
}

// greetings are written by the login itself, on behalf of whoever logs in.
var greetings = []string{"/run/motd.dynamic.new", "/run/motd.dynamic"}

func repeatKey(f fact.Fact) string {
	return string(f.Kind) + "\x00" + string(f.Outcome) + "\x00" + f.Author.Name + "\x00" + f.Author.Origin + "\x00" + story.Say(f)
}

func steps(from []kernel.Step) []fact.Step {
	list := make([]fact.Step, 0, len(from))
	for _, step := range from {
		list = append(list, fact.Step{PID: step.PID, UID: step.UID, Program: step.Program})
	}
	return list
}

func orElse(text, other string) string {
	if text != "" {
		return text
	}
	return other
}

// observe learns from what a service does, and tells the kernel when
// something became a habit. What was learned is written down as that, and not
// a second time as what happened.
func (s *Sensor) observe(_ context.Context, k kernel.Fact, f fact.Fact) habit.News {
	h, ok := habit.Of(f)
	if !ok {
		return habit.Nothing
	}
	author, name := f.Author, s.habitName(f.Author)
	f.Author.Name = name
	l := s.state.Logins[k.Author.Origin]
	news := s.state.Ledger.Observe(f, s.Now(), !s.isArmed(ruleOf(h.Kind)) || (l != nil && l.isLink()))
	if h.Kind == habit.Program {
		s.noteProgram(name, k)
	}
	// On the first day whatever a service needs is what it has always
	// needed. The owner sees the list before arming, and once a rule is armed
	// nothing more is learned this way. After its memory was lost the sensor
	// has a first day again, with the rules at rest until the owner has looked.
	if news == habit.NowWaiting && s.isFirstDay() && !s.isArmed(ruleOf(h.Kind)) && !habit.Suspicious(f) {
		s.state.Ledger.Allow(name, h, s.Now())
		s.state.Ledger.Services[name].Uses[h.String()].State = habit.Learned
		news = habit.NowLearned
	}
	// The owner's word that a service deploys covers what deploying takes.
	if habit.OfDeployer(h) && s.isDeployWork(f) && !s.state.Ledger.Services[name].Has(h) {
		s.state.Ledger.Learn(name, h, s.Now())
		news = habit.NowLearned
	}
	if news == habit.Nothing {
		return news
	}
	s.dirty = true
	s.recordHabit(author, h, news)
	if news != habit.NowLearned {
		return news
	}
	if h.Kind == habit.Program {
		use := s.state.Ledger.Services[name].Uses[h.String()]
		for _, key := range s.programKeys(name, h) {
			s.try("teach the kernel a program", s.Kernel.AllowProgram(key, accepted(use)))
		}
		return news
	}
	if s.running[k.Author.Origin] != nil {
		s.try("teach the kernel a habit", s.pushService(k.Author.Origin))
		return news
	}
	s.try("teach the kernel a habit", s.pushServices())
	return news
}

// maxUnusual bounds the programs from unusual places that are guarded.
const maxUnusual = 500

// noteProgram remembers a program that a service on the host itself runs from
// a place that is not guarded as a whole. Another service that could change
// it could act in this one's name.
func (s *Sensor) noteProgram(name string, k kernel.Fact) {
	if k.Author.Flags&kernel.AuthorFixed == 0 {
		group := groups.Gone(k.GroupName)
		if r := s.running[k.Author.Origin]; r != nil {
			group = r.group
		}
		if group.Kind != groups.Unit && group.Kind != groups.UserUnit {
			return
		}
	}
	if !path.IsAbs(k.Path) || strings.HasPrefix(k.Path, "/usr/") || strings.HasPrefix(k.Path, "/memfd:") || slices.Contains(s.state.Runs[k.Path], name) {
		return
	}
	if len(s.state.Runs) >= maxUnusual && s.state.Runs[k.Path] == nil {
		return
	}
	s.state.Runs[k.Path] = append(s.state.Runs[k.Path], name)
	s.dirty = true
	s.try("guard a program", errors.Join(s.findDoors(context.Background(), unseen.author, nil), s.pushDoors()))
}

// unusualPrograms are the programs that services run from places that are not
// guarded as a whole.
func (s *Sensor) unusualPrograms() []string { return slices.Sorted(maps.Keys(s.state.Runs)) }

// recordHabit writes down what a service learned, or what waits for the
// owner's word, so that the owner can read the list anywhere.
func (s *Sensor) recordHabit(author fact.Author, h habit.Habit, news habit.News) {
	outcome := fact.Seen
	if news == habit.NowWaiting {
		outcome = fact.WouldRefuse
	}
	s.record(fact.Fact{Kind: fact.HabitLearned, Outcome: outcome, Author: author, Text: h.String()})
}

// habitName is the name an author's habits are kept under.
func (s *Sensor) habitName(a fact.Author) string {
	if a.Kind == fact.Robot {
		return robotName(a.Name)
	}
	return a.Name
}

func ruleOf(kind habit.Kind) fact.Rule {
	switch kind {
	case habit.Program:
		return fact.RuleProgram
	case habit.Reach:
		return fact.RuleReach
	case habit.Outbound:
		return fact.RuleOutbound
	case habit.Power:
		return fact.RulePower
	case habit.Door:
		return fact.RuleDoors
	case habit.Port:
		return fact.RuleOutbound
	}
	return ""
}

func (s *Sensor) onProgram(k kernel.Fact, f fact.Fact) {
	f.Kind = fact.ProgramStarted
	f.Program = &fact.Program{Path: k.Path, Args: redact.Args(k.Args)}
	if k.Name != "" {
		f.Program.Path += " " + k.Name
	}
	add := func(reason fact.Reason) { f.Program.Reasons = append(f.Program.Reasons, reason) }
	if f.Author.Kind == fact.Stranger {
		if f.Rule == fact.RuleStranger {
			add(fact.GainsRoot)
		}
		s.recordOnce(repeatKey(f), f)
		return
	}
	for _, reason := range []struct {
		bit  uint32
		name fact.Reason
	}{
		{kernel.ProgramNew, fact.NewProgram}, {kernel.ProgramInMemory, fact.InMemory},
		{kernel.ProgramChanged, fact.NotInImage}, {kernel.ProgramOnNetwork, fact.OnNetwork},
	} {
		if k.Detail&reason.bit != 0 {
			add(reason.name)
		}
	}
	switch {
	case k.Service&kernel.HabitViaRuntime != 0:
		add(fact.OnRequest)
	case k.Service&kernel.HabitStartup != 0:
		add(fact.AtStartup)
	}
	if r := s.running[k.Author.Origin]; r != nil && r.container != nil && isClosedJob(*r.container) {
		add(fact.InJob)
	}
	if f.Author.Kind == fact.System {
		return
	}
	news := s.observe(context.Background(), k, f)
	// A command somebody ran in a container is theirs, not the container's.
	if f.Program.Has(fact.OnRequest) {
		if asker, found := s.askerAt(k.At, 5*time.Second); found {
			f.Author = asker
			s.recordOnce(repeatKey(f), f)
			return
		}
	}
	if news != habit.NowLearned {
		s.recordOnce(repeatKey(f), f)
	}
}

// signals by number, as they are on every Linux system Vigil runs on.
var signals = map[uint32]string{
	1: "SIGHUP", 2: "SIGINT", 3: "SIGQUIT", 6: "SIGABRT", 9: "SIGKILL", 10: "SIGUSR1", 12: "SIGUSR2",
	13: "SIGPIPE", 15: "SIGTERM", 18: "SIGCONT", 19: "SIGSTOP", 20: "SIGTSTP",
}

func signalName(number uint32) string {
	if name, ok := signals[number]; ok {
		return name
	}
	return "a signal"
}

// askerAt returns who had a runtime do something at a time, looking back a
// little. With several who could have, the answer is only probable.
func (s *Sensor) askerAt(at, within time.Duration) (fact.Author, bool) {
	askers, err := s.Kernel.Askers()
	if err != nil {
		s.try("find out who asked", err)
		return fact.Author{}, false
	}
	var found []kernel.Asker
	for _, asker := range askers {
		// The kernel notes the request a moment before the runtime acts.
		if asker.At <= at+time.Second && at-asker.At <= within && !s.isRuntime(asker.Author) {
			found = append(found, asker)
		}
	}
	if len(found) == 0 {
		return fact.Author{}, false
	}
	author := s.authorOf(context.Background(), found[0].Author, "")
	author.Via = "docker"
	author.Probably = len(found) > 1
	return author, true
}

// isRuntime reports whether an asker is the runtime talking to itself.
func (s *Sensor) isRuntime(a kernel.Author) bool {
	r := s.running[a.Origin]
	return r != nil && r.group.Kind == groups.Unit && r.flags&kernel.ServiceRuntime != 0
}
