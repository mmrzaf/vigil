// Package habit keeps what each service normally does.
package habit

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/mmrzaf/vigil/internal/fact"
)

// Kind is the kind of thing a service does.
type Kind string

const (
	Program  Kind = "program"
	Reach    Kind = "reach"
	Outbound Kind = "outbound"
	Power    Kind = "power"
	Door     Kind = "door"
	Port     Kind = "port"
)

// Phase is the part of a service's life a program habit belongs to. A startup
// script must not make a shell normal for the days that follow, and neither
// must a health check.
type Phase string

const (
	Running   Phase = ""
	Startup   Phase = "at-startup"
	OnRequest Phase = "on-request"
)

// Habit is one thing a service does.
type Habit struct {
	Kind  Kind
	What  string
	Phase Phase
}

// String returns the form the owner types and the journal keeps:
// "program:/usr/bin/curl", "program@at-startup:/bin/sh", "outbound".
func (h Habit) String() string {
	name := string(h.Kind)
	if h.Phase != Running {
		name += "@" + string(h.Phase)
	}
	if h.What == "" {
		return name
	}
	return name + ":" + h.What
}

// Parse reads the form String returns.
func Parse(text string) (Habit, error) {
	name, what, _ := strings.Cut(text, ":")
	kind, phase, _ := strings.Cut(name, "@")
	h := Habit{Kind: Kind(kind), What: what, Phase: Phase(phase)}
	switch h.Kind {
	case Program:
		if !strings.HasPrefix(what, "/") {
			return Habit{}, errors.New("a program habit needs a full path, such as program:/usr/bin/curl")
		}
	case Reach, Power, Door, Port:
		if what == "" {
			return Habit{}, fmt.Errorf("a %s habit needs to say which, such as %s:docker", h.Kind, h.Kind)
		}
	case Outbound:
		if what != "" {
			return Habit{}, errors.New("outbound takes nothing after it")
		}
	default:
		return Habit{}, fmt.Errorf("there is no habit %q; use program, reach, outbound, power, door or port", kind)
	}
	if !slices.Contains([]Phase{Running, Startup, OnRequest}, h.Phase) || (h.Phase != Running && h.Kind != Program) {
		return Habit{}, fmt.Errorf("%q is not a part of a service's life", phase)
	}
	return h, nil
}

// Of returns the habit a service's action would be, and whether it is the
// kind of action that can be one.
func Of(f fact.Fact) (Habit, bool) {
	if f.Author.Kind != fact.Service && f.Author.Kind != fact.Robot {
		return Habit{}, false
	}
	switch {
	case f.Kind == fact.ProgramStarted && f.Program != nil && f.Rule != fact.RuleShell:
		h := Habit{Kind: Program, What: f.Program.Path}
		if f.Program.Has(fact.OnRequest) {
			h.Phase = OnRequest
		} else if f.Program.Has(fact.AtStartup) {
			h.Phase = Startup
		}
		return h, true
	case f.Kind == fact.SocketReached && f.Socket != nil && f.Socket.Class != fact.VigilSock:
		return Habit{Kind: Reach, What: string(f.Socket.Class)}, true
	case f.Kind == fact.WentOut:
		return Habit{Kind: Outbound}, true
	case f.Kind == fact.PowerUsed && f.Power != "":
		return Habit{Kind: Power, What: f.Power}, true
	case f.Kind == fact.DoorChanged && f.Door != nil && f.Door.Class != fact.Self && f.Door.Class != fact.Config:
		return Habit{Kind: Door, What: string(f.Door.Class)}, true
	case f.Kind == fact.PortOpened && f.Network != nil && f.Network.Public:
		return Habit{Kind: Port, What: fmt.Sprintf("%d/%s", f.Network.Port, f.Network.Protocol)}, true
	}
	return Habit{}, false
}

// Ordinary reports whether an action may become a habit by itself. What gives
// a service power over the host, or is how a break-in looks, needs the owner's
// word even while everything else is being learned.
func Ordinary(f fact.Fact) bool {
	switch f.Kind {
	case fact.ProgramStarted:
		return f.Rule != fact.RuleShell && f.Program != nil && !slices.ContainsFunc(f.Program.Reasons, IsOdd) && !IsFirstShell(f)
	case fact.WentOut, fact.PortOpened:
		return true
	case fact.SocketReached:
		return f.Socket != nil && f.Socket.Class == fact.Bus
	}
	return false
}

// IsFirstShell reports whether a service that is up and running started a
// shell it has not used before. Many services do that by design, and it is
// also the first thing an intruder does. A job that nobody can reach from
// outside has no way in for one, and running programs is what it is for.
func IsFirstShell(f fact.Fact) bool {
	return f.Kind == fact.ProgramStarted && f.Program != nil && f.Program.IsShell() && f.Program.Has(fact.NewProgram) &&
		!f.Program.Has(fact.AtStartup) && !f.Program.Has(fact.OnRequest) && !f.Program.Has(fact.InJob)
}

// IsOdd reports whether something about a program start does not come with
// being used to the program.
func IsOdd(reason fact.Reason) bool {
	return reason == fact.InMemory || reason == fact.NotInImage || reason == fact.OnNetwork
}

// OfDeployer reports whether a habit is part of what deploying takes.
func OfDeployer(h Habit) bool {
	switch h.Kind {
	case Program, Outbound:
		return true
	case Reach:
		return h.What == string(fact.Docker)
	case Door:
		return h.What == string(fact.Deploys)
	case Power, Port:
	}
	return false
}

// needsWord reports whether a habit is only learned with the owner's word
// once the first day is over.
func needsWord(h Habit) bool {
	switch h.Kind {
	case Reach:
		return h.What != string(fact.Bus)
	case Door, Power:
		return true
	case Program:
		return (&fact.Program{Path: h.What}).IsShell()
	case Outbound, Port:
	}
	return false
}

// Suspicious reports whether an action is how a break-in looks. It never
// becomes a habit without the owner's word, not even on the first day.
func Suspicious(f fact.Fact) bool {
	return f.Rule == fact.RuleShell || f.Rule == fact.RuleSelf ||
		(f.Program != nil && (f.Program.Has(fact.InMemory) || f.Program.Has(fact.NotInImage)))
}

// State says how sure a habit is.
type State string

const (
	// Learned habits were seen while learning was allowed.
	Learned State = "learned"
	// Allowed habits have the owner's word.
	Allowed State = "allowed"
	// Waiting things were seen and need the owner's word.
	Waiting State = "waiting"
)

// Use is what is known about one habit of one service.
type Use struct {
	State State     `json:"state"`
	First time.Time `json:"first"`
	Last  time.Time `json:"last"`
	Times int       `json:"times"`
	// Accepted are the oddities of a program that come with the habit.
	Accepted []fact.Reason `json:"accepted,omitempty"`
}

// Service is one service's habits.
type Service struct {
	Name  string          `json:"name"`
	Since time.Time       `json:"since"`
	Image string          `json:"image,omitempty"`
	Until time.Time       `json:"settling_until,omitzero"`
	Uses  map[string]*Use `json:"uses"`
}

// SettlingTime is how long a service may learn ordinary habits after it is
// new or was deployed.
const SettlingTime = time.Hour

// Ledger is the habits of every service on a host. The zero value is empty.
type Ledger struct {
	Services map[string]*Service `json:"services"`
}

// Service returns a service's habits, starting them if it is new.
func (l *Ledger) Service(name string, at time.Time) *Service {
	if s := l.Services[name]; s != nil {
		return s
	}
	if l.Services == nil {
		l.Services = map[string]*Service{}
	}
	s := &Service{Name: name, Since: at, Until: at.Add(SettlingTime), Uses: map[string]*Use{}}
	l.Services[name] = s
	return s
}

// Started records that a service runs a given image. A different one begins a
// new settling time and is reported.
func (l *Ledger) Started(name, image string, at time.Time) (changed bool) {
	s := l.Service(name, at)
	if s.Image == image {
		return false
	}
	changed = s.Image != ""
	s.Image = image
	if changed {
		s.Until = at.Add(SettlingTime)
	}
	return changed
}

// Settling reports whether a service may still learn ordinary habits.
func (s *Service) Settling(at time.Time) bool { return at.Before(s.Until) }

// News is what observing an action changed.
type News string

const (
	// Nothing new: the habit was known.
	Nothing News = ""
	// NowLearned is a habit that was just learned.
	NowLearned News = "learned"
	// NowWaiting is something that now needs the owner's word.
	NowWaiting News = "waiting"
)

// Observe records an action of a service. While learning, ordinary actions
// become habits.
func (l *Ledger) Observe(f fact.Fact, at time.Time, learning bool) News {
	h, ok := Of(f)
	if !ok {
		return Nothing
	}
	s := l.Service(f.Author.Name, at)
	var odd []fact.Reason
	if f.Program != nil {
		for _, reason := range f.Program.Reasons {
			if IsOdd(reason) {
				odd = append(odd, reason)
			}
		}
	}
	if h.Phase == Startup && len(odd) == 0 && s.Has(Habit{Kind: h.Kind, What: h.What}) {
		return Nothing
	}
	use := s.Uses[h.String()]
	if use == nil {
		use = &Use{First: at, State: Waiting}
		if Ordinary(f) && (learning || s.Settling(at)) {
			use.State = Learned
		}
		use.Accepted = odd
		use.Last, use.Times = at, 1
		s.Uses[h.String()] = use
		if use.State == Learned {
			return NowLearned
		}
		return NowWaiting
	}
	use.Last = at
	use.Times++
	if use.State == Waiting && Ordinary(f) && (learning || s.Settling(at)) {
		use.State = Learned
		return NowLearned
	}
	// A known program that suddenly runs from memory is news again, unless the
	// owner accepted it that way.
	for _, reason := range odd {
		if use.State == Learned && !slices.Contains(use.Accepted, reason) {
			use.State = Waiting
			use.Accepted = append(use.Accepted, reason)
			return NowWaiting
		}
	}
	return Nothing
}

// Has reports whether something is a habit the kernel should let through.
// What a service does while it runs it may also do while it starts: a job
// that comes every night comes right after a restart too, now and then.
func (s *Service) Has(h Habit) bool {
	if use := s.Uses[h.String()]; use != nil && use.State != Waiting {
		return true
	}
	if h.Phase != Startup {
		return false
	}
	h.Phase = Running
	return s.Has(h)
}

// Allow records the owner's word for a habit. A program is allowed in every
// phase, because the owner thinks of programs and not of phases.
func (l *Ledger) Allow(name string, h Habit, at time.Time) {
	s := l.Service(name, at)
	phases := []Phase{h.Phase}
	if h.Kind == Program && h.Phase == Running {
		phases = []Phase{Running, Startup, OnRequest}
	}
	for _, phase := range phases {
		h.Phase = phase
		use := s.Uses[h.String()]
		if use == nil {
			use = &Use{First: at, Last: at}
			s.Uses[h.String()] = use
		}
		use.State = Allowed
	}
}

// Forget removes a habit, so that the next time counts as the first.
func (l *Ledger) Forget(name string, h Habit) {
	s := l.Services[name]
	if s == nil {
		return
	}
	for _, phase := range []Phase{h.Phase, Startup, OnRequest} {
		if h.Phase == Running || phase == h.Phase {
			delete(s.Uses, Habit{Kind: h.Kind, What: h.What, Phase: phase}.String())
		}
	}
}

// Learn makes a habit of something without the owner naming it.
func (l *Ledger) Learn(name string, h Habit, at time.Time) {
	s := l.Service(name, at)
	use := s.Uses[h.String()]
	if use == nil {
		use = &Use{First: at, Last: at}
		s.Uses[h.String()] = use
	}
	use.State = Learned
}

// StopDeploying forgets what a service may only do as a deployer, and returns
// it. What the owner allowed by name stays, and so do its ordinary habits.
func (l *Ledger) StopDeploying(name string) []Habit {
	s := l.Services[name]
	if s == nil {
		return nil
	}
	var gone []Habit
	for text, use := range s.Uses {
		if h, err := Parse(text); err == nil && use.State != Allowed && OfDeployer(h) && needsWord(h) {
			delete(s.Uses, text)
			gone = append(gone, h)
		}
	}
	slices.SortFunc(gone, func(a, b Habit) int { return strings.Compare(a.String(), b.String()) })
	return gone
}

// Forgotten is how a host's journal says that a habit counts no longer.
func Forgotten(service string, h Habit) string { return "habit.forget " + service + " " + h.String() }

// ForgottenBy reports whether such a line is about a habit. Forgetting a
// program forgets it in every phase.
func (h Habit) ForgottenBy(service, line string) bool {
	always := h
	always.Phase = Running
	return line == Forgotten(service, h) || line == Forgotten(service, always)
}

// Item is one habit of one service, for listing.
type Item struct {
	Service string
	Habit   Habit
	Use     Use
}

// List returns the habits that match, ordered by service and habit.
func (l *Ledger) List(match func(Item) bool) []Item {
	var items []Item
	for name, service := range l.Services {
		for text, use := range service.Uses {
			h, err := Parse(text)
			if err != nil {
				continue
			}
			item := Item{Service: name, Habit: h, Use: *use}
			if match == nil || match(item) {
				items = append(items, item)
			}
		}
	}
	slices.SortFunc(items, func(a, b Item) int {
		return strings.Compare(a.Service+"\x00"+a.Habit.String(), b.Service+"\x00"+b.Habit.String())
	})
	return items
}
