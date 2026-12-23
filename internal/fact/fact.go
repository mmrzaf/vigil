// Package fact defines what a host records: one thing that happened, or was
// refused, and who did it.
package fact

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"
)

// Kind is the kind of thing that happened.
type Kind string

const (
	// Reported by the kernel.
	DoorChanged    Kind = "door.changed"
	ProgramStarted Kind = "program.started"
	SocketReached  Kind = "socket.reached"
	WentOut        Kind = "network.out"
	PowerUsed      Kind = "power.used"
	ProcessTouched Kind = "process.touched"
	FileWritten    Kind = "file.written"
	FileRead       Kind = "file.read"
	PortOpened     Kind = "port.opened"
	NamespaceMade  Kind = "namespace.made"

	// Found by looking at the host.
	PortClosed       Kind = "port.closed"
	ContainerStarted Kind = "container.started"
	ContainerRemoved Kind = "container.removed"
	PackagesChanged  Kind = "packages.changed"

	// About logins.
	LoginStarted Kind = "login.started"
	LoginEnded   Kind = "login.ended"
	LoginsFailed Kind = "logins.failed"

	// About Vigil itself.
	SensorStarted  Kind = "sensor.started"
	SensorStopping Kind = "sensor.stopping"
	SensorBlind    Kind = "sensor.blind"
	JournalDamaged Kind = "journal.damaged"
	HabitLearned   Kind = "habit.learned"
	RuleSet        Kind = "rule.set"
	AnswerApplied  Kind = "answer.applied"
	AnswerRefused  Kind = "answer.refused"
	StoryFrozen    Kind = "story.frozen"
	StoryThawed    Kind = "story.thawed"
	StoryUndone    Kind = "story.undone"
	HostSurveyed   Kind = "host.surveyed"
)

// Outcome says whether the thing happened.
type Outcome string

const (
	Seen        Outcome = "seen"
	WouldRefuse Outcome = "would-refuse"
	Refused     Outcome = "refused"
)

// Rule names a kind of refusal.
type Rule string

const (
	RuleStranger Rule = "stranger"
	RuleShell    Rule = "shell"
	RuleProgram  Rule = "program"
	RuleDoors    Rule = "doors"
	RuleReach    Rule = "reach"
	RuleOutbound Rule = "outbound"
	RulePower    Rule = "power"
	RuleSelf     Rule = "self"
)

// Rules lists every rule in the order they are shown.
var Rules = []Rule{RuleStranger, RuleShell, RuleProgram, RuleDoors, RuleReach, RuleOutbound, RulePower, RuleSelf}

// AuthorKind says who someone acts for.
type AuthorKind string

const (
	Owner    AuthorKind = "owner"
	Stranger AuthorKind = "stranger"
	Robot    AuthorKind = "robot"
	Service  AuthorKind = "service"
	System   AuthorKind = "system"
	// Unknown is the author of a change nobody saw being made.
	Unknown AuthorKind = "unknown"
)

// Author is who did it.
type Author struct {
	Kind AuthorKind `json:"kind"`
	// Name is what the owner calls it: a key's name, a unit, a container.
	Name string `json:"name,omitempty"`
	// Origin tells one login, or one run of a service, from another.
	Origin string `json:"origin,omitempty"`
	// Via is the trusted process that did it on the author's request, such as
	// Docker.
	Via string `json:"via,omitempty"`
	// Probably is set when the author was inferred and not observed.
	Probably bool `json:"probably,omitempty"`
}

// Step is a process between the action and its origin, nearest first.
type Step struct {
	PID     uint32 `json:"pid"`
	UID     uint32 `json:"uid"`
	Program string `json:"program"`
}

// DoorClass says what a door decides.
type DoorClass string

const (
	Keys      DoorClass = "keys"
	Accounts  DoorClass = "accounts"
	Sudo      DoorClass = "sudo"
	LoginRule DoorClass = "login"
	Units     DoorClass = "units"
	Jobs      DoorClass = "jobs"
	Programs  DoorClass = "programs"
	Libraries DoorClass = "libraries"
	Startup   DoorClass = "startup"
	Deploys   DoorClass = "deploys"
	Boot      DoorClass = "boot"
	Sources   DoorClass = "sources"
	Firewall  DoorClass = "firewall"
	Config    DoorClass = "config"
	Setuid    DoorClass = "setuid"
	Self      DoorClass = "vigil"
)

// Change says what happened to a door.
type Change string

const (
	Added    Change = "added"
	Modified Change = "modified"
	Removed  Change = "removed"
	Moved    Change = "moved"
	// Untouched is a door someone went for that is as it was, or is again.
	Untouched Change = "untouched"
)

// Door is a changed door.
type Door struct {
	Class  DoorClass `json:"class"`
	Change Change    `json:"change"`
	Path   string    `json:"path"`
	From   string    `json:"from,omitempty"`
	// Before and After are the digests of the content, so that a version can
	// be found and a later change is never overwritten. Empty means absent.
	Before string `json:"before,omitempty"`
	After  string `json:"after,omitempty"`
	// Details name what changed inside: a key, an account, a rule.
	Details []Detail `json:"details,omitempty"`
}

// What a detail is about.
type What string

const (
	KeyDetail     What = "key"
	AccountDetail What = "account"
	MemberDetail  What = "member"
	SudoDetail    What = "sudo rule"
	UnitDetail    What = "unit"
	JobDetail     What = "job"
	SetuidDetail  What = "setuid"
	SettingDetail What = "setting"
	// WeakerDetail is a login setting that lets more people in than before.
	WeakerDetail  What = "weaker setting"
	PreloadDetail What = "preloaded library"
	ModeDetail    What = "rights"
	// Accounts and memberships that open no way in.
	ServiceAccount What = "service account"
	GroupMember    What = "group member"
)

// Detail is one item inside a door.
type Detail struct {
	Change Change `json:"change"`
	What   What   `json:"what"`
	Name   string `json:"name"`
	Extra  string `json:"extra,omitempty"`
}

// Reason says why a program start stood out.
type Reason string

const (
	NewProgram Reason = "new"
	InMemory   Reason = "in-memory"
	NotInImage Reason = "not-in-image"
	OnNetwork  Reason = "on-network"
	GainsRoot  Reason = "gains-root"
	AtStartup  Reason = "at-startup"
	OnRequest  Reason = "on-request"
)

// Program is a program that was started.
type Program struct {
	Path    string   `json:"path"`
	Args    []string `json:"args,omitempty"`
	Reasons []Reason `json:"reasons,omitempty"`
}

// Has reports whether a reason applies.
func (p *Program) Has(reason Reason) bool {
	for _, r := range p.Reasons {
		if r == reason {
			return true
		}
	}
	return false
}

// Network is the other end of a connection, or a listening port.
type Network struct {
	Address  string `json:"address"`
	Port     uint16 `json:"port"`
	Protocol string `json:"protocol"`
	// Public is set for a port that can be reached from outside the host.
	Public bool `json:"public,omitempty"`
	// Program is what listens on it.
	Program string `json:"program,omitempty"`
}

// SocketClass says what a local socket gives access to.
type SocketClass string

const (
	Docker     SocketClass = "docker"
	Containerd SocketClass = "containerd"
	Systemd    SocketClass = "systemd"
	Bus        SocketClass = "bus"
	VigilSock  SocketClass = "vigil"
	OtherSock  SocketClass = "other"
)

// Socket is a local socket that was reached.
type Socket struct {
	Class SocketClass `json:"class"`
	Path  string      `json:"path,omitempty"`
}

// Target is a process another one acted on.
type Target struct {
	Program string `json:"program"`
	Signal  string `json:"signal,omitempty"`
}

// Login is a login over SSH or at the console.
type Login struct {
	User    string `json:"user"`
	Address string `json:"address,omitempty"`
	// Key is the fingerprint of the key, and KeyName what the owner calls it.
	Key     string `json:"key,omitempty"`
	KeyName string `json:"key_name,omitempty"`
	Method  string `json:"method,omitempty"`
	// Why says what decided the author.
	Why LoginReason `json:"why,omitempty"`
	// Failures counts failed attempts from the same address in the last day.
	Failures int `json:"failures,omitempty"`
}

// LoginReason says why a login got its author.
type LoginReason string

const (
	KnownPlace     LoginReason = "known-place"
	BesideLaptop   LoginReason = "beside-laptop"
	RobotKey       LoginReason = "robot-key"
	Console        LoginReason = "console"
	RecoveryCode   LoginReason = "recovery-code"
	ConfirmedLater LoginReason = "confirmed"
	UnknownKey     LoginReason = "unknown-key"
	UnknownPlace   LoginReason = "unknown-place"
	NoKey          LoginReason = "no-key"
	Unlabelled     LoginReason = "unlabelled"
	// BeforeVigil is a login that was already there when Vigil came.
	BeforeVigil LoginReason = "before-vigil"
	// BeforeOwner is a login from before the owner's first word reached the
	// host. It is judged again when that arrives.
	BeforeOwner LoginReason = "before-owner"
)

// Container is a container that started or went away.
type Container struct {
	Name  string `json:"name"`
	Image string `json:"image"`
	// ImageID is the image's digest. Tags move; digests do not.
	ImageID  string `json:"image_id"`
	Previous string `json:"previous,omitempty"`
	// Revision is the source revision the image says it was built from.
	Revision string `json:"revision,omitempty"`
	// Access lists what gives the container power over the host, and Gained
	// the part of it that is new.
	Access []string `json:"access,omitempty"`
	Gained []string `json:"gained,omitempty"`
	Ports  []string `json:"ports,omitempty"`
}

// Package is a package that was installed, upgraded or removed.
type Package struct {
	Name   string `json:"name"`
	Before string `json:"before,omitempty"`
	After  string `json:"after,omitempty"`
}

// Inventory is who can get into a host, as its sensor found it.
type Inventory struct {
	Keys       []HeldKey `json:"keys,omitempty"`
	Accounts   []Held    `json:"accounts,omitempty"`
	Ports      []Held    `json:"ports,omitempty"`
	Containers []Held    `json:"containers,omitempty"`
}

// HeldKey is a key that opens an account.
type HeldKey struct {
	Account     string `json:"account"`
	Name        string `json:"name"`
	Fingerprint string `json:"fingerprint"`
	// Limited is the only program the key may run, when there is one.
	Limited string `json:"limited,omitempty"`
}

// Held is something else that lets people in.
type Held struct {
	Name  string `json:"name"`
	About string `json:"about,omitempty"`
	// Odd says what is unusual about it.
	Odd string `json:"odd,omitempty"`
}

// Fact is one entry in a host's journal.
type Fact struct {
	Kind    Kind    `json:"kind"`
	Outcome Outcome `json:"outcome,omitempty"`
	Rule    Rule    `json:"rule,omitempty"`
	Author  Author  `json:"author"`
	Steps   []Step  `json:"steps,omitempty"`

	Door      *Door      `json:"door,omitempty"`
	Program   *Program   `json:"program,omitempty"`
	Network   *Network   `json:"network,omitempty"`
	Socket    *Socket    `json:"socket,omitempty"`
	Target    *Target    `json:"target,omitempty"`
	Login     *Login     `json:"login,omitempty"`
	Container *Container `json:"container,omitempty"`
	Packages  []Package  `json:"packages,omitempty"`
	Inventory *Inventory `json:"inventory,omitempty"`

	// Power is the name of a capability or of a guarded kernel facility.
	Power string `json:"power,omitempty"`
	// Path is the file a stranger read or wrote.
	Path string `json:"path,omitempty"`
	// Story is the story an answer was about.
	Story string `json:"story,omitempty"`
	// Count is how many times it happened, when that is more than once.
	Count int `json:"count,omitempty"`
	// Text carries what fits nowhere else, for people to read.
	Text string `json:"text,omitempty"`
	// Loose marks a change that a rescan found and no event explains.
	Loose bool `json:"loose,omitempty"`
}

// Limits on what a journal may contain. A stolen host signs its own journal,
// so the other nodes check.
const (
	maxBody   = 32 << 10
	maxText   = 1024
	maxPieces = 512
)

// Encode returns the fact as it is kept in a journal, with over-long text cut.
func (f Fact) Encode() (json.RawMessage, error) {
	f.trim()
	body, err := json.Marshal(f)
	if err != nil {
		return nil, fmt.Errorf("encode a fact: %w", err)
	}
	if len(body) > maxBody {
		return nil, fmt.Errorf("a %s fact has %d bytes; the limit is %d", f.Kind, len(body), maxBody)
	}
	return body, nil
}

// Decode reads a fact from a journal and refuses one outside the limits.
func Decode(body []byte) (Fact, error) {
	if len(body) > maxBody {
		return Fact{}, errors.New("the fact is too large")
	}
	var f Fact
	if err := json.Unmarshal(body, &f); err != nil {
		return Fact{}, fmt.Errorf("decode a fact: %w", err)
	}
	if f.Kind == "" || f.Author.Kind == "" {
		return Fact{}, errors.New("the fact has no kind or no author")
	}
	f.trim()
	return f, nil
}

func (f *Fact) trim() {
	cut := func(texts ...*string) {
		for _, text := range texts {
			*text = Cut(*text, maxText)
		}
	}
	cut(&f.Author.Name, &f.Author.Origin, &f.Author.Via, &f.Power, &f.Path, &f.Text, &f.Story)
	f.Steps = limit(f.Steps)
	f.Packages = limit(f.Packages)
	for i := range f.Steps {
		cut(&f.Steps[i].Program)
	}
	if d := f.Door; d != nil {
		d.Details = limit(d.Details)
		cut(&d.Path, &d.From)
		for i := range d.Details {
			cut(&d.Details[i].Name, &d.Details[i].Extra)
		}
	}
	if p := f.Program; p != nil {
		p.Args = limit(p.Args)
		cut(&p.Path)
		for i := range p.Args {
			cut(&p.Args[i])
		}
	}
	if i := f.Inventory; i != nil {
		i.Keys, i.Accounts, i.Ports, i.Containers = limit(i.Keys), limit(i.Accounts), limit(i.Ports), limit(i.Containers)
		for k := range i.Keys {
			cut(&i.Keys[k].Account, &i.Keys[k].Name, &i.Keys[k].Fingerprint, &i.Keys[k].Limited)
		}
		for _, list := range [][]Held{i.Accounts, i.Ports, i.Containers} {
			for k := range list {
				cut(&list[k].Name, &list[k].About, &list[k].Odd)
			}
		}
	}
	if l := f.Login; l != nil {
		cut(&l.User, &l.Address, &l.Key, &l.KeyName, &l.Method)
	}
	if c := f.Container; c != nil {
		c.Access, c.Gained, c.Ports = limit(c.Access), limit(c.Gained), limit(c.Ports)
		cut(&c.Name, &c.Image, &c.ImageID, &c.Previous, &c.Revision)
	}
}

func limit[T any](list []T) []T {
	if len(list) > maxPieces {
		return list[:maxPieces]
	}
	return list
}

// Cut shortens text to at most limit bytes without splitting a character.
func Cut(text string, limit int) string {
	if len(text) <= limit {
		return text
	}
	const mark = "…"
	end := limit - len(mark)
	for end > 0 && !utf8.RuneStart(text[end]) {
		end--
	}
	return text[:end] + mark
}

// Plain makes text from outside safe to print: control characters, which can
// rewrite a terminal, and direction marks, which can disguise a path, are
// shown instead of obeyed.
func Plain(text string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r == utf8.RuneError, r < ' ', r >= 0x7f && r < 0xa0:
			return '�'
		case r >= 0x200b && r <= 0x200f, r >= 0x202a && r <= 0x202e, r >= 0x2066 && r <= 0x2069, r == 0xfeff:
			return '�'
		}
		return r
	}, text)
}
