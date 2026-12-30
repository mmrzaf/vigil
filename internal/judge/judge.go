// Package judge decides what a fact deserves: silence, a silent message or a
// message that makes a sound.
package judge

import (
	"slices"

	"github.com/mmrzaf/vigil/internal/fact"
	"github.com/mmrzaf/vigil/internal/habit"
)

// Verdict says how much a fact matters, from least to most.
type Verdict int

const (
	Quiet Verdict = iota
	Notice
	Page
)

func (v Verdict) String() string {
	switch v {
	case Notice:
		return "notice"
	case Page:
		return "page"
	}
	return "quiet"
}

// Judgement is a verdict and the reason for it.
type Judgement struct {
	Verdict Verdict
	// Code names the line of the table that decided.
	Code string
	// Why says it for people.
	Why string
}

// Line is one line of the table. The first that matches a fact decides.
type Line struct {
	Code    string
	Verdict Verdict
	Why     string
	Match   func(fact.Fact) bool
}

// failuresThatMatter is how many failed attempts from an address make a login
// from it suspicious even with an approved key.
const failuresThatMatter = 10

// Of judges one fact.
func Of(f fact.Fact) Judgement {
	for _, line := range Table {
		if line.Match(f) {
			return Judgement{Verdict: line.Verdict, Code: line.Code, Why: line.Why}
		}
	}
	return Judgement{Verdict: Quiet, Code: "ordinary", Why: "Nothing about this stands out."}
}

// Table is every judgement Vigil makes, in the order it is made.
var Table = []Line{
	// About Vigil itself.
	{"journal-damaged", Page, "The record on this host was damaged or changed.", kind(fact.JournalDamaged)},
	{"rules-rest", Page, "Armed rules let everything through until you act.", kind(fact.RulesRest)},
	{"answer-refused", Page, "Something pretended to speak for the owner.", kind(fact.AnswerRefused)},
	{"vigil-attacked", Page, "Someone interfered with Vigil itself.", func(f fact.Fact) bool {
		return !trusted(f) && (f.Rule == fact.RuleSelf || (f.Door != nil && f.Door.Class == fact.Self))
	}},
	{"vigil-stopped", Notice, "Vigil was stopped on purpose.", kind(fact.SensorStopping)},
	{"vigil-blind", Notice, "More happened than Vigil could record.", kind(fact.SensorBlind)},
	{"disk-stalled", Notice, "The disk stopped answering. Everything on this host that writes had to wait, and while Vigil waits its rules let go after a minute.", kind(fact.DiskStalled)},

	// Logins.
	{"login-after-attempts", Page, "The login followed many failed attempts from the same address.", func(f fact.Fact) bool {
		return f.Kind == fact.LoginStarted && f.Author.Kind == fact.Stranger && f.Login != nil && f.Login.Failures >= failuresThatMatter
	}},
	{"unconfirmed-login", Notice, "An approved key was used from a place nobody has confirmed.", func(f fact.Fact) bool {
		return f.Kind == fact.LoginStarted && f.Login != nil && f.Login.Why == fact.UnknownPlace
	}},
	{"stranger-login", Page, "The login did not use an approved key.", func(f fact.Fact) bool {
		return f.Kind == fact.LoginStarted && f.Author.Kind == fact.Stranger
	}},
	{"already-there", Notice, "Someone was logged in before Vigil could tell who.", func(f fact.Fact) bool {
		return f.Kind == fact.LoginStarted && f.Login != nil && f.Login.Why == fact.BeforeVigil
	}},
	{"recovery-used", Notice, "The recovery code was used.", func(f fact.Fact) bool {
		return f.Kind == fact.LoginStarted && f.Login != nil && f.Login.Why == fact.RecoveryCode
	}},

	// Strangers.
	{"stranger-changed-door", Page, "A stranger went for something that decides who gets in or what runs.", func(f fact.Fact) bool {
		return by(f, fact.Stranger) && f.Kind == fact.DoorChanged
	}},
	{"stranger-wants-power", Page, "A stranger reached for control of the host.", func(f fact.Fact) bool {
		if !by(f, fact.Stranger) {
			return false
		}
		switch f.Kind {
		case fact.ProgramStarted:
			return f.Program != nil && f.Program.Has(fact.GainsRoot)
		case fact.SocketReached:
			return f.Socket != nil && slices.Contains(controlSockets, f.Socket.Class)
		case fact.PowerUsed:
			return slices.Contains(controlPowers, f.Power)
		case fact.NamespaceMade:
			return true
		}
		return false
	}},
	{"stranger-moves-on", Page, "A stranger tried to go on from here to another machine.", func(f fact.Fact) bool {
		return by(f, fact.Stranger) && f.Kind == fact.WentOut
	}},
	{"stranger-touches-others", Notice, "A stranger acted on files or processes that are not theirs.", func(f fact.Fact) bool {
		return by(f, fact.Stranger) && (f.Kind == fact.FileWritten || f.Kind == fact.ProcessTouched || f.Kind == fact.PortOpened)
	}},

	// Services.
	{"deploy-work", Quiet, "A service that deploys for you did its work.", func(f fact.Fact) bool {
		return serving(f) && f.Deploying && f.Outcome != fact.Refused
	}},
	{"shell-on-network", Page, "The service opened a shell that is wired to the network. That is how a break-in looks, and no service needs it.", func(f fact.Fact) bool {
		return f.Rule == fact.RuleShell
	}},
	{"foreign-program", Page, "The service ran a program that did not come with it.", func(f fact.Fact) bool {
		return serving(f) && f.Kind == fact.ProgramStarted && broke(f) && f.Program != nil &&
			(f.Program.Has(fact.InMemory) || f.Program.Has(fact.NotInImage))
	}},
	{"program-on-network", Page, "The service handed a connection to a program it does not normally use for that.", func(f fact.Fact) bool {
		return serving(f) && f.Kind == fact.ProgramStarted && broke(f) && f.Program != nil && f.Program.Has(fact.OnNetwork)
	}},
	{"first-shell", Page, "The service started a shell, which it had never done while it was running. It may be meant to, and it is also the first thing an intruder does.", func(f fact.Fact) bool {
		return serving(f) && habit.IsFirstShell(f)
	}},
	{"service-changed-door", Page, "A service went for something that decides who gets in or what runs.", func(f fact.Fact) bool {
		return serving(f) && f.Kind == fact.DoorChanged && broke(f)
	}},
	{"service-wants-control", Page, "A service reached for control of the host.", func(f fact.Fact) bool {
		return serving(f) && broke(f) && ((f.Kind == fact.SocketReached && f.Socket != nil && slices.Contains(controlSockets, f.Socket.Class)) ||
			f.Kind == fact.PowerUsed || f.Kind == fact.ProcessTouched)
	}},
	{"service-gave-control", Page, "A service started a container that can control the host.", func(f fact.Fact) bool {
		return serving(f) && f.Kind == fact.ContainerStarted && f.Container != nil && len(f.Container.Gained) > 0
	}},
	{"new-behavior-refused", Page, "The service was kept from something it had never done. Either someone is inside it, or Vigil is in its way.", func(f fact.Fact) bool {
		return serving(f) && f.Outcome == fact.Refused
	}},

	// Changes nobody saw being made.
	{"unseen-door", Page, "This changed while nobody was watching.", func(f fact.Fact) bool {
		return by(f, fact.Unknown) && f.Kind == fact.DoorChanged && f.Door != nil && f.Door.Class != fact.Config && f.Door.Class != fact.Deploys
	}},
	{"unseen-container", Page, "A container was changed and nobody is known to have asked for it.", func(f fact.Fact) bool {
		return by(f, fact.Unknown) && f.Kind == fact.ContainerStarted
	}},
	{"unseen-change", Notice, "This changed while nobody was watching.", func(f fact.Fact) bool {
		return by(f, fact.Unknown) && (f.Kind == fact.DoorChanged || f.Kind == fact.PackagesChanged)
	}},
	{"unseen-port", Page, "A port was opened to the outside and nothing explains it.", func(f fact.Fact) bool {
		return by(f, fact.Unknown) && f.Kind == fact.PortOpened && public(f)
	}},

	// Good authors, doing things worth knowing about.
	{"new-way-in", Notice, "There is a new way into this host.", func(f fact.Fact) bool {
		if f.Kind != fact.DoorChanged || f.Door == nil || !slices.Contains(waysIn, f.Door.Class) {
			return false
		}
		if len(f.Door.Details) == 0 {
			return f.Door.Change == fact.Added
		}
		return slices.ContainsFunc(f.Door.Details, func(d fact.Detail) bool {
			return d.Change != fact.Removed && slices.Contains(waysInDetails, d.What)
		})
	}},
	{"weaker-login", Notice, "Logging in became easier.", func(f fact.Fact) bool {
		return f.Kind == fact.DoorChanged && f.Door != nil && f.Door.Class == fact.LoginRule &&
			slices.ContainsFunc(f.Door.Details, func(d fact.Detail) bool { return d.What == fact.WeakerDetail })
	}},
	{"new-port-of-service", Page, "A service opened a port to the outside that it did not have before.", func(f fact.Fact) bool {
		return serving(f) && f.Kind == fact.PortOpened && public(f) && broke(f)
	}},
	{"new-public-port", Notice, "A port was opened to the outside.", func(f fact.Fact) bool {
		// A deployer opens ports for the containers it starts.
		return f.Kind == fact.PortOpened && public(f) && (!serving(f) || f.Author.Via != "")
	}},
	{"container-as-root", Notice, "A container was given control of the host.", func(f fact.Fact) bool {
		return f.Kind == fact.ContainerStarted && f.Container != nil && len(f.Container.Gained) > 0
	}},
}

var (
	controlSockets = []fact.SocketClass{fact.Docker, fact.Containerd, fact.Systemd, fact.LoginSock}
	controlPowers  = []string{
		"sys_admin", "sys_module", "sys_rawio", "sys_ptrace", "sys_boot", "mac_admin", "mac_override",
		"bpf", "perfmon", "net_admin", "sys_time", "setfcap", "mount", "terminal-input", "raw-disk", "kernel-settings", "control-groups",
	}
	waysIn        = []fact.DoorClass{fact.Keys, fact.Accounts, fact.Sudo, fact.Setuid}
	waysInDetails = []fact.What{fact.KeyDetail, fact.AccountDetail, fact.MemberDetail, fact.SudoDetail, fact.SetuidDetail}
)

func kind(k fact.Kind) func(fact.Fact) bool {
	return func(f fact.Fact) bool { return f.Kind == k }
}

func by(f fact.Fact, author fact.AuthorKind) bool { return f.Author.Kind == author }

func serving(f fact.Fact) bool { return by(f, fact.Service) || by(f, fact.Robot) }

func trusted(f fact.Fact) bool { return by(f, fact.Owner) || by(f, fact.System) }

// broke reports whether the action was not a habit.
func broke(f fact.Fact) bool { return f.Outcome == fact.Refused || f.Outcome == fact.WouldRefuse }

func public(f fact.Fact) bool { return f.Network != nil && f.Network.Public }
