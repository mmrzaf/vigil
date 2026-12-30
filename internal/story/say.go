package story

import (
	"fmt"
	"path"
	"strconv"
	"strings"

	"github.com/mmrzaf/vigil/internal/fact"
)

// Say returns one sentence that tells what happened, for people.
func Say(f fact.Fact) string {
	done, attempt := phrase(f)
	switch f.Outcome {
	case fact.Refused:
		return "Tried to " + attempt + ". Refused."
	case fact.WouldRefuse:
		return done + ". Once armed, this is refused."
	}
	return done + "."
}

// phrase returns the sentence for a thing done, and the words that follow
// "Tried to" when it was not.
func phrase(f fact.Fact) (done, attempt string) {
	switch f.Kind {
	case fact.DoorChanged:
		return phraseDoor(f.Door)
	case fact.ProgramStarted:
		return phraseProgram(f.Program)
	case fact.SocketReached:
		what := "a local socket"
		if f.Socket != nil {
			what = socketName(*f.Socket)
		}
		return "Reached " + what, "reach " + what
	case fact.WentOut:
		where := address(f.Network)
		return "Connected to " + where, "connect to " + where
	case fact.PowerUsed:
		what, ok := powerNames[f.Power]
		if !ok {
			what = "use the power " + quote(f.Power)
		}
		return "Used its power to " + what, what
	case fact.ProcessTouched:
		if f.Target == nil {
			return "Acted on another process", "act on another process"
		}
		if f.Target.Signal != "" {
			what := fmt.Sprintf("%s to %s", show(f.Target.Signal), show(f.Target.Program))
			return "Sent " + what, "send " + what
		}
		return "Attached to " + show(f.Target.Program), "attach to " + show(f.Target.Program)
	case fact.FileWritten:
		return "Wrote " + show(f.Path), "write " + show(f.Path)
	case fact.FileRead:
		return "Read " + show(f.Path), "read " + show(f.Path)
	case fact.NamespaceMade:
		return "Made a namespace of its own, often the first step of a kernel attack", "make a namespace of its own, often the first step of a kernel attack"
	case fact.PortOpened, fact.PortClosed:
		return phrasePort(f)
	case fact.ContainerStarted, fact.ContainerRemoved:
		return phraseContainer(f)
	case fact.PackagesChanged:
		return phrasePackages(f.Packages), "change packages"
	case fact.LoginStarted:
		return phraseLogin(f), "log in"
	case fact.LoginEnded:
		return "Logged out", "log out"
	case fact.LoginsFailed:
		return plural(f.Count, "failed login"), "log in"
	case fact.SensorStarted:
		return "Vigil started", "start Vigil"
	case fact.SensorStopping:
		return "Vigil was stopped", "stop Vigil"
	case fact.SensorBlind:
		return "Vigil missed " + plural(f.Count, "event"), "hide from Vigil"
	case fact.DiskStalled:
		return "The disk did not answer for " + show(f.Text), "hold up the disk"
	case fact.JournalDamaged:
		return "The journal on this host was damaged" + reason(f.Text), "damage the journal"
	case fact.HabitLearned:
		return "Learned that this is normal: " + show(f.Text), "learn"
	case fact.RuleSet:
		return "Changed a rule: " + show(f.Text), "change a rule"
	case fact.RulesRest:
		if f.Rule == fact.RuleStranger {
			return "Strangers are not refused, because nobody can tell who logs in" + reason(f.Text), "let the rules go"
		}
		return "Services are not held to what is normal" + reason(f.Text), "let the rules go"
	case fact.AnswerApplied:
		return "Applied your answer: " + show(f.Text), "apply an answer"
	case fact.AnswerRefused:
		return "Refused an answer that you did not sign" + reason(f.Text), "answer in your name"
	case fact.StoryFrozen:
		return "Paused everything this author runs", "pause this author"
	case fact.StoryThawed:
		return "Let this author's processes go on", "let this author go on"
	case fact.StoryUndone:
		return "Put back what this author changed" + reason(f.Text), "put back what this author changed"
	case fact.HostSurveyed:
		return "Looked over the whole host" + reason(f.Text), "look over the host"
	case fact.HostProved:
		return "Compared the host with its packages", "compare the host with its packages"
	}
	return "Did something this version of Vigil does not know: " + show(string(f.Kind)), "do something unknown"
}

func phraseDoor(d *fact.Door) (done, attempt string) {
	if d == nil {
		return "Changed something that decides who gets in", "change what decides who gets in"
	}
	if len(d.Details) > 0 {
		first := phraseDetail(d.Details[0])
		if more := len(d.Details) - 1; more > 0 {
			first += fmt.Sprintf(" and %d more", more)
		}
		return first, "change " + show(d.Path)
	}
	where := show(d.Path)
	if class := ClassName(d.Class); class != "" {
		where += " (" + class + ")"
	}
	switch d.Change {
	case fact.Added:
		return "Created " + where, "create " + where
	case fact.Removed:
		return "Removed " + where, "remove " + where
	case fact.Untouched:
		return "Opened " + where + " for writing; it is as it was", "write to " + where
	case fact.Moved:
		return fmt.Sprintf("Moved %s to %s", show(d.From), where), fmt.Sprintf("move %s to %s", show(d.From), where)
	}
	return "Changed " + where, "change " + where
}

func phraseDetail(d fact.Detail) string {
	verb := map[fact.Change]string{fact.Added: "Added", fact.Removed: "Removed", fact.Modified: "Changed"}[d.Change]
	if verb == "" {
		verb = "Changed"
	}
	extra := func(before, after string) string {
		if d.Extra == "" {
			return ""
		}
		return before + show(d.Extra) + after
	}
	switch d.What {
	case fact.KeyDetail:
		return verb + " SSH key " + quote(d.Name) + extra(" for ", "")
	case fact.AccountDetail:
		return verb + " account " + show(d.Name) + extra(" (", ")")
	case fact.MemberDetail:
		if d.Change == fact.Removed {
			return verb + " " + show(d.Name) + extra(" from the group ", "")
		}
		return verb + " " + show(d.Name) + extra(" to the group ", "")
	case fact.SudoDetail:
		return verb + " sudo rule " + quote(d.Name)
	case fact.UnitDetail:
		return verb + " systemd unit " + show(d.Name) + extra(", which runs ", "")
	case fact.JobDetail:
		return verb + " scheduled job " + quote(d.Name)
	case fact.SetuidDetail:
		if d.Change == fact.Removed {
			return show(d.Name) + " no longer runs as root for everyone"
		}
		return "Made " + show(d.Name) + " run as root for everyone"
	case fact.WeakerDetail:
		return "Made logging in easier: " + show(d.Name)
	case fact.SettingDetail:
		return verb + " a login setting: " + show(d.Name)
	case fact.PreloadDetail:
		return verb + " " + show(d.Name) + ", which is loaded into every program"
	case fact.ModeDetail:
		return "Changed the rights of " + show(d.Name) + extra(" to ", "")
	case fact.ServiceAccount:
		return verb + " service account " + show(d.Name) + extra(" (", ")")
	case fact.GroupMember:
		return verb + " " + show(d.Name) + extra(", member of ", "")
	}
	return verb + " " + show(d.Name) + extra(" (", ")")
}

func phraseProgram(p *fact.Program) (done, attempt string) {
	if p == nil {
		return "Started a program", "start a program"
	}
	what := show(p.Path)
	if len(p.Args) > 1 {
		what = quote(strings.Join(append([]string{path.Base(p.Path)}, p.Args[1:]...), " "))
	}
	switch {
	case p.Has(fact.OnNetwork):
		what += ", wired to the network"
	case p.Has(fact.GainsRoot):
		what += ", which gives root"
	case p.Has(fact.InMemory):
		what += " from a temporary folder"
	case p.Has(fact.NotInImage):
		what += ", which is not part of its image"
	}
	return "Started " + what, "start " + what
}

func phrasePort(f fact.Fact) (done, attempt string) {
	if f.Network == nil {
		return "Changed a port", "change a port"
	}
	what := "port " + strconv.Itoa(int(f.Network.Port))
	if f.Network.Protocol == "udp" {
		what += " (UDP)"
	}
	if f.Network.Program != "" {
		what += " (" + show(path.Base(f.Network.Program)) + ")"
	}
	if f.Kind == fact.PortClosed {
		return "Closed " + what, "close " + what
	}
	if f.Network.Public {
		return "Opened " + what + " to the outside", "open " + what + " to the outside"
	}
	return "Opened " + what + " inside the host", "open " + what + " inside the host"
}

func phraseContainer(f fact.Fact) (done, attempt string) {
	c := f.Container
	if c == nil {
		return "Changed a container", "change a container"
	}
	name := show(c.Name)
	if f.Kind == fact.ContainerRemoved {
		return "Removed container " + name, "remove container " + name
	}
	done = "Started container " + name + " from " + show(c.Image)
	if c.Previous != "" && c.Previous != c.ImageID {
		done = "Replaced container " + name + " with " + show(c.Image)
	}
	if c.Revision != "" {
		done += " (revision " + show(short(c.Revision)) + ")"
	}
	if len(c.Gained) > 0 {
		done += ". It can now control the host: " + show(strings.Join(c.Gained, ", "))
	}
	return done, "start container " + name
}

func phrasePackages(packages []fact.Package) string {
	var added, removed, changed []string
	for _, p := range packages {
		switch {
		case p.Before == "":
			added = append(added, p.Name)
		case p.After == "":
			removed = append(removed, p.Name)
		default:
			changed = append(changed, p.Name)
		}
	}
	var parts []string
	for _, group := range []struct {
		verb  string
		names []string
	}{{"updated", changed}, {"installed", added}, {"removed", removed}} {
		if len(group.names) > 0 {
			parts = append(parts, fmt.Sprintf("%s %s (%s)", group.verb, plural(len(group.names), "package"), few(group.names, 4)))
		}
	}
	if len(parts) == 0 {
		return "Changed no packages"
	}
	text := strings.Join(parts, ", ")
	return strings.ToUpper(text[:1]) + text[1:]
}

func phraseLogin(f fact.Fact) string {
	l := f.Login
	if l == nil {
		return "Logged in"
	}
	as := " logged in as " + show(l.User)
	if l.Address != "" {
		as += " from " + show(l.Address)
	}
	if f.Loose {
		as += " while Vigil was off"
	}
	switch l.Why {
	case fact.UnknownKey:
		return "A key you have never approved" + as
	case fact.UnknownPlace:
		return "Your key " + quote(l.KeyName) + as + ", a new place"
	case fact.NoKey:
		return "Someone without a key" + as + reasonIn(l.Method)
	case fact.Unlabelled:
		return "Someone Vigil could not identify" + as
	case fact.RobotKey:
		return "Robot " + quote(l.KeyName) + as
	case fact.Console:
		return "Logged in at the console as " + show(l.User)
	case fact.RecoveryCode:
		return "The recovery code was used by " + show(l.User)
	case fact.BeforeOwner:
		return show(l.User) + " logged in from " + show(l.Address) + " while Vigil was being set up"
	case fact.BeforeVigil:
		return show(l.User) + " was already logged in when Vigil was installed" + reasonIn(l.Address)
	}
	text := "Logged in as " + show(l.User) + " from " + show(l.Address) + " with key " + quote(l.KeyName)
	if f.Loose {
		text += ", while Vigil was off"
	}
	return text
}

func reasonIn(text string) string {
	if text == "" {
		return ""
	}
	return " (" + show(text) + ")"
}

func reason(text string) string {
	if text == "" {
		return ""
	}
	return ": " + show(text)
}

// Who returns an author's name as it is used in a sentence.
func Who(a fact.Author) string {
	name := show(a.Name)
	switch a.Kind {
	case fact.Owner:
		if a.Name == "" {
			return "you"
		}
		return "you (" + name + ")"
	case fact.Stranger:
		if a.Name != "" {
			return "someone with your key " + quote(a.Name)
		}
		return "a stranger"
	case fact.Robot:
		return "robot " + name
	case fact.Service:
		return name
	case fact.System:
		if a.Name == "" {
			return "the system"
		}
		return name
	}
	return "nobody known"
}

// ClassName says what a class of doors is, for people.
func ClassName(class fact.DoorClass) string {
	return map[fact.DoorClass]string{
		fact.Keys: "SSH keys", fact.Accounts: "accounts", fact.Sudo: "sudo rules",
		fact.LoginRule: "login settings", fact.Units: "systemd units", fact.Jobs: "scheduled jobs",
		fact.Programs: "programs", fact.Libraries: "library loading", fact.Startup: "shell startup",
		fact.Deploys: "deployment files", fact.Boot: "boot and kernel settings", fact.Sources: "package sources", fact.Firewall: "firewall",
		fact.Setuid: "runs as root for everyone", fact.Sockets: "guarded sockets", fact.Self: "Vigil's own files", fact.Home: "hidden files in the home of somebody who logs in",
	}[class]
}

func socketName(s fact.Socket) string {
	switch s.Class {
	case fact.Docker:
		return "Docker, which can control the host"
	case fact.Containerd:
		return "containerd, which can control the host"
	case fact.Systemd:
		return "systemd, which can control the host"
	case fact.Bus:
		return "the system bus"
	case fact.VigilSock:
		return "Vigil's socket"
	case fact.NodeSock:
		return "the node's socket"
	case fact.LoginSock:
		return "a program in your own session"
	}
	if s.Path == "" {
		return "a local socket"
	}
	return "the local socket " + show(s.Path)
}

var powerNames = map[string]string{
	"sys_module":      "load code into the kernel",
	"sys_rawio":       "reach the hardware directly",
	"sys_ptrace":      "look into other processes",
	"sys_boot":        "restart the host",
	"sys_admin":       "administer the system",
	"sys_time":        "change the clock",
	"net_admin":       "change the network",
	"mac_admin":       "change the security policy",
	"mac_override":    "get around the security policy",
	"bpf":             "load programs into the kernel",
	"perfmon":         "watch the kernel",
	"raw-disk":        "open the raw disk",
	"mount":           "mount something over the host's files",
	"terminal-input":  "type into somebody's terminal",
	"setfcap":         "give programs powers of their own",
	"kernel-settings": "change kernel settings",
	"control-groups":  "move processes between services",
	"dac_override":    "write files that are not theirs",
	"dac_read_search": "read files that are not theirs",
	"setuid":          "become another user",
	"setgid":          "join another group",
	"kill":            "signal processes that are not theirs",
	"chown":           "take over files",
}

func address(n *fact.Network) string {
	if n == nil {
		return "somewhere"
	}
	host := show(n.Address)
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	return host + ":" + strconv.Itoa(int(n.Port))
}

// maxShown keeps one odd name from filling the message.
const maxShown = 120

func show(text string) string { return fact.Cut(fact.Plain(text), maxShown) }

func quote(text string) string { return "“" + show(text) + "”" }

func short(revision string) string {
	if len(revision) > 12 {
		return revision[:12]
	}
	return revision
}

func plural(count int, what string) string {
	if count == 1 {
		return "1 " + what
	}
	return Number(count) + " " + what + "s"
}

// Number writes a count with separators: 1,204.
func Number(count int) string {
	text := strconv.Itoa(count)
	for i := len(text) - 3; i > 0; i -= 3 {
		text = text[:i] + "," + text[i:]
	}
	return text
}

func few(names []string, limit int) string {
	shown := make([]string, 0, limit)
	for _, name := range names[:min(limit, len(names))] {
		shown = append(shown, show(name))
	}
	text := strings.Join(shown, ", ")
	if more := len(names) - limit; more > 0 {
		text += fmt.Sprintf(" and %d more", more)
	}
	return text
}
