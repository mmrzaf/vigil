package story

import (
	"fmt"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/mmrzaf/vigil/internal/fact"
	"github.com/mmrzaf/vigil/internal/judge"
)

// Title is the story in a few words.
func (s *Story) Title() string {
	switch s.Author.Kind {
	case fact.Stranger:
		return s.strangerTitle()
	case fact.Service, fact.Robot:
		if s.Verdict > judge.Quiet || s.Lane == trouble {
			return s.serviceTitle()
		}
	case fact.Unknown:
		return "Something changed while nobody was watching"
	}
	return s.workTitle()
}

func (s *Story) strangerTitle() string {
	changed, stayed, stopped := false, false, false
	for _, m := range s.Moments {
		if m.Verdict == judge.Quiet || m.Fact.Kind == fact.LoginStarted {
			continue
		}
		if m.Fact.Outcome == fact.Refused {
			stopped = true
			continue
		}
		changed = true
		if m.Fact.Door != nil && slices.Contains(staying, m.Fact.Door.Class) {
			stayed = true
		}
	}
	unconfirmed := s.Login != nil && s.Login.Why == fact.UnknownPlace
	switch {
	case stayed:
		return "Someone is in, and they are staying"
	case changed && unconfirmed:
		return "Your key is being used to take over"
	case changed:
		return "Someone is in"
	case stopped && unconfirmed:
		return "Your key is being held back in a new place"
	case stopped:
		return "A stranger is in and held back"
	case unconfirmed:
		return "Was this you?"
	}
	return "A stranger logged in"
}

// staying are the doors that let someone come back.
var staying = []fact.DoorClass{fact.Keys, fact.Accounts, fact.Sudo, fact.LoginRule, fact.Units, fact.Jobs, fact.Startup, fact.Libraries, fact.Setuid, fact.Sockets}

func (s *Story) serviceTitle() string {
	name := show(s.Author.Name)
	for _, code := range []string{
		"shell-on-network", "vigil-attacked", "service-changed-door", "service-wants-control", "service-gave-control",
		"foreign-program", "program-on-network", "new-port-of-service", "first-shell", "new-behavior-refused",
	} {
		if !slices.ContainsFunc(s.Reasons, func(r Reason) bool { return r.Code == code }) {
			continue
		}
		pick := func(stopped, happened string) string {
			if s.stopped(code) {
				return stopped
			}
			return happened
		}
		switch code {
		case "shell-on-network":
			return pick("Break-in stopped", "Break-in through "+name)
		case "vigil-attacked":
			return pick(name+" was kept away from Vigil", name+" interfered with Vigil")
		case "service-changed-door":
			return pick(name+" was kept from changing the host", name+" changed the host")
		case "service-wants-control":
			return pick(name+" was kept from controlling the host", name+" reached for control of the host")
		case "service-gave-control":
			return name + " gave a container control of the host"
		case "foreign-program":
			return pick("A foreign program in "+name+" was stopped", "A foreign program runs in "+name)
		case "program-on-network":
			return pick(name+" was kept from handing out a connection", name+" handed a connection to an unusual program")
		case "new-port-of-service":
			return pick(name+" was kept from opening a port", name+" opened a new port to the outside")
		case "first-shell":
			return pick(name+" was kept from starting a shell", name+" started a shell")
		case "new-behavior-refused":
			return name + " was kept from " + s.firstRefused()
		}
	}
	return name + " did something new"
}

// stopped reports whether all that gave a reason was refused. Something else
// in the same story may have got through, and is no part of this.
func (s *Story) stopped(code string) bool {
	return !slices.ContainsFunc(s.Moments, func(m Moment) bool {
		return m.Fact.Outcome != fact.Refused && judge.Of(m.Fact).Code == code
	})
}

// firstRefused says what a service was kept from.
func (s *Story) firstRefused() string {
	for _, m := range s.Moments {
		f := m.Fact
		if f.Outcome != fact.Refused {
			continue
		}
		switch {
		case f.Kind == fact.ProgramStarted && f.Program != nil:
			return "running " + show(path.Base(f.Program.Path))
		case f.Kind == fact.WentOut:
			return "calling the internet"
		case f.Kind == fact.SocketReached && f.Socket != nil && f.Socket.Class == fact.Bus:
			return "reaching the system bus"
		}
	}
	return "doing something new"
}

func (s *Story) workTitle() string {
	var containers, packages []string
	for _, m := range s.Moments {
		if m.Verdict > judge.Quiet && m.Fact.Kind == fact.DoorChanged && m.Fact.Door != nil {
			switch m.Fact.Door.Class {
			case fact.Keys:
				return "New SSH key"
			case fact.Accounts:
				return "New account or group member"
			case fact.Sudo:
				return "New sudo rule"
			case fact.Setuid:
				return "New program that runs as root for everyone"
			case fact.LoginRule:
				return "Logging in became easier"
			}
		}
		switch m.Fact.Kind {
		case fact.PortOpened:
			if m.Fact.Network != nil && m.Fact.Network.Public {
				return fmt.Sprintf("Port %d listens to the outside", m.Fact.Network.Port)
			}
		case fact.SensorStopping:
			return "Vigil was stopped"
		case fact.SensorBlind:
			return "Vigil could not see everything"
		case fact.DiskStalled:
			return "The disk stopped answering for a while"
		case fact.JournalDamaged:
			return "The record was damaged"
		case fact.RulesRest:
			return "Some rules refuse nothing for now"
		case fact.AnswerRefused:
			return "Someone tried to answer for you"
		case fact.ContainerStarted:
			if c := m.Fact.Container; c != nil && !slices.Contains(containers, c.Name) {
				containers = append(containers, c.Name)
			}
		case fact.PackagesChanged:
			for _, p := range m.Fact.Packages {
				packages = append(packages, p.Name)
			}
		}
	}
	switch {
	case len(containers) > 0 && s.Verdict > judge.Quiet:
		return show(containers[0]) + " was given control of the host"
	case len(containers) > 0:
		return "Deployed " + few(containers, 3)
	case len(packages) > 0:
		return "Changed " + plural(len(packages), "package")
	case s.Author.Kind == fact.Owner:
		return "You were logged in"
	case s.Author.Kind == fact.Robot:
		return "Robot " + show(s.Author.Name) + " was logged in"
	}
	return "Changes by " + Who(s.Author)
}

const maxLines = 6

// Lines returns what matters in the story, in order, for a message.
func (s *Story) Lines() []string {
	matters := func(m Moment) bool {
		return m.Fact.Kind == fact.LoginStarted || m.Verdict > judge.Quiet
	}
	moments := slices.DeleteFunc(slices.Clone(s.Moments), func(m Moment) bool { return !matters(m) })
	if len(moments) == 0 {
		moments = s.Moments
	}
	// When there is too much, the worst stays and the order is kept.
	left := 0
	for len(moments) > maxLines {
		lowest := len(moments) - 1
		for i := len(moments) - 1; i > 0; i-- {
			if moments[i].Verdict < moments[lowest].Verdict {
				lowest = i
			}
		}
		moments = slices.Delete(moments, lowest, lowest+1)
		left++
	}
	lines := make([]string, 0, len(moments)+1)
	for _, m := range moments {
		lines = append(lines, m.Line())
	}
	if left += s.More; left > 0 {
		lines = append(lines, "And "+plural(left, "more thing")+".")
	}
	return lines
}

// Line is the moment as a sentence.
func (m Moment) Line() string {
	line := Say(m.Fact)
	if m.Times > 1 {
		line = strings.TrimSuffix(line, ".") + fmt.Sprintf(" (%s times).", Number(m.Times))
	}
	return line
}

// Mark is the sign at the start of a message.
func (s *Story) Mark() string {
	switch {
	case s.Verdict == judge.Page && s.Held():
		return "🛡"
	case s.Verdict == judge.Page:
		return "🔴"
	case s.Verdict == judge.Notice:
		return "🟠"
	}
	return "·"
}

// Weight counts what matters in the story. Words about it are out of date once
// there is more.
func (s *Story) Weight() int {
	weight := 0
	for _, m := range s.Moments {
		if m.Verdict > judge.Quiet {
			weight++
		}
	}
	return weight
}

// Message is the story as it is sent. words, if there are any, tell it in a
// few sentences; the facts always follow.
func (s *Story) Message(zone *time.Location, words string) string {
	var text strings.Builder
	fmt.Fprintf(&text, "%s %s · %s\n", s.Mark(), s.Host, s.Title())
	if words != "" {
		text.WriteString(words + "\n\n")
	}
	for _, line := range s.Lines() {
		text.WriteString(line)
		text.WriteByte('\n')
	}
	text.WriteString(s.When(zone))
	text.WriteString("\nvigil show " + s.ID)
	return text.String()
}

// When says when the story happened and whether it goes on.
func (s *Story) When(zone *time.Location) string {
	began, last := s.Began.In(zone), s.Last.In(zone)
	text := began.Format("15:04")
	if last.Format("2006-01-02") != began.Format("2006-01-02") {
		text = began.Format("2 Jan 15:04") + " – " + last.Format("2 Jan 15:04")
	} else if last.Format("15:04") != text {
		text += "–" + last.Format("15:04")
	}
	if s.Login != nil && s.Author.Kind == fact.Stranger {
		switch {
		case s.Frozen:
			text += " · paused"
		case s.Ended:
			text += " · disconnected"
		default:
			text += " · still connected"
		}
	}
	return text
}
