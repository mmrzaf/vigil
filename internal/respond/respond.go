// Package respond writes down what to do about an intruder: how to hold them,
// what to keep, and what to clean up, taken from what they actually did.
//
// Nothing here is carried out. Values from outside go into a command only
// after they were parsed as what they claim to be; anything else is left out
// or shown as text.
package respond

import (
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/mmrzaf/vigil/internal/fact"
	"github.com/mmrzaf/vigil/internal/story"
)

// Step is one thing to do.
type Step struct {
	Text string `json:"text"`
	// Where is "here" for the laptop or the host's name.
	Where   string `json:"where,omitempty"`
	Command string `json:"command,omitempty"`
}

// Part is a group of steps.
type Part struct {
	Title string `json:"title"`
	Steps []Step `json:"steps"`
}

const here = "here"

var (
	plainName   = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.@-]{0,127}$`)
	packageName = regexp.MustCompile(`^[a-z0-9][a-z0-9+.-]{1,127}$`)
)

// Sheet returns what to do about a story.
func Sheet(s *story.Story) []Part {
	parts := []Part{hold(s), keep(s), cleanUp(s), lookFurther(s)}
	return slices.DeleteFunc(parts, func(p Part) bool { return len(p.Steps) == 0 })
}

func hold(s *story.Story) Part {
	p := Part{Title: "Hold them"}
	add := func(where, text, command string) {
		p.Steps = append(p.Steps, Step{Text: text, Where: where, Command: command})
	}
	switch s.Author.Kind {
	case fact.Stranger:
		if !s.Ended && !s.Frozen {
			add(here, "Pause everything they run, without killing it", "vigil freeze "+s.ID)
		}
		if s.Login == nil {
			break
		}
		if address, err := netip.ParseAddr(s.Login.Address); err == nil && !address.IsLoopback() {
			add(s.Host, "Keep their address out", "sudo ufw insert 1 deny from "+address.Unmap().WithZone("").String())
		}
		if s.Login.KeyName != "" && isFingerprint(s.Login.Key) {
			add(here, "They have your key “"+fact.Plain(s.Login.KeyName)+"”. Stop trusting it, and make a new one", "vigil key revoke "+s.Login.Key)
		}
		if s.Login.Method == "password" {
			add(s.Host, "They know a password. Stop accepting passwords for logins",
				`echo "PasswordAuthentication no" | sudo tee /etc/ssh/sshd_config.d/00-no-passwords.conf && sudo sshd -t && sudo systemctl reload ssh`)
		}
	case fact.Service:
		if !s.Held() {
			add(here, "Pause the service, without killing it", "vigil freeze "+s.ID)
		}
	case fact.Owner, fact.Robot, fact.System, fact.Unknown:
	}
	return p
}

func isFingerprint(text string) bool {
	return regexp.MustCompile(`^SHA256:[A-Za-z0-9+/]{43}$`).MatchString(text)
}

func keep(s *story.Story) Part {
	from := s.Began.Add(-10 * time.Minute).UTC().Format("2006-01-02 15:04:05")
	to := s.Last.Add(10 * time.Minute).UTC().Format("2006-01-02 15:04:05")
	return Part{Title: "Keep the evidence, before you change anything", Steps: []Step{
		{Text: "What Vigil recorded", Where: here, Command: fmt.Sprintf("vigil show %s --json > vigil-%s.json", s.ID, s.ID)},
		{Text: "What the host logged around that time", Where: s.Host,
			Command: fmt.Sprintf(`sudo journalctl --utc --since "%s" --until "%s" > journal-%s.txt`, from, to, s.ID)},
	}}
}

// happened returns the moments that were not refused.
func happened(s *story.Story) []fact.Fact {
	var facts []fact.Fact
	for _, m := range s.Moments {
		if m.Fact.Outcome != fact.Refused {
			facts = append(facts, m.Fact)
		}
	}
	return facts
}

func cleanUp(s *story.Story) Part {
	p := Part{Title: "Clean up what they did"}
	var restorable, programs []string
	for _, f := range happened(s) {
		if f.Kind != fact.DoorChanged || f.Door == nil || f.Door.Change == fact.Untouched {
			continue
		}
		name := fact.Plain(f.Door.Path)
		if f.Door.Class == fact.Programs || f.Door.Class == fact.Libraries && f.Door.Path != "/etc/ld.so.preload" {
			if !slices.Contains(programs, name) {
				programs = append(programs, name)
			}
			continue
		}
		if !slices.Contains(restorable, name) {
			restorable = append(restorable, name)
		}
	}
	if len(restorable) > 0 && !s.Undone {
		p.Steps = append(p.Steps, Step{Text: "Put back " + strings.Join(restorable, ", "), Where: here, Command: "vigil undo " + s.ID})
	}
	for _, name := range programs {
		p.Steps = append(p.Steps, Step{Text: name + " was replaced. Find its package and install that again", Where: s.Host,
			Command: "dpkg -S " + quote(name)})
	}
	for _, f := range happened(s) {
		switch {
		case f.Kind == fact.ContainerStarted && f.Container != nil && plainName.MatchString(f.Container.Name):
			p.Steps = append(p.Steps, Step{Text: "They started the container " + f.Container.Name, Where: s.Host, Command: "sudo docker rm --force " + f.Container.Name})
		case f.Kind == fact.PackagesChanged:
			for _, pkg := range f.Packages {
				if pkg.Before == "" && packageName.MatchString(pkg.Name) {
					p.Steps = append(p.Steps, Step{Text: "They installed the package " + pkg.Name, Where: s.Host, Command: "sudo apt-get purge " + pkg.Name})
				}
			}
		}
	}
	return p
}

// quote makes one word of a path for a shell.
func quote(text string) string { return "'" + strings.ReplaceAll(text, "'", `'\''`) + "'" }

func lookFurther(s *story.Story) Part {
	p := Part{Title: "Look further"}
	add := func(text string) { p.Steps = append(p.Steps, Step{Text: text}) }
	var contacts []string
	root, secrets := false, false
	for _, f := range happened(s) {
		switch f.Kind {
		case fact.WentOut:
			if f.Network != nil && !slices.Contains(contacts, f.Network.Address) {
				contacts = append(contacts, fact.Plain(f.Network.Address))
			}
		case fact.ProgramStarted:
			root = root || (f.Program != nil && f.Program.Has(fact.GainsRoot))
		case fact.PowerUsed:
			root = true
		case fact.FileRead:
			secrets = true
		case fact.SocketReached:
			root = root || (f.Socket != nil && f.Socket.Class != fact.Bus && f.Socket.Class != fact.OtherSock)
		}
	}
	if len(contacts) > 0 {
		add("They connected to " + strings.Join(contacts, ", ") + ". If that is another server of yours, look there too: vigil log")
	}
	if secrets {
		add("They read files that are not public. Change every password, token and key those files held.")
	}
	if s.Author.Kind == fact.Service {
		add("They came through " + fact.Plain(s.Author.Name) + ". Until that hole is closed they can come again: update it, or take it offline.")
	}
	if root {
		add("They had root, or something as good. Vigil shows what it saw, and root can do things nobody sees. If this host matters, set it up anew.")
	} else if s.Author.Kind == fact.Stranger {
		add("Vigil saw no attempt at root that worked.")
	}
	p.Steps = append(p.Steps, Step{Text: "See whether anything is left that nothing explains", Where: here, Command: "vigil prove " + s.Host})
	return p
}

// Text writes the sheet for a terminal.
func Text(parts []Part) string {
	var text strings.Builder
	for i, part := range parts {
		if i > 0 {
			text.WriteByte('\n')
		}
		text.WriteString(part.Title + "\n")
		for _, step := range part.Steps {
			text.WriteString("  " + step.Text + "\n")
			if step.Command != "" {
				where := ""
				if step.Where != here {
					where = "   # on " + step.Where
				}
				text.WriteString("    " + step.Command + where + "\n")
			}
		}
	}
	return text.String()
}
