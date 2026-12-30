package view

import (
	"fmt"
	"strings"
	"time"

	"github.com/mmrzaf/vigil/internal/fact"
	"github.com/mmrzaf/vigil/internal/habit"
	"github.com/mmrzaf/vigil/internal/story"
)

// Explain says what a habit means, for people.
func Explain(h habit.Habit) string {
	when := map[habit.Phase]string{habit.Startup: " while it starts", habit.OnRequest: " when it is asked to from outside"}[h.Phase]
	switch h.Kind {
	case habit.Program:
		return "runs " + fact.Plain(h.What) + when
	case habit.Outbound:
		return "connects to the internet"
	case habit.Port:
		return "listens on port " + fact.Plain(h.What)
	case habit.Reach:
		return map[string]string{
			string(fact.Docker): "controls Docker, which is as good as root", string(fact.Containerd): "controls containerd, which is as good as root",
			string(fact.Systemd): "controls systemd, which is as good as root", string(fact.Bus): "uses the system bus",
			string(fact.LoginSock): "talks to programs in your own sessions, and so can act as you",
		}[h.What]
	case habit.Power:
		return "uses the power " + fact.Plain(strings.ReplaceAll(h.What, "_", " "))
	case habit.Door:
		return "changes " + fact.Plain(story.ClassName(fact.DoorClass(h.What)))
	}
	return fact.Plain(h.String())
}

// ExplainDoubt says why a file or a program does not speak for itself.
func ExplainDoubt(f fact.Finding) string {
	about := map[fact.Doubt]string{
		fact.NoPackage: "belongs to no package", fact.Differs: "is not what " + fact.Plain(f.Package) + " delivered", fact.Edited: "was changed since it was installed",
		fact.Missing: "is gone, and " + fact.Plain(f.Package) + " delivered it", fact.AddedLater: "is not from the container's image",
		fact.NoFile: "runs from memory and has no file",
	}[f.Doubt]
	if f.Service != "" {
		about = strings.TrimPrefix(about+", runs in "+fact.Plain(f.Service), ", ")
	}
	return about
}

// Ago says how long something is past.
func Ago(t, now time.Time) string {
	d := now.Sub(t)
	switch {
	case t.IsZero():
		return "never"
	case d < 90*time.Second:
		return "just now"
	case d < 90*time.Minute:
		return fmt.Sprintf("%d minutes ago", int(d.Minutes()+0.5))
	case d < 36*time.Hour:
		return fmt.Sprintf("%d hours ago", int(d.Hours()+0.5))
	}
	return fmt.Sprintf("%d days ago", int(d.Hours()/24+0.5))
}

// ShellWord quotes text so that a shell takes it as one word. Control
// characters are shown instead of obeyed.
func ShellWord(text string) string {
	text = fact.Plain(text)
	if !strings.ContainsAny(text, " '\"\\$`!*?[](){}<>|&;#~") {
		return text
	}
	return "'" + strings.ReplaceAll(text, "'", `'\''`) + "'"
}
