package view

import (
	"strings"

	"github.com/mmrzaf/vigil/internal/fact"
	"github.com/mmrzaf/vigil/internal/habit"
	"github.com/mmrzaf/vigil/internal/story"
)

// Explain says what a habit means, for people.
func Explain(h habit.Habit) string {
	when := map[habit.Phase]string{habit.Startup: " while it starts", habit.OnRequest: " when it is asked to from outside"}[h.Phase]
	switch h.Kind {
	case habit.Program:
		return "runs " + h.What + when
	case habit.Outbound:
		return "connects to the internet"
	case habit.Port:
		return "listens on port " + h.What
	case habit.Reach:
		return map[string]string{
			string(fact.Docker): "controls Docker, which is as good as root", string(fact.Containerd): "controls containerd, which is as good as root",
			string(fact.Systemd): "controls systemd, which is as good as root", string(fact.Bus): "uses the system bus",
			string(fact.LoginSock): "talks to programs in your own sessions, and so can act as you",
		}[h.What]
	case habit.Power:
		return "uses the power " + strings.ReplaceAll(h.What, "_", " ")
	case habit.Door:
		return "changes " + story.ClassName(fact.DoorClass(h.What))
	}
	return h.String()
}

// ExplainDoubt says why a file or a program does not speak for itself.
func ExplainDoubt(f fact.Finding) string {
	about := map[fact.Doubt]string{
		fact.NoPackage: "belongs to no package", fact.Differs: "is not what " + f.Package + " delivered", fact.Edited: "was changed since it was installed",
		fact.Missing: "is gone, and " + f.Package + " delivered it", fact.AddedLater: "is not from the container's image",
		fact.NoFile: "runs from memory and has no file",
	}[f.Doubt]
	if f.Service != "" {
		about = strings.TrimPrefix(about+", runs in "+f.Service, ", ")
	}
	return about
}
