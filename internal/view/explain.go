package view

import (
	"strings"

	"github.com/mmrzaf/vigil/internal/fact"
	"github.com/mmrzaf/vigil/internal/habit"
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
		}[h.What]
	case habit.Power:
		return "uses the power " + strings.ReplaceAll(h.What, "_", " ")
	case habit.Door:
		return "changes " + h.What
	}
	return h.String()
}
