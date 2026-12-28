package sensor

import (
	"slices"
	"strings"

	"github.com/mmrzaf/vigil/internal/answer"
	"github.com/mmrzaf/vigil/internal/fact"
	"github.com/mmrzaf/vigil/internal/habit"
)

// isDeployer reports whether the owner said that a service deploys.
func (s *Sensor) isDeployer(name string) bool {
	host := s.book.Hosts[s.Name]
	return host != nil && slices.Contains(host.Deployers, name)
}

// isDeployWork reports whether something belongs to the work of a deployer.
// What a deployer has no need for stays news: a door elsewhere, a program from
// memory or wired to the network, power over the host for a container.
func (s *Sensor) isDeployWork(f fact.Fact) bool {
	if (f.Author.Kind != fact.Service && f.Author.Kind != fact.Robot) || f.Author.Probably || !s.isDeployer(s.habitName(f.Author)) {
		return false
	}
	if f.Kind == fact.DoorChanged && f.Door != nil {
		return s.isDeployDoor(f.Door)
	}
	if f.Program != nil && slices.ContainsFunc(f.Program.Reasons, habit.IsOdd) {
		return false
	}
	h, ok := habit.Of(f)
	return ok && habit.OfDeployer(h)
}

// isDeployDoor reports whether a door is one that deploying changes. A script
// in a deployment folder can be a door of another class, because something on
// the host runs it.
func (s *Sensor) isDeployDoor(d *fact.Door) bool {
	switch d.Class {
	case fact.Deploys:
		return true
	case fact.Programs:
		inside := func(name string) bool {
			return slices.ContainsFunc(s.deployFolders(), func(folder string) bool {
				return folder != "/" && strings.HasPrefix(name, folder+"/")
			})
		}
		return !strings.HasPrefix(d.Path, "/usr/") && inside(d.Path) && (d.From == "" || inside(d.From))
	}
	return false
}

func (s *Sensor) changeDeployer(a answer.Answer) {
	if a.Kind == answer.RemoveDeployer {
		for _, h := range s.state.Ledger.StopDeploying(a.Service) {
			s.recordForgotten(a.Service, h)
		}
		s.try("tell the kernel the programs", s.Kernel.SetPrograms(s.programs()))
	}
	s.try("update the services", s.pushServices())
	s.record(fact.Fact{Kind: fact.AnswerApplied, Outcome: fact.Seen, Author: owner, Text: string(a.Kind) + " " + a.Service})
}

func (s *Sensor) recordForgotten(service string, h habit.Habit) {
	s.record(fact.Fact{Kind: fact.AnswerApplied, Outcome: fact.Seen, Author: owner, Text: habit.Forgotten(service, h)})
}
