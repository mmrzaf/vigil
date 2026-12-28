package sensor

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mmrzaf/vigil/internal/answer"
	"github.com/mmrzaf/vigil/internal/fact"
	"github.com/mmrzaf/vigil/internal/judge"
	"github.com/mmrzaf/vigil/internal/sensor/docker"
	"github.com/mmrzaf/vigil/internal/sensor/kernel"
)

// pipeline returns a service that has been there for days.
func (w *world) pipeline() kernel.Author {
	a := w.service("pipeline")
	w.pass(3 * time.Second)
	w.saw(start(a, "/usr/bin/pipeline", kernel.ProgramNew, 0))
	w.now = w.now.Add(2 * firstDay)
	return a
}

func (w *world) deploys(kind answer.Kind) {
	w.t.Helper()
	w.answer(answer.Answer{Kind: kind, Host: "web-1", Service: "pipeline"})
}

func reachDocker(a kernel.Author) kernel.Fact {
	return kernel.Fact{Kind: kernel.FactReach, Author: a, Class: kernel.SocketDocker, Outcome: kernel.OutcomeWouldRefuse}
}

func (w *world) loudest() judge.Verdict {
	worst := judge.Quiet
	for _, f := range w.facts() {
		worst = max(worst, judge.Of(f).Verdict)
	}
	return worst
}

func TestADeployerWorksWithoutAMessage(t *testing.T) {
	w := newWorld(t).start()
	w.enrol()
	a := w.pipeline()
	w.deploys(answer.AddDeployer)
	if got := w.kernel.services[a.Origin]; got.Reach&(1<<socketNumbers[fact.Docker]) == 0 || got.Doors&(1<<doorNumbers[fact.Deploys]) == 0 || got.Flags&kernel.ServiceSettling == 0 {
		t.Errorf("the kernel was told %+v", got)
	}
	w.saw(reachDocker(a))
	w.saw(start(a, "/usr/bin/dash", kernel.ProgramNew, 0))
	if got := w.loudest(); got != judge.Quiet {
		t.Errorf("a deploy is a %s", got)
	}
}

func TestWhatDeployingDoesNotCover(t *testing.T) {
	for name, attack := range map[string]func(*world, kernel.Author) kernel.Fact{
		"a key": func(_ *world, a kernel.Author) kernel.Fact {
			return door(a, kernel.DoorCreated, doorNumbers[fact.Keys], kernel.OutcomeWouldRefuse, "/root/.ssh", "authorized_keys")
		},
		"a program from memory": func(_ *world, a kernel.Author) kernel.Fact {
			return start(a, "/memfd:x", kernel.ProgramNew|kernel.ProgramInMemory, 0)
		},
		"a program wired to the network": func(_ *world, a kernel.Author) kernel.Fact {
			return start(a, "/usr/bin/dash", kernel.ProgramNew|kernel.ProgramOnNetwork, 0)
		},
		"control of systemd": func(_ *world, a kernel.Author) kernel.Fact {
			f := reachDocker(a)
			f.Class = kernel.SocketSystemd
			return f
		},
		"kernel code": func(_ *world, a kernel.Author) kernel.Fact {
			return kernel.Fact{Kind: kernel.FactPower, Author: a, Detail: 0, Outcome: kernel.OutcomeWouldRefuse}
		},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t).start()
			w.enrol()
			a := w.pipeline()
			w.deploys(answer.AddDeployer)
			w.saw(attack(w, a))
			w.pass(15 * time.Second)
			if w.loudest() != judge.Page {
				t.Errorf("nobody is told: %+v", w.facts())
			}
		})
	}
}

func TestAnotherServiceIsNoDeployer(t *testing.T) {
	w := newWorld(t).start()
	w.enrol()
	w.pipeline()
	shop := w.service("shop")
	w.now = w.now.Add(2 * firstDay)
	w.deploys(answer.AddDeployer)
	w.saw(reachDocker(shop))
	if w.loudest() != judge.Page {
		t.Error("the word for one service covers another")
	}
}

func TestTheWordCanBeTakenBack(t *testing.T) {
	w := newWorld(t).start()
	w.enrol()
	a := w.pipeline()
	w.deploys(answer.AddDeployer)
	w.saw(reachDocker(a))
	w.saw(start(a, "/usr/bin/dash", kernel.ProgramNew, 0))
	w.deploys(answer.RemoveDeployer)
	if got := w.kernel.services[a.Origin]; got.Reach != 0 || got.Doors != 0 || got.Flags&kernel.ServiceSettling != 0 {
		t.Errorf("the kernel still has %+v", got)
	}
	w.pass(11 * time.Minute)
	w.saw(reachDocker(a))
	if w.loudest() != judge.Page {
		t.Error("it still deploys without a message")
	}
}

func TestScriptsInADeployFolder(t *testing.T) {
	w := newWorld(t).start()
	w.enrol()
	w.pipeline()
	w.deploys(answer.AddDeployer)
	w.sensor.state.Containers["shop/web"] = known{Folder: "/srv/apps/shop"}
	w.sensor.state.Containers["odd/web"] = known{Folder: "/"}
	by := fact.Author{Kind: fact.Service, Name: "pipeline"}
	for name, want := range map[string]bool{
		"/srv/apps/shop/backup.sh": true, "/srv/apps/shopping/backup.sh": false, "/usr/bin/backup": false, "/opt/backup.sh": false,
	} {
		f := fact.Fact{Kind: fact.DoorChanged, Author: by, Door: &fact.Door{Class: fact.Programs, Path: name}}
		if got := w.sensor.isDeployWork(f); got != want {
			t.Errorf("%s: %v", name, got)
		}
	}
	moved := fact.Fact{Kind: fact.DoorChanged, Author: by, Door: &fact.Door{Class: fact.Programs, From: "/srv/apps/shop/x", Path: "/opt/x"}}
	if w.sensor.isDeployWork(moved) {
		t.Error("moving a program out of the folder counts as a deploy")
	}
}

// container starts a container and returns its author.
func (w *world) container(c docker.Container) kernel.Author {
	w.t.Helper()
	w.docker.containers[c.ID] = c
	origin := w.group(filepath.Join("system.slice", "docker-"+c.ID+".scope"))
	w.sensor.OnContainer(context.Background(), docker.Event{Action: "start", ID: c.ID, At: w.now})
	w.sensor.flush()
	return kernel.Author{Kind: kernel.AuthorService, Origin: origin}
}

func TestAShellInAJob(t *testing.T) {
	for name, c := range map[string]struct {
		job  docker.Container
		want judge.Verdict
	}{
		"nobody can reach":      {docker.Container{}, judge.Quiet},
		"with a port":           {docker.Container{Ports: []string{"0.0.0.0:80/tcp"}}, judge.Page},
		"with power":            {docker.Container{Access: []string{"privileged"}}, judge.Page},
		"that is meant to stay": {docker.Container{Lasting: true}, judge.Page},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t).start()
			w.enrol()
			w.now = w.now.Add(2 * firstDay)
			c.job.ID, c.job.Name, c.job.Image, c.job.ImageID = strings.Repeat("c", 64), "busy_bee", "checks:1", "sha256:1"
			a := w.container(c.job)
			before := len(w.facts())
			w.saw(start(a, "/usr/bin/dash", kernel.ProgramNew, 0))
			worst := judge.Quiet
			for _, f := range w.facts()[before:] {
				worst = max(worst, judge.Of(f).Verdict)
			}
			if worst != c.want {
				t.Errorf("a shell is a %s", worst)
			}
		})
	}
}

func TestJobsOfOneImageNeedNotBeAlike(t *testing.T) {
	w := newWorld(t).start()
	w.enrol()
	job := docker.Container{Image: "tool:1", ImageID: "sha256:1"}
	gained := func(id, access string) int {
		before := len(w.of(fact.ContainerStarted))
		job.ID, job.Access = strings.Repeat(id, 64), []string{access}
		w.container(job)
		for _, f := range w.of(fact.ContainerStarted)[before:] {
			return len(f.Container.Gained)
		}
		return 0
	}
	for i, step := range []struct {
		access string
		want   int
	}{{"uses Docker's socket", 1}, {"uses the host's network", 1}, {"uses Docker's socket", 0}, {"uses the host's network", 0}, {"privileged", 1}} {
		if got := gained(string(rune('a'+i)), step.access); got != step.want {
			t.Errorf("run %d gained %d", i, got)
		}
	}
}
