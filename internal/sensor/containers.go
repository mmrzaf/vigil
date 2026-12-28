package sensor

import (
	"context"
	"errors"
	"net"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/mmrzaf/vigil/internal/fact"
	"github.com/mmrzaf/vigil/internal/habit"
	"github.com/mmrzaf/vigil/internal/sensor/docker"
	"github.com/mmrzaf/vigil/internal/sensor/groups"
	"github.com/mmrzaf/vigil/internal/sensor/kernel"
	"github.com/mmrzaf/vigil/internal/sensor/scan"
)

// known is what a container was like when it was last seen.
type known struct {
	Image    string   `json:"image"`
	ImageID  string   `json:"image_id"`
	Revision string   `json:"revision,omitempty"`
	Access   []string `json:"access,omitempty"`
	Ports    []string `json:"ports,omitempty"`
	Folder   string   `json:"folder,omitempty"`
}

func (k known) same(other known) bool {
	return k.ImageID == other.ImageID && slices.Equal(k.Access, other.Access) && slices.Equal(k.Ports, other.Ports)
}

// askedWithin is how long before a container starts it can have been asked
// for: pulling and creating come first.
const askedWithin = 90 * time.Second

// OnContainer handles an event from Docker.
func (s *Sensor) OnContainer(ctx context.Context, e docker.Event) {
	if e.Action != "start" {
		return
	}
	container, err := s.Docker.Inspect(ctx, e.ID)
	if errors.Is(err, docker.ErrGone) {
		return
	}
	if err != nil {
		s.try("look at a new container", err)
		return
	}
	s.try("look at the control groups", s.refreshGroups(ctx))
	at := s.SinceBoot() - s.Now().Sub(e.At)
	author, asked := s.askerAt(at, askedWithin)
	if !asked {
		author = fact.Author{Kind: fact.Unknown}
	}
	s.compareContainer(container, author)
}

// compareContainer tells what is different about a container that started.
// One that was only restarted is no news.
func (s *Sensor) compareContainer(c docker.Container, author fact.Author) {
	name := s.serviceName(c)
	now := known{Image: c.Image, ImageID: c.ImageID, Revision: c.Revision, Access: c.Access, Ports: c.Ports, Folder: c.Folder}
	before, seen := s.state.Containers[name]
	if isJob(c) {
		// Each run of a job is a container of its own, and they need not be
		// alike. What one of them had is no news in the next.
		now.Access = slices.Compact(slices.Sorted(slices.Values(slices.Concat(before.Access, c.Access))))
	}
	if seen && before.same(now) {
		return
	}
	// A job that has no power over the host comes and goes unremarked.
	if !c.Lasting && len(c.Access) == 0 {
		return
	}
	s.state.Containers[name] = now
	s.dirty = true
	if s.state.Ledger.Started(name, c.ImageID, s.Now()) {
		s.try("update the services", s.pushServices())
	}
	var gained []string
	for _, access := range c.Access {
		if !slices.Contains(before.Access, access) {
			gained = append(gained, access)
		}
	}
	s.record(fact.Fact{Kind: fact.ContainerStarted, Outcome: fact.Seen, Author: author, Container: &fact.Container{
		Name: name, Image: c.Image, ImageID: c.ImageID, Previous: before.ImageID, Revision: c.Revision,
		Access: c.Access, Gained: gained, Ports: c.Ports,
	}})
	if c.Folder != "" && c.Folder != before.Folder {
		s.try("look at a new deployment folder", errors.Join(s.findDoors(context.Background(), author, nil), s.pushDoors()))
	}
}

// isJob reports whether a container does one job and goes.
func isJob(c docker.Container) bool { return !c.Lasting && c.Service == "" }

// isClosedJob reports whether a container is a job that nobody can reach from
// outside and that has no power over the host.
func isClosedJob(c docker.Container) bool {
	return isJob(c) && len(c.Ports) == 0 && len(c.Access) == 0
}

// knowContainers takes stock of the containers when the sensor starts.
func (s *Sensor) knowContainers(ctx context.Context, first bool) error {
	containers, err := s.Docker.Running(ctx)
	if err != nil {
		return err
	}
	for _, c := range containers {
		if !first {
			s.compareContainer(c, fact.Author{Kind: fact.Unknown})
			continue
		}
		name := s.serviceName(c)
		s.state.Containers[name] = known{Image: c.Image, ImageID: c.ImageID, Revision: c.Revision, Access: c.Access, Ports: c.Ports, Folder: c.Folder}
		s.state.Ledger.Started(name, c.ImageID, s.Now())
	}
	return nil
}

// deployFolders are the folders containers are started from.
func (s *Sensor) deployFolders() []string {
	var folders []string
	for _, c := range s.state.Containers {
		if filepath.IsAbs(c.Folder) && !slices.Contains(folders, c.Folder) {
			folders = append(folders, c.Folder)
		}
	}
	slices.Sort(folders)
	return folders
}

// openPort is a port that was open when the sensor last looked.
type openPort struct {
	Port     uint16 `json:"port"`
	Protocol string `json:"protocol"`
	Address  string `json:"address"`
	Public   bool   `json:"public"`
	Program  string `json:"program,omitempty"`
}

// listen is who the kernel saw open a port.
type listen struct {
	author fact.Author
	steps  []fact.Step
	origin uint64
	at     time.Time
}

func (s *Sensor) onListen(k kernel.Fact, f fact.Fact) {
	s.listens[k.Address.Port()] = listen{author: f.Author, steps: f.Steps, origin: k.Author.Origin, at: s.Now()}
	// Look soon, once the port is really open.
	s.due["ports"] = s.Now().Add(300 * time.Millisecond)
}

// scanPorts compares the open ports with those known.
func (s *Sensor) scanPorts(ctx context.Context) error {
	ports, err := s.Host.Ports()
	if err != nil {
		return err
	}
	now := map[string]openPort{}
	holders := map[string]scan.Port{}
	for _, p := range ports {
		now[p.Key()] = openPort{Port: p.Port, Protocol: p.Protocol, Address: p.Address.Unmap().String(), Public: p.Public(), Program: p.Program}
		holders[p.Key()] = p
	}
	first := len(s.state.Ports) == 0
	for key, p := range now {
		if _, before := s.state.Ports[key]; before || first {
			continue
		}
		author, steps := s.holder(ctx, holders[key])
		f := fact.Fact{Kind: fact.PortOpened, Outcome: fact.Seen, Author: author, Steps: steps,
			Network: &fact.Network{Address: p.Address, Port: p.Port, Protocol: p.Protocol, Public: p.Public, Program: p.Program}}
		f.Outcome = s.portOutcome(f)
		s.record(f)
	}
	for key, p := range s.state.Ports {
		if _, still := now[key]; !still && p.Public {
			s.record(fact.Fact{Kind: fact.PortClosed, Outcome: fact.Seen, Author: fact.Author{Kind: fact.System},
				Network: &fact.Network{Address: p.Address, Port: p.Port, Protocol: p.Protocol, Public: p.Public, Program: p.Program}})
		}
	}
	if len(now) != len(s.state.Ports) || slices.ContainsFunc(keys(now), func(k string) bool { return now[k] != s.state.Ports[k] }) {
		s.state.Ports = now
		s.dirty = true
	}
	for port, l := range s.listens {
		if s.Now().Sub(l.at) > time.Minute {
			delete(s.listens, port)
		}
	}
	return nil
}

func keys[K comparable, V any](m map[K]V) []K {
	list := make([]K, 0, len(m))
	for k := range m {
		list = append(list, k)
	}
	return list
}

// portOutcome says whether a service may open a port. The kernel does not
// refuse ports, but a new one is news.
func (s *Sensor) portOutcome(f fact.Fact) fact.Outcome {
	if f.Author.Via != "" {
		return fact.Seen
	}
	h, ok := habit.Of(f)
	if !ok {
		return fact.Seen
	}
	author, name := f.Author, s.habitName(f.Author)
	f.Author.Name = name
	news := s.state.Ledger.Observe(f, s.Now(), !s.isArmed(ruleOf(h.Kind)))
	s.dirty = true
	if news != habit.Nothing {
		s.recordHabit(author, h, news)
	}
	if news == habit.NowWaiting || !s.state.Ledger.Services[name].Has(h) {
		return fact.WouldRefuse
	}
	return fact.Seen
}

// holder returns who opened a port: whom the kernel saw, or else whoever
// holds it now.
func (s *Sensor) holder(ctx context.Context, p scan.Port) (fact.Author, []fact.Step) {
	// Docker opens the ports of a container for whoever asked for it.
	if filepath.Base(p.Program) == "docker-proxy" {
		if author, ok := s.askerAt(s.SinceBoot(), askedWithin); ok {
			return author, nil
		}
		return s.publisher(p), nil
	}
	if l, ok := s.listens[p.Port]; ok {
		return l.author, l.steps
	}
	if p.PID == 0 {
		return fact.Author{Kind: fact.Unknown}, nil
	}
	author, err := s.Kernel.AuthorOf(p.PID)
	if err != nil {
		return fact.Author{Kind: fact.Unknown}, nil
	}
	return s.authorOf(ctx, author, ""), []fact.Step{{PID: uint32(p.PID), Program: p.Program}}
}

// publisher finds the container that publishes a port. When Docker starts
// again it opens the ports it had before, and nobody asks.
func (s *Sensor) publisher(p scan.Port) fact.Author {
	want := net.JoinHostPort(p.Address.Unmap().String(), strconv.Itoa(int(p.Port))) + "/" + p.Protocol
	any4 := "0.0.0.0:" + strconv.Itoa(int(p.Port)) + "/" + p.Protocol
	for name, c := range s.state.Containers {
		if slices.Contains(c.Ports, want) || slices.Contains(c.Ports, any4) {
			return fact.Author{Kind: fact.Service, Name: name, Via: "docker"}
		}
	}
	return fact.Author{Kind: fact.Unknown}
}

// groupPath returns the control group of a service that may be paused.
func (s *Sensor) groupPath(origin uint64) (string, bool) {
	if r := s.running[origin]; r != nil {
		switch r.group.Kind {
		case groups.Container, groups.Unit, groups.UserUnit, groups.Session:
			return r.group.Path, !strings.HasPrefix(r.name, "ssh") && r.flags&kernel.ServiceTrusted == 0
		case groups.Folder, groups.System:
		}
	}
	return "", false
}
