package view

import (
	"context"
	"errors"
	"fmt"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/mmrzaf/vigil/internal/answer"
	"github.com/mmrzaf/vigil/internal/fact"
	"github.com/mmrzaf/vigil/internal/identity"
	"github.com/mmrzaf/vigil/internal/journal"
	"github.com/mmrzaf/vigil/internal/story"
)

// Stories returns the stories of one host, or of all, that went on after a
// time, the latest first.
func (v *View) Stories(ctx context.Context, host string, since time.Time) ([]*story.Story, error) {
	stories, err := v.stories(ctx, since)
	if err != nil {
		return nil, err
	}
	return slices.DeleteFunc(stories, func(s *story.Story) bool { return host != "" && s.Host != host }), nil
}

// stories reads the node's stories, with the owner's latest replies in them.
func (v *View) stories(ctx context.Context, since time.Time) ([]*story.Story, error) {
	stories, err := v.Store.Stories(ctx, since)
	for _, s := range stories {
		if reply, ok := v.Book.Replies[answer.StoryKey(s.Host, s.ID)]; ok && s.Reply == "" && s.LastSeq <= reply.Seen {
			s.Reply, s.Replied = reply.Kind, reply.At
		}
	}
	return stories, err
}

// Story finds a story by the beginning of its ID.
func (v *View) Story(ctx context.Context, prefix string) (*story.Story, error) {
	stories, err := v.stories(ctx, time.Unix(0, 0))
	if err != nil {
		return nil, err
	}
	var found []*story.Story
	for _, s := range stories {
		if strings.HasPrefix(s.ID, strings.ToLower(prefix)) {
			found = append(found, s)
		}
	}
	switch len(found) {
	case 0:
		return nil, fmt.Errorf("there is no story %q", prefix)
	case 1:
		return found[0], nil
	}
	names := make([]string, 0, len(found))
	for _, s := range found {
		names = append(names, s.ID+" on "+s.Host)
	}
	return nil, fmt.Errorf("%q could be %s", prefix, strings.Join(names, ", "))
}

// Line is one entry of a host's history.
type Line struct {
	Host string    `json:"host"`
	Seq  uint64    `json:"seq"`
	At   time.Time `json:"at"`
	Fact fact.Fact `json:"fact"`
}

// Log returns a host's history in a span of time, the latest last.
func (v *View) Log(ctx context.Context, host string, from, to time.Time, match func(fact.Fact) bool) ([]Line, error) {
	var lines []Line
	err := v.facts(ctx, host, from, to, func(entry journal.Entry, f fact.Fact) bool {
		if match == nil || match(f) {
			lines = append(lines, Line{Host: host, Seq: entry.Seq, At: entry.At, Fact: f})
		}
		return true
	})
	return lines, err
}

// Why returns what the journals know about one thing, the latest last: a
// path, a port written ":8080", an account, a key, a container or a package.
func (v *View) Why(ctx context.Context, host, what string) ([]Line, error) {
	return v.Log(ctx, host, time.Unix(0, 0), forever, func(f fact.Fact) bool { return IsAbout(f, what) })
}

// IsAbout reports whether a fact is about something, by the name a person
// would give it.
func IsAbout(f fact.Fact, what string) bool {
	if port, ok := strings.CutPrefix(what, ":"); ok {
		number, err := strconv.ParseUint(port, 10, 16)
		if err != nil {
			return false
		}
		if f.Container != nil && slices.ContainsFunc(f.Container.Ports, func(p string) bool {
			published, _, _ := strings.Cut(p, "/")
			return strings.HasSuffix(published, ":"+port)
		}) {
			return true
		}
		return f.Network != nil && (f.Kind == fact.PortOpened || f.Kind == fact.PortClosed) && f.Network.Port == uint16(number)
	}
	if strings.HasPrefix(what, "/") {
		what = path.Clean(what)
		under := func(name string) bool { return name == what || strings.HasPrefix(name, what+"/") }
		return (f.Door != nil && (under(f.Door.Path) || under(f.Door.From))) || (f.Path != "" && under(f.Path)) ||
			(f.Program != nil && f.Program.Path == what)
	}
	same := func(name string) bool { return strings.EqualFold(name, what) }
	switch {
	case f.Container != nil && (same(f.Container.Name) || same(path.Base(f.Container.Name)) || same(f.Container.Image)):
		return true
	case f.Login != nil && (same(f.Login.User) || f.Login.Key == what || same(f.Login.KeyName) || f.Login.Address == what):
		return true
	case slices.ContainsFunc(f.Packages, func(p fact.Package) bool { return same(p.Name) || same(strings.Split(p.Name, ":")[0]) }):
		return true
	case f.Door != nil && slices.ContainsFunc(f.Door.Details, func(d fact.Detail) bool {
		return same(d.Name) || strings.Contains(d.Extra, what) || strings.Contains(d.Name, what)
	}):
		return true
	}
	return false
}

// Doors is who can get into a host and what is as good as root there.
type Doors struct {
	Keys     []DoorItem `json:"keys"`
	Accounts []DoorItem `json:"accounts"`
	Sudo     []DoorItem `json:"sudo"`
	Ports    []DoorItem `json:"ports"`
	// Containers are those that can control the host.
	Containers []DoorItem `json:"containers"`
	Strong     []DoorItem `json:"strong"`
	// Loose is what changed while nobody was watching and nobody answered
	// for.
	Loose []DoorItem `json:"loose"`
	Taken time.Time  `json:"taken"`
}

// DoorItem is one way in.
type DoorItem struct {
	Name  string `json:"name"`
	About string `json:"about,omitempty"`
	// Odd says what is wrong with it.
	Odd string `json:"odd,omitempty"`
}

// ErrNoSurvey means the host has not been looked over yet.
var ErrNoSurvey = errors.New("this host has not been looked over yet")

// Doors returns the latest inventory a host's sensor wrote.
func (v *View) Doors(ctx context.Context, host string) (Doors, error) {
	var latest *Line
	err := v.facts(ctx, host, time.Unix(0, 0), forever, func(entry journal.Entry, f fact.Fact) bool {
		if f.Kind == fact.HostSurveyed && f.Inventory != nil {
			latest = &Line{Host: host, Seq: entry.Seq, At: entry.At, Fact: f}
		}
		return true
	})
	if err != nil {
		return Doors{}, err
	}
	if latest == nil {
		return Doors{}, ErrNoSurvey
	}
	inventory := latest.Fact.Inventory
	doors := Doors{Taken: latest.At}
	for _, key := range inventory.Keys {
		item := DoorItem{Name: key.Name, About: fmt.Sprintf("%s, %s", key.Account, key.Fingerprint)}
		if key.Limited != "" {
			item.About += ", only for " + key.Limited
		}
		if approved, ok := v.Book.KeyOn(host, key.Fingerprint); ok {
			item.About += fmt.Sprintf(", approved as “%s” (%s)", approved.Name, approved.Role)
		} else {
			item.Odd = "you have not approved this key"
		}
		doors.Keys = append(doors.Keys, item)
	}
	doors.Accounts = held(inventory.Accounts)
	doors.Sudo = held(inventory.Sudo)
	doors.Ports = held(inventory.Ports)
	for _, container := range inventory.Containers {
		// Most containers have no power over the host, and need no word.
		if container.Odd != "" {
			doors.Containers = append(doors.Containers, DoorItem{Name: container.Name, About: container.About + ", with " + container.Odd})
		}
	}
	habits, err := v.Habits(ctx, host)
	if err != nil {
		return Doors{}, err
	}
	for _, h := range habits {
		if h.Strong && h.State != "waiting" {
			doors.Strong = append(doors.Strong, DoorItem{Name: h.Service, About: Explain(h.Habit)})
		}
	}
	stories, err := v.Stories(ctx, host, time.Unix(0, 0))
	if err != nil {
		return Doors{}, err
	}
	for _, s := range stories {
		if s.Author.Kind == fact.Unknown && s.Reply == "" {
			doors.Loose = append(doors.Loose, DoorItem{Name: s.Title(), About: s.ID, Odd: strings.Join(s.Lines(), " ")})
		}
	}
	return doors, nil
}

func held(list []fact.Held) []DoorItem {
	items := make([]DoorItem, 0, len(list))
	for _, h := range list {
		items = append(items, DoorItem{Name: h.Name, About: h.About, Odd: h.Odd})
	}
	return items
}

// Journals returns the journals of a host.
func (v *View) Journals(host string) (sensor, node identity.ID, ok bool) {
	h := v.Book.Hosts[host]
	if h == nil {
		return "", "", false
	}
	return h.Sensor, h.Node, true
}
