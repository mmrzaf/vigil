package view

import (
	"context"
	"slices"
	"time"

	"github.com/mmrzaf/vigil/internal/answer"
	"github.com/mmrzaf/vigil/internal/fact"
	"github.com/mmrzaf/vigil/internal/story"
)

// StatusNote is where a node notes how things are, for whoever asks.
const StatusNote = "status"

// Heard is what a node knows about a host's sensor.
type Heard struct {
	At       time.Time `json:"at,omitzero"`
	Stopping bool      `json:"stopping,omitempty"`
	// Resting names the rules that are armed and refuse nothing for now.
	Resting []string `json:"resting,omitempty"`
	Linked  bool     `json:"linked"`
	Error   string   `json:"error,omitempty"`
	// Missing is set when the host says it wrote more than it shows.
	Missing bool `json:"missing,omitempty"`
	// Off is how far the host's clock is from this machine's. It is only known
	// for a host with a link of its own.
	Off time.Duration `json:"off,omitempty"`
}

// NodeStatus is what a running node notes.
type NodeStatus struct {
	At    time.Time        `json:"at"`
	Hosts map[string]Heard `json:"hosts"`
}

// Resting is shown instead of the mode of a rule that is armed and refuses
// nothing for now.
const Resting = "resting"

// HostStatus is how one host is doing.
type HostStatus struct {
	Name  string            `json:"name"`
	Since time.Time         `json:"since"`
	Rules map[string]string `json:"rules"`
	Heard Heard             `json:"heard"`
	// Silent is set when nothing has been heard for too long.
	Silent bool `json:"silent"`
	// Undecided counts what needs the owner's word before arming.
	Undecided int            `json:"undecided"`
	Waiting   []*story.Story `json:"waiting"`
}

// Status is how everything is doing.
type Status struct {
	At time.Time `json:"at"`
	// NodeAt is when this machine's node last noted anything.
	NodeAt time.Time    `json:"node_at"`
	Hosts  []HostStatus `json:"hosts"`
}

// silentAfter matches when a node would page.
const silentAfter = 150 * time.Second

// Status returns how every host is doing.
func (v *View) Status(ctx context.Context, now time.Time) (Status, error) {
	var noted NodeStatus
	if _, err := v.Store.Note(ctx, StatusNote, &noted); err != nil {
		return Status{}, err
	}
	stories, err := v.stories(ctx, now.Add(-90*24*time.Hour))
	if err != nil {
		return Status{}, err
	}
	status := Status{At: now, NodeAt: noted.At}
	for _, name := range v.Book.HostNames() {
		host := v.Book.Hosts[name]
		h := HostStatus{Name: name, Since: host.Since, Rules: map[string]string{}, Heard: noted.Hosts[name]}
		for _, rule := range fact.Rules {
			h.Rules[string(rule)] = string(host.Rules[rule])
			if host.Rules[rule] == answer.Armed && slices.Contains(h.Heard.Resting, string(rule)) {
				h.Rules[string(rule)] = Resting
			}
		}
		h.Silent = now.Sub(h.Heard.At) > silentAfter
		if !slices.ContainsFunc(fact.Rules, func(r fact.Rule) bool { return host.Rules[r] == answer.Armed }) {
			if h.Undecided, err = v.Waiting(ctx, name); err != nil {
				return Status{}, err
			}
		}
		for _, s := range stories {
			if s.Host == name && s.Waiting() {
				h.Waiting = append(h.Waiting, s)
			}
		}
		status.Hosts = append(status.Hosts, h)
	}
	return status, nil
}
