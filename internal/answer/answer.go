// Package answer defines the owner's decisions and adds them up. Decisions are
// entries in the owner's journal; the sum of them is a Book.
package answer

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/mmrzaf/vigil/internal/fact"
	"github.com/mmrzaf/vigil/internal/identity"
)

// Kind is the kind of decision.
type Kind string

const (
	// AddHost and RemoveHost say which journals belong to the owner's hosts.
	AddHost    Kind = "host.add"
	RemoveHost Kind = "host.remove"
	// AddLaptop names the node of the owner's laptop.
	AddLaptop Kind = "laptop.add"

	ApproveKey   Kind = "key.approve"
	RevokeKey    Kind = "key.revoke"
	ApprovePlace Kind = "place.approve"
	RevokePlace  Kind = "place.revoke"
	// SharePlace marks an address many people can come from, such as a relay.
	// It can never vouch for anyone.
	SharePlace Kind = "place.share"

	SetRule     Kind = "rule.set"
	AllowHabit  Kind = "habit.allow"
	ForgetHabit Kind = "habit.forget"
	// AddDeployer says that a service changes containers for the owner.
	AddDeployer    Kind = "deployer.add"
	RemoveDeployer Kind = "deployer.remove"

	Mine     Kind = "story.mine"
	Intruder Kind = "story.intruder"
	Freeze   Kind = "story.freeze"
	Thaw     Kind = "story.thaw"
	Undo     Kind = "story.undo"

	SetRecovery Kind = "recovery.set"

	// Prove has a host compare its files with its packages.
	Prove Kind = "host.prove"
	// Vouch says that files no package explains are as they should be.
	Vouch Kind = "files.vouch"
)

// Mode is what a rule does.
type Mode string

const (
	Off        Mode = "off"
	Rehearsing Mode = "rehearsing"
	Armed      Mode = "armed"
)

// Role is what a key is approved for.
type Role string

const (
	// Person is the owner logging in.
	Person Role = "person"
	// RobotRole is a login for one job.
	RobotRole Role = "robot"
	// Laptop is the link of the owner's laptop. The place it connects from
	// vouches for the owner while it is connected.
	Laptop Role = "laptop"
	// Link is the link of another host.
	Link Role = "link"
)

// Answer is one decision. Which fields count depends on the kind.
type Answer struct {
	Kind Kind `json:"kind"`
	// Host is the host it is for. Keys and places without one count on every
	// host.
	Host string `json:"host,omitempty"`

	Sensor identity.ID `json:"sensor,omitempty"`
	Node   identity.ID `json:"node,omitempty"`

	Key   string       `json:"key,omitempty"`
	Name  string       `json:"name,omitempty"`
	Role  Role         `json:"role,omitempty"`
	Place netip.Prefix `json:"place,omitzero"`

	// Rule is the rule to set; empty means every rule.
	Rule fact.Rule `json:"rule,omitempty"`
	Mode Mode      `json:"mode,omitempty"`

	Service string `json:"service,omitempty"`
	Habit   string `json:"habit,omitempty"`

	Story string `json:"story,omitempty"`
	// Origin is the author the story is about, so that a host can act without
	// knowing about stories.
	Origin string `json:"origin,omitempty"`
	// Seen is the number of the last journal entry in the story when the owner
	// answered. What a service did after that is not covered.
	Seen uint64 `json:"seen,omitempty"`

	// Recovery is the digest of the recovery code.
	Recovery string `json:"recovery,omitempty"`

	// Contents asks for what is needed to compare the host with the packages
	// themselves.
	Contents bool `json:"contents,omitempty"`
	// Files has the digests of the files the owner vouches for, by path.
	Files map[string]string `json:"files,omitempty"`

	// Until is when an instruction to act stops being valid.
	Until time.Time `json:"until,omitzero"`
}

// Acts reports whether the answer tells a host to do something once, as
// opposed to changing what counts from now on.
func (a Answer) Acts() bool {
	return a.Kind == Freeze || a.Kind == Thaw || a.Kind == Undo || a.Kind == Prove
}

// Check refuses an answer that does not make sense.
func (a Answer) Check() error {
	switch a.Kind {
	case AddHost:
		if a.Host == "" || a.Sensor == "" || a.Node == "" {
			return errors.New("a host needs a name, a sensor and a node")
		}
		if err := checkName(a.Host); err != nil {
			return err
		}
		for _, id := range []identity.ID{a.Sensor, a.Node} {
			if _, err := id.Key(); err != nil {
				return err
			}
		}
	case AddLaptop:
		if _, err := a.Node.Key(); err != nil {
			return err
		}
	case RemoveHost, SetRecovery:
		if a.Host == "" {
			return errors.New("the host is missing")
		}
		if a.Kind == SetRecovery && len(a.Recovery) != 64 {
			return errors.New("the digest of the recovery code is missing")
		}
	case ApproveKey:
		if !strings.HasPrefix(a.Key, "SHA256:") {
			return errors.New("the key is not a SHA256 fingerprint")
		}
		if a.Name == "" {
			return errors.New("the key needs a name")
		}
		if !slices.Contains([]Role{Person, RobotRole, Laptop, Link}, a.Role) {
			return fmt.Errorf("a key cannot have the role %q", a.Role)
		}
	case RevokeKey:
		if a.Key == "" {
			return errors.New("the key is missing")
		}
	case ApprovePlace, RevokePlace, SharePlace:
		if !a.Place.IsValid() || a.Place != a.Place.Masked() {
			return errors.New("the place is not a network address")
		}
		if a.Kind == ApprovePlace && a.Place.Addr().IsLoopback() {
			return errors.New("the host's own address cannot vouch for a login")
		}
		if a.Kind == ApprovePlace && a.Place.Bits() < 8 {
			return errors.New("the place is far too large to mean anything")
		}
	case SetRule:
		if a.Host == "" {
			return errors.New("the host is missing")
		}
		if a.Rule != "" && !slices.Contains(fact.Rules, a.Rule) {
			return fmt.Errorf("there is no rule %q", a.Rule)
		}
		if !slices.Contains([]Mode{Off, Rehearsing, Armed}, a.Mode) {
			return fmt.Errorf("a rule cannot be %q", a.Mode)
		}
	case AllowHabit, ForgetHabit:
		if a.Host == "" || a.Service == "" || a.Habit == "" {
			return errors.New("a habit needs a host, a service and the habit")
		}
	case AddDeployer, RemoveDeployer:
		if a.Host == "" || a.Service == "" {
			return errors.New("a deployer needs a host and a service")
		}
	case Vouch:
		if a.Host == "" || len(a.Files) == 0 {
			return errors.New("the host or the files are missing")
		}
		for name, digest := range a.Files {
			if !strings.HasPrefix(name, "/") || digest == "" {
				return fmt.Errorf("%q is not a file with a digest", name)
			}
		}
	case Prove:
		if a.Host == "" {
			return errors.New("the host is missing")
		}
	case Mine, Intruder, Freeze, Thaw, Undo:
		if a.Host == "" || a.Story == "" {
			return errors.New("the host or the story is missing")
		}
		if (a.Kind == Mine || a.Kind == Intruder || a.Kind == Undo) && a.Seen == 0 {
			return errors.New("it does not say how much of the story was seen")
		}
	default:
		return fmt.Errorf("there is no answer %q", a.Kind)
	}
	if a.Acts() && a.Until.IsZero() {
		return errors.New("an instruction to act needs an end")
	}
	return nil
}

func checkName(name string) error {
	for _, r := range name {
		if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' && r != '.' {
			return errors.New("a host's name may hold small letters, digits, dots and dashes")
		}
	}
	return nil
}

// Encode returns the answer as it is kept in the owner's journal.
func (a Answer) Encode() (json.RawMessage, error) {
	if err := a.Check(); err != nil {
		return nil, err
	}
	body, err := json.Marshal(a)
	if err != nil {
		return nil, fmt.Errorf("encode an answer: %w", err)
	}
	return body, nil
}

// Decode reads an answer from the owner's journal.
func Decode(body []byte) (Answer, error) {
	var a Answer
	if err := json.Unmarshal(body, &a); err != nil {
		return Answer{}, fmt.Errorf("decode an answer: %w", err)
	}
	return a, a.Check()
}
