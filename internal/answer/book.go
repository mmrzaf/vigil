package answer

import (
	"maps"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/mmrzaf/vigil/internal/fact"
	"github.com/mmrzaf/vigil/internal/identity"
)

// Host is one of the owner's hosts.
type Host struct {
	Name   string
	Sensor identity.ID
	Node   identity.ID
	Since  time.Time
	// Rules holds the mode of every rule.
	Rules map[fact.Rule]Mode
	// Set is when the owner last said so.
	Set map[fact.Rule]time.Time
	// Allowed holds the habits the owner accepted, by service.
	Allowed map[string][]string
	// Deployers are the services that change containers for the owner.
	Deployers []string
	// Recovery is the digest of the recovery code.
	Recovery string
	// Vouched has the digests of files the owner knows, by path.
	Vouched map[string]string
}

// Key is an approved key.
type Key struct {
	Fingerprint string
	Name        string
	Role        Role
	// Host is the only host it counts on, or empty.
	Host  string
	Since time.Time
}

// Place is an approved or shared network.
type Place struct {
	Prefix netip.Prefix
	Host   string
	Shared bool
}

// Reply is what the owner said about a story.
type Reply struct {
	Kind Kind
	At   time.Time
	// Seen is the last journal entry it covers.
	Seen uint64
}

// Book is the sum of the owner's decisions.
type Book struct {
	Hosts   map[string]*Host
	Laptops []identity.ID
	Keys    []Key
	Places  []Place
	Replies map[string]Reply
}

// NewBook returns an empty book.
func NewBook() *Book {
	return &Book{Hosts: map[string]*Host{}, Replies: map[string]Reply{}}
}

// StoryKey names a story across hosts.
func StoryKey(host, story string) string { return host + "/" + story }

// Apply adds one decision. A decision about a host that was removed, or never
// added, changes nothing.
func (b *Book) Apply(at time.Time, a Answer) {
	host := b.Hosts[a.Host]
	switch a.Kind {
	case AddHost:
		rules := map[fact.Rule]Mode{}
		for _, rule := range fact.Rules {
			rules[rule] = Rehearsing
		}
		// Enrolling again replaces the keys and keeps the decisions.
		if host != nil {
			host.Sensor, host.Node = a.Sensor, a.Node
			return
		}
		b.Hosts[a.Host] = &Host{
			Name: a.Host, Sensor: a.Sensor, Node: a.Node, Since: at,
			Rules: rules, Set: map[fact.Rule]time.Time{}, Allowed: map[string][]string{}, Vouched: map[string]string{},
		}
	case RemoveHost:
		delete(b.Hosts, a.Host)
		b.Keys = slices.DeleteFunc(b.Keys, func(k Key) bool { return k.Host == a.Host })
		b.Places = slices.DeleteFunc(b.Places, func(p Place) bool { return p.Host == a.Host })
	case AddLaptop:
		if !slices.Contains(b.Laptops, a.Node) {
			b.Laptops = append(b.Laptops, a.Node)
		}
	case ApproveKey:
		b.revokeKey(a.Key, a.Host)
		b.Keys = append(b.Keys, Key{Fingerprint: a.Key, Name: a.Name, Role: a.Role, Host: a.Host, Since: at})
	case RevokeKey:
		b.revokeKey(a.Key, a.Host)
	case ApprovePlace, SharePlace:
		b.revokePlace(a.Place, a.Host)
		b.Places = append(b.Places, Place{Prefix: a.Place, Host: a.Host, Shared: a.Kind == SharePlace})
	case RevokePlace:
		b.revokePlace(a.Place, a.Host)
	case SetRule:
		if host == nil {
			return
		}
		for _, rule := range fact.Rules {
			if a.Rule == "" || a.Rule == rule {
				host.Rules[rule], host.Set[rule] = a.Mode, at
			}
		}
	case AllowHabit:
		if host != nil && !slices.Contains(host.Allowed[a.Service], a.Habit) {
			host.Allowed[a.Service] = append(host.Allowed[a.Service], a.Habit)
		}
	case ForgetHabit:
		if host != nil {
			host.Allowed[a.Service] = slices.DeleteFunc(host.Allowed[a.Service],
				func(habit string) bool { return habit == a.Habit })
		}
	case AddDeployer:
		if host != nil && !slices.Contains(host.Deployers, a.Service) {
			host.Deployers = append(host.Deployers, a.Service)
		}
	case RemoveDeployer:
		if host != nil {
			host.Deployers = slices.DeleteFunc(host.Deployers, func(name string) bool { return name == a.Service })
		}
	case Mine, Intruder:
		b.Replies[StoryKey(a.Host, a.Story)] = Reply{Kind: a.Kind, At: at, Seen: a.Seen}
	case SetRecovery:
		if host != nil {
			host.Recovery = a.Recovery
		}
	case Vouch:
		if host != nil {
			maps.Copy(host.Vouched, a.Files)
		}
	case Freeze, Thaw, Undo, Prove:
		// These act once and leave nothing behind here.
	}
}

// revokeKey removes a key. Revoking it everywhere also removes what was
// approved for single hosts.
func (b *Book) revokeKey(fingerprint, host string) {
	b.Keys = slices.DeleteFunc(b.Keys, func(k Key) bool {
		return k.Fingerprint == fingerprint && (host == "" || k.Host == host)
	})
}

func (b *Book) revokePlace(prefix netip.Prefix, host string) {
	b.Places = slices.DeleteFunc(b.Places, func(p Place) bool {
		return p.Prefix == prefix && (host == "" || p.Host == host)
	})
}

// KeyOn returns the approval that counts for a key on a host. One made for
// that host wins over a general one.
func (b *Book) KeyOn(host, fingerprint string) (Key, bool) {
	var general *Key
	for i, key := range b.Keys {
		if key.Fingerprint != fingerprint {
			continue
		}
		if key.Host == host {
			return key, true
		}
		if key.Host == "" {
			general = &b.Keys[i]
		}
	}
	if general != nil {
		return *general, true
	}
	return Key{}, false
}

// Vouches reports whether an address belongs to a place the owner approved
// for the host, and whether it is one many people share.
func (b *Book) Vouches(host string, address netip.Addr) (approved, shared bool) {
	address = address.Unmap()
	for _, place := range b.Places {
		if (place.Host != "" && place.Host != host) || !place.Prefix.Contains(address) {
			continue
		}
		if place.Shared {
			shared = true
		} else {
			approved = true
		}
	}
	return approved, shared
}

// Journals returns every journal the owner's word covers, with the host each
// belongs to. The laptop's nodes belong to none.
func (b *Book) Journals() map[identity.ID]string {
	known := map[identity.ID]string{}
	for _, host := range b.Hosts {
		known[host.Sensor] = host.Name
		known[host.Node] = host.Name
	}
	for _, laptop := range b.Laptops {
		known[laptop] = ""
	}
	return known
}

// HostNames returns the hosts in order.
func (b *Book) HostNames() []string {
	names := make([]string, 0, len(b.Hosts))
	for name := range b.Hosts {
		names = append(names, name)
	}
	slices.SortFunc(names, strings.Compare)
	return names
}
