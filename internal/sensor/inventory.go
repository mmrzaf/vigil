package sensor

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"net/netip"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/mmrzaf/vigil/internal/fact"
	"github.com/mmrzaf/vigil/internal/redact"
	"github.com/mmrzaf/vigil/internal/sensor/groups"
	"github.com/mmrzaf/vigil/internal/sensor/scan"
)

// surveyed is the last inventory that was written down.
type surveyed struct {
	At     time.Time `json:"at"`
	Digest string    `json:"digest"`
}

// surveyAgain is how long an inventory that did not change stays the latest.
// Old entries are removed from the journal, and the last one must not be
// among them.
const surveyAgain = 7 * 24 * time.Hour

// survey writes down who can get into this host, when that is not what it was
// the last time.
func (s *Sensor) survey(ctx context.Context) error {
	inventory, err := s.inventory(ctx)
	if err != nil {
		return err
	}
	content, err := json.Marshal(inventory)
	if err != nil {
		return fmt.Errorf("encode the inventory: %w", err)
	}
	sum := sha256.Sum256(content)
	digest := hex.EncodeToString(sum[:])
	if digest == s.state.Surveyed.Digest && s.Now().Sub(s.state.Surveyed.At) < surveyAgain {
		return nil
	}
	s.state.Surveyed = surveyed{At: s.Now(), Digest: digest}
	s.dirty = true
	s.record(fact.Fact{Kind: fact.HostSurveyed, Author: vigil, Outcome: fact.Seen, Inventory: &inventory})
	return nil
}

func (s *Sensor) inventory(ctx context.Context) (fact.Inventory, error) {
	var inventory fact.Inventory
	for _, held := range s.Host.Keys(s.doors) {
		inventory.Keys = append(inventory.Keys, fact.HeldKey{
			Account: held.Account, Name: orElse(held.Key.Comment, "without a name"), Fingerprint: held.Key.Fingerprint,
			Limited: redact.Text(held.Key.Command),
		})
	}
	people, err := s.Host.People()
	if err != nil {
		return inventory, err
	}
	withPassword := slices.Contains(s.Host.LoginSettings(ctx)["passwordauthentication"], "yes")
	for _, person := range people {
		held := fact.Held{Name: person.Name, About: "cannot log in"}
		if person.CanLogIn() {
			held.About = "can log in"
		}
		if len(person.Strong) > 0 && person.UID != "0" {
			held.About += ", and is as good as root through " + strings.Join(person.Strong, " and ")
		}
		switch {
		case person.UID == "0" && person.Name != "root":
			held.Odd = "has the rights of root under another name"
		case person.Password == scan.EmptyPassword:
			held.Odd = "has an empty password"
		case person.Password == scan.SetPassword && withPassword && person.CanLogIn():
			held.Odd = "can log in over SSH with a password"
		}
		inventory.Accounts = append(inventory.Accounts, held)
	}
	rules, err := s.Host.SudoRules()
	if err != nil {
		return inventory, err
	}
	for _, rule := range rules {
		inventory.Sudo = append(inventory.Sudo, fact.Held{Name: rule.Rule, About: rule.File})
	}
	ports := slices.SortedFunc(maps.Values(s.state.Ports), func(a, b openPort) int {
		return cmp.Or(cmp.Compare(a.Port, b.Port), cmp.Compare(a.Protocol, b.Protocol), cmp.Compare(a.Address, b.Address))
	})
	for _, port := range ports {
		held := fact.Held{Name: fmt.Sprintf("%s port %d", strings.ToUpper(port.Protocol), port.Port), About: s.behind(port)}
		// Most programs listen on every address twice, in both families.
		if port.Public && !slices.Contains(inventory.Ports, held) {
			inventory.Ports = append(inventory.Ports, held)
		}
	}
	running := map[string]bool{}
	for _, r := range s.running {
		if r.group.Kind == groups.Container {
			running[r.name] = true
		}
	}
	for _, name := range slices.Sorted(maps.Keys(s.state.Containers)) {
		if container := s.state.Containers[name]; running[name] {
			inventory.Containers = append(inventory.Containers, fact.Held{Name: name, About: container.Image, Odd: strings.Join(container.Access, ", ")})
		}
	}
	return inventory, nil
}

// behind says what answers on a port.
func (s *Sensor) behind(port openPort) string {
	if path.Base(port.Program) == "docker-proxy" {
		address, err := netip.ParseAddr(port.Address)
		if err == nil {
			if who := s.publisher(scan.Port{Protocol: port.Protocol, Address: address, Port: port.Port}); who.Name != "" {
				return who.Name + ", a container"
			}
		}
	}
	return orElse(path.Base(port.Program), "the kernel")
}
