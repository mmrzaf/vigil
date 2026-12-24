package answer

import (
	"crypto/ed25519"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/mmrzaf/vigil/internal/fact"
	"github.com/mmrzaf/vigil/internal/identity"
)

var at = time.Date(2026, 5, 4, 10, 0, 0, 0, time.UTC)

func id(t *testing.T) identity.ID {
	t.Helper()
	key, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	return identity.Of(key)
}

func apply(t *testing.T, b *Book, answers ...Answer) {
	t.Helper()
	for _, a := range answers {
		body, err := a.Encode()
		if err != nil {
			t.Fatalf("%s: %v", a.Kind, err)
		}
		decoded, err := Decode(body)
		if err != nil {
			t.Fatalf("%s: %v", a.Kind, err)
		}
		b.Apply(at, decoded)
	}
}

func TestANewHostRehearsesEveryRule(t *testing.T) {
	b := NewBook()
	apply(t, b, Answer{Kind: AddHost, Host: "web-1", Sensor: id(t), Node: id(t)})
	for _, rule := range fact.Rules {
		if got := b.Hosts["web-1"].Rules[rule]; got != Rehearsing {
			t.Errorf("%s is %s", rule, got)
		}
	}
}

func TestRulesAreSetTogetherAndOneByOne(t *testing.T) {
	b := NewBook()
	apply(t, b,
		Answer{Kind: AddHost, Host: "web-1", Sensor: id(t), Node: id(t)},
		Answer{Kind: AddHost, Host: "db-1", Sensor: id(t), Node: id(t)},
		Answer{Kind: SetRule, Host: "web-1", Mode: Armed},
		Answer{Kind: SetRule, Host: "web-1", Rule: fact.RuleOutbound, Mode: Off},
	)
	if got := b.Hosts["web-1"].Rules; got[fact.RuleShell] != Armed || got[fact.RuleOutbound] != Off {
		t.Errorf("rules are %v", got)
	}
	if got := b.Hosts["db-1"].Rules[fact.RuleShell]; got != Rehearsing {
		t.Errorf("another host's rule became %s", got)
	}
}

func TestEnrollingAgainKeepsDecisions(t *testing.T) {
	b, sensor := NewBook(), id(t)
	apply(t, b,
		Answer{Kind: AddHost, Host: "web-1", Sensor: id(t), Node: id(t)},
		Answer{Kind: SetRule, Host: "web-1", Mode: Armed},
		Answer{Kind: AllowHabit, Host: "web-1", Service: "shop", Habit: "outbound"},
		Answer{Kind: AddHost, Host: "web-1", Sensor: sensor, Node: id(t)},
	)
	host := b.Hosts["web-1"]
	if host.Sensor != sensor || host.Rules[fact.RuleShell] != Armed || len(host.Allowed["shop"]) != 1 {
		t.Errorf("host is %+v", host)
	}
}

func TestRemovingAHostRemovesItsKeysOnly(t *testing.T) {
	b := NewBook()
	apply(t, b,
		Answer{Kind: AddHost, Host: "web-1", Sensor: id(t), Node: id(t)},
		Answer{Kind: ApproveKey, Key: "SHA256:a", Name: "laptop", Role: Person},
		Answer{Kind: ApproveKey, Key: "SHA256:b", Name: "tunnel", Role: RobotRole, Host: "web-1"},
		Answer{Kind: RemoveHost, Host: "web-1"},
	)
	if len(b.Hosts) != 0 || len(b.Keys) != 1 || b.Keys[0].Name != "laptop" {
		t.Errorf("left with %+v and %+v", b.Hosts, b.Keys)
	}
	if len(b.Journals()) != 0 {
		t.Error("a removed host's journals are still believed")
	}
}

func TestRevokingAKeyEverywhereLeavesNone(t *testing.T) {
	b := NewBook()
	apply(t, b,
		Answer{Kind: ApproveKey, Key: "SHA256:a", Name: "laptop", Role: Person},
		Answer{Kind: ApproveKey, Key: "SHA256:a", Name: "laptop on web-1", Role: Person, Host: "web-1"},
		Answer{Kind: RevokeKey, Key: "SHA256:a"},
	)
	if _, ok := b.KeyOn("web-1", "SHA256:a"); ok {
		t.Error("the key is still approved")
	}
}

func TestAKeyForOneHostWinsThere(t *testing.T) {
	b := NewBook()
	apply(t, b,
		Answer{Kind: ApproveKey, Key: "SHA256:a", Name: "backup", Role: RobotRole, Host: "web-1"},
		Answer{Kind: ApproveKey, Key: "SHA256:a", Name: "laptop", Role: Person, Host: "db-1"},
	)
	if key, ok := b.KeyOn("web-1", "SHA256:a"); !ok || key.Role != RobotRole {
		t.Errorf("on web-1: %+v", key)
	}
	if _, ok := b.KeyOn("mail-1", "SHA256:a"); ok {
		t.Error("the key counts on a host it was not approved for")
	}
}

func TestRefusesNonsense(t *testing.T) {
	node := id(t)
	for name, a := range map[string]Answer{
		"unknown kind":              {Kind: "host.sell"},
		"host without journals":     {Kind: AddHost, Host: "web-1"},
		"host with a bad name":      {Kind: AddHost, Host: "web 1; rm", Sensor: node, Node: node},
		"key without a name":        {Kind: ApproveKey, Key: "SHA256:a", Role: Person},
		"key without a role":        {Kind: ApproveKey, Key: "SHA256:a", Name: "x"},
		"MD5 fingerprint":           {Kind: ApproveKey, Key: "MD5:aa:bb", Name: "x", Role: Person},
		"loopback as a place":       {Kind: ApprovePlace, Place: netip.MustParsePrefix("127.0.0.0/8")},
		"the internet as a place":   {Kind: ApprovePlace, Place: netip.MustParsePrefix("0.0.0.0/0")},
		"place with host bits":      {Kind: ApprovePlace, Place: netip.MustParsePrefix("198.51.100.9/24")},
		"no place":                  {Kind: ApprovePlace},
		"unknown rule":              {Kind: SetRule, Host: "web-1", Rule: "fun", Mode: Armed},
		"unknown mode":              {Kind: SetRule, Host: "web-1", Mode: "loud"},
		"rule without a host":       {Kind: SetRule, Mode: Armed},
		"undo that never ends":      {Kind: Undo, Host: "web-1", Story: "abcde"},
		"answer without a story":    {Kind: Mine, Host: "web-1"},
		"answer without an end":     {Kind: Mine, Host: "web-1", Story: "4f2a1"},
		"recovery without a digest": {Kind: SetRecovery, Host: "web-1", Recovery: "short"},
	} {
		if _, err := a.Encode(); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

func FuzzDecode(f *testing.F) {
	f.Add(`{"kind":"rule.set","host":"web-1","mode":"armed"}`)
	f.Add(`{"kind":"place.approve","place":"198.51.100.0/24"}`)
	f.Fuzz(func(t *testing.T, body string) {
		a, err := Decode([]byte(body))
		if err != nil {
			return
		}
		b := NewBook()
		b.Apply(at, a)
		if _, err := a.Encode(); err != nil && !strings.Contains(body, "\\u") {
			t.Fatalf("a decoded answer cannot be encoded: %v", err)
		}
	})
}
