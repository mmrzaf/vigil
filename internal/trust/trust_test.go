package trust

import (
	"net/netip"
	"testing"
	"time"

	"github.com/mmrzaf/vigil/internal/answer"
	"github.com/mmrzaf/vigil/internal/fact"
)

const (
	laptopKey = "SHA256:laptop"
	tunnelKey = "SHA256:tunnel"
	linkKey   = "SHA256:link"
	webOneKey = "SHA256:web-1-only"
)

func book(t *testing.T) *answer.Book {
	t.Helper()
	b := answer.NewBook()
	for _, a := range []answer.Answer{
		{Kind: answer.ApproveKey, Key: laptopKey, Name: "laptop", Role: answer.Person},
		{Kind: answer.ApproveKey, Key: webOneKey, Name: "old laptop", Role: answer.Person, Host: "web-1"},
		{Kind: answer.ApproveKey, Key: tunnelKey, Name: "tunnel", Role: answer.RobotRole},
		{Kind: answer.ApproveKey, Key: linkKey, Name: "laptop link", Role: answer.Laptop},
		{Kind: answer.ApprovePlace, Place: netip.MustParsePrefix("198.51.100.0/24")},
		{Kind: answer.ApprovePlace, Place: netip.MustParsePrefix("2001:db8:1::/56")},
		{Kind: answer.SharePlace, Place: netip.MustParsePrefix("192.0.2.7/32")},
		{Kind: answer.ApprovePlace, Place: netip.MustParsePrefix("192.0.2.0/24")},
	} {
		if err := a.Check(); err != nil {
			t.Fatal(err)
		}
		b.Apply(time.Now(), a)
	}
	return b
}

func TestWhoALoginIs(t *testing.T) {
	near := []netip.Addr{netip.MustParseAddr("203.0.113.50"), netip.MustParseAddr("192.0.2.7"), netip.MustParseAddr("127.0.0.1")}
	for name, c := range map[string]struct {
		host, key, from, method string
		who                     fact.AuthorKind
		why                     fact.LoginReason
	}{
		"approved key, approved place":      {"web-1", laptopKey, "198.51.100.9", "publickey", fact.Owner, fact.KnownPlace},
		"approved place over IPv6":          {"web-1", laptopKey, "2001:db8:1:44::9", "publickey", fact.Owner, fact.KnownPlace},
		"IPv4 written as IPv6":              {"web-1", laptopKey, "::ffff:198.51.100.9", "publickey", fact.Owner, fact.KnownPlace},
		"approved key next to the laptop":   {"web-1", laptopKey, "203.0.113.50", "publickey", fact.Owner, fact.BesideLaptop},
		"approved key, new place":           {"web-1", laptopKey, "203.0.113.9", "publickey", fact.Stranger, fact.UnknownPlace},
		"approved key from the host itself": {"web-1", laptopKey, "127.0.0.1", "publickey", fact.Stranger, fact.UnknownPlace},
		"approved key through a relay":      {"web-1", laptopKey, "192.0.2.7", "publickey", fact.Stranger, fact.UnknownPlace},
		"beside the relay, not through it":  {"web-1", laptopKey, "192.0.2.8", "publickey", fact.Owner, fact.KnownPlace},
		"unapproved key, approved place":    {"web-1", "SHA256:other", "198.51.100.9", "publickey", fact.Stranger, fact.UnknownKey},
		"password, approved place":          {"web-1", "", "198.51.100.9", "password", fact.Stranger, fact.NoKey},
		"claims a key but used a password":  {"web-1", laptopKey, "198.51.100.9", "password", fact.Stranger, fact.NoKey},
		"key approved for this host":        {"web-1", webOneKey, "198.51.100.9", "publickey", fact.Owner, fact.KnownPlace},
		"key approved for another host":     {"db-1", webOneKey, "198.51.100.9", "publickey", fact.Stranger, fact.UnknownKey},
		"robot from anywhere":               {"web-1", tunnelKey, "203.0.113.9", "publickey", fact.Robot, fact.RobotKey},
		"the laptop's link is a robot":      {"web-1", linkKey, "203.0.113.50", "publickey", fact.Robot, fact.RobotKey},
		"the provider's console":            {"web-1", "", "", "console", fact.Owner, fact.Console},
		"no address at all":                 {"web-1", laptopKey, "", "publickey", fact.Stranger, fact.UnknownPlace},
		"an address that is not one":        {"web-1", laptopKey, "UNKNOWN", "publickey", fact.Stranger, fact.UnknownPlace},
		"nothing known about the login":     {"web-1", "", "", "", fact.Stranger, fact.NoKey},
	} {
		t.Run(name, func(t *testing.T) {
			who, login := Judge(book(t), c.host, fact.Login{User: "deploy", Key: c.key, Address: c.from, Method: c.method}, near)
			if who.Kind != c.who || login.Why != c.why {
				t.Errorf("%s because %s, want %s because %s", who.Kind, login.Why, c.who, c.why)
			}
		})
	}
}

func TestARevokedKeyIsAStranger(t *testing.T) {
	b := book(t)
	b.Apply(time.Now(), answer.Answer{Kind: answer.RevokeKey, Key: laptopKey})
	who, _ := Judge(b, "web-1", fact.Login{Key: laptopKey, Address: "198.51.100.9", Method: "publickey"}, nil)
	if who.Kind != fact.Stranger {
		t.Errorf("a revoked key is %s", who.Kind)
	}
}

func TestPlaceOf(t *testing.T) {
	for in, want := range map[string]string{
		"203.0.113.9":        "203.0.113.0/24",
		"::ffff:203.0.113.9": "203.0.113.0/24",
		"2001:db8:1:2ff::9":  "2001:db8:1:200::/56",
	} {
		if got := PlaceOf(netip.MustParseAddr(in)); got.String() != want {
			t.Errorf("PlaceOf(%s) = %s, want %s", in, got, want)
		}
	}
}
