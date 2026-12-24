package sshd

import (
	"context"
	"encoding/base64"
	"net/netip"
	"testing"
	"time"

	"github.com/mmrzaf/vigil/internal/fact"
	"github.com/mmrzaf/vigil/internal/sensor/scan"
)

// The messages follow the format strings of OpenSSH 10.0, with invented names
// and addresses.
func TestFailures(t *testing.T) {
	for message, address := range map[string]string{
		"Failed password for root from 203.0.113.9 port 40022 ssh2":                                           "203.0.113.9",
		"Failed password for invalid user admin from 203.0.113.9 port 40022 ssh2":                             "203.0.113.9",
		"Failed publickey for deploy from 2001:db8::9 port 40022 ssh2: ED25519 SHA256:abc":                    "2001:db8::9",
		"Invalid user admin from 203.0.113.9 port 40022":                                                      "203.0.113.9",
		"Invalid user  from 203.0.113.9 port 40022":                                                           "203.0.113.9",
		"Connection closed by authenticating user root 203.0.113.9 port 40022 [preauth]":                      "203.0.113.9",
		"Connection reset by authenticating user deploy 203.0.113.9 port 40022 [preauth]":                     "203.0.113.9",
		"Disconnected from authenticating user root 203.0.113.9 port 40022 [preauth]":                         "203.0.113.9",
		"error: maximum authentication attempts exceeded for root from 203.0.113.9 port 40022 ssh2 [preauth]": "203.0.113.9",
		"User root from 203.0.113.9 not allowed because not listed in AllowUsers":                             "203.0.113.9",
		// The name is chosen by the attacker to blame somebody else.
		"Invalid user x from 198.51.100.1 port 1 from 203.0.113.9 port 40022":                               "203.0.113.9",
		"Connection closed by authenticating user a 198.51.100.1 port 2 203.0.113.9 port 40022 [preauth]":   "203.0.113.9",
		"Failed password for invalid user a from 198.51.100.1 port 2 ssh2 from 203.0.113.9 port 40022 ssh2": "203.0.113.9",
	} {
		got, ok := Failure(message)
		if !ok || got.String() != address {
			t.Errorf("%q: %s, %v", message, got, ok)
		}
	}
	for _, message := range []string{
		"Accepted publickey for deploy from 203.0.113.9 port 40022 ssh2: ED25519 SHA256:abc",
		"Connection closed by 203.0.113.9 port 40022",
		"Disconnected from user deploy 203.0.113.9 port 40022",
		"Received disconnect from 203.0.113.9 port 40022:11: disconnected by user",
		"Server listening on 0.0.0.0 port 22.",
		"Invalid user x from nowhere port 1",
		"",
	} {
		if got, ok := Failure(message); ok {
			t.Errorf("%q counted against %s", message, got)
		}
	}
}

func TestAccepted(t *testing.T) {
	got, ok := Accepted("Accepted publickey for deploy from 203.0.113.9 port 40022 ssh2: ED25519 SHA256:abc")
	if want := (fact.Login{User: "deploy", Address: "203.0.113.9", Key: "SHA256:abc", Method: "publickey"}); !ok || got != want {
		t.Errorf("got %+v, %v", got, ok)
	}
	got, ok = Accepted("Accepted password for deploy from 203.0.113.9 port 40022 ssh2")
	if !ok || got.Key != "" || got.Method != "password" {
		t.Errorf("got %+v, %v", got, ok)
	}
	if _, ok := Accepted("Invalid user Accepted publickey for root from 203.0.113.9 port 1"); ok {
		t.Error("a name passed for a login")
	}
}

func TestMethods(t *testing.T) {
	blob := []byte("a public key")
	encoded := base64.StdEncoding.EncodeToString(blob)
	for auth, want := range map[string][2]string{
		"publickey ssh-ed25519 " + encoded + "\n":                           {"publickey", scan.Fingerprint(blob)},
		"publickey ssh-ed25519 " + encoded + "\nkeyboard-interactive/pam\n": {"publickey", scan.Fingerprint(blob)},
		"password\n":                          {"password", ""},
		"publickey ssh-ed25519 not-base64!\n": {"publickey", ""},
		"publickey\n":                         {"publickey", ""},
		"":                                    {"", ""},
	} {
		if method, key := Methods(auth); method != want[0] || key != want[1] {
			t.Errorf("%q: %q, %q", auth, method, key)
		}
	}
}

func TestLoginOfTakesTheLatest(t *testing.T) {
	run := func(context.Context, string, ...string) ([]byte, error) {
		return []byte(`{"MESSAGE":"Accepted publickey for old from 198.51.100.1 port 1 ssh2: ED25519 SHA256:old"}
{"MESSAGE":[65,255]}
not json
{"MESSAGE":"Accepted publickey for deploy from 203.0.113.9 port 2 ssh2: ED25519 SHA256:new"}
`), nil
	}
	if got, ok := LoginOf(context.Background(), run, 42); !ok || got.Key != "SHA256:new" {
		t.Errorf("got %+v, %v", got, ok)
	}
}

func TestAttempts(t *testing.T) {
	now := time.Date(2026, 5, 4, 10, 0, 0, 0, time.UTC)
	one, two := netip.MustParseAddr("203.0.113.9"), netip.MustParseAddr("203.0.113.10")
	var a Attempts
	if total, _ := a.Report(); total != 0 {
		t.Error("counted something before it happened")
	}
	for i := range 5 {
		a.Add(one, now.Add(time.Duration(i)*time.Hour))
	}
	a.Add(two, now)
	if got := a.From(netip.MustParseAddr("::ffff:203.0.113.9"), now.Add(26*time.Hour)); got != 2 {
		t.Errorf("%d in the last day, want 2", got)
	}
	if total, addresses := a.Report(); total != 6 || addresses != 2 {
		t.Errorf("reported %d from %d", total, addresses)
	}
	if total, _ := a.Report(); total != 0 {
		t.Error("the same attempts were reported twice")
	}
	a.Expire(now.Add(25 * time.Hour))
	if len(a.byAddress) != 1 {
		t.Errorf("remembers %d addresses", len(a.byAddress))
	}
}

func TestAttemptsStayBounded(t *testing.T) {
	now := time.Date(2026, 5, 4, 10, 0, 0, 0, time.UTC)
	var a Attempts
	address := netip.MustParseAddr("2001:db8::1")
	for range maxAddresses + 500 {
		a.Add(address, now)
		address = address.Next()
	}
	for range maxPerAddress + 50 {
		a.Add(netip.MustParseAddr("2001:db8::1"), now)
	}
	if len(a.byAddress) > maxAddresses || len(a.byAddress[netip.MustParseAddr("2001:db8::1")]) > maxPerAddress {
		t.Error("a flood grows without end")
	}
}

func FuzzMessages(f *testing.F) {
	f.Add("Failed password for root from 203.0.113.9 port 40022 ssh2")
	f.Fuzz(func(t *testing.T, message string) {
		Failure(message)
		Accepted(message)
		Methods(message)
	})
}
