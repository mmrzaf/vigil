package cli

import (
	"bytes"
	"crypto/ed25519"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mmrzaf/vigil/internal/answer"
	"github.com/mmrzaf/vigil/internal/fact"
	"github.com/mmrzaf/vigil/internal/identity"
	"github.com/mmrzaf/vigil/internal/sensor"
	"github.com/mmrzaf/vigil/internal/view"
)

const debianPAM = `# PAM configuration for the Secure Shell service

@include common-auth
account    required     pam_nologin.so
@include common-account

session [success=ok ignore=ignore module_unknown=ignore default=bad]        pam_selinux.so close
session    required     pam_loginuid.so
@include common-session
`

func TestThePAMLineComesFirstAndGoesAgain(t *testing.T) {
	changed, ok := withPAMLine(debianPAM)
	if !ok {
		t.Fatal("nothing was added")
	}
	line, first := strings.Index(changed, pamLine), strings.Index(changed, "pam_selinux.so close")
	if line < 0 || line > first || line < strings.Index(changed, "common-account") {
		t.Errorf("the line is in the wrong place:\n%s", changed)
	}
	if again, ok := withPAMLine(changed); ok || again != changed {
		t.Error("it was added twice")
	}
	if back := withoutPAMLine(changed); back != debianPAM {
		t.Errorf("it did not go without a trace:\n%s", back)
	}
	if only, ok := withPAMLine("auth required pam_unix.so"); !ok || !strings.HasSuffix(only, pamLine+"\n") || !strings.HasPrefix(only, "auth required pam_unix.so\n") {
		t.Errorf("a file without session rules became:\n%s", only)
	}
	if !strings.Contains(pamLine, "optional") {
		t.Error("a failure of the helper would keep people out")
	}
}

func runs(args ...string) (status int, out, errs string) {
	var o, e bytes.Buffer
	status = Run(args, strings.NewReader(""), &o, &e)
	return status, o.String(), e.String()
}

func TestUsage(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("XDG_DATA_HOME", t.TempDir())
	for name, c := range map[string]struct {
		args   []string
		status int
		out    string
		errs   string
	}{
		"help":               {[]string{"--help"}, 0, "Commands", ""},
		"version":            {[]string{"--version"}, 0, "vigil dev", ""},
		"help for a command": {[]string{"why", "--help"}, 0, "usage: vigil why", ""},
		"unknown command":    {[]string{"dance"}, 2, "", `no command "dance"`},
		"missing words":      {[]string{"show"}, 2, "", "usage: vigil show"},
		"too many words":     {[]string{"show", "a", "b"}, 2, "", `"b" is not expected`},
		"unknown flag":       {[]string{"log", "web-1", "--fast"}, 2, "", "usage: vigil log"},
		"not set up":         {nil, 1, "", "vigil init"},
		"bad habit":          {[]string{"allow", "web-1", "shop", "fun:x"}, 2, "", "there is no habit"},
		"bad destination":    {[]string{"enroll", "Web 1", "x"}, 1, "", "vigil init"},
	} {
		status, out, errs := runs(c.args...)
		if status != c.status || !strings.Contains(out, c.out) || !strings.Contains(errs, c.errs) {
			t.Errorf("%s: %d\nout: %s\nerr: %s", name, status, out, errs)
		}
	}
}

func TestInitAndFirstDecisions(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("XDG_DATA_HOME", t.TempDir())
	if status, out, errs := runs("init"); status != 0 || !strings.Contains(out, "vigil enroll") {
		t.Fatalf("%d %s %s", status, out, errs)
	}
	status, out, _ := runs("init")
	if status != 0 || !strings.Contains(out, "set up already") {
		t.Errorf("a second time: %d %s", status, out)
	}
	if status, _, errs := runs(); status != 1 || !strings.Contains(errs, "vigil-node") {
		t.Errorf("without a node: %d %s", status, errs)
	}
}

func TestSince(t *testing.T) {
	now := time.Date(2026, 5, 4, 15, 30, 0, 0, time.UTC)
	for text, want := range map[string]string{
		"3h": "2026-05-04 12:30", "7d": "2026-04-27 15:30", "today": "2026-05-04 00:00", "yesterday": "2026-05-03 00:00",
		"2026-05-01": "2026-05-01 00:00", "2026-05-01 08:15": "2026-05-01 08:15",
	} {
		got, err := parseSince(text, now, time.UTC)
		if err != nil || got.Format("2006-01-02 15:04") != want {
			t.Errorf("%s: %s, %v", text, got, err)
		}
	}
	for _, text := range []string{"", "soon", "-3h", "0d"} {
		if got, err := parseSince(text, now, time.UTC); err == nil {
			t.Errorf("%q became %s", text, got)
		}
	}
}

func TestRecoveryCodes(t *testing.T) {
	a, b := newRecoveryCode(), newRecoveryCode()
	if a == b || len(a) != 29 || strings.Count(a, "-") != 4 {
		t.Errorf("codes are %s and %s", a, b)
	}
}

// An owner's own program gets the plain command, and a login as root needs
// nothing in front of it.
func TestWhoRunsACommandAsRoot(t *testing.T) {
	folder := t.TempDir()
	script := func(name string) string {
		file := filepath.Join(folder, name)
		if err := os.WriteFile(file, []byte("#!/bin/sh\nfor last; do :; done\necho \"$0 $last\"\n"), 0o755); err != nil { //nolint:gosec // It has to run.
			t.Fatal(err)
		}
		return file
	}
	script("ssh")
	own := script("root.sh")
	t.Setenv("PATH", folder+":"+os.Getenv("PATH"))
	for want, there := range map[string]far{
		folder + "/ssh sudo vigil setup": {destination: "web-1"},
		folder + "/ssh vigil setup":      {destination: "web-1", isRoot: true},
		own + " vigil setup":             {destination: "web-1", root: own},
	} {
		var out bytes.Buffer
		if err := there.asRoot(t.Context(), streams{out: &out, err: &out}, "vigil setup"); err != nil {
			t.Fatal(err)
		}
		if got := strings.TrimSpace(out.String()); got != want {
			t.Errorf("ran %q, want %q", got, want)
		}
	}
}

// Setting a host up again gives it a new version, and the recovery code the
// owner wrote down stays. A host that was installed anew needs another one.
func TestARecoveryCodeIsKeptForTheSameHost(t *testing.T) {
	newKey := func() ed25519.PrivateKey {
		_, key, err := ed25519.GenerateKey(nil)
		if err != nil {
			t.Fatal(err)
		}
		return key
	}
	key := newKey()
	where := place{folder: t.TempDir(), answers: t.TempDir()}
	owner, first, second := identity.OfPrivate(key), identity.OfPrivate(newKey()), identity.OfPrivate(newKey())
	has := func(name string, writer identity.ID) bool {
		t.Helper()
		book := answer.NewBook()
		if err := readDecisions(where.answers, owner, 0, book); err != nil {
			t.Fatal(err)
		}
		return hasRecovery(book, name, Report{Sensor: writer})
	}
	if has("web-1", first) {
		t.Error("a code before anything was decided")
	}
	p, err := newPen(where, key, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.sign(answer.Answer{Kind: answer.AddHost, Host: "web-1", Sensor: first, Node: second},
		answer.Answer{Kind: answer.SetRecovery, Host: "web-1", Recovery: sensor.DigestOfCode("a-code")}); err != nil {
		t.Fatal(err)
	}
	p.close()
	if !has("web-1", first) || has("web-1", second) || has("db-1", first) {
		t.Error("the code is not kept for this host alone")
	}
}

// The remote report can suggest a key and a place, but the laptop signs
// neither until the owner confirms them for this host.
func TestEnrollingDoesNotTrustTheServersSuggestion(t *testing.T) {
	_, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	link := "ssh-ed25519 eA== laptop link"
	report := Report{
		Sensor: identity.OfPrivate(key), Node: identity.OfPrivate(key),
		Yours: "SHA256:" + strings.Repeat("A", 43), Address: "203.0.113.9",
		Keys: []SetupKey{{Account: "root", Fingerprint: "SHA256:" + strings.Repeat("A", 43), Comment: "laptop"}},
	}
	answers, err := welcomeAnswers("web-1", report, link, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range answers {
		if a.Kind == answer.ApproveKey && a.Key == report.Yours {
			t.Error("a remote-reported key was approved")
		}
		if a.Kind == answer.ApprovePlace {
			t.Error("a remote-reported place was approved")
		}
		if a.Kind == answer.ApproveKey && a.Role == answer.Laptop && a.Host != "web-1" {
			t.Errorf("the link key is approved for %q", a.Host)
		}
	}
}

func TestALinkKeyIsOnePlainLine(t *testing.T) {
	one := "ssh-ed25519 eA== laptop link\n"
	if got, ok := plainKeyLine(one); !ok || got != strings.TrimSpace(one) {
		t.Errorf("one key line: %q, %v", got, ok)
	}
	base := "ssh-ed25519 eA== laptop link"
	for _, text := range []string{
		base + "\nssh-ed25519 eA== other key",
		base + "\rstuff",
		base + "\x1b[2J",
		base + "'",
		"restrict " + base,
	} {
		if got, ok := plainKeyLine(text); ok {
			t.Errorf("%q was accepted as %q", text, got)
		}
	}
}

// A rule is said to be set when the host has said so, and not before.
func TestARuleIsSetWhenTheHostSaysSo(t *testing.T) {
	said := func(author fact.AuthorKind, rule fact.Rule, text string) view.Line {
		return view.Line{Fact: fact.Fact{Kind: fact.RuleSet, Author: fact.Author{Kind: author}, Rule: rule, Text: text}}
	}
	all := answer.Answer{Kind: answer.SetRule, Mode: answer.Armed}
	doors, reach := all, all
	doors.Rule, reach.Rule = fact.RuleDoors, fact.RuleReach
	for name, c := range map[string]struct {
		asked []answer.Answer
		lines []view.Line
		want  bool
	}{
		"nothing yet":          {[]answer.Answer{all}, nil, false},
		"every rule":           {[]answer.Answer{all}, []view.Line{said(fact.Owner, "", "every rule is armed")}, true},
		"the other way":        {[]answer.Answer{all}, []view.Line{said(fact.Owner, "", "every rule is rehearsing")}, false},
		"one of two":           {[]answer.Answer{doors, reach}, []view.Line{said(fact.Owner, fact.RuleDoors, "doors is armed")}, false},
		"both":                 {[]answer.Answer{doors, reach}, []view.Line{said(fact.Owner, fact.RuleReach, "reach is armed"), said(fact.Owner, fact.RuleDoors, "doors is armed")}, true},
		"Vigil's own decision": {[]answer.Answer{all}, []view.Line{said(fact.System, "", "every rule is armed")}, false},
	} {
		if got := areSet(c.asked, c.lines); got != c.want {
			t.Errorf("%s: %v", name, got)
		}
	}
}
