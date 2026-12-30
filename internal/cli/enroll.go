package cli

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base32"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/mmrzaf/vigil/internal/answer"
	"github.com/mmrzaf/vigil/internal/config"
	"github.com/mmrzaf/vigil/internal/fact"
	"github.com/mmrzaf/vigil/internal/journal"
	"github.com/mmrzaf/vigil/internal/sensor"
	"github.com/mmrzaf/vigil/internal/sensor/scan"
	"github.com/mmrzaf/vigil/internal/trust"
	"github.com/mmrzaf/vigil/internal/view"
)

// linkKeyFile is the key the laptop's node dials hosts with.
func linkKeyFile(where place) string { return filepath.Join(where.folder, "link_ed25519") }

// far runs commands on a host through the owner's ssh.
type far struct {
	config      string
	destination string
	// isRoot is set when the login itself is root's.
	isRoot bool
	// root is a program on this machine that runs its argument as root there,
	// for an owner who has one. Without it sudo asks for the password.
	root string
}

func (f far) args(extra ...string) []string {
	var args []string
	if f.config != "" {
		args = append(args, "-F", f.config)
	}
	return append(append(args, extra...), "--", f.destination)
}

// output runs a command there and returns what it prints.
func (f far) output(ctx context.Context, in io.Reader, command string) (string, error) {
	c := exec.CommandContext(ctx, "ssh", append(f.args("-o", "ConnectTimeout=20"), command)...)
	c.Stdin = in
	var out, errs bytes.Buffer
	c.Stdout, c.Stderr = &out, &errs
	if err := c.Run(); err != nil {
		return "", fmt.Errorf("%s: %w: %s", f.destination, err, bytes.TrimSpace(errs.Bytes()))
	}
	return out.String(), nil
}

// asRoot runs a command there as root, with a terminal, so that sudo can ask
// for a password. What the command prints for us goes through a file, because
// a terminal mixes everything.
func (f far) asRoot(ctx context.Context, s streams, command string) error {
	var c *exec.Cmd
	switch {
	case f.isRoot:
		c = exec.CommandContext(ctx, "ssh", append(f.args("-t", "-o", "LogLevel=ERROR"), command)...)
	case f.root != "":
		c = exec.CommandContext(ctx, f.root, command)
	default:
		c = exec.CommandContext(ctx, "ssh", append(f.args("-t", "-o", "LogLevel=ERROR"), "sudo "+command)...)
	}
	c.Stdin, c.Stdout, c.Stderr = os.Stdin, s.out, s.err
	if err := c.Run(); err != nil {
		return fmt.Errorf("%s: %w", f.destination, err)
	}
	return nil
}

// look is what enroll needs to know before it changes anything.
const look = `
printf 'machine=%s\n' "$(uname -m)"
printf 'kernel=%s\n' "$(uname -r)"
. /etc/os-release 2>/dev/null; printf 'system=%s\n' "$PRETTY_NAME"
[ -r /sys/kernel/btf/vmlinux ] && echo btf=yes
grep -qw bpf /sys/kernel/security/lsm 2>/dev/null && echo lsm=yes
grep -q '\[none\]' /sys/kernel/security/lockdown 2>/dev/null || grep -q . /sys/kernel/security/lockdown 2>/dev/null && printf 'lockdown=%s\n' "$(cat /sys/kernel/security/lockdown)"
printf 'uid=%s\n' "$(id -u)"
command -v sudo >/dev/null && echo sudo=yes
[ -d /run/systemd/system ] && echo systemd=yes
[ -e /usr/bin/vigil ] && printf 'vigil=%s\n' "$(/usr/bin/vigil version 2>/dev/null)"
awk '/MemAvailable/ {printf "memory=%d\n", $2/1024}' /proc/meminfo
`

func runEnroll(ctx context.Context, args []string, s streams) error {
	set := flag.NewFlagSet("", flag.ContinueOnError)
	confirm := set.Bool("confirm", false, "")
	root := set.String("root", "", "")
	words, err := parse(set, args, 2, 2)
	if err != nil {
		return err
	}
	where, err := laptopPlace()
	if err != nil {
		return err
	}
	settings, err := config.Load(where.settings, os.Getenv)
	if errors.Is(err, fs.ErrNotExist) {
		return errNoSetup
	}
	if err != nil {
		return err
	}
	name, destination := words[0], words[1]
	if err := checkLink(name, destination); err != nil {
		return err
	}
	there := far{config: settings.SSHConfig, destination: destination, root: *root}

	facts, err := there.output(ctx, strings.NewReader(look), "sh -s")
	if err != nil {
		return err
	}
	found := map[string]string{}
	for line := range strings.Lines(facts) {
		if key, value, ok := strings.Cut(strings.TrimSpace(line), "="); ok {
			found[key] = value
		}
	}
	if err := suitable(found); err != nil {
		return err
	}
	fmt.Fprintf(s.out, "%s is %s with kernel %s and %s MB of free memory. It can run Vigil.\n", name, fact.Plain(found["system"]), fact.Plain(found["kernel"]), fact.Plain(found["memory"]))
	if !*confirm {
		fmt.Fprintf(s.out, enrollPlan, name, name, destination)
		return nil
	}
	there.isRoot = found["uid"] == "0"
	return enroll(ctx, s, where, settings, there, name)
}

const enrollPlan = `
This is what happens there:
  · install /usr/bin/vigil and two services, vigil-sensor and vigil-node
  · make the account vigil, which can copy signed journals and nothing else
  · add one optional line to /etc/pam.d/sshd, so that logins are known before
    their first command; the file as it is now is kept
  · add /etc/ssh/sshd_config.d/60-vigil.conf for that account, check it with
    sshd -t and reload the SSH server; open sessions go on
  · make sure that a second login still works
And here:
  · sign that %s is yours, and that the key you log in with is you
  · let this laptop's node connect to it

Nothing is refused there until you say so. To do it:
  vigil enroll %s %s --confirm
`

var plainHost = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{0,62}$`)

func checkLink(name, destination string) error {
	if !plainHost.MatchString(name) {
		return &usageError{fmt.Sprintf("%q is not a name; use small letters, digits, dots and dashes", name)}
	}
	if destination == "" || strings.HasPrefix(destination, "-") || strings.ContainsAny(destination, " \t\n") {
		return &usageError{fmt.Sprintf("%q is not an ssh destination", destination)}
	}
	return nil
}

func suitable(found map[string]string) error {
	switch {
	case found["machine"] != "x86_64":
		return fmt.Errorf("this server is %s; Vigil runs on x86_64 only", fact.Plain(found["machine"]))
	case found["systemd"] == "":
		return errors.New("this server does not run systemd")
	case found["btf"] == "":
		return errors.New("this server's kernel has no type information (BTF). Debian 13's own kernel has it; container-based servers cannot run Vigil")
	case found["lsm"] == "":
		return errors.New("this server's kernel does not have the BPF security module active; add bpf to the lsm= kernel parameter")
	case found["uid"] != "0" && found["sudo"] == "":
		return errors.New("you are not root there, and there is no sudo")
	}
	return nil
}

func enroll(ctx context.Context, s streams, where place, settings config.Config, there far, name string) error {
	key, err := makeLinkKey(ctx, where)
	if err != nil {
		return err
	}
	self, err := os.Executable()
	if err != nil {
		return fmt.Errorf("find this program: %w", err)
	}
	program, err := os.Open(self)
	if err != nil {
		return fmt.Errorf("read this program: %w", err)
	}
	defer program.Close()
	// A folder of our own, that nobody else there can write to.
	folder, err := there.output(ctx, program, `umask 077; d=$(mktemp -d) && cat > "$d/vigil" && chmod 700 "$d/vigil" && echo "$d"`)
	if err != nil {
		return fmt.Errorf("copy vigil there: %w", err)
	}
	folder = strings.TrimSpace(folder)
	if !regexp.MustCompile(`^/[A-Za-z0-9/._-]+$`).MatchString(folder) {
		return fmt.Errorf("the server gave %q as a folder", folder)
	}
	defer func() {
		// The folder holds nothing secret, but should not stay.
		if _, err := there.output(context.WithoutCancel(ctx), nil, "rm -rf "+folder); err != nil {
			fmt.Fprintf(s.err, "could not remove %s there: %v\n", folder, err)
		}
	}()

	fmt.Fprintf(s.out, "Setting up %s …\n", name)
	command := fmt.Sprintf("%s/vigil setup --name %s --owner %s --link '%s' > %s/report", folder, name, settings.Owner, key, folder)
	if err := there.asRoot(ctx, s, command); err != nil {
		return fmt.Errorf("%w\nNothing here has changed. To take away what was done there: ssh %s sudo vigil setup --remove", err, there.destination)
	}
	raw, err := there.output(ctx, nil, "cat "+folder+"/report")
	if err != nil {
		return fmt.Errorf("a second login does not work, or the report is missing: %w\nTo take away what was done there, in the session you still have open: sudo vigil setup --remove", err)
	}
	var report Report
	if err := json.Unmarshal([]byte(raw), &report); err != nil {
		return fmt.Errorf("read the server's report: %w", err)
	}
	fmt.Fprintln(s.out, "  a second login works")

	// Setting a host up again is how it gets a new version. The code the owner
	// wrote down has to go on working.
	book := answer.NewBook()
	if err := readDecisions(where.answers, settings.Owner, 0, book); err != nil {
		return err
	}
	code := ""
	if !hasRecovery(book, name, report) {
		code = newRecoveryCode()
	}
	if err := welcome(ctx, where, name, report, key, code); err != nil {
		return err
	}
	if err := addLinkHere(where, name, there.destination); err != nil {
		return err
	}
	printWelcome(s.out, name, report, book, code)
	return nil
}

func makeLinkKey(ctx context.Context, where place) (string, error) {
	file := linkKeyFile(where)
	if _, err := os.Stat(file); errors.Is(err, fs.ErrNotExist) {
		if err := run(ctx, "ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "vigil-laptop", "-f", file); err != nil {
			return "", err
		}
	}
	content, err := os.ReadFile(file + ".pub")
	if err != nil {
		return "", fmt.Errorf("read the link's key: %w", err)
	}
	key, ok := plainKeyLine(string(content))
	if !ok {
		return "", errors.New("the link's key is malformed")
	}
	return key, nil
}

// hasRecovery reports whether the owner has a recovery code for this very
// host already.
func hasRecovery(book *answer.Book, name string, report Report) bool {
	host := book.Hosts[name]
	return host != nil && host.Recovery != "" && host.Sensor == report.Sensor
}

// welcome signs that a host belongs to the owner. Without a code the one it
// has stays.
func welcome(ctx context.Context, where place, name string, report Report, linkKey, code string) error {
	p, err := takePen(ctx, where)
	if err != nil {
		return err
	}
	defer p.close()
	answers, err := welcomeAnswers(name, report, linkKey, code)
	if err != nil {
		return err
	}
	return p.sign(answers...)
}

func welcomeAnswers(name string, report Report, linkKey, code string) ([]answer.Answer, error) {
	link, ok := parsePublicKey(linkKey)
	if !ok {
		return nil, errors.New("the link's key is malformed")
	}
	answers := []answer.Answer{
		{Kind: answer.AddHost, Host: name, Sensor: report.Sensor, Node: report.Node},
		{Kind: answer.ApproveKey, Key: link, Name: "laptop link", Role: answer.Laptop, Host: name},
	}
	if code != "" {
		answers = append(answers, answer.Answer{Kind: answer.SetRecovery, Host: name, Recovery: sensor.DigestOfCode(code)})
	}
	// The key and address in the report come from the host being enrolled.
	// They are only suggestions until the owner confirms them here, for this
	// host.
	return answers, nil
}

func nameOf(report Report) string {
	for _, key := range report.Keys {
		if key.Fingerprint == report.Yours && key.Comment != "" {
			return key.Comment
		}
	}
	return "laptop"
}

// newRecoveryCode returns 125 random bits in a form that can be read out.
func newRecoveryCode() string {
	raw := make([]byte, 20)
	rand.Read(raw) //nolint:errcheck // It does not fail.
	text := base32.NewEncoding("0123456789abcdefghjkmnpqrstvwxyz").EncodeToString(raw)[:25]
	var parts []string
	for i := 0; i < len(text); i += 5 {
		parts = append(parts, text[i:i+5])
	}
	return strings.Join(parts, "-")
}

// addLinkHere makes the laptop's node dial the host.
func addLinkHere(where place, name, destination string) error {
	file := filepath.Join(where.settings, "vigil.toml")
	before, err := os.ReadFile(file)
	if err != nil {
		return fmt.Errorf("read your settings: %w", err)
	}
	current, err := config.Load(where.settings, os.Getenv)
	if err != nil {
		return err
	}
	for _, link := range current.Links {
		if link.Name == name {
			return nil
		}
	}
	after := strings.TrimRight(string(before), "\n") + fmt.Sprintf("\n\n[[link]]\nname = %q\nssh = %q\n", name, destination)
	if err := journal.WriteFile(file, []byte(after), 0o600); err != nil {
		return fmt.Errorf("write your settings: %w", err)
	}
	if _, err := config.Load(where.settings, os.Getenv); err != nil {
		return errors.Join(err, journal.WriteFile(file, before, 0o600))
	}
	return nil
}

func printWelcome(out io.Writer, name string, report Report, book *answer.Book, code string) {
	fmt.Fprintf(out, "\n%s is protected and rehearsing: it records what it would refuse, and refuses nothing.\n", name)
	if code == "" {
		fmt.Fprintln(out, "\nThe recovery code you have stays the same.")
	} else {
		fmt.Fprintf(out, "\nRecovery code: %s\nKeep it away from this laptop. If you are ever held back on %s, run there: vigil recover\n", code, name)
	}
	if report.Yours == "" {
		fmt.Fprintf(out, "\nIt is not clear which key you logged in with. Approve yours for this host only:\n  vigil key approve <key> laptop --host %s\n", name)
	} else if _, approved := book.KeyOn(name, report.Yours); !approved {
		label := nameOf(report)
		fmt.Fprintf(out, "\nThe server says you logged in with key %s (%s). If that is right, confirm it here, for this host only:\n  vigil key approve %s %s --host %s\n",
			fact.Plain(report.Yours), fact.Plain(label), view.ShellWord(fact.Plain(report.Yours)), view.ShellWord(fact.Plain(label)), name)
	}
	if address, err := netip.ParseAddr(report.Address); err == nil && !address.IsLoopback() {
		place := trust.PlaceOf(address)
		if approved, _ := book.Vouches(name, address); !approved && place.IsValid() {
			fmt.Fprintf(out, "\nThe server says you came from %s. If that is right, confirm it here, for this host only:\n  vigil place approve %s --host %s\n",
				fact.Plain(address.String()), place, name)
		}
	}
	var others []SetupKey
	for _, key := range report.Keys {
		if _, approved := book.KeyOn(name, key.Fingerprint); !approved && key.Fingerprint != report.Yours {
			others = append(others, key)
		}
	}
	if len(others) > 0 {
		fmt.Fprintln(out, "\nThese keys open an account there as well. Say what they are, or take them out:")
		for _, key := range others {
			kind := ""
			if key.Limited {
				kind = " --robot"
			}
			label := key.Comment
			if label == "" {
				label = key.Account
			}
			fmt.Fprintf(out, "  %s: %s\n      vigil key approve %s %s%s --host %s\n",
				fact.Plain(key.Account), fact.Plain(label), view.ShellWord(fact.Plain(key.Fingerprint)), view.ShellWord(fact.Plain(label)), kind, name)
		}
	}
	fmt.Fprintf(out, `
This laptop's node connects to it when it runs:
  systemctl --user restart vigil-node
In a week, look at what it has learned and arm it:
  vigil arm %s
`, name)
}

// parsePublicKey returns the fingerprint of a public key.
func parsePublicKey(line string) (string, bool) {
	key, ok := scan.ParseKey(line)
	return key.Fingerprint, ok
}

// runRemove takes a host out of the owner's hosts.
func runRemove(ctx context.Context, args []string, s streams) error {
	set := flag.NewFlagSet("", flag.ContinueOnError)
	confirm := set.Bool("confirm", false, "")
	words, err := parse(set, args, 1, 1)
	if err != nil {
		return err
	}
	d, err := openDesk(ctx)
	if err != nil {
		return err
	}
	defer d.close()
	name, err := d.host(words[0])
	if err != nil {
		return err
	}
	if !*confirm {
		fmt.Fprintf(s.out, "This forgets %s: its rules, the habits you allowed and the keys approved for it alone. Its history stays until it is too old.\nFirst, on the host: sudo vigil setup --remove\nThen: vigil remove %s --confirm\n", name, name)
		return nil
	}
	if err := d.decide(ctx, answer.Answer{Kind: answer.RemoveHost, Host: name}); err != nil {
		return err
	}
	fmt.Fprintf(s.out, "%s is no longer one of your hosts. Take its [[link]] out of %s too.\n", name, filepath.Join(d.place.settings, "vigil.toml"))
	return nil
}

// runConnect lets two hosts watch each other.
func runConnect(ctx context.Context, args []string, s streams) error {
	words, err := parse(flag.NewFlagSet("", flag.ContinueOnError), args, 3, 3)
	if err != nil {
		return err
	}
	d, err := openDesk(ctx)
	if err != nil {
		return err
	}
	defer d.close()
	from, to, destination := words[0], words[1], words[2]
	targets := map[string]far{}
	for _, name := range []string{from, to} {
		if _, err := d.host(name); err != nil {
			return err
		}
		for _, link := range d.cfg.Links {
			if link.Name == name {
				targets[name] = far{config: d.cfg.SSHConfig, destination: link.SSH}
			}
		}
		if targets[name].destination == "" {
			return fmt.Errorf("your settings have no [[link]] to %s", name)
		}
	}
	if err := checkLink(to, destination); err != nil {
		return err
	}
	key, err := targets[from].output(ctx, nil, "cat /etc/vigil/link.pub")
	if err != nil {
		return err
	}
	key, ok := plainKeyLine(key)
	if !ok {
		return fmt.Errorf("%s gave something that is not a key", from)
	}
	fingerprint, ok := parsePublicKey(key)
	if !ok {
		return fmt.Errorf("%s gave something that is not a key", from)
	}
	if err := targets[to].asRoot(ctx, s, fmt.Sprintf("vigil setup --link '%s'", key)); err != nil {
		return err
	}
	if err := d.decide(ctx, answer.Answer{Kind: answer.ApproveKey, Key: fingerprint, Name: "link from " + from, Role: answer.Link, Host: to}); err != nil {
		return err
	}
	if err := targets[from].asRoot(ctx, s, fmt.Sprintf("vigil setup --dial '%s=%s'", to, destination)); err != nil {
		return err
	}
	fmt.Fprintf(s.out, "%s now connects to %s, and they watch each other.\n", from, to)
	wait(ctx, time.Second)
	return nil
}
