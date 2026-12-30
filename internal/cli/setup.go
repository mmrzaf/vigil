package cli

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/mmrzaf/vigil/internal/config"
	"github.com/mmrzaf/vigil/internal/identity"
	"github.com/mmrzaf/vigil/internal/journal"
	"github.com/mmrzaf/vigil/internal/node"
	"github.com/mmrzaf/vigil/internal/sensor/kernel"
	"github.com/mmrzaf/vigil/internal/sensor/scan"
	"github.com/mmrzaf/vigil/internal/sensor/sshd"
	"github.com/mmrzaf/vigil/packaging"
)

// Files that setup writes or changes on a host.
const (
	binary       = "/usr/bin/vigil"
	pamFile      = "/etc/pam.d/sshd"
	sshdDropIn   = "/etc/ssh/sshd_config.d/60-vigil.conf"
	linksFile    = hostSettings + "/links"
	secretsFile  = hostSettings + "/env"
	beforeFolder = hostSettings + "/before"

	pamLine = "session    optional     pam_exec.so quiet type=open_session /usr/bin/vigil session"
	pamNote = "# Vigil: say who logs in, before their first command. Optional: it never keeps anybody out."
)

// Report is what setup tells the laptop.
type Report struct {
	Sensor identity.ID `json:"sensor"`
	Node   identity.ID `json:"node"`
	// LinkKey is the public key this host's node dials others with.
	LinkKey string `json:"link_key"`
	// Yours is the key of the login that ran setup.
	Yours string `json:"yours,omitempty"`
	// Address is where that login came from.
	Address string     `json:"address,omitempty"`
	Keys    []SetupKey `json:"keys"`
}

// SetupKey is a key that opens an account on the host.
type SetupKey struct {
	Account     string `json:"account"`
	Fingerprint string `json:"fingerprint"`
	Comment     string `json:"comment"`
	Limited     bool   `json:"limited"`
}

func runSetup(ctx context.Context, args []string, s streams) error {
	set := flag.NewFlagSet("", flag.ContinueOnError)
	name := set.String("name", "", "")
	owner := set.String("owner", "", "")
	link := set.String("link", "", "")
	dial := set.String("dial", "", "")
	remove := set.Bool("remove", false, "")
	words, err := parse(set, args, 0, 0)
	if err != nil || len(words) > 0 {
		return err
	}
	if os.Geteuid() != 0 {
		return errors.New("setting up a host needs root")
	}
	host := scan.Local()
	switch {
	case *remove:
		return removeSetup(ctx, s.err)
	case *dial != "":
		return addDial(ctx, *dial)
	case *name == "" && *link != "":
		return addLink(*link)
	case *name == "" || *owner == "" || *link == "":
		return &usageError{"--name, --owner and --link are needed"}
	}
	if err := kernel.Supported(); err != nil {
		return err
	}
	if _, err := identity.ID(*owner).Key(); err != nil {
		return errors.New("the owner's key is malformed")
	}
	say := func(format string, args ...any) { fmt.Fprintf(s.err, "  "+format+"\n", args...) }

	if err := installSelf(); err != nil {
		return err
	}
	if err := installUnits(ctx, say); err != nil {
		return err
	}
	if err := writeSettings(*name, *owner); err != nil {
		return err
	}
	if err := addLink(*link); err != nil {
		return err
	}
	if err := changeSSH(ctx, say); err != nil {
		return err
	}
	if err := changePAM(say); err != nil {
		return err
	}
	if err := run(ctx, "systemctl", "enable", "--quiet", "vigil-sensor.service", "vigil-node.service"); err != nil {
		return err
	}
	if err := run(ctx, "systemctl", "restart", "vigil-sensor.service", "vigil-node.service"); err != nil {
		return fmt.Errorf("start Vigil: %w; see: journalctl -u vigil-sensor -u vigil-node", err)
	}
	say("started the sensor and the node")
	report, err := makeReport(ctx, host)
	if err != nil {
		return err
	}
	return encode(s.out, report)
}

func run(ctx context.Context, name string, args ...string) error {
	command := exec.CommandContext(ctx, name, args...)
	var errs bytes.Buffer
	command.Stderr = &errs
	if err := command.Run(); err != nil {
		return fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, bytes.TrimSpace(errs.Bytes()))
	}
	return nil
}

// installSelf puts the running binary in its place, unless a package did.
func installSelf() error {
	self, err := os.Executable()
	if err != nil {
		return fmt.Errorf("find this program: %w", err)
	}
	if self == binary {
		return nil
	}
	content, err := os.ReadFile(self)
	if err != nil {
		return fmt.Errorf("read this program: %w", err)
	}
	if err := journal.WriteFile(binary, content, 0o755); err != nil {
		return fmt.Errorf("install %s: %w", binary, err)
	}
	return nil
}

// setupNote marks units that a package may replace when it is installed later.
const setupNote = "# Written by vigil setup. The package brings its own and takes this one away.\n"

func installUnits(ctx context.Context, say func(string, ...any)) error {
	for name, content := range map[string]string{"vigil-sensor.service": packaging.SensorUnit, "vigil-node.service": packaging.NodeUnit} {
		if _, err := os.Stat("/usr/lib/systemd/system/" + name); err == nil {
			continue
		}
		if err := journal.WriteFile("/etc/systemd/system/"+name, []byte(setupNote+content), 0o644); err != nil {
			return fmt.Errorf("install a unit: %w", err)
		}
	}
	if _, err := user.Lookup("vigil"); err != nil {
		command := exec.CommandContext(ctx, "systemd-sysusers", "-")
		command.Stdin = strings.NewReader(packaging.Accounts)
		if output, err := command.CombinedOutput(); err != nil {
			return fmt.Errorf("make the account vigil: %w: %s", err, bytes.TrimSpace(output))
		}
		say("made the account vigil, which can do nothing but copy journals")
	}
	account, err := user.Lookup("vigil")
	if err != nil {
		return fmt.Errorf("find the account vigil: %w", err)
	}
	uid, gid, err := ids(account)
	if err != nil {
		return err
	}
	if err := prepareFolders(gid); err != nil {
		return err
	}
	ssh := filepath.Join(nodeFolder, ".ssh")
	for _, folder := range []string{nodeFolder, ssh} {
		if err := os.MkdirAll(folder, 0o700); err != nil {
			return fmt.Errorf("make the node's folder: %w", err)
		}
		if err := os.Chown(folder, uid, gid); err != nil {
			return fmt.Errorf("give the node its folder: %w", err)
		}
	}
	if _, err := os.Stat(filepath.Join(ssh, "id_ed25519")); errors.Is(err, fs.ErrNotExist) {
		if err := run(ctx, "runuser", "-u", "vigil", "--", "ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "vigil", "-f", filepath.Join(ssh, "id_ed25519")); err != nil {
			return err
		}
	}
	// Where the owner can read it without being root.
	link, err := os.ReadFile(filepath.Join(ssh, "id_ed25519.pub"))
	if err != nil {
		return fmt.Errorf("read the node's own key: %w", err)
	}
	if err := os.MkdirAll(hostSettings, 0o755); err != nil { //nolint:gosec // Its secret file is closed by itself.
		return fmt.Errorf("make %s: %w", hostSettings, err)
	}
	if err := journal.WriteFile(filepath.Join(hostSettings, "link.pub"), link, 0o644); err != nil {
		return fmt.Errorf("show the node's own key: %w", err)
	}
	return run(ctx, "systemctl", "daemon-reload")
}

func ids(account *user.User) (uid, gid int, err error) {
	uid, errUID := strconv.Atoi(account.Uid)
	gid, errGID := strconv.Atoi(account.Gid)
	return uid, gid, errors.Join(errUID, errGID)
}

func writeSettings(name, owner string) error {
	if err := os.MkdirAll(beforeFolder, 0o755); err != nil { //nolint:gosec // Nothing in it is secret but env, which is closed.
		return fmt.Errorf("make %s: %w", hostSettings, err)
	}
	settings := filepath.Join(hostSettings, "vigil.toml")
	if _, err := os.Stat(settings); err == nil {
		current, err := config.Load(hostSettings, func(string) string { return "" })
		if err != nil {
			return err
		}
		if current.Name != name || string(current.Owner) != owner {
			return fmt.Errorf("this host is already set up as %q for another owner or name; remove it first: vigil setup --remove", current.Name)
		}
		return nil
	}
	content := strings.NewReplacer("{{name}}", name, "{{owner}}", owner).Replace(packaging.Settings)
	if err := journal.WriteFile(settings, []byte(content), 0o644); err != nil {
		return fmt.Errorf("write the settings: %w", err)
	}
	if _, err := os.Stat(secretsFile); errors.Is(err, fs.ErrNotExist) {
		if err := os.WriteFile(secretsFile, []byte("# VIGIL_TELEGRAM_TOKEN=\n"), 0o640); err != nil { //nolint:gosec // The node's group reads it.
			return fmt.Errorf("write the file for secrets: %w", err)
		}
	}
	group, err := groupID(groupName)
	if err != nil {
		return err
	}
	return os.Chown(secretsFile, 0, group)
}

// plainKeyLine returns one plain public key line, trimmed, and refuses text
// that could become more than one line in an authorized_keys file.
func plainKeyLine(text string) (string, bool) {
	text = strings.TrimSpace(text)
	if text == "" || strings.ContainsAny(text, "'\r\n") {
		return "", false
	}
	for _, r := range text {
		if r < 0x20 || r == 0x7f {
			return "", false
		}
	}
	parsed, ok := scan.ParseKey(text)
	if !ok || parsed.Options != "" {
		return "", false
	}
	return text, true
}

// addLink lets a node with the given public key connect.
func addLink(key string) error {
	key, ok := plainKeyLine(key)
	if !ok {
		return errors.New("the link's key is not a plain public key")
	}
	parsed, _ := scan.ParseKey(key)
	current, err := os.ReadFile(linksFile)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("read the links' keys: %w", err)
	}
	for line := range strings.Lines(string(current)) {
		if known, ok := scan.ParseKey(strings.TrimSpace(line)); ok && known.Fingerprint == parsed.Fingerprint {
			return nil
		}
	}
	content := strings.TrimRight(string(current), "\n")
	if content != "" {
		content += "\n"
	}
	return journal.WriteFile(linksFile, []byte(content+"restrict "+key+"\n"), 0o644)
}

// addDial makes this host's node dial another one: "name=destination".
func addDial(ctx context.Context, text string) error {
	name, destination, ok := strings.Cut(text, "=")
	if !ok {
		return &usageError{"--dial takes name=destination"}
	}
	file := filepath.Join(hostSettings, "vigil.toml")
	before, err := os.ReadFile(file)
	if err != nil {
		return fmt.Errorf("read the settings: %w", err)
	}
	after := strings.TrimRight(string(before), "\n") + fmt.Sprintf("\n\n[[link]]\nname = %q\nssh = %q\n", name, destination)
	if err := journal.WriteFile(file, []byte(after), 0o644); err != nil {
		return fmt.Errorf("write the settings: %w", err)
	}
	if _, err := config.Load(hostSettings, func(string) string { return "" }); err != nil {
		return errors.Join(err, journal.WriteFile(file, before, 0o644))
	}
	return run(ctx, "systemctl", "restart", "vigil-node.service")
}

// backUp keeps a file as it was before Vigil first changed it.
func backUp(name string) error {
	kept := filepath.Join(beforeFolder, strings.ReplaceAll(strings.TrimPrefix(name, "/"), "/", "_"))
	if _, err := os.Stat(kept); err == nil {
		return nil
	}
	content, err := os.ReadFile(name)
	if err != nil {
		return fmt.Errorf("keep a copy of %s: %w", name, err)
	}
	return journal.WriteFile(kept, content, 0o600)
}

// changeSSH lets links in. The server is only told to read its files again
// after it has checked them.
func changeSSH(ctx context.Context, say func(string, ...any)) error {
	content := packaging.SSHServer
	if current, err := os.ReadFile(sshdDropIn); err == nil && string(current) == content {
		return nil
	}
	main, err := os.ReadFile("/etc/ssh/sshd_config")
	if err != nil {
		return fmt.Errorf("read the SSH server's settings: %w", err)
	}
	if !strings.Contains(string(main), "sshd_config.d") {
		return errors.New("the SSH server does not read /etc/ssh/sshd_config.d; add this line at the top of /etc/ssh/sshd_config and try again: Include /etc/ssh/sshd_config.d/*.conf")
	}
	if err := journal.WriteFile(sshdDropIn, []byte(content), 0o644); err != nil {
		return fmt.Errorf("write %s: %w", sshdDropIn, err)
	}
	if err := run(ctx, "/usr/sbin/sshd", "-t"); err != nil {
		return errors.Join(fmt.Errorf("the SSH server refuses its new settings, so they are gone again: %w", err), os.Remove(sshdDropIn))
	}
	if err := run(ctx, "systemctl", "reload", "ssh.service"); err != nil {
		return errors.Join(err, os.Remove(sshdDropIn))
	}
	say("wrote %s and reloaded the SSH server; open sessions go on", sshdDropIn)
	return nil
}

// changePAM adds the login helper in front of the other session modules.
func changePAM(say func(string, ...any)) error {
	content, err := os.ReadFile(pamFile)
	if err != nil {
		return fmt.Errorf("read %s: %w", pamFile, err)
	}
	changed, ok := withPAMLine(string(content))
	if !ok {
		return nil
	}
	if err := backUp(pamFile); err != nil {
		return err
	}
	if err := journal.WriteFile(pamFile, []byte(changed), 0o644); err != nil {
		return fmt.Errorf("write %s: %w", pamFile, err)
	}
	say("added one optional line to %s; the file as it was is in %s", pamFile, beforeFolder)
	return nil
}

// withPAMLine puts the helper before the first session rule. It reports false
// when it is there already.
func withPAMLine(content string) (string, bool) {
	if strings.Contains(content, "/usr/bin/vigil session") {
		return content, false
	}
	var out strings.Builder
	done := false
	for line := range strings.Lines(content) {
		fields := strings.Fields(line)
		first := len(fields) > 0 && (fields[0] == "session" || fields[0] == "-session" ||
			(fields[0] == "@include" && len(fields) > 1 && strings.Contains(fields[1], "session")))
		if first && !done {
			out.WriteString(pamNote + "\n" + pamLine + "\n")
			done = true
		}
		out.WriteString(line)
	}
	if !done {
		if !strings.HasSuffix(content, "\n") && content != "" {
			out.WriteByte('\n')
		}
		out.WriteString(pamNote + "\n" + pamLine + "\n")
	}
	return out.String(), true
}

// withoutPAMLine takes it out again and leaves everything else as it is now.
func withoutPAMLine(content string) string {
	var out strings.Builder
	for line := range strings.Lines(content) {
		if strings.TrimSpace(line) == pamLine || strings.TrimSpace(line) == pamNote {
			continue
		}
		out.WriteString(line)
	}
	return out.String()
}

func makeReport(ctx context.Context, host scan.Host) (Report, error) {
	var report Report
	sensorKey, err := os.ReadFile(sensorID)
	if err != nil {
		return report, fmt.Errorf("find out who the sensor is: %w", err)
	}
	report.Sensor = identity.ID(strings.TrimSpace(string(sensorKey)))
	_, keyFile := node.ReadFolders(nodeFolder)
	// The node makes its key when it first starts.
	for deadline := time.Now().Add(30 * time.Second); ; {
		if _, err := os.Stat(keyFile); err == nil {
			break
		}
		if time.Now().After(deadline) || ctx.Err() != nil {
			return report, errors.New("the node did not start; see: journalctl -u vigil-node")
		}
		wait(ctx, 200*time.Millisecond)
	}
	nodeKey, err := journal.LoadKey(keyFile)
	if err != nil {
		return report, err
	}
	report.Node = identity.OfPrivate(nodeKey)
	link, err := os.ReadFile(filepath.Join(nodeFolder, ".ssh", "id_ed25519.pub"))
	if err != nil {
		return report, fmt.Errorf("read the node's own key: %w", err)
	}
	report.LinkKey = strings.TrimSpace(string(link))
	if report.Keys, err = keysOn(ctx, host); err != nil {
		return report, err
	}
	report.Yours, report.Address = ownLogin(ctx, host)
	return report, nil
}

// keysOn lists the keys that open an account.
func keysOn(ctx context.Context, host scan.Host) ([]SetupKey, error) {
	doors, err := host.Doors(ctx, nil, nil)
	if err != nil {
		return nil, err
	}
	var keys []SetupKey
	for _, held := range host.Keys(doors) {
		keys = append(keys, SetupKey{Account: held.Account, Fingerprint: held.Key.Fingerprint, Comment: held.Key.Comment, Limited: held.Key.Limited()})
	}
	return keys, nil
}

// ownLogin finds the key this session was opened with.
func ownLogin(ctx context.Context, host scan.Host) (key, address string) {
	for pid := os.Getppid(); pid > 1; {
		if program, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid)); err == nil && strings.Contains(program, "sshd-session") {
			if login, ok := sshd.LoginOf(ctx, host.Run, pid); ok {
				return login.Key, login.Address
			}
		}
		content, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
		if err != nil {
			return "", ""
		}
		_, rest, _ := strings.Cut(string(content[bytes.LastIndexByte(content, ')'):]), " ")
		fields := strings.Fields(rest)
		if len(fields) < 2 {
			return "", ""
		}
		if pid, err = strconv.Atoi(fields[1]); err != nil {
			return "", ""
		}
	}
	return "", ""
}

// removeSetup takes away what setup did. The journal and the settings stay
// until they are deleted on purpose.
func removeSetup(ctx context.Context, out io.Writer) error {
	var errs []error
	try := func(what string, err error) {
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", what, err))
			return
		}
		fmt.Fprintf(out, "  %s\n", what)
	}
	try("stopped the services", run(ctx, "systemctl", "disable", "--now", "--quiet", "vigil-node.service", "vigil-sensor.service"))
	try("took the programs out of the kernel", kernel.Unload())
	if content, err := os.ReadFile(pamFile); err != nil {
		errs = append(errs, err)
	} else if without := withoutPAMLine(string(content)); without != string(content) {
		try("took Vigil's line out of "+pamFile, journal.WriteFile(pamFile, []byte(without), 0o644))
	}
	if err := os.Remove(sshdDropIn); err == nil {
		err = run(ctx, "/usr/sbin/sshd", "-t")
		if err == nil {
			err = run(ctx, "systemctl", "reload", "ssh.service")
		}
		try("removed "+sshdDropIn, err)
	}
	for _, name := range []string{"/etc/systemd/system/vigil-sensor.service", "/etc/systemd/system/vigil-node.service"} {
		if err := os.Remove(name); err != nil && !errors.Is(err, fs.ErrNotExist) {
			errs = append(errs, err)
		}
	}
	try("told systemd", run(ctx, "systemctl", "daemon-reload"))
	fmt.Fprintf(out, "  kept %s and /var/lib/vigil; delete them when you no longer need the history\n", hostSettings)
	return errors.Join(errs...)
}
