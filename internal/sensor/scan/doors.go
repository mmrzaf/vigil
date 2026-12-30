// Package scan looks at a host: which files are doors, what they hold, which
// ports are open and which packages are installed.
package scan

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/mmrzaf/vigil/internal/fact"
)

// Host is the host to look at.
type Host struct {
	// Root is where its files are: "/" in production.
	Root string
	// Run runs one of the few fixed programs the scan needs.
	Run func(ctx context.Context, name string, args ...string) ([]byte, error)
	Now func() time.Time
}

// Local returns the host this process runs on.
func Local() Host {
	return Host{Root: "/", Now: time.Now, Run: func(ctx context.Context, name string, args ...string) ([]byte, error) {
		command := exec.CommandContext(ctx, name, args...)
		command.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"}
		output, err := command.Output()
		if err != nil {
			var failed *exec.ExitError
			if errors.As(err, &failed) {
				return output, fmt.Errorf("%s: %w: %s", name, err, bytes.TrimSpace(failed.Stderr))
			}
			return output, fmt.Errorf("%s: %w", name, err)
		}
		return output, nil
	}}
}

func (h Host) at(name string) string { return filepath.Join(h.Root, name) }

func (h Host) read(name string) ([]byte, error) { return os.ReadFile(h.at(name)) }

// Door is a file or folder that decides who can get in or what runs.
type Door struct {
	Path  string
	Class fact.DoorClass
	// Folder makes every entry of the folder a door, and Tree those of the
	// folders below it too.
	Folder bool
	Tree   bool
	// Bulk marks folders with thousands of large files. Their entries are
	// compared by what the file system says about them.
	Bulk bool
	// Unwatched marks a folder that is guarded and whose entries are not
	// compared, because Vigil itself writes them all the time.
	Unwatched bool
}

// fixedDoors are the same on every host. A path that does not exist yet is a
// door all the same: creating it is the change that matters.
var fixedDoors = []Door{
	{Path: "/etc/passwd", Class: fact.Accounts},
	{Path: "/etc/shadow", Class: fact.Accounts},
	{Path: "/etc/group", Class: fact.Accounts},
	{Path: "/etc/gshadow", Class: fact.Accounts},
	{Path: "/etc/subuid", Class: fact.Accounts},
	{Path: "/etc/subgid", Class: fact.Accounts},

	{Path: "/etc/sudoers", Class: fact.Sudo},
	{Path: "/etc/sudo.conf", Class: fact.Sudo},
	{Path: "/etc/dbus-1", Class: fact.Sudo, Tree: true},
	{Path: "/etc/sudoers.d", Class: fact.Sudo, Folder: true},
	{Path: "/etc/doas.conf", Class: fact.Sudo},
	{Path: "/etc/polkit-1", Class: fact.Sudo, Tree: true},

	{Path: "/etc/ssh", Class: fact.LoginRule, Tree: true},
	{Path: "/etc/pam.d", Class: fact.LoginRule, Folder: true},
	{Path: "/etc/pam.conf", Class: fact.LoginRule},
	{Path: "/etc/security", Class: fact.LoginRule, Tree: true},
	{Path: "/etc/nsswitch.conf", Class: fact.LoginRule},
	{Path: "/etc/login.defs", Class: fact.LoginRule},
	{Path: "/etc/shells", Class: fact.LoginRule},
	{Path: "/etc/securetty", Class: fact.LoginRule},
	{Path: "/etc/hosts.allow", Class: fact.LoginRule},
	{Path: "/etc/hosts.deny", Class: fact.LoginRule},

	{Path: "/etc/systemd", Class: fact.Units, Tree: true},
	{Path: "/usr/lib/systemd/system", Class: fact.Units, Tree: true},
	{Path: "/usr/lib/systemd/user", Class: fact.Units, Tree: true},
	{Path: "/usr/lib/systemd/system-generators", Class: fact.Units, Folder: true},
	{Path: "/usr/lib/systemd/system-environment-generators", Class: fact.Units, Folder: true},
	{Path: "/usr/lib/systemd/user-generators", Class: fact.Units, Folder: true},
	{Path: "/usr/lib/systemd/user-environment-generators", Class: fact.Units, Folder: true},
	{Path: "/usr/local/lib/systemd", Class: fact.Units, Tree: true},
	{Path: "/etc/init.d", Class: fact.Units, Folder: true},
	{Path: "/etc/rc.local", Class: fact.Units},
	// What the system's own jobs run or are told by.
	{Path: "/etc/default", Class: fact.Units, Tree: true},
	{Path: "/etc/tmpfiles.d", Class: fact.Units, Folder: true},
	{Path: "/etc/sysusers.d", Class: fact.Units, Folder: true},
	{Path: "/etc/network", Class: fact.Units, Tree: true},
	{Path: "/etc/networkd-dispatcher", Class: fact.Units, Tree: true},
	{Path: "/etc/NetworkManager", Class: fact.Units, Tree: true},
	{Path: "/etc/dhcp", Class: fact.Units, Tree: true},
	{Path: "/etc/cloud", Class: fact.Units, Tree: true},

	{Path: "/etc/crontab", Class: fact.Jobs},
	{Path: "/etc/anacrontab", Class: fact.Jobs},
	{Path: "/etc/cron.d", Class: fact.Jobs, Folder: true},
	{Path: "/etc/cron.hourly", Class: fact.Jobs, Folder: true},
	{Path: "/etc/cron.daily", Class: fact.Jobs, Folder: true},
	{Path: "/etc/cron.weekly", Class: fact.Jobs, Folder: true},
	{Path: "/etc/cron.monthly", Class: fact.Jobs, Folder: true},
	{Path: "/etc/cron.yearly", Class: fact.Jobs, Folder: true},
	{Path: "/var/spool/cron", Class: fact.Jobs, Tree: true},
	{Path: "/etc/logrotate.conf", Class: fact.Jobs},
	{Path: "/etc/logrotate.d", Class: fact.Jobs, Folder: true},
	{Path: "/etc/letsencrypt/renewal-hooks", Class: fact.Jobs, Tree: true},
	{Path: "/etc/ca-certificates/update.d", Class: fact.Jobs, Folder: true},

	{Path: "/etc/ld.so.preload", Class: fact.Libraries},
	{Path: "/etc/ld.so.conf", Class: fact.Libraries},
	{Path: "/etc/ld.so.conf.d", Class: fact.Libraries, Folder: true},
	{Path: "/etc/ssl/openssl.cnf", Class: fact.Libraries},
	{Path: "/etc/perl", Class: fact.Libraries, Tree: true},
	{Path: "/etc/python3*", Class: fact.Libraries, Tree: true},

	{Path: "/etc/profile", Class: fact.Startup},
	{Path: "/etc/profile.d", Class: fact.Startup, Folder: true},
	{Path: "/etc/bash.bashrc", Class: fact.Startup},
	{Path: "/etc/environment", Class: fact.Startup},
	{Path: "/etc/environment.d", Class: fact.Startup, Folder: true},
	{Path: "/etc/bash_completion.d", Class: fact.Startup, Folder: true},
	{Path: "/etc/gitconfig", Class: fact.Startup},
	{Path: "/etc/vim", Class: fact.Startup, Tree: true},
	{Path: "/etc/screenrc", Class: fact.Startup},
	{Path: "/etc/tmux.conf", Class: fact.Startup},
	{Path: "/etc/zsh", Class: fact.Startup, Folder: true},
	{Path: "/etc/skel", Class: fact.Startup, Tree: true},
	{Path: "/etc/update-motd.d", Class: fact.Startup, Folder: true},

	{Path: "/etc/apt", Class: fact.Sources, Tree: true},
	{Path: "/usr/share/keyrings", Class: fact.Sources, Folder: true},
	{Path: "/etc/dpkg", Class: fact.Sources, Tree: true},
	{Path: "/etc/needrestart", Class: fact.Sources, Tree: true},

	{Path: "/etc/modprobe.d", Class: fact.Boot, Folder: true},
	{Path: "/etc/modules", Class: fact.Boot},
	{Path: "/etc/modules-load.d", Class: fact.Boot, Folder: true},
	{Path: "/etc/sysctl.conf", Class: fact.Boot},
	{Path: "/etc/sysctl.d", Class: fact.Boot, Folder: true},
	{Path: "/etc/udev", Class: fact.Boot, Tree: true},
	{Path: "/etc/binfmt.d", Class: fact.Boot, Folder: true},
	{Path: "/etc/apparmor.d", Class: fact.Boot, Tree: true},
	{Path: "/etc/crypttab", Class: fact.Boot},
	{Path: "/etc/initramfs-tools", Class: fact.Boot, Tree: true},
	{Path: "/etc/kernel", Class: fact.Boot, Tree: true},
	{Path: "/etc/default/grub", Class: fact.Boot},
	{Path: "/etc/grub.d", Class: fact.Boot, Folder: true},
	{Path: "/etc/fstab", Class: fact.Boot},
	{Path: "/boot", Class: fact.Boot, Tree: true, Bulk: true},

	{Path: "/etc/nftables.conf", Class: fact.Firewall},
	{Path: "/etc/nftables.d", Class: fact.Firewall, Folder: true},
	{Path: "/etc/ufw", Class: fact.Firewall, Tree: true},
	{Path: "/etc/iptables", Class: fact.Firewall, Folder: true},
	{Path: "/etc/fail2ban", Class: fact.Firewall, Tree: true},
	{Path: "/etc/docker", Class: fact.Boot, Folder: true},
	{Path: "/etc/containerd", Class: fact.Boot, Folder: true},

	{Path: "/etc/alternatives", Class: fact.Programs, Folder: true},
	{Path: "/usr/local/bin", Class: fact.Programs, Folder: true, Bulk: true},
	{Path: "/usr/local/sbin", Class: fact.Programs, Folder: true, Bulk: true},
	{Path: "/usr/bin", Class: fact.Programs, Folder: true, Bulk: true},
	{Path: "/usr/sbin", Class: fact.Programs, Folder: true, Bulk: true},
	{Path: "/usr/libexec", Class: fact.Programs, Tree: true, Bulk: true},
	{Path: "/usr/lib/systemd", Class: fact.Programs, Folder: true, Bulk: true},
	{Path: "/usr/lib/openssh", Class: fact.Programs, Folder: true, Bulk: true},
	{Path: "/usr/lib/x86_64-linux-gnu", Class: fact.Libraries, Folder: true, Bulk: true},
	{Path: "/usr/lib/x86_64-linux-gnu/security", Class: fact.LoginRule, Folder: true, Bulk: true},
	{Path: "/usr/local/lib", Class: fact.Libraries, Folder: true, Bulk: true},

	{Path: "/etc/vigil", Class: fact.Self, Tree: true},
	{Path: "/var/lib/vigil", Class: fact.Self, Folder: true},
	{Path: "/var/lib/vigil/journal", Class: fact.Self, Folder: true, Unwatched: true},
	{Path: "/var/lib/vigil/sensor", Class: fact.Self, Folder: true, Unwatched: true},
	{Path: "/var/lib/vigil/node", Class: fact.Self, Folder: true, Unwatched: true},
	{Path: "/var/lib/vigil/node/journal", Class: fact.Self, Folder: true, Unwatched: true},
	{Path: "/usr/bin/vigil", Class: fact.Self},
	{Path: "/run/vigil", Class: fact.Self, Folder: true},
	{Path: "/run/vigil-recover", Class: fact.Self, Folder: true},
	{Path: "/run/vigil-node", Class: fact.Self, Folder: true, Unwatched: true},
	{Path: "/sys/fs/bpf/vigil", Class: fact.Self, Folder: true, Unwatched: true},

	// A socket that controls the host can be replaced by another one.
	{Path: "/run/docker.sock", Class: fact.Sockets},
	{Path: "/run/containerd/containerd.sock", Class: fact.Sockets},
	{Path: "/run/dbus/system_bus_socket", Class: fact.Sockets},

	// Everything else in /etc is recorded, so that "who changed this" has an
	// answer, and never refused.
	{Path: "/etc", Class: fact.Config, Tree: true},
}

// Tree is a folder in which no service has any business, however deep. What
// the system and the owner change in it is not recorded one by one: there is
// too much of it, and Prove accounts for it.
type Tree struct {
	Path  string
	Class fact.DoorClass
	// Hidden limits it to entries of the folder whose names begin with a dot.
	Hidden bool
	// HostOnly leaves containers out: what they write is kept there in their
	// name.
	HostOnly bool
	// Arranged leaves out what systemd prepares for a unit from inside it.
	Arranged bool
}

// fixedTrees hold what trusted programs run, load or act on.
var fixedTrees = []Tree{
	{Path: "/usr", Class: fact.Programs},
	{Path: "/var/lib/dpkg", Class: fact.Sources},
	{Path: "/run/systemd", Class: fact.Units, Arranged: true},
	// What systemd reads units from is not for units to prepare.
	{Path: "/run/systemd/system", Class: fact.Units},
	{Path: "/run/systemd/user", Class: fact.Units},
	{Path: "/run/systemd/transient", Class: fact.Units},
	{Path: "/run/systemd/generator", Class: fact.Units},
	{Path: "/run/systemd/generator.early", Class: fact.Units},
	{Path: "/run/systemd/generator.late", Class: fact.Units},
	{Path: "/run/udev", Class: fact.Boot},
	{Path: "/var/lib/cloud", Class: fact.Units},
	{Path: "/sys/fs/bpf/vigil", Class: fact.Self},
	{Path: "/var/lib/docker", Class: fact.Deploys, HostOnly: true},
	{Path: "/var/lib/containerd", Class: fact.Deploys, HostOnly: true},
	// Without a class: data that others may work on.
	{Path: "/var/lib/docker/volumes"},
}

// Trees returns the guarded folders, with the home of everyone who logs in.
func (h Host) Trees() ([]Tree, error) {
	accounts, err := h.Accounts()
	if err != nil {
		return nil, err
	}
	trees := slices.Clone(fixedTrees)
	for _, account := range accounts {
		if account.CanLogIn() && isHome(account.Home) {
			trees = append(trees, Tree{Path: account.Home, Class: fact.Home, Hidden: true})
		}
	}
	return trees, nil
}

func isHome(folder string) bool {
	return path.IsAbs(folder) && !slices.Contains([]string{"/", "/nonexistent", "/dev", "/proc", "/sys", "/usr", "/var", "/run", "/tmp"}, folder)
}

// homeDoors are doors in every account's home folder.
var homeDoors = []Door{
	{Path: ".ssh", Class: fact.Keys},
	{Path: ".ssh/rc", Class: fact.Startup},
	{Path: ".ssh/config", Class: fact.Startup},
	{Path: ".ssh/environment", Class: fact.Startup},
	{Path: ".profile", Class: fact.Startup},
	{Path: ".bash_profile", Class: fact.Startup},
	{Path: ".bash_login", Class: fact.Startup},
	{Path: ".bash_logout", Class: fact.Startup},
	{Path: ".bashrc", Class: fact.Startup},
	{Path: ".bash_aliases", Class: fact.Startup},
	{Path: ".zshenv", Class: fact.Startup},
	{Path: ".zprofile", Class: fact.Startup},
	{Path: ".zshrc", Class: fact.Startup},
	{Path: ".zlogin", Class: fact.Startup},
	{Path: ".gitconfig", Class: fact.Startup},
	{Path: ".vimrc", Class: fact.Startup},
	{Path: ".tmux.conf", Class: fact.Startup},
	{Path: ".screenrc", Class: fact.Startup},
	{Path: ".docker/cli-plugins", Class: fact.Startup, Folder: true},
	{Path: ".local/bin", Class: fact.Programs, Folder: true, Bulk: true},
	{Path: "bin", Class: fact.Programs, Folder: true, Bulk: true},
	{Path: ".config/fish/config.fish", Class: fact.Startup},
	{Path: ".config/systemd", Class: fact.Units, Tree: true},
	{Path: ".local/share/systemd", Class: fact.Units, Tree: true},
	{Path: ".config/environment.d", Class: fact.Startup, Folder: true},
	{Path: ".rhosts", Class: fact.Keys},
	{Path: ".shosts", Class: fact.Keys},
}

// ephemeral files change all the time and decide nothing.
var ephemeral = []string{
	"/etc/mtab", "/etc/resolv.conf", "/etc/adjtime", "/etc/ld.so.cache", "/etc/.pwd.lock",
	// GRUB notes here whether the last start went well.
	"/boot/grub/grubenv",
	"/etc/passwd-", "/etc/shadow-", "/etc/group-", "/etc/gshadow-", "/etc/subuid-", "/etc/subgid-",
}

// Account is a local account.
type Account struct {
	Name  string
	UID   string
	Home  string
	Shell string
}

// CanLogIn reports whether the account has a working shell.
func (a Account) CanLogIn() bool {
	switch path.Base(a.Shell) {
	case "nologin", "false", "sync", "halt", "shutdown", "":
		return false
	}
	return true
}

func parseAccounts(content []byte) []Account {
	var accounts []Account
	for line := range lines(content) {
		fields := strings.Split(line, ":")
		if len(fields) < 7 {
			continue
		}
		accounts = append(accounts, Account{Name: fields[0], UID: fields[2], Home: path.Clean(fields[5]), Shell: fields[6]})
	}
	return accounts
}

// lines yields the lines of a file without comments and blanks.
func lines(content []byte) func(func(string) bool) {
	return func(yield func(string) bool) {
		scanner := bufio.NewScanner(bytes.NewReader(content))
		scanner.Buffer(nil, 1<<20)
		for scanner.Scan() {
			line := strings.TrimSpace(scanner.Text())
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			if !yield(line) {
				return
			}
		}
	}
}

// Accounts returns the host's local accounts.
func (h Host) Accounts() ([]Account, error) {
	content, err := h.read("/etc/passwd")
	if err != nil {
		return nil, fmt.Errorf("read the accounts: %w", err)
	}
	return parseAccounts(content), nil
}

// Doors returns the host's doors, the most telling class first for a path
// that belongs to several. deploys are the folders containers are started
// from, and programs those that services run from unusual places.
func (h Host) Doors(ctx context.Context, deploys, programs []string) ([]Door, error) {
	accounts, err := h.Accounts()
	if err != nil {
		return nil, err
	}
	settings := h.LoginSettings(ctx)

	var doors []Door
	seen := map[string]bool{}
	add := func(d Door) {
		d.Path = path.Clean(d.Path)
		if !path.IsAbs(d.Path) || d.Path == "/" || seen[d.Path] {
			return
		}
		seen[d.Path] = true
		doors = append(doors, d)
	}

	patterns := settings["authorizedkeysfile"]
	if len(patterns) == 0 {
		patterns = []string{".ssh/authorized_keys", ".ssh/authorized_keys2"}
	}
	for _, account := range accounts {
		if !isHome(account.Home) {
			continue
		}
		for _, pattern := range patterns {
			if pattern != "none" {
				add(Door{Path: expandKeyFile(pattern, account), Class: fact.Keys})
			}
		}
		// A folder shared by many service accounts is nobody's home.
		if account.CanLogIn() {
			for _, d := range homeDoors {
				d.Path = path.Join(account.Home, d.Path)
				add(d)
			}
		}
	}
	for _, setting := range []string{"trustedusercakeys", "authorizedkeyscommand", "authorizedprincipalsfile", "authorizedprincipalscommand"} {
		for _, value := range settings[setting] {
			if path.IsAbs(value) {
				add(Door{Path: strings.Fields(value)[0], Class: fact.Keys})
			}
		}
	}
	for _, folder := range deploys {
		add(Door{Path: folder, Class: fact.Deploys, Folder: true})
	}
	for _, name := range programs {
		add(Door{Path: name, Class: fact.Programs})
	}
	for _, d := range fixedDoors {
		for _, name := range h.expand(d.Path) {
			d.Path = name
			add(d)
		}
	}
	return doors, nil
}

// expand returns what a path with a star in it stands for on this host.
func (h Host) expand(name string) []string {
	if !strings.Contains(name, "*") {
		return []string{name}
	}
	found, err := filepath.Glob(h.at(name))
	if err != nil {
		return nil
	}
	for i, full := range found {
		found[i] = "/" + strings.TrimPrefix(strings.TrimPrefix(full, h.Root), "/")
	}
	return found
}

func expandKeyFile(pattern string, account Account) string {
	expanded := strings.NewReplacer("%%", "%", "%h", account.Home, "%u", account.Name, "%U", account.UID).Replace(pattern)
	if !path.IsAbs(expanded) {
		expanded = path.Join(account.Home, expanded)
	}
	return expanded
}

// LoginSettings returns what sshd uses, by lower-case name, after all its
// files are put together. It is empty on a host without sshd.
func (h Host) LoginSettings(ctx context.Context) map[string][]string {
	output, err := h.Run(ctx, "/usr/sbin/sshd", "-T")
	if err != nil {
		return nil
	}
	return parseLoginSettings(output)
}

func parseLoginSettings(content []byte) map[string][]string {
	settings := map[string][]string{}
	for line := range lines(content) {
		name, value, _ := strings.Cut(line, " ")
		name = strings.ToLower(name)
		if name == "authorizedkeysfile" || name == "allowusers" || name == "allowgroups" {
			settings[name] = append(settings[name], strings.Fields(value)...)
			continue
		}
		settings[name] = append(settings[name], value)
	}
	return settings
}

// maxEntries bounds how much of a tree is looked at.
const maxEntries = 50000

// walk calls visit for every file and folder a door covers.
func (h Host) walk(d Door, visit func(name string, info fs.FileInfo) error) error {
	info, err := os.Lstat(h.at(d.Path))
	if errors.Is(err, fs.ErrNotExist) || errors.Is(err, fs.ErrPermission) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("look at %s: %w", d.Path, err)
	}
	if err := visit(d.Path, info); err != nil {
		return err
	}
	if !info.IsDir() || (!d.Folder && !d.Tree) || d.Unwatched {
		return nil
	}
	count := 0
	return filepath.WalkDir(h.at(d.Path), func(full string, entry fs.DirEntry, err error) error {
		if err != nil {
			// Something that went away while we were looking is not news.
			if errors.Is(err, fs.ErrNotExist) {
				return nil
			}
			return fmt.Errorf("look into %s: %w", d.Path, err)
		}
		relative, err := filepath.Rel(h.at(d.Path), full)
		if err != nil {
			return fmt.Errorf("look into %s: %w", d.Path, err)
		}
		if relative == "." {
			return nil
		}
		if count++; count > maxEntries {
			return fmt.Errorf("%s holds more than %d entries", d.Path, maxEntries)
		}
		info, err := entry.Info()
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("look at %s: %w", full, err)
		}
		if err := visit(path.Join(d.Path, filepath.ToSlash(relative)), info); err != nil {
			return err
		}
		if entry.IsDir() && !d.Tree {
			return fs.SkipDir
		}
		return nil
	})
}
