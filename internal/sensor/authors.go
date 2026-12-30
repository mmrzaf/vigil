package sensor

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/mmrzaf/vigil/internal/answer"
	"github.com/mmrzaf/vigil/internal/fact"
	"github.com/mmrzaf/vigil/internal/habit"
	"github.com/mmrzaf/vigil/internal/sensor/docker"
	"github.com/mmrzaf/vigil/internal/sensor/groups"
	"github.com/mmrzaf/vigil/internal/sensor/kernel"
	"github.com/mmrzaf/vigil/internal/sensor/scan"
)

// running is a control group with something in it.
type running struct {
	group groups.Group
	// name is what the owner would call it.
	name      string
	container *docker.Container
	flags     uint32
	started   time.Time
	pushed    kernel.Service
}

// machinery are units that act for the system or the owner by design. What
// they are asked to do is judged by who may ask.
var machinery = []string{
	"systemd-*", "init", "dbus", "dbus-broker", "polkit", "docker", "containerd", "docker.socket",
	"apt-daily", "apt-daily-upgrade", "apt-listchanges", "unattended-upgrades", "packagekit", "dpkg-db-backup", "man-db",
	"networking", "NetworkManager", "ifup@*", "cloud-*", "grub-common", "e2scrub*", "fstrim", "logrotate",
	"kmod-static-nodes", "modprobe@*", "ldconfig", "initrd-*", "user-runtime-dir@*", "serial-getty@*", "getty@*",
	"console-getty", "emergency", "rescue", "vigil-sensor", "ufw", "nftables", "apparmor", "keyboard-setup", "console-setup",
}

var (
	consoles = []string{"getty@*", "serial-getty@*", "console-getty", "emergency", "rescue"}
	movers   = []string{"docker", "containerd", "systemd-*"}
)

func matches(patterns []string, name string) bool {
	return slices.ContainsFunc(patterns, func(pattern string) bool {
		ok, err := filepath.Match(pattern, name)
		return ok && err == nil
	})
}

// refreshGroups brings the known control groups up to date.
func (s *Sensor) refreshGroups(ctx context.Context) error {
	managers := s.countManagers()
	defer func() {
		if s.countManagers() != managers {
			// The systemd of an account came with sockets of its own.
			delete(s.due, "sockets")
		}
	}()
	found, err := groups.Walk(s.GroupsFolder)
	if err != nil {
		return err
	}
	for id := range s.running {
		if _, still := found[id]; !still {
			delete(s.running, id)
			if err := s.Kernel.ForgetService(id); err != nil {
				return err
			}
		}
	}
	for id, group := range found {
		if s.running[id] != nil || group.Kind == groups.Folder {
			continue
		}
		s.running[id] = s.identify(ctx, group)
		if err := s.pushService(id); err != nil {
			return err
		}
	}
	return nil
}

// noteContainers tells the kernel which containers run already. It has only
// seen the ones start that came after it, and would take the next health check
// of the others for something they did themselves.
func (s *Sensor) noteContainers() error {
	for id, r := range s.running {
		if r.group.Kind != groups.Container {
			continue
		}
		pids, err := groups.Processes(s.GroupsFolder, r.group.Path)
		if err != nil {
			return err
		}
		if len(pids) == 0 {
			continue
		}
		if err := s.Kernel.SetEntered(id); err != nil {
			return err
		}
	}
	return nil
}

func (s *Sensor) identify(ctx context.Context, group groups.Group) *running {
	r := &running{group: group, name: group.Name, started: s.startOf(group.Path)}
	switch group.Kind {
	case groups.Container:
		r.flags |= kernel.ServiceContainer
		container, err := s.Docker.Inspect(ctx, group.Name)
		if err != nil {
			r.name = "container " + group.Name[:12]
			switch {
			case !errors.Is(err, docker.ErrGone):
				s.try("look at a container", err)
			case strings.Contains(group.Path, "docker"):
				// Docker does not list the containers it builds images in.
				r.name = "image build"
				r.flags |= kernel.ServiceBuilds | kernel.ServiceGoesOut
			}
			break
		}
		r.container, r.name, r.started = &container, s.serviceName(container), container.Started
	case groups.UserUnit:
		if group.Name == userManager {
			r.flags |= kernel.ServiceManager
			break
		}
		r.name = group.Name + " of " + s.accountName(group.User)
	case groups.Session:
		// A session says nothing about who is in it. Its login does.
		r.name = "session " + group.Name
	case groups.System:
		r.flags |= kernel.ServiceTrusted
	case groups.Unit:
		if matches(machinery, group.Name) {
			r.flags |= kernel.ServiceTrusted
		}
		if matches(consoles, group.Name) {
			r.flags |= kernel.ServiceConsole
		}
		if group.Name == nodeService {
			r.flags |= kernel.ServiceGuarded
		}
		if matches(movers, group.Name) {
			r.flags |= kernel.ServiceRuntime
		}
	case groups.Folder:
	}
	return r
}

func (s *Sensor) countManagers() int {
	count := 0
	for _, r := range s.running {
		if r.flags&kernel.ServiceManager != 0 {
			count++
		}
	}
	return count
}

// accountName returns the name of an account by its number.
func (s *Sensor) accountName(uid string) string {
	accounts, err := s.Host.Accounts()
	if err == nil {
		for _, account := range accounts {
			if account.UID == uid {
				return account.Name
			}
		}
	}
	return "user " + uid
}

// serviceName is the name habits are kept under. A container that does one
// job and goes has a random name, so its habits belong to its image.
func (s *Sensor) serviceName(c docker.Container) string {
	if c.Lasting || c.Service != "" {
		return c.Label()
	}
	image, _, _ := strings.Cut(c.Image, "@")
	if slash := strings.LastIndexByte(image, '/'); strings.LastIndexByte(image, ':') > slash {
		image = image[:strings.LastIndexByte(image, ':')]
	}
	return "job " + image
}

func (s *Sensor) startOf(name string) time.Time {
	info, err := os.Stat(filepath.Join(s.GroupsFolder, name))
	if err != nil {
		return s.Now()
	}
	return info.ModTime()
}

// number is the short name a service has in the kernel. Numbers are kept, so
// that habits left in the kernel stay with their service.
func (s *Sensor) number(name string) uint32 {
	if n, ok := s.state.Numbers[name]; ok {
		return n
	}
	n := uint32(len(s.state.Numbers) + 1)
	s.state.Numbers[name] = n
	s.dirty = true
	return n
}

// pushService tells the kernel about a control group, if that changed.
func (s *Sensor) pushService(id uint64) error {
	r := s.running[id]
	flags := r.flags
	if r.group.Kind == groups.Session && s.state.Unlabelled != "" {
		// Without its label the owner's session looks like a service without
		// any habits, and every rule would hold it.
		flags |= kernel.ServiceTrusted
	}
	service := s.describe(r.name, flags, r.started)
	if service == r.pushed {
		return nil
	}
	if err := s.Kernel.SetService(id, service); err != nil {
		return err
	}
	r.pushed = service
	return nil
}

func (s *Sensor) pushServices() error {
	for id := range s.running {
		if err := s.pushService(id); err != nil {
			return err
		}
	}
	for origin, l := range s.state.Logins {
		if l.Author.Kind == fact.Robot {
			if err := s.Kernel.SetService(origin, s.describeRobot(l)); err != nil {
				return err
			}
		}
	}
	return nil
}

// describeRobot is describe for a login that has habits. The links between
// nodes carry the news and the owner's decisions. No habit may stand in their
// way: a host that refuses its own link cannot be told to stop. Their key can
// only ever run the link.
func (s *Sensor) describeRobot(l *login) kernel.Service {
	service := s.describe(robotName(l.Author.Name), 0, l.At)
	if l.isLink() {
		service.Flags |= kernel.ServiceSettling
		service.Reach |= 1 << socketNumbers[fact.NodeSock]
	}
	return service
}

// describe puts a service's habits into the kernel's form.
func (s *Sensor) describe(name string, flags uint32, started time.Time) kernel.Service {
	now := s.Now()
	service := kernel.Service{ID: s.number(name), Flags: flags, Started: started.Unix()}
	if began := s.SinceBoot() - now.Sub(started); began > 0 {
		service.Began = uint64(began)
	}
	if flags&kernel.ServiceTrusted != 0 {
		return service
	}
	for _, class := range builtIn[name].reach {
		service.Reach |= 1 << socketNumbers[class]
	}
	if builtIn[name].outbound {
		service.Flags |= kernel.ServiceGoesOut
	}
	for _, power := range builtIn[name].powers {
		if n, ok := powerNumber(power); ok {
			service.Powers |= 1 << n
		}
	}
	if s.isDeployer(name) {
		// New programs of a deployer are learned and not refused.
		service.Flags |= kernel.ServiceGoesOut | kernel.ServiceSettling
		service.Reach |= 1 << socketNumbers[fact.Docker]
		service.Doors |= 1 << doorNumbers[fact.Deploys]
	}
	known := s.state.Ledger.Services[name]
	if known == nil {
		service.Flags |= kernel.ServiceSettling
		return service
	}
	if known.Settling(now) {
		service.Flags |= kernel.ServiceSettling
	}
	for text := range known.Uses {
		h, err := habit.Parse(text)
		if err != nil || !known.Has(h) {
			continue
		}
		switch h.Kind {
		case habit.Outbound:
			service.Flags |= kernel.ServiceGoesOut
		case habit.Reach:
			service.Reach |= 1 << socketNumbers[fact.SocketClass(h.What)]
		case habit.Power:
			if n, ok := powerNumber(h.What); ok {
				service.Powers |= 1 << n
			}
		case habit.Door:
			service.Doors |= 1 << doorNumbers[fact.DoorClass(h.What)]
		case habit.Program, habit.Port:
		}
	}
	return service
}

// everyones are programs that are part of how any service starts.
var everyones = []string{"/usr/lib/systemd/systemd-executor", "/usr/sbin/unix_chkpwd"}

// given is what a service may do without having been seen doing it, because
// nobody could log in otherwise. No mistake in learning can lock the owner
// out.
type given struct {
	programs []string
	// folders are looked into for more programs. Packages add to them.
	folders []string
	reach   []fact.SocketClass
	powers  []string
	// outbound is set when it talks to the internet as its job.
	outbound bool
	// onNetwork is set when its programs are handed connections.
	onNetwork bool
}

var sshServer = given{
	programs: []string{"/usr/sbin/sshd", "/usr/lib/openssh/sshd-session", "/usr/lib/openssh/sshd-auth", "/usr/bin/vigil"},
	// It asks for a session over the bus. That a login could not be labelled
	// must not keep it from getting one.
	reach:     []fact.SocketClass{fact.VigilSock, fact.Bus, fact.Systemd},
	onNetwork: true,
}

// userManager is the name of the systemd that runs for everyone who logs in.
const userManager = "user manager"

var builtIn = map[string]given{
	"ssh": sshServer, "sshd": sshServer,
	// Without it nobody is told anything.
	nodeService: {
		programs: []string{"/usr/bin/vigil", "/usr/bin/ssh", "/usr/bin/dash"},
		reach:    []fact.SocketClass{fact.VigilSock}, outbound: true,
	},
	userManager: {
		programs: []string{"/usr/lib/systemd/systemd", "/usr/bin/systemctl"},
		folders:  []string{"/usr/lib/systemd/user-generators", "/usr/lib/systemd/user-environment-generators"},
		reach:    []fact.SocketClass{fact.Bus, fact.Systemd},
		// It asks the kernel whether it could filter a unit's traffic.
		powers: []string{"bpf", "perfmon"},
	},
}

func (s *Sensor) givenPrograms(name string) []string {
	programs := slices.Clone(builtIn[name].programs)
	for _, folder := range builtIn[name].folders {
		entries, err := os.ReadDir(filepath.Join(s.Host.Root, folder))
		if err != nil {
			// No package brought any.
			continue
		}
		for _, entry := range entries {
			programs = append(programs, path.Join(folder, entry.Name()))
		}
	}
	return programs
}

// programs returns every program habit in the kernel's form.
func (s *Sensor) programs() map[kernel.ProgramKey]uint32 {
	programs := map[kernel.ProgramKey]uint32{}
	for _, name := range everyones {
		if key, ok := kernel.NewProgramKey(0, name); ok {
			programs[key] = 0
		}
	}
	for unit, may := range builtIn {
		var accepted uint32
		if may.onNetwork {
			accepted = kernel.ProgramOnNetwork
		}
		for _, name := range s.givenPrograms(unit) {
			for _, phase := range []habit.Phase{habit.Running, habit.Startup, habit.OnRequest} {
				if key, ok := s.programKey(unit, habit.Habit{Kind: habit.Program, What: name, Phase: phase}); ok {
					programs[key] = accepted
				}
			}
		}
	}
	for name, service := range s.state.Ledger.Services {
		for text := range service.Uses {
			h, err := habit.Parse(text)
			if err != nil || h.Kind != habit.Program || !service.Has(h) {
				continue
			}
			for _, key := range s.programKeys(name, h) {
				programs[key] |= accepted(service.Uses[text])
			}
		}
	}
	return programs
}

// programKeys returns the keys a program habit is known to the kernel by. One
// from while the service runs counts while it starts as well.
func (s *Sensor) programKeys(name string, h habit.Habit) []kernel.ProgramKey {
	phases := []habit.Phase{h.Phase}
	if h.Phase == habit.Running {
		phases = append(phases, habit.Startup)
	}
	var keys []kernel.ProgramKey
	for _, phase := range phases {
		h.Phase = phase
		if key, ok := s.programKey(name, h); ok {
			keys = append(keys, key)
		}
	}
	return keys
}

func (s *Sensor) programKey(name string, h habit.Habit) (kernel.ProgramKey, bool) {
	number := s.number(name)
	switch h.Phase {
	case habit.Startup:
		number |= kernel.HabitStartup
	case habit.OnRequest:
		number |= kernel.HabitViaRuntime
	case habit.Running:
	}
	return kernel.NewProgramKey(number, h.What)
}

// accepted returns the oddities the kernel should overlook for a program.
func accepted(use *habit.Use) uint32 {
	if use.State == habit.Allowed {
		return kernel.ProgramInMemory | kernel.ProgramChanged | kernel.ProgramOnNetwork
	}
	var reasons uint32
	for _, reason := range use.Accepted {
		switch reason {
		case fact.InMemory:
			reasons |= kernel.ProgramInMemory
		case fact.NotInImage:
			reasons |= kernel.ProgramChanged
		case fact.OnNetwork:
			reasons |= kernel.ProgramOnNetwork
		}
	}
	return reasons
}

// authorOf names a process's author for people. The unidentified are strangers
// until something says otherwise.
//
// group is the name of the author's control group, for one that ended before
// it could be looked at.
func (s *Sensor) authorOf(ctx context.Context, a kernel.Author, group string) fact.Author {
	if a.Flags&kernel.AuthorVigil != 0 {
		return vigil
	}
	if a.Kind == kernel.AuthorSystem {
		return fact.Author{Kind: fact.System}
	}
	if author, ok := s.whoLoggedIn(a.Origin); ok {
		return author
	}
	if a.Kind == kernel.AuthorOwner || a.Kind == kernel.AuthorStranger {
		return fact.Author{Kind: fact.Stranger, Origin: originName(a.Origin)}
	}
	r := s.running[a.Origin]
	if r == nil {
		// It may have started a moment ago.
		s.try("look at the control groups", s.refreshGroups(ctx))
		if r = s.running[a.Origin]; r == nil {
			r = s.identify(ctx, groups.Gone(group))
		}
	}
	switch {
	case r.flags&kernel.ServiceConsole != 0:
		return fact.Author{Kind: fact.Owner, Name: "console", Origin: originName(a.Origin)}
	case r.flags&kernel.ServiceTrusted != 0:
		return fact.Author{Kind: fact.System, Name: r.name, Origin: originName(a.Origin)}
	case r.group.Kind == groups.Session:
		if author, ok := s.missed[r.group.Name]; ok {
			return author
		}
		return fact.Author{Kind: fact.Stranger, Origin: originName(a.Origin)}
	}
	return fact.Author{Kind: fact.Service, Name: r.name, Origin: originName(a.Origin)}
}

func originName(origin uint64) string { return fmt.Sprintf("%x", origin) }

// Numbers for the classes the kernel only compares.
var doorNumbers = map[fact.DoorClass]uint32{
	fact.Config: kernel.DoorConfig, fact.Keys: 2, fact.Accounts: 3, fact.Sudo: 4, fact.LoginRule: 5, fact.Units: 6,
	fact.Jobs: 7, fact.Programs: 8, fact.Libraries: 9, fact.Startup: 10, fact.Deploys: 11, fact.Boot: 12,
	fact.Firewall: 13, fact.Setuid: 14, fact.Self: kernel.DoorSelf, fact.Sources: 16,
	fact.Home: 17, fact.Sockets: 18,
}

func doorClass(number uint32) fact.DoorClass {
	for class, n := range doorNumbers {
		if n == number {
			return class
		}
	}
	return fact.Setuid
}

var socketNumbers = map[fact.SocketClass]uint32{
	fact.Docker: kernel.SocketDocker, fact.Containerd: kernel.SocketContainerd, fact.Systemd: kernel.SocketSystemd,
	fact.Bus: kernel.SocketBus, fact.VigilSock: kernel.SocketVigil, fact.LoginSock: kernel.SocketLogin,
	fact.NodeSock: kernel.SocketNode,
}

func socketClass(number uint32) fact.SocketClass {
	for class, n := range socketNumbers {
		if n == number {
			return class
		}
	}
	return fact.OtherSock
}

// powers are the capabilities by number.
var powers = []string{
	"chown", "dac_override", "dac_read_search", "fowner", "fsetid", "kill", "setgid", "setuid", "setpcap",
	"linux_immutable", "net_bind_service", "net_broadcast", "net_admin", "net_raw", "ipc_lock", "ipc_owner",
	"sys_module", "sys_rawio", "sys_chroot", "sys_ptrace", "sys_pacct", "sys_admin", "sys_boot", "sys_nice",
	"sys_resource", "sys_time", "sys_tty_config", "mknod", "lease", "audit_write", "audit_control", "setfcap",
	"mac_override", "mac_admin", "syslog", "wake_alarm", "block_suspend", "audit_read", "perfmon", "bpf", "checkpoint_restore",
}

var otherPowers = map[uint32]string{
	kernel.PowerType: "terminal-input", kernel.PowerMount: "mount", kernel.PowerRawDisk: "raw-disk", kernel.PowerSettings: "kernel-settings", kernel.PowerGroups: "control-groups",
}

func powerName(number uint32) string {
	if name, ok := otherPowers[number]; ok {
		return name
	}
	if int(number) < len(powers) {
		return powers[number]
	}
	return fmt.Sprintf("capability %d", number)
}

func powerNumber(name string) (uint32, bool) {
	for number, other := range otherPowers {
		if other == name {
			return number, true
		}
	}
	if i := slices.Index(powers, name); i >= 0 {
		return uint32(i), true
	}
	return 0, false
}

var ruleNames = map[kernel.Rule]fact.Rule{
	kernel.RuleStranger: fact.RuleStranger, kernel.RuleShell: fact.RuleShell, kernel.RuleProgram: fact.RuleProgram,
	kernel.RuleDoors: fact.RuleDoors, kernel.RuleReach: fact.RuleReach, kernel.RuleOutbound: fact.RuleOutbound,
	kernel.RulePower: fact.RulePower, kernel.RuleSelf: fact.RuleSelf,
}

var outcomes = map[kernel.Outcome]fact.Outcome{
	kernel.OutcomeSeen: fact.Seen, kernel.OutcomeWouldRefuse: fact.WouldRefuse, kernel.OutcomeRefused: fact.Refused,
}

// pushRules sets every rule to what the owner's answers say. Without any the
// host rehearses.
func (s *Sensor) pushRules() error {
	host := s.book.Hosts[s.Name]
	for number, rule := range ruleNames {
		mode := kernel.ModeRehearsing
		if host != nil {
			switch host.Rules[rule] {
			case answer.Off:
				mode = kernel.ModeOff
			case answer.Armed:
				if s.Now().After(s.lifted) && !s.rests(rule) {
					mode = kernel.ModeArmed
				}
			case answer.Rehearsing:
			}
		}
		if err := s.Kernel.SetRule(number, mode); err != nil {
			return err
		}
	}
	return nil
}

// isArmed reports whether a rule is meant to refuse and has what it goes by.
func (s *Sensor) isArmed(rule fact.Rule) bool {
	host := s.book.Hosts[s.Name]
	return host != nil && host.Rules[rule] == answer.Armed && !s.rests(rule)
}

// sockets are the local sockets worth knowing, by path.
var sockets = map[string]fact.SocketClass{
	"/run/docker.sock":                fact.Docker,
	"/run/containerd/containerd.sock": fact.Containerd,
	"/run/systemd/private":            fact.Systemd,
	"/run/dbus/system_bus_socket":     fact.Bus,
	"/run/vigil-node/node.sock":       fact.NodeSock,
}

// publicSockets give nobody anything they should not have.
var publicSockets = []string{
	"/run/systemd/journal/stdout", "/run/systemd/journal/socket", "/run/systemd/journal/dev-log",
	"/run/nscd/socket", "/run/systemd/userdb/io.systemd.DynamicUser", "/run/systemd/userdb/io.systemd.Multiplexer",
	"/run/systemd/resolve/io.systemd.Resolve", RecoverSocket,
}

// pushSockets finds the known sockets. They are made anew when their server
// restarts.
func (s *Sensor) pushSockets() error {
	found := map[kernel.InodeKey]uint32{}
	add := func(name string, class uint32) {
		if key, ok := s.inodeOf(name); ok {
			found[key] = class
		}
	}
	for name, class := range sockets {
		add(name, socketNumbers[class])
	}
	for _, name := range publicSockets {
		add(name, kernel.SocketPublic)
	}
	// The systemd of an account runs what it is asked to, under a label that
	// is new.
	for _, pattern := range []string{"/run/user/*/systemd/private", "/run/user/*/bus"} {
		managers, err := filepath.Glob(filepath.Join(s.Host.Root, pattern))
		if err != nil {
			return fmt.Errorf("find the accounts' own systemd: %w", err)
		}
		for _, name := range managers {
			add("/"+strings.TrimPrefix(strings.TrimPrefix(name, s.Host.Root), "/"), kernel.SocketSystemd)
		}
	}
	add(LoginSocket, kernel.SocketVigil)
	add(AnswerSocket, kernel.SocketVigil)
	// The kernel notices those the owner opens from now on. These were there
	// before it looked.
	listeners, err := s.Host.LocalListeners()
	if err != nil {
		return err
	}
	for _, l := range listeners {
		if author, err := s.Kernel.AuthorOf(l.PID); err == nil && author.Kind == kernel.AuthorOwner {
			add(l.Path, kernel.SocketLogin)
		}
	}
	return s.Kernel.SetSockets(found)
}

// pushTrees tells the kernel the folders that no service has business in.
func (s *Sensor) pushTrees() error {
	found := map[kernel.InodeKey]uint32{}
	trees, err := s.Host.Trees()
	if err != nil {
		return err
	}
	for _, tree := range trees {
		if key, ok := s.inodeOf(tree.Path); ok {
			found[key] = doorNumbers[tree.Class]
			if tree.Hidden {
				found[key] |= kernel.TreeHidden
			}
			if tree.HostOnly {
				found[key] |= kernel.TreeHostOnly
			}
			if tree.Arranged {
				found[key] |= kernel.TreeArranged
			}
		}
	}
	return s.Kernel.SetTrees(found)
}

// temporaryFolders are where a stranger may leave things.
var temporaryFolders = []string{"/tmp", "/var/tmp", "/dev/shm"}

func (s *Sensor) pushTemporary() error {
	found := map[kernel.InodeKey]uint32{}
	for _, name := range temporaryFolders {
		if key, ok := s.inodeOf(name); ok {
			found[key] = 1
		}
	}
	return s.Kernel.SetTemporary(found)
}

func (s *Sensor) inodeOf(name string) (kernel.InodeKey, bool) {
	info, err := os.Stat(filepath.Join(s.Host.Root, name))
	if err != nil {
		return kernel.InodeKey{}, false
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return kernel.InodeKey{}, false
	}
	return kernel.NewInodeKey(stat.Dev, stat.Ino), true
}

func keyOf(file scan.File) kernel.InodeKey { return kernel.NewInodeKey(file.Device, file.Inode) }

// robotName keeps a robot's habits apart from those of a service with the
// same name.
func robotName(name string) string { return "robot " + name }
