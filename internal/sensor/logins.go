package sensor

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/mmrzaf/vigil/internal/answer"
	"github.com/mmrzaf/vigil/internal/fact"
	"github.com/mmrzaf/vigil/internal/sensor/groups"
	"github.com/mmrzaf/vigil/internal/sensor/kernel"
	"github.com/mmrzaf/vigil/internal/sensor/sshd"
	"github.com/mmrzaf/vigil/internal/trust"
)

// login is a login the sensor knows.
type login struct {
	Origin uint64      `json:"origin"`
	Author fact.Author `json:"author"`
	Login  fact.Login  `json:"login"`
	// Leader is the SSH server's process for this login, and Started when it
	// started, because numbers are used again.
	Leader  int       `json:"leader"`
	Started string    `json:"started"`
	Group   uint64    `json:"group,omitempty"`
	Path    string    `json:"path,omitempty"`
	At      time.Time `json:"at"`
	Role    string    `json:"role,omitempty"`
	Frozen  bool      `json:"frozen,omitempty"`
}

// isLink reports whether the login is a link between two nodes.
func (l *login) isLink() bool {
	return l.Role == string(answer.Laptop) || l.Role == string(answer.Link)
}

// Arrival is what the login helper knows about a login. The helper runs as
// root inside the SSH server's session and is called by PAM.
type Arrival struct {
	// Helper is the helper's own process, as the socket reports it.
	Helper  int
	User    string
	Address string
	// Auth is how the login was proven, in the SSH server's words.
	Auth string
}

// loginBit keeps the numbers of logins apart from those of control groups.
const loginBit = 1 << 63

// Arrive labels a login before its first program runs.
func (s *Sensor) Arrive(ctx context.Context, a Arrival) error {
	leader, err := s.leaderOf(ctx, a.Helper)
	if err != nil {
		return err
	}
	method, key := sshd.Methods(a.Auth)
	// Its session is made a moment from now.
	s.due["logins"] = s.Now().Add(300 * time.Millisecond)
	_, err = s.admit(leader, fact.Login{User: a.User, Address: a.Address, Method: method, Key: key}, nil)
	return err
}

// leaderOf returns the SSH server's process that called the helper. Anybody
// with root can run the helper and claim to be the owner, so what called it
// has to be the SSH server itself, started by the system's own SSH unit.
func (s *Sensor) leaderOf(ctx context.Context, helper int) (int, error) {
	leader, err := s.parentOf(helper)
	if err != nil {
		return 0, err
	}
	for pid := leader; ; {
		program, err := os.Readlink(s.proc(pid, "exe"))
		if err != nil {
			return 0, fmt.Errorf("find out who asks for a label: %w", err)
		}
		switch strings.TrimSuffix(program, " (deleted)") {
		case "/usr/lib/openssh/sshd-session":
			if pid, err = s.parentOf(pid); err != nil {
				return 0, err
			}
			continue
		case "/usr/sbin/sshd":
		default:
			return 0, fmt.Errorf("%s asked for a login's label", program)
		}
		author, err := s.Kernel.AuthorOf(pid)
		if err != nil {
			return 0, err
		}
		s.try("look at the control groups", s.refreshGroups(ctx))
		r := s.running[author.Origin]
		if author.Kind != kernel.AuthorService || r == nil || r.group.Kind != groups.Unit || !isServer(r.group.Name) {
			return 0, errors.New("an SSH server that is not the system's asked for a login's label")
		}
		return leader, nil
	}
}

func isServer(unit string) bool {
	return unit == "ssh" || unit == "sshd" || strings.HasPrefix(unit, "ssh@") || strings.HasPrefix(unit, "sshd@")
}

func (s *Sensor) proc(pid int, name string) string {
	return filepath.Join(s.Host.Root, "proc", strconv.Itoa(pid), name)
}

func (s *Sensor) parentOf(pid int) (int, error) {
	fields, err := s.stat(pid)
	if err != nil {
		return 0, err
	}
	parent, err := strconv.Atoi(fields[1])
	if err != nil || parent <= 1 {
		return 0, fmt.Errorf("process %d has no parent to ask", pid)
	}
	return parent, nil
}

// stat returns what the kernel says about a process, after its name. The name
// may hold spaces and brackets, so the last bracket ends it.
func (s *Sensor) stat(pid int) ([]string, error) {
	content, err := os.ReadFile(s.proc(pid, "stat"))
	if err != nil {
		return nil, fmt.Errorf("look at process %d: %w", pid, err)
	}
	_, rest, ok := strings.Cut(string(content[max(0, strings.LastIndexByte(string(content), ')')):]), " ")
	fields := strings.Fields(rest)
	if !ok || len(fields) < 20 {
		return nil, fmt.Errorf("look at process %d: the kernel's answer has the wrong form", pid)
	}
	return fields, nil
}

// startedAt tells a process from a later one with the same number.
func (s *Sensor) startedAt(pid int) string {
	fields, err := s.stat(pid)
	if err != nil {
		return ""
	}
	return fields[19]
}

// admit decides who a login is, and labels its leader. adjust may correct the
// decision for a session that was found late.
func (s *Sensor) admit(leader int, l fact.Login, adjust func(*login)) (*login, error) {
	if address, err := netip.ParseAddr(l.Address); err == nil {
		l.Failures = s.attempts.From(address, s.Now())
	}
	author, l := s.judge(l)
	s.state.LastLogin++
	origin := loginBit | s.state.LastLogin
	author.Origin = originName(origin)
	record := &login{Origin: origin, Author: author, Login: l, Leader: leader, Started: s.startedAt(leader), At: s.Now()}
	if key, ok := s.book.KeyOn(s.Name, l.Key); ok {
		record.Role = string(key.Role)
	}
	if adjust != nil {
		adjust(record)
		author = record.Author
	}
	// Labelled first and written down second: if the label fails, the login
	// stays what it was, which is restricted.
	if author.Kind == fact.Robot {
		if err := s.Kernel.SetService(origin, s.describeRobot(record)); err != nil {
			return nil, err
		}
	}
	if err := s.Kernel.SetAuthor(leader, kernelAuthor(author.Kind, origin, true)); err != nil {
		return nil, err
	}
	s.state.Logins[origin] = record
	s.dirty = true
	started := record.Login
	s.record(fact.Fact{Kind: fact.LoginStarted, Outcome: fact.Seen, Author: author, Login: &started})
	if _, ok := record.laptopAt(); ok {
		s.confirmBeside()
	}
	return record, nil
}

// confirmBeside gives logins their owner back when the laptop turns out to be
// in the same place. After a change of network the owner's own connections are
// often there before the laptop's link.
func (s *Sensor) confirmBeside() {
	for origin, l := range s.state.Logins {
		if l.Author.Kind != fact.Stranger || l.Login.Why != fact.UnknownPlace {
			continue
		}
		if author, judged := s.judge(l.Login); author.Kind == fact.Owner {
			s.try("give a login back to its owner", s.become(origin, l, author, judged))
		}
	}
}

// judge decides who a login is. Until the owner's first word about this host
// arrives there is nothing to go by, and everybody is taken for the owner.
func (s *Sensor) judge(l fact.Login) (fact.Author, fact.Login) {
	if s.book.Hosts[s.Name] == nil {
		l.Why = fact.BeforeOwner
		return fact.Author{Kind: fact.Owner}, l
	}
	return trust.Judge(s.book, s.Name, l, s.besideLaptop())
}

func kernelAuthor(kind fact.AuthorKind, origin uint64, arriving bool) kernel.Author {
	a := kernel.Author{Origin: origin}
	if arriving {
		a.Flags |= kernel.AuthorArriving
	}
	switch kind {
	case fact.Owner:
		a.Kind = kernel.AuthorOwner
	case fact.Robot:
		a.Kind = kernel.AuthorService
		a.Flags |= kernel.AuthorFixed
	case fact.Stranger, fact.Service, fact.System, fact.Unknown:
		a.Kind = kernel.AuthorStranger
	}
	return a
}

// besideLaptop returns where the owner's laptop is connected from now. An
// address many people share says nothing.
func (s *Sensor) besideLaptop() []netip.Addr {
	var near []netip.Addr
	for _, l := range s.state.Logins {
		if address, ok := l.laptopAt(); ok {
			near = append(near, address)
		}
	}
	if s.Now().Before(s.backBy) {
		near = append(near, s.expected...)
	}
	return near
}

const (
	// laptopReturns is how long after a start the laptop may take to connect
	// again. Until then its owner is believed to be where it was.
	laptopReturns = 2 * time.Minute
	// longestAway is how long the sensor may have been away for that.
	longestAway = 10 * time.Minute
)

// expectLaptop remembers where the laptop was connected from until just
// before the sensor went away. A host that restarts loses that link, and its
// owner often comes to look before the laptop has found its way back.
func (s *Sensor) expectLaptop() {
	if s.Now().Sub(s.state.Alive) > longestAway {
		return
	}
	for address, seen := range s.state.Beside {
		if s.state.Alive.Sub(seen) <= time.Minute {
			s.expected = append(s.expected, address)
		}
	}
	s.backBy = s.Now().Add(laptopReturns)
}

// noteLaptop writes down where the laptop is.
func (s *Sensor) noteLaptop() {
	now := s.Now()
	maps.DeleteFunc(s.state.Beside, func(_ netip.Addr, seen time.Time) bool { return now.Sub(seen) > time.Hour })
	for _, l := range s.state.Logins {
		if address, ok := l.laptopAt(); ok {
			s.state.Beside[address] = now
		}
	}
}

// laptopAt returns where a link from the owner's laptop comes from.
func (l *login) laptopAt() (netip.Addr, bool) {
	if l.Role != string(answer.Laptop) || l.Author.Kind != fact.Robot {
		return netip.Addr{}, false
	}
	address, err := netip.ParseAddr(l.Login.Address)
	return address, err == nil
}

// checkLogins notes sessions' control groups and logins that ended, and looks
// into sessions nobody labelled.
func (s *Sensor) checkLogins(ctx context.Context) {
	s.noteLaptop()
	maps.DeleteFunc(s.state.Departed, func(_ uint64, d departed) bool { return s.Now().Sub(d.At) > rememberedFor })
	for origin, l := range s.state.Logins {
		if s.startedAt(l.Leader) != l.Started || l.Started == "" {
			s.endLogin(ctx, origin, l)
			continue
		}
		if l.Group == 0 {
			s.findGroup(origin, l)
		}
	}
	for id, r := range s.running {
		if r.group.Kind == groups.Session && !s.isKnownSession(id) {
			s.try("find out who is logged in", s.adopt(ctx, id, r, fact.Unlabelled))
		}
	}
}

func (s *Sensor) isKnownSession(id uint64) bool {
	for _, l := range s.state.Logins {
		if l.Group == id {
			return true
		}
	}
	return false
}

// findGroup records which session a login got, so that a process without a
// label is still known for whose it is.
func (s *Sensor) findGroup(origin uint64, l *login) {
	name, err := groups.OfProcess(filepath.Join(s.Host.Root, "proc"), l.Leader)
	if err != nil {
		return
	}
	for id, r := range s.running {
		if r.group.Path == name && r.group.Kind == groups.Session {
			s.setGroup(origin, l, id, name)
		}
	}
}

func (s *Sensor) setGroup(origin uint64, l *login, id uint64, name string) {
	l.Group, l.Path = id, name
	s.dirty = true
	s.try("note a session's group", s.Kernel.SetLogin(id, kernelAuthor(l.Author.Kind, origin, false)))
}

// noteSession learns a login's session from what it does. One that starts
// something and leaves at once is gone before anybody looks for it, and what
// it started goes on.
func (s *Sensor) noteSession(ctx context.Context, k kernel.Fact) {
	l := s.state.Logins[k.Author.Origin]
	if l == nil || l.Group != 0 || groups.Gone(k.GroupName).Kind != groups.Session {
		return
	}
	if s.running[k.Group] == nil {
		s.try("look at the control groups", s.refreshGroups(ctx))
	}
	if r := s.running[k.Group]; r != nil && r.group.Kind == groups.Session {
		s.setGroup(k.Author.Origin, l, k.Group, r.group.Path)
	}
}

func (s *Sensor) endLogin(ctx context.Context, origin uint64, l *login) {
	if l.Group == 0 {
		s.findLeftover(ctx, origin, l)
	}
	if l.Group != 0 {
		// Something may have been left running in the session.
		if s.running[l.Group] != nil {
			return
		}
		s.try("forget a session's group", s.Kernel.ForgetLogin(l.Group))
	}
	if l.Author.Kind == fact.Robot {
		s.try("forget a robot", s.Kernel.ForgetService(origin))
	}
	delete(s.state.Logins, origin)
	s.state.Departed[origin] = departed{Author: l.Author, At: s.Now()}
	s.dirty = true
	s.record(fact.Fact{Kind: fact.LoginEnded, Outcome: fact.Seen, Author: l.Author})
}

// findLeftover looks for a session in which something of a login goes on. A
// login can be over before anybody saw which session it got, and what it left
// running still has its label.
func (s *Sensor) findLeftover(ctx context.Context, origin uint64, l *login) {
	s.try("look at the control groups", s.refreshGroups(ctx))
	for id, r := range s.running {
		if r.group.Kind != groups.Session || s.isKnownSession(id) {
			continue
		}
		pids, err := groups.Processes(s.GroupsFolder, r.group.Path)
		if err != nil {
			s.try("look into a session", err)
			continue
		}
		for _, pid := range pids {
			if author, err := s.Kernel.AuthorOf(pid); err == nil && author.Origin == origin {
				s.setGroup(origin, l, id, r.group.Path)
				return
			}
		}
	}
}

// departed is a login that ended. The kernel's word on the last thing it did
// often arrives after it.
type departed struct {
	Author fact.Author `json:"author"`
	At     time.Time   `json:"at"`
}

// rememberedFor is how long a login that ended keeps its name.
const rememberedFor = 10 * time.Minute

// whoLoggedIn returns whose login an origin is, also shortly after its end.
func (s *Sensor) whoLoggedIn(origin uint64) (fact.Author, bool) {
	if l := s.state.Logins[origin]; l != nil {
		return l.Author, true
	}
	d, ok := s.state.Departed[origin]
	return d.Author, ok
}

// adopt labels a session that was not labelled at login: it was there before
// the sensor, or the login helper is not installed.
func (s *Sensor) adopt(ctx context.Context, id uint64, r *running, why fact.LoginReason) error {
	pids, err := groups.Processes(s.GroupsFolder, r.group.Path)
	if err != nil || len(pids) == 0 {
		return err
	}
	slices.Sort(pids)
	leader := pids[0]
	l := fact.Login{User: s.accountName(r.group.User), Method: "unknown"}
	found := false
	for _, pid := range pids {
		if program, err := os.Readlink(s.proc(pid, "exe")); err != nil || !strings.HasPrefix(program, "/usr/lib/openssh/sshd-session") {
			continue
		}
		if known, ok := sshd.LoginOf(ctx, s.Host.Run, pid); ok {
			l, leader, found = known, pid, true
			break
		}
	}
	// A session at the console has no SSH server in it.
	if !found && !s.isRemote(pids) {
		l.Method = trust.ConsoleMethod
	}
	adopted, err := s.admit(leader, l, func(record *login) {
		record.Group, record.Path = id, r.group.Path
		if why == fact.BeforeVigil {
			// Whoever installs Vigil is logged in. Everyone else who already
			// is gets named, and stays until they leave.
			record.Login.Why, record.Author.Kind = why, fact.Owner
		} else if !found && l.Method != trust.ConsoleMethod {
			record.Login.Why = why
		}
	})
	if err != nil {
		return err
	}
	label := kernelAuthor(adopted.Author.Kind, adopted.Origin, false)
	if err := s.Kernel.SetLogin(id, label); err != nil {
		return err
	}
	if err := s.Kernel.Relabel(id, label); err != nil {
		return err
	}
	// The SSH server's own processes go on serving the session.
	for _, pid := range pids {
		if program, err := os.Readlink(s.proc(pid, "exe")); err != nil || !strings.Contains(program, "sshd") {
			continue
		}
		if err := s.Kernel.SetAuthor(pid, kernelAuthor(adopted.Author.Kind, adopted.Origin, true)); err != nil {
			s.Log.Info("a process left before it was labelled", "pid", pid, "error", err)
		}
	}
	return nil
}

func (s *Sensor) isRemote(pids []int) bool {
	return slices.ContainsFunc(pids, func(pid int) bool {
		program, err := os.Readlink(s.proc(pid, "exe"))
		return err == nil && strings.Contains(program, "sshd")
	})
}

// findMissedLogins tells of those who logged in while the sensor was away and
// have left again. Those who are still there have been found already.
func (s *Sensor) findMissedLogins(ctx context.Context, written []fact.Fact) error {
	if s.state.Alive.IsZero() {
		return nil
	}
	logins, err := sshd.Since(ctx, s.Host.Run, s.state.Alive)
	if err != nil {
		return err
	}
	for _, past := range logins {
		told := slices.ContainsFunc(written, func(f fact.Fact) bool {
			return f.Kind == fact.LoginStarted && f.Login != nil && f.Login.User == past.Login.User &&
				f.Login.Address == past.Login.Address && f.Login.Key == past.Login.Key
		})
		if told || past.At.Before(s.state.Alive) || s.isKnownLeader(past.PID) {
			continue
		}
		author, login := s.judge(past.Login)
		s.state.LastLogin++
		author.Origin = originName(loginBit | s.state.LastLogin)
		if past.Session != "" {
			s.missed[past.Session] = author
		}
		s.record(fact.Fact{Kind: fact.LoginStarted, Outcome: fact.Seen, Author: author, Login: &login, Loose: true})
		s.record(fact.Fact{Kind: fact.LoginEnded, Outcome: fact.Seen, Author: author})
	}
	return nil
}

func (s *Sensor) isKnownLeader(pid int) bool {
	for _, l := range s.state.Logins {
		if l.Leader == pid {
			return true
		}
	}
	return false
}

// restoreLogins brings logins from before a restart back, and adopts the
// sessions that nobody knows.
func (s *Sensor) restoreLogins(ctx context.Context, first bool) error {
	for origin, l := range s.state.Logins {
		if l.Started == "" || s.startedAt(l.Leader) != l.Started {
			s.endLogin(ctx, origin, l)
			continue
		}
		if l.Author.Kind == fact.Robot {
			if err := s.Kernel.SetService(origin, s.describeRobot(l)); err != nil {
				return err
			}
		}
		if l.Group != 0 {
			if err := s.Kernel.SetLogin(l.Group, kernelAuthor(l.Author.Kind, origin, false)); err != nil {
				return err
			}
		}
	}
	why := fact.Unlabelled
	if first {
		why = fact.BeforeVigil
	}
	for id, r := range s.running {
		if r.group.Kind == groups.Session && !s.isKnownSession(id) {
			if err := s.adopt(ctx, id, r, why); err != nil {
				return err
			}
		}
	}
	return nil
}

// become gives a login a new author, with everything it runs.
func (s *Sensor) become(origin uint64, l *login, author fact.Author, judged fact.Login) error {
	author.Origin = originName(origin)
	label := kernelAuthor(author.Kind, origin, false)
	if err := s.Kernel.Relabel(origin, label); err != nil {
		return err
	}
	if l.Group != 0 {
		if err := s.Kernel.SetLogin(l.Group, label); err != nil {
			return err
		}
	}
	// The SSH server's own process still has the session to look after, up to
	// closing it.
	if err := s.Kernel.SetAuthor(l.Leader, kernelAuthor(author.Kind, origin, true)); err != nil {
		s.Log.Info("a login ended before it got its new author", "error", err)
	}
	l.Author, l.Login = author, judged
	if key, ok := s.book.KeyOn(s.Name, judged.Key); ok {
		l.Role = string(key.Role)
	}
	if author.Kind == fact.Robot {
		if err := s.Kernel.SetService(origin, s.describeRobot(l)); err != nil {
			return err
		}
	}
	s.dirty = true
	started := l.Login
	s.record(fact.Fact{Kind: fact.LoginStarted, Outcome: fact.Seen, Author: author, Login: &started})
	return nil
}
