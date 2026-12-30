package sensor

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/mmrzaf/vigil/internal/answer"
	"github.com/mmrzaf/vigil/internal/fact"
	"github.com/mmrzaf/vigil/internal/identity"
	"github.com/mmrzaf/vigil/internal/journal"
	"github.com/mmrzaf/vigil/internal/sensor/docker"
	"github.com/mmrzaf/vigil/internal/sensor/kernel"
	"github.com/mmrzaf/vigil/internal/sensor/scan"
)

// world is a made-up host with a stand-in for the kernel part and a clock
// that moves when told.
type world struct {
	t       *testing.T
	root    string
	groups  string
	folder  string
	now     time.Time
	booted  time.Time
	kernel  *fakeKernel
	docker  *fakeDocker
	key     ed25519.PrivateKey
	owner   ed25519.PrivateKey
	answers *journal.Writer
	replies []journal.Signed
	sensor  *Sensor
	runs    map[string]string
}

const passwd = "root:x:0:0:root:/root:/bin/bash\ndeploy:x:1000:1000::/home/deploy:/bin/bash\n"

// helperLine is what setup adds for the login helper.
const helperLine = "session    optional     pam_exec.so quiet type=open_session /usr/bin/vigil session\n"

func newWorld(t *testing.T) *world {
	t.Helper()
	w := &world{
		t: t, root: t.TempDir(), folder: t.TempDir(), now: time.Now(), runs: map[string]string{},
		kernel: newFakeKernel(), docker: &fakeDocker{containers: map[string]docker.Container{}},
	}
	w.booted = w.now.Add(-100 * time.Hour)
	w.groups = filepath.Join(w.root, "sys/fs/cgroup")
	w.key, w.owner = testKey(t), testKey(t)
	answers, _, err := journal.OpenWriter(filepath.Join(t.TempDir(), "owner"), w.owner, 0)
	if err != nil {
		t.Fatal(err)
	}
	w.answers = answers
	w.write("/etc/passwd", passwd)
	w.write("/etc/pam.d/sshd", helperLine)
	w.write("/usr/bin/vigil", "")
	w.must(os.Chmod(filepath.Join(w.root, "/usr/bin/vigil"), 0o755))
	w.write("/root/.ssh/authorized_keys", "")
	w.write("/etc/systemd/system/shop.service", "[Service]\nExecStart=/usr/bin/shop\n")
	w.write("/var/lib/dpkg/status", "Package: nginx\nStatus: install ok installed\nVersion: 1\nArchitecture: amd64\n\n")
	w.write("/var/lib/dpkg/info/nginx.list", "/usr/sbin/nginx\n/etc/nginx/nginx.conf\n/etc/logrotate.d/nginx\n")
	w.write("/proc/sys/net/ipv4/ip_local_port_range", "32768 60999\n")
	w.group("system.slice/ssh.service")
	w.group("init.scope")
	w.process(500, 1, "/usr/sbin/sshd", "/system.slice/ssh.service")
	w.kernel.authors[500] = kernel.Author{Kind: kernel.AuthorService, Origin: w.group("system.slice/ssh.service")}
	return w
}

func testKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func (w *world) must(err error) {
	w.t.Helper()
	if err != nil {
		w.t.Fatal(err)
	}
}

func (w *world) write(name, content string) {
	w.t.Helper()
	full := filepath.Join(w.root, name)
	w.must(os.MkdirAll(filepath.Dir(full), 0o755))
	w.must(os.WriteFile(full, []byte(content), 0o644))
}

func (w *world) read(name string) string {
	content, err := os.ReadFile(filepath.Join(w.root, name))
	if err != nil {
		return ""
	}
	return string(content)
}

// group makes a control group and returns its number.
func (w *world) group(name string) uint64 {
	w.t.Helper()
	full := filepath.Join(w.groups, name)
	w.must(os.MkdirAll(full, 0o755))
	var stat syscall.Stat_t
	w.must(syscall.Stat(full, &stat))
	return stat.Ino
}

func (w *world) process(pid, parent int, program, group string) {
	w.t.Helper()
	folder := filepath.Join(w.root, "proc", strconv.Itoa(pid))
	w.must(os.MkdirAll(filepath.Join(folder, "fd"), 0o755))
	fields := "S " + strconv.Itoa(parent) + strings.Repeat(" 0", 17) + " " + strconv.Itoa(pid*7) + " 0 0"
	w.must(os.WriteFile(filepath.Join(folder, "stat"), []byte(strconv.Itoa(pid)+" (a (b) c) "+fields), 0o644))
	w.must(os.WriteFile(filepath.Join(folder, "cgroup"), []byte("0::"+group+"\n"), 0o644))
	os.Remove(filepath.Join(folder, "exe"))
	w.must(os.Symlink(program, filepath.Join(folder, "exe")))
	procs := filepath.Join(w.groups, group, "cgroup.procs")
	before, _ := os.ReadFile(procs)
	w.must(os.WriteFile(procs, append(before, []byte(strconv.Itoa(pid)+"\n")...), 0o644))
}

func (w *world) exit(pid int) {
	w.must(os.RemoveAll(filepath.Join(w.root, "proc", strconv.Itoa(pid))))
}

// start starts a sensor on the host, as after a boot or an upgrade.
func (w *world) start() *world {
	w.t.Helper()
	sensor, err := New(Config{
		Name: "web-1", Owner: identity.OfPrivate(w.owner), Key: w.key,
		JournalFolder: filepath.Join(w.folder, "journal"), StateFolder: filepath.Join(w.folder, "sensor"), GroupsFolder: w.groups,
		Host: scan.Host{Root: w.root, Now: func() time.Time { return w.now }, Run: func(_ context.Context, name string, _ ...string) ([]byte, error) {
			if output, ok := w.runs[name]; ok {
				return []byte(output), nil
			}
			return nil, errors.New("not installed")
		}},
		Kernel: w.kernel, Docker: w.docker, Log: slog.New(slog.DiscardHandler),
		Now: func() time.Time { return w.now }, SinceBoot: func() time.Duration { return w.now.Sub(w.booted) },
		Keep: 180 * 24 * time.Hour,
	})
	w.must(err)
	w.sensor = sensor
	w.must(sensor.Start(context.Background()))
	w.must(sensor.LookAround(context.Background()))
	return w
}

// stop ends the sensor in an orderly way.
func (w *world) stop() {
	w.t.Helper()
	w.must(w.sensor.stop())
}

// crash ends it without a chance to save anything.
func (w *world) crash() { w.sensor.journal.Close() }

func (w *world) pass(d time.Duration) {
	for step := 250 * time.Millisecond; d > 0; d -= step {
		w.now = w.now.Add(min(step, d))
		w.sensor.Tick(context.Background())
		w.sensor.flush()
	}
}

func (w *world) saw(f kernel.Fact) {
	f.At = w.now.Sub(w.booted)
	w.sensor.OnFact(context.Background(), f)
	w.sensor.flush()
}

// answer signs answers as the owner and hands them to the sensor together.
func (w *world) answer(answers ...answer.Answer) {
	w.t.Helper()
	bodies := make([]json.RawMessage, 0, len(answers))
	for _, a := range answers {
		body, err := a.Encode()
		w.must(err)
		bodies = append(bodies, body)
	}
	signed, err := w.answers.Append(w.now, bodies...)
	w.must(err)
	w.replies = append(w.replies, signed...)
	_, err = w.sensor.Answers(context.Background(), signed)
	w.must(err)
	w.sensor.flush()
}

func (w *world) facts() []fact.Fact {
	w.t.Helper()
	reader := journal.OpenReader(filepath.Join(w.folder, "journal"), 0)
	defer reader.Close()
	entries, err := reader.Next(100000)
	w.must(err)
	var facts []fact.Fact
	for _, signed := range entries {
		entry, err := journal.Open(identity.OfPrivate(w.key), signed)
		w.must(err)
		f, err := fact.Decode(entry.Body)
		w.must(err)
		facts = append(facts, f)
	}
	return facts
}

func (w *world) of(kind fact.Kind) []fact.Fact {
	var found []fact.Fact
	for _, f := range w.facts() {
		if f.Kind == kind {
			found = append(found, f)
		}
	}
	return found
}

// one returns the only fact of a kind.
func (w *world) one(kind fact.Kind) fact.Fact {
	w.t.Helper()
	found := w.of(kind)
	if len(found) != 1 {
		w.t.Fatalf("%d facts of kind %s: %+v", len(found), kind, found)
	}
	return found[0]
}

// login lets the SSH server call the login helper for a new session.
func (w *world) login(leader int, user, address, auth string) error {
	w.t.Helper()
	w.process(leader, 500, "/usr/lib/openssh/sshd-session", "/system.slice/ssh.service")
	helper := leader + 1000
	w.process(helper, leader, "/usr/bin/vigil", "/system.slice/ssh.service")
	err := w.sensor.Arrive(context.Background(), Arrival{Helper: helper, User: user, Address: address, Auth: auth})
	w.sensor.flush()
	return err
}

func publicKey(word string) (auth, fingerprint string) {
	return "publickey ssh-ed25519 " + base64.StdEncoding.EncodeToString([]byte(word)) + "\n", scan.Fingerprint([]byte(word))
}

func (w *world) enrol() {
	_, laptop := publicKey("laptop")
	w.answer(
		answer.Answer{Kind: answer.AddHost, Host: "web-1", Sensor: identity.OfPrivate(w.key), Node: identity.OfPrivate(testKey(w.t))},
		answer.Answer{Kind: answer.ApproveKey, Key: laptop, Name: "laptop", Role: answer.Person},
		answer.Answer{Kind: answer.ApprovePlace, Place: netip.MustParsePrefix("198.51.100.0/24")},
	)
}

type fakeKernel struct {
	authors  map[int]kernel.Author
	relabels map[uint64]kernel.Author
	logins   map[uint64]kernel.Author
	services map[uint64]kernel.Service
	programs map[kernel.ProgramKey]uint32
	doors    map[kernel.InodeKey]uint32
	named    map[kernel.NameKey]uint32
	sockets  map[kernel.InodeKey]uint32
	rules    map[kernel.Rule]kernel.Mode
	askers   []kernel.Asker
	entered  []uint64
	dropped  uint64
	skipped  map[uint64]uint64
	beats    int
	trees    map[kernel.InodeKey]uint32
	above    map[kernel.InodeKey]uint32
	unpinned bool
	again    []uint64
}

func newFakeKernel() *fakeKernel {
	return &fakeKernel{
		authors: map[int]kernel.Author{}, relabels: map[uint64]kernel.Author{}, logins: map[uint64]kernel.Author{},
		services: map[uint64]kernel.Service{}, programs: map[kernel.ProgramKey]uint32{}, rules: map[kernel.Rule]kernel.Mode{},
		sockets: map[kernel.InodeKey]uint32{},
	}
}

func (k *fakeKernel) SetAuthor(pid int, a kernel.Author) error { k.authors[pid] = a; return nil }
func (k *fakeKernel) AuthorOf(pid int) (kernel.Author, error) {
	a, ok := k.authors[pid]
	if !ok {
		return a, errors.New("no such process")
	}
	return a, nil
}

func (k *fakeKernel) Relabel(from uint64, to kernel.Author) error { k.relabels[from] = to; return nil }
func (k *fakeKernel) LabelRunning() error                         { return nil }
func (k *fakeKernel) SetLogin(group uint64, a kernel.Author) error {
	k.logins[group] = a
	return nil
}
func (k *fakeKernel) ForgetLogin(group uint64) error { delete(k.logins, group); return nil }
func (k *fakeKernel) SetService(group uint64, s kernel.Service) error {
	k.services[group] = s
	return nil
}
func (k *fakeKernel) ForgetService(group uint64) error { delete(k.services, group); return nil }
func (k *fakeKernel) SetPrograms(p map[kernel.ProgramKey]uint32) error {
	k.programs = p
	return nil
}

func (k *fakeKernel) AllowProgram(key kernel.ProgramKey, accepted uint32) error {
	k.programs[key] = accepted
	return nil
}
func (k *fakeKernel) SetDoors(d map[kernel.InodeKey]uint32) error     { k.doors = d; return nil }
func (k *fakeKernel) SetNamedDoors(d map[kernel.NameKey]uint32) error { k.named = d; return nil }
func (k *fakeKernel) SetSockets(s map[kernel.InodeKey]uint32) error {
	if k.sockets == nil {
		k.sockets = map[kernel.InodeKey]uint32{}
	}
	for key, value := range s {
		k.sockets[key] = value
	}
	return nil
}
func (k *fakeKernel) SetTemporary(map[kernel.InodeKey]uint32) error { return nil }
func (k *fakeKernel) SetShells([]string) error                      { return nil }
func (k *fakeKernel) SetEntered(group uint64) error                 { k.entered = append(k.entered, group); return nil }

func (k *fakeKernel) SetOwnAuthor(a kernel.Author) error         { return k.SetAuthor(os.Getpid(), a) }
func (k *fakeKernel) SetRule(r kernel.Rule, m kernel.Mode) error { k.rules[r] = m; return nil }
func (k *fakeKernel) Beat() error                                { k.beats++; return nil }
func (k *fakeKernel) ReportAgain(origin uint64) error            { k.again = append(k.again, origin); return nil }
func (k *fakeKernel) LetGo() error                               { k.beats = 0; return nil }
func (k *fakeKernel) Keep() (bool, error) {
	removed := k.unpinned
	k.unpinned = false
	return removed, nil
}
func (k *fakeKernel) SetAbove(a map[kernel.InodeKey]uint32) error { k.above = a; return nil }
func (k *fakeKernel) SetTrees(t map[kernel.InodeKey]uint32) error { k.trees = t; return nil }
func (k *fakeKernel) Dropped() (uint64, error)                    { return k.dropped, nil }
func (k *fakeKernel) Skipped() (map[uint64]uint64, error)         { return k.skipped, nil }
func (k *fakeKernel) Askers() ([]kernel.Asker, error)             { return k.askers, nil }

type fakeDocker struct{ containers map[string]docker.Container }

func (d *fakeDocker) Inspect(_ context.Context, id string) (docker.Container, error) {
	c, ok := d.containers[id]
	if !ok {
		return c, docker.ErrGone
	}
	return c, nil
}

func (d *fakeDocker) Running(context.Context) ([]docker.Container, error) {
	var all []docker.Container
	for _, c := range d.containers {
		all = append(all, c)
	}
	return all, nil
}
