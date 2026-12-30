package kernel

import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"golang.org/x/sys/unix"
)

// PinFolder is where the programs and maps outlive the sensor.
const PinFolder = "/sys/fs/bpf/vigil"

// These run when asked and are not attached to anything.
const (
	labelProgram   = "label_running"
	relabelProgram = "relabel_origin"
)

//go:embed vigil.bpf.o
var object []byte

// Kernel is the running kernel part.
type Kernel struct {
	collection *ebpf.Collection
	// links are the attached programs, by the name of their pin.
	links  map[string]link.Link
	reader *ringbuf.Reader
}

func loadSpec() (*ebpf.CollectionSpec, error) {
	spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(object))
	if err != nil {
		return nil, fmt.Errorf("read the kernel programs: %w", err)
	}
	return spec, nil
}

// build names this version of the programs.
func build() string {
	sum := sha256.Sum256(object)
	return hex.EncodeToString(sum[:6])
}

// Supported reports why this host cannot run the kernel part, or nil.
func Supported() error {
	if _, err := btf.LoadKernelSpec(); err != nil {
		return errors.New("the kernel has no type information (BTF); Vigil needs a kernel built with CONFIG_DEBUG_INFO_BTF")
	}
	active, err := os.ReadFile("/sys/kernel/security/lsm")
	if err != nil {
		return fmt.Errorf("read the active security modules: %w", err)
	}
	if !slices.Contains(strings.Split(strings.TrimSpace(string(active)), ","), "bpf") {
		return errors.New("the kernel's BPF security module is not active; add bpf to the lsm= kernel parameter")
	}
	return nil
}

// Load puts the programs into the kernel and attaches them. Maps left by an
// earlier run are kept, so labels and habits survive a restart. An upgrade
// attaches the new programs before it removes the old ones.
func Load() (*Kernel, error) {
	spec, err := loadSpec()
	if err != nil {
		return nil, err
	}
	mapFolder := filepath.Join(PinFolder, "maps")
	linkFolder := filepath.Join(PinFolder, "links")
	for _, folder := range []string{mapFolder, linkFolder} {
		if err := os.MkdirAll(folder, 0o700); err != nil {
			return nil, fmt.Errorf("prepare %s: %w", folder, err)
		}
	}

	kept, err := pinnedMaps(spec, mapFolder)
	if err != nil {
		return nil, err
	}
	defer func() {
		for _, m := range kept {
			m.Close()
		}
	}()
	collection, err := ebpf.NewCollectionWithOptions(spec, ebpf.CollectionOptions{MapReplacements: kept})
	if err != nil {
		var refused *ebpf.VerifierError
		if errors.As(err, &refused) {
			return nil, fmt.Errorf("the kernel refused the programs: %+v", refused) //nolint:errorlint // The long form has the verifier's own words.
		}
		return nil, fmt.Errorf("load the kernel programs: %w", err)
	}
	k := &Kernel{collection: collection, links: map[string]link.Link{}}
	if err := k.start(kept, mapFolder, linkFolder); err != nil {
		k.Close()
		return nil, err
	}
	return k, nil
}

// Weigh loads the programs without attaching them, and returns how much work
// each was for the verifier. The kernel gives up at a million steps, and
// another version may need more of them.
func Weigh() (map[string]string, error) {
	spec, err := loadSpec()
	if err != nil {
		return nil, err
	}
	collection, err := ebpf.NewCollectionWithOptions(spec, ebpf.CollectionOptions{Programs: ebpf.ProgramOptions{LogLevel: ebpf.LogLevelStats}})
	if err != nil {
		return nil, fmt.Errorf("load the kernel programs: %w", err)
	}
	defer collection.Close()
	weights := map[string]string{}
	for name, program := range collection.Programs {
		weights[name] = strings.TrimSpace(program.VerifierLog)
	}
	return weights, nil
}

// Attach opens the maps of a kernel part that is already running, to look at
// it from beside the sensor.
func Attach() (*Kernel, error) {
	spec, err := loadSpec()
	if err != nil {
		return nil, err
	}
	kept, err := pinnedMaps(spec, filepath.Join(PinFolder, "maps"))
	if err != nil {
		return nil, err
	}
	if kept["tasks"] == nil {
		return nil, errors.New("Vigil is not in the kernel") //nolint:staticcheck // A name.
	}
	return &Kernel{collection: &ebpf.Collection{Maps: kept}}, nil
}

func (k *Kernel) start(kept map[string]*ebpf.Map, mapFolder, linkFolder string) error {
	for name, m := range k.collection.Maps {
		if strings.HasPrefix(name, ".") || kept[name] != nil {
			continue
		}
		path := filepath.Join(mapFolder, name)
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("replace the pinned map %s: %w", name, err)
		}
		if err := m.Pin(path); err != nil {
			return fmt.Errorf("pin the map %s: %w", name, err)
		}
	}
	reader, err := ringbuf.NewReader(k.collection.Maps["facts"])
	if err != nil {
		return fmt.Errorf("open the fact buffer: %w", err)
	}
	k.reader = reader
	return k.attach(linkFolder)
}

// pinnedMaps returns the maps of an earlier run that still fit.
func pinnedMaps(spec *ebpf.CollectionSpec, folder string) (map[string]*ebpf.Map, error) {
	kept := map[string]*ebpf.Map{}
	for name, want := range spec.Maps {
		if strings.HasPrefix(name, ".") {
			continue
		}
		m, err := ebpf.LoadPinnedMap(filepath.Join(folder, name), nil)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return kept, fmt.Errorf("open the pinned map %s: %w", name, err)
		}
		if want.Compatible(m) != nil {
			m.Close()
			continue
		}
		kept[name] = m
	}
	return kept, nil
}

func (k *Kernel) attach(folder string) error {
	old, err := os.ReadDir(folder)
	if err != nil {
		return fmt.Errorf("list the pinned programs: %w", err)
	}
	// Inheritance goes first, so that no process is made without a label
	// while the rest is being attached.
	names := slices.Sorted(maps.Keys(k.collection.Programs))
	slices.SortStableFunc(names, func(a, b string) int {
		return boolRank(a == "on_task_alloc", b == "on_task_alloc")
	})
	version := fmt.Sprintf("%s-%d", build(), time.Now().UnixNano())
	for _, name := range names {
		if name == labelProgram || name == relabelProgram {
			continue
		}
		program := k.collection.Programs[name]
		var attached link.Link
		if program.Type() == ebpf.LSM {
			attached, err = link.AttachLSM(link.LSMOptions{Program: program})
		} else {
			attached, err = link.AttachTracing(link.TracingOptions{Program: program})
		}
		if err != nil {
			return fmt.Errorf("attach %s: %w", name, err)
		}
		k.links[version+"-"+name] = attached
		if err := attached.Pin(filepath.Join(folder, version+"-"+name)); err != nil {
			return fmt.Errorf("pin %s: %w", name, err)
		}
	}
	for _, entry := range old {
		if err := os.Remove(filepath.Join(folder, entry.Name())); err != nil {
			return fmt.Errorf("remove the earlier program %s: %w", entry.Name(), err)
		}
	}
	return nil
}

func boolRank(a, b bool) int {
	switch {
	case a == b:
		return 0
	case a:
		return -1
	default:
		return 1
	}
}

// Keep makes sure the programs and maps would still outlive the sensor. It
// reports whether somebody had removed them.
func (k *Kernel) Keep() (removed bool, err error) {
	mapFolder, linkFolder := filepath.Join(PinFolder, "maps"), filepath.Join(PinFolder, "links")
	for _, folder := range []string{mapFolder, linkFolder} {
		if err := os.MkdirAll(folder, 0o700); err != nil {
			return false, fmt.Errorf("prepare %s: %w", folder, err)
		}
	}
	keep := func(name string, pin func(string) error) error {
		if _, err := os.Lstat(name); !errors.Is(err, os.ErrNotExist) {
			return err
		}
		removed = true
		return pin(name)
	}
	for name, m := range k.collection.Maps {
		if strings.HasPrefix(name, ".") {
			continue
		}
		if err := keep(filepath.Join(mapFolder, name), func(path string) error {
			// The library remembers where it was pinned before.
			fresh, err := m.Clone()
			if err != nil {
				return err
			}
			defer fresh.Close()
			return fresh.Pin(path)
		}); err != nil {
			return removed, fmt.Errorf("pin the map %s again: %w", name, err)
		}
	}
	for name, attached := range k.links {
		if err := keep(filepath.Join(linkFolder, name), attached.Pin); err != nil {
			return removed, fmt.Errorf("pin %s again: %w", name, err)
		}
	}
	return removed, nil
}

// StopReading ends a Read that waits, and leaves the rest open: the rules are
// let go through it afterwards.
func (k *Kernel) StopReading() error { return k.reader.Close() }

// Close lets go of the kernel part and leaves it running.
func (k *Kernel) Close() error {
	var errs []error
	if k.reader != nil {
		errs = append(errs, k.reader.Close())
	}
	for _, attached := range k.links {
		errs = append(errs, attached.Close())
	}
	k.collection.Close()
	return errors.Join(errs...)
}

// Unload removes every trace of the kernel part.
func Unload() error {
	if err := os.RemoveAll(PinFolder); err != nil {
		return fmt.Errorf("remove the kernel programs: %w", err)
	}
	return nil
}

// LabelRunning gives every unlabelled process the label of its control group.
func (k *Kernel) LabelRunning() error { return k.pass(labelProgram) }

// relabelPasses bounds how often Relabel looks for new processes of an author
// that keeps making them.
const relabelPasses = 20

// Relabel gives everything that runs for one login another author.
func (k *Kernel) Relabel(from uint64, to Author) error {
	order := relabelling{From: from, To: to}
	defer put(k, "relabel", uint32(0), relabelling{}) //nolint:errcheck // An old order without effect.
	for range relabelPasses {
		if err := put(k, "relabel", uint32(0), order); err != nil {
			return err
		}
		if err := k.pass(relabelProgram); err != nil {
			return err
		}
		var done relabelling
		if err := k.collection.Maps["relabel"].Lookup(uint32(0), &done); err != nil {
			return fmt.Errorf("read how many processes changed: %w", err)
		}
		if done.Changed == 0 {
			return nil
		}
	}
	return errors.New("the login keeps starting processes faster than they can be labelled")
}

// pass runs a program once over every task.
func (k *Kernel) pass(name string) error {
	iterator, err := link.AttachIter(link.IterOptions{Program: k.collection.Programs[name]})
	if err != nil {
		return fmt.Errorf("attach %s: %w", name, err)
	}
	defer iterator.Close()
	run, err := iterator.Open()
	if err != nil {
		return fmt.Errorf("start %s: %w", name, err)
	}
	defer run.Close()
	if _, err := io.Copy(io.Discard, run); err != nil {
		return fmt.Errorf("run %s: %w", name, err)
	}
	return nil
}

// SetOwnAuthor labels every thread of this process. The kernel keeps a label
// for each, and this program has several before it gets to do anything. A
// thread inherits the label of the one that makes it, so the passes end when
// one finds nothing new.
func (k *Kernel) SetOwnAuthor(author Author) error {
	labelled := map[int]bool{}
	for {
		threads, err := os.ReadDir("/proc/self/task")
		if err != nil {
			return fmt.Errorf("list the threads of this process: %w", err)
		}
		news := false
		for _, thread := range threads {
			id, err := strconv.Atoi(thread.Name())
			if err != nil || labelled[id] {
				continue
			}
			if err := k.label(id, unix.PIDFD_THREAD, author); err != nil && !errors.Is(err, unix.ESRCH) {
				return err
			}
			labelled[id], news = true, true
		}
		if !news {
			return nil
		}
	}
}

// SetAuthor labels one process. Its children inherit the label.
func (k *Kernel) SetAuthor(pid int, author Author) error { return k.label(pid, 0, author) }

func (k *Kernel) label(pid, flags int, author Author) error {
	fd, err := unix.PidfdOpen(pid, flags)
	if err != nil {
		return fmt.Errorf("open process %d: %w", pid, err)
	}
	defer unix.Close(fd)

	tasks := k.collection.Maps["tasks"]
	state := make([]byte, tasks.ValueSize())
	key := uint32(fd)
	if err := tasks.Lookup(key, &state); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
		return fmt.Errorf("read the label of process %d: %w", pid, err)
	}
	if _, err := binary.Encode(state, binary.LittleEndian, author); err != nil {
		return fmt.Errorf("encode a label: %w", err)
	}
	if err := tasks.Put(key, state); err != nil {
		return fmt.Errorf("label process %d: %w", pid, err)
	}
	return nil
}

// AuthorOf returns a process's label.
func (k *Kernel) AuthorOf(pid int) (Author, error) {
	fd, err := unix.PidfdOpen(pid, 0)
	if err != nil {
		return Author{}, fmt.Errorf("open process %d: %w", pid, err)
	}
	defer unix.Close(fd)
	tasks := k.collection.Maps["tasks"]
	state := make([]byte, tasks.ValueSize())
	if err := tasks.Lookup(uint32(fd), &state); err != nil {
		return Author{}, fmt.Errorf("read the label of process %d: %w", pid, err)
	}
	var author Author
	if _, err := binary.Decode(state, binary.LittleEndian, &author); err != nil {
		return Author{}, fmt.Errorf("decode a label: %w", err)
	}
	return author, nil
}

func put[K, V any](k *Kernel, name string, key K, value V) error {
	if err := k.collection.Maps[name].Put(key, value); err != nil {
		return fmt.Errorf("update %s: %w", name, err)
	}
	return nil
}

func remove[K any](k *Kernel, name string, key K) error {
	err := k.collection.Maps[name].Delete(key)
	if err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
		return fmt.Errorf("remove from %s: %w", name, err)
	}
	return nil
}

// replace makes a map hold exactly want.
func replace[K comparable, V comparable](k *Kernel, name string, want map[K]V) error {
	m := k.collection.Maps[name]
	var (
		key   K
		value V
		stale []K
	)
	have := map[K]V{}
	entries := m.Iterate()
	for entries.Next(&key, &value) {
		have[key] = value
		if _, ok := want[key]; !ok {
			stale = append(stale, key)
		}
	}
	if err := entries.Err(); err != nil {
		return fmt.Errorf("read %s: %w", name, err)
	}
	for key, value := range want {
		if old, ok := have[key]; ok && old == value {
			continue
		}
		if err := m.Put(key, value); err != nil {
			return fmt.Errorf("update %s: %w", name, err)
		}
	}
	for _, key := range stale {
		if err := m.Delete(key); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			return fmt.Errorf("remove from %s: %w", name, err)
		}
	}
	return nil
}

// SetLogin records the author of a session's control group.
func (k *Kernel) SetLogin(group uint64, author Author) error {
	return put(k, "logins", group, author)
}

// SetEntered says that a container runs already, so that what a runtime puts
// into it from now on is not the container's own.
func (k *Kernel) SetEntered(group uint64) error { return put(k, "entered", group, uint8(1)) }

// ForgetLogin removes a session's control group.
func (k *Kernel) ForgetLogin(group uint64) error { return remove(k, "logins", group) }

// SetService describes a control group.
func (k *Kernel) SetService(group uint64, service Service) error {
	return put(k, "services", group, service)
}

// ForgetService removes a control group.
func (k *Kernel) ForgetService(group uint64) error { return remove(k, "services", group) }

// SetPrograms replaces the programs services may start. The value holds the
// reasons that are accepted for a program besides being known.
func (k *Kernel) SetPrograms(programs map[ProgramKey]uint32) error {
	return replace(k, "programs", programs)
}

// AllowProgram adds one program habit.
func (k *Kernel) AllowProgram(key ProgramKey, accepted uint32) error {
	return put(k, "programs", key, accepted)
}

// SetDoors replaces the doors, by class.
func (k *Kernel) SetDoors(doors map[InodeKey]uint32) error { return replace(k, "doors", doors) }

// SetNamedDoors replaces the doors that are known by folder and name.
func (k *Kernel) SetNamedDoors(doors map[NameKey]uint32) error {
	return replace(k, "named_doors", doors)
}

// SetSockets adds the known local sockets, by class. A socket that has been
// renamed keeps its class until its inode is gone.
func (k *Kernel) SetSockets(sockets map[InodeKey]uint32) error {
	m := k.collection.Maps["sockets"]
	for key, value := range sockets {
		if err := m.Put(key, value); err != nil {
			return fmt.Errorf("update sockets: %w", err)
		}
	}
	return nil
}

// SetTemporary replaces the folders a stranger may write to.
func (k *Kernel) SetTemporary(folders map[InodeKey]uint32) error {
	return replace(k, "temporary", folders)
}

// SetTrees replaces the folders no service may change anything in.
func (k *Kernel) SetTrees(trees map[InodeKey]uint32) error { return replace(k, "trees", trees) }

// SetAbove replaces the folders with doors somewhere below them.
func (k *Kernel) SetAbove(folders map[InodeKey]uint32) error { return replace(k, "above", folders) }

// SetShells replaces the names of programs that count as shells, and tells
// the kernel which programs are many tools in one.
func (k *Kernel) SetShells(names []string) error {
	if err := replace(k, "many_tools", nameSet(manyTools)); err != nil {
		return err
	}
	return replace(k, "shells", nameSet(names))
}

func nameSet(names []string) map[[toolLen]byte]uint32 {
	set := map[[toolLen]byte]uint32{}
	for _, name := range names {
		var key [toolLen]byte
		copy(key[:toolLen-1], name)
		set[key] = 1
	}
	return set
}

// SetRule sets what a rule does.
func (k *Kernel) SetRule(rule Rule, mode Mode) error {
	if rule == RuleNone || rule >= ruleCount {
		return fmt.Errorf("no rule has the number %d", rule)
	}
	return put(k, "rules", uint32(rule), uint32(mode))
}

// Beat gives the sign of life without which every rule lets go.
func (k *Kernel) Beat() error {
	var now unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &now); err != nil {
		return fmt.Errorf("read the clock: %w", err)
	}
	return put(k, "beat", uint32(0), uint64(now.Nano()))
}

// LetGo lifts every rule at once, without waiting for the sign of life to
// run out.
func (k *Kernel) LetGo() error { return put(k, "beat", uint32(0), uint64(0)) }

// Next waits for the next fact. It returns os.ErrClosed after Close.
func (k *Kernel) Next() (Fact, error) {
	record, err := k.reader.Read()
	if err != nil {
		if errors.Is(err, ringbuf.ErrClosed) {
			return Fact{}, os.ErrClosed
		}
		return Fact{}, fmt.Errorf("read a kernel fact: %w", err)
	}
	return decodeFact(record.RawSample)
}

// ReportAgain has the kernel report what an author does even if it was
// reported a moment ago.
func (k *Kernel) ReportAgain(origin uint64) error {
	var (
		key   repeatKey
		at    uint64
		stale []repeatKey
	)
	repeats := k.collection.Maps["repeats"]
	entries := repeats.Iterate()
	for entries.Next(&key, &at) {
		if key.Origin == origin {
			stale = append(stale, key)
		}
	}
	if err := entries.Err(); err != nil && !errors.Is(err, ebpf.ErrIterationAborted) {
		return fmt.Errorf("list what was reported: %w", err)
	}
	for _, key := range stale {
		if err := repeats.Delete(key); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			return fmt.Errorf("forget what was reported: %w", err)
		}
	}
	return nil
}

// Dropped returns how many facts did not fit in the buffer since loading.
func (k *Kernel) Dropped() (uint64, error) {
	var count uint64
	if err := k.collection.Maps["dropped"].Lookup(uint32(0), &count); err != nil {
		return 0, fmt.Errorf("read the count of dropped facts: %w", err)
	}
	return count, nil
}

// Skipped returns, by origin, how many facts were left out because one author
// reported too many at once.
func (k *Kernel) Skipped() (map[uint64]uint64, error) {
	var (
		origin uint64
		entry  budget
	)
	skipped := map[uint64]uint64{}
	entries := k.collection.Maps["budgets"].Iterate()
	for entries.Next(&origin, &entry) {
		if entry.Skipped > 0 {
			skipped[origin] = entry.Skipped
		}
	}
	// The map changes while it is read; a second look comes soon enough.
	if err := entries.Err(); err != nil && !errors.Is(err, ebpf.ErrIterationAborted) {
		return nil, fmt.Errorf("read the authors' budgets: %w", err)
	}
	return skipped, nil
}

// Askers returns who recently asked a runtime for a change, newest first.
func (k *Kernel) Askers() ([]Asker, error) {
	var (
		origin uint64
		raw    rawAsker
		askers []Asker
	)
	entries := k.collection.Maps["askers"].Iterate()
	for entries.Next(&origin, &raw) {
		if raw.At == 0 {
			continue
		}
		askers = append(askers, Asker{
			At:      time.Duration(raw.At),
			Author:  raw.Author,
			PID:     raw.PID,
			Class:   raw.Class,
			Changes: raw.Changes,
			Steps:   decodeSteps(raw.Chain[:], steps),
		})
	}
	if err := entries.Err(); err != nil && !errors.Is(err, ebpf.ErrIterationAborted) {
		return nil, fmt.Errorf("read who asked the runtime: %w", err)
	}
	slices.SortFunc(askers, func(a, b Asker) int { return int(b.At - a.At) })
	return askers, nil
}

// Cost is what one program cost since the kernel began counting.
type Cost struct {
	Runs uint64
	Time time.Duration
}

// Costs returns what each running program cost. The kernel counts only while
// somebody asked it to, which costs time by itself.
func Costs() (map[string]Cost, error) {
	folder := filepath.Join(PinFolder, "links")
	entries, err := os.ReadDir(folder)
	if err != nil {
		return nil, fmt.Errorf("list the pinned programs: %w", err)
	}
	costs := map[string]Cost{}
	for _, entry := range entries {
		cost, err := costOf(filepath.Join(folder, entry.Name()))
		if err != nil {
			return nil, fmt.Errorf("look at %s: %w", entry.Name(), err)
		}
		_, name, _ := strings.Cut(entry.Name(), "-")
		_, name, _ = strings.Cut(name, "-")
		costs[name] = cost
	}
	return costs, nil
}

func costOf(pin string) (Cost, error) {
	attached, err := link.LoadPinnedLink(pin, nil)
	if err != nil {
		return Cost{}, err
	}
	defer attached.Close()
	info, err := attached.Info()
	if err != nil {
		return Cost{}, err
	}
	program, err := ebpf.NewProgramFromID(info.Program)
	if err != nil {
		return Cost{}, err
	}
	defer program.Close()
	stats, err := program.Stats()
	if err != nil {
		return Cost{}, err
	}
	return Cost{Runs: stats.RunCount, Time: stats.Runtime}, nil
}

// Health is how the kernel part is doing, for whoever looks from beside the
// sensor.
type Health struct {
	// Attached counts the programs in place, and Wanted those there should be.
	Attached, Wanted int
	// Beat is how long ago the sensor gave its last sign of life.
	Beat time.Duration
	// Armed counts the rules that refuse.
	Armed   int
	Dropped uint64
	// Current is set when the programs are those of this version.
	Current bool
}

// Check looks at the running kernel part.
func Check() (Health, error) {
	var h Health
	spec, err := loadSpec()
	if err != nil {
		return h, err
	}
	for name := range spec.Programs {
		if name != labelProgram && name != relabelProgram {
			h.Wanted++
		}
	}
	k, err := Attach()
	if err != nil {
		return h, err
	}
	defer k.Close()
	pinned, err := os.ReadDir(filepath.Join(PinFolder, "links"))
	if err != nil {
		return h, fmt.Errorf("list the pinned programs: %w", err)
	}
	h.Attached, h.Current = len(pinned), true
	for _, entry := range pinned {
		h.Current = h.Current && strings.HasPrefix(entry.Name(), build()+"-")
	}
	var at uint64
	if err := k.collection.Maps["beat"].Lookup(uint32(0), &at); err != nil {
		return h, fmt.Errorf("read the last sign of life: %w", err)
	}
	var now unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &now); err != nil {
		return h, fmt.Errorf("read the clock: %w", err)
	}
	h.Beat = time.Duration(now.Nano()) - time.Duration(at)
	for rule := RuleStranger; rule <= RuleSelf; rule++ {
		var mode uint32
		if err := k.collection.Maps["rules"].Lookup(uint32(rule), &mode); err != nil {
			return h, fmt.Errorf("read a rule: %w", err)
		}
		if Mode(mode) == ModeArmed {
			h.Armed++
		}
	}
	h.Dropped, err = k.Dropped()
	return h, err
}
