package sensor

import (
	"context"
	"errors"
	"fmt"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/mmrzaf/vigil/internal/fact"
	"github.com/mmrzaf/vigil/internal/sensor/kernel"
	"github.com/mmrzaf/vigil/internal/sensor/scan"
)

// touch is a door the kernel saw somebody go for. What became of it shows
// when it has been left alone for a moment.
type touch struct {
	author  fact.Author
	steps   []fact.Step
	outcome fact.Outcome
	rule    fact.Rule
	first   time.Time
	last    time.Time
}

// versioned is a change that can be put back.
type versioned struct {
	Path   string     `json:"path"`
	At     time.Time  `json:"at"`
	Before *scan.File `json:"before,omitempty"`
	After  *scan.File `json:"after,omitempty"`
	// Seq is the journal entry that reported the change.
	Seq uint64 `json:"seq,omitempty"`
}

// changeRef points at a remembered change until its entry has a number.
type changeRef struct {
	origin string
	index  int
}

const (
	// quietFor is how long a door must be left alone before it is looked at.
	// Something can be put there and taken away again quickly, so this is
	// short.
	quietFor = 200 * time.Millisecond
	// packagesQuietFor is longer, because a package manager writes a file and
	// then sets its rights.
	packagesQuietFor = 2 * time.Second
	// longest is how long a door that is written all the time may wait.
	longest = 10 * time.Second
	// packagesWait is how long to wait for a package manager to finish.
	packagesWait = 15 * time.Minute
	// eventLag is how long the kernel's word on a change may take to arrive.
	eventLag = 3 * time.Second
	// lookAgainAfter is when a door is looked at once more. The kernel reports
	// the same change by the same author once in ten seconds, so what follows
	// in that time is not reported.
	lookAgainAfter = 11 * time.Second
)

// onDoor notes that somebody went for a door. A refusal is news at once.
func (s *Sensor) onDoor(k kernel.Fact, f fact.Fact) {
	name := s.pathOf(k)
	class := doorClass(k.Class)
	if d, ok := scan.DoorFor(s.doors, name); ok {
		class = d.Class
	}
	f.Kind = fact.DoorChanged
	f.Door = &fact.Door{Class: class, Change: changeOf(k.Detail), Path: name}
	if k.Detail == kernel.DoorRenamed {
		f.Door.From, f.Door.Path = name, path.Join(k.Other, k.OtherName)
		if d, ok := scan.DoorFor(s.doors, f.Door.Path); ok {
			f.Door.Class = d.Class
		}
	}
	if k.Detail == kernel.DoorMode && k.Class == 0 {
		f.Door.Class = fact.Setuid
	}
	if s.isOwn(f.Author, name) && s.isOwn(f.Author, f.Door.Path) {
		return
	}
	s.observe(context.Background(), k, f)
	if f.Outcome == fact.Refused {
		s.recordOnce(repeatKey(f), f)
		return
	}
	if !s.isDoor(name) && !s.isDoor(f.Door.Path) {
		// It lies where nobody compares the files: the kernel's word is all
		// there is.
		if f.Door.Class == fact.Setuid {
			f.Door.Change = fact.Added
			f.Door.Details = []fact.Detail{{Change: fact.Added, What: fact.SetuidDetail, Name: name}}
		}
		s.recordOnce(repeatKey(f), f)
		return
	}
	for _, touched := range []string{name, f.Door.Path} {
		s.touch(touched, f)
	}
}

func (s *Sensor) isDoor(name string) bool {
	_, ok := scan.DoorFor(s.doors, name)
	return ok
}

func (s *Sensor) touch(name string, f fact.Fact) {
	now := s.Now()
	for _, doors := range []map[string]*touch{s.touched, s.again} {
		t := doors[name]
		if t == nil {
			t = &touch{first: now}
			doors[name] = t
		}
		t.last = now
		// When several people had their hands on it, the least trusted counts.
		if t.author.Kind == "" || rank(f.Author.Kind) >= rank(t.author.Kind) {
			t.author, t.steps, t.outcome, t.rule = f.Author, f.Steps, f.Outcome, f.Rule
		}
	}
}

func rank(kind fact.AuthorKind) int {
	return slices.Index([]fact.AuthorKind{fact.System, fact.Owner, fact.Robot, fact.Service, fact.Unknown, fact.Stranger}, kind)
}

func changeOf(op uint32) fact.Change {
	switch op {
	case kernel.DoorCreated, kernel.DoorLinked:
		return fact.Added
	case kernel.DoorRemoved:
		return fact.Removed
	case kernel.DoorRenamed:
		return fact.Moved
	}
	return fact.Modified
}

// pathOf returns a door's path on the host. A container sees its own paths,
// so the inode is asked first.
func (s *Sensor) pathOf(k kernel.Fact) string {
	id := scanInode{device: uint64(k.Inode.Device), inode: k.Inode.Inode}
	if name, ok := s.byInode[id]; ok {
		// The number of a file that was replaced goes to another one, which may
		// be anywhere. Only a door that is gone cannot be asked.
		now, exists := s.inodeOf(name)
		if !exists || (scanInode{device: uint64(now.Device), inode: now.Inode}) == id {
			return path.Join(name, k.Name)
		}
	}
	return path.Join(k.Path, k.Name)
}

func (s *Sensor) indexInodes() {
	s.byInode = make(map[scanInode]string, len(s.state.Files))
	for name, file := range s.state.Files {
		key := keyOf(file)
		s.byInode[scanInode{device: uint64(key.Device), inode: key.Inode}] = name
	}
}

// settleDoors looks at the doors that have been left alone, together, so that
// one upgrade is one piece of news.
func (s *Sensor) settleDoors(ctx context.Context) {
	now := s.Now()
	for name, noticed := range s.suspects {
		if now.Sub(noticed) < eventLag {
			continue
		}
		delete(s.suspects, name)
		if s.touched[name] == nil {
			s.touched[name] = &touch{author: unseen.author, outcome: unseen.outcome, first: noticed, last: noticed}
		}
	}
	if len(s.touched) == 0 && len(s.again) == 0 {
		return
	}
	busy := s.Host.PackagesBusy()
	ready := map[string]*touch{}
	for name, t := range s.touched {
		quiet := quietFor
		if byPackages(t.steps) {
			quiet = packagesQuietFor
		}
		settled := now.Sub(t.last) >= quiet || now.Sub(t.first) >= longest
		if settled && (!busy || now.Sub(t.first) >= packagesWait) {
			ready[name] = t
			delete(s.touched, name)
		}
	}
	s.tellAttempts(ready, s.lookAt(ctx, ready))
	// Whoever changed it since is one of those who were reported: anybody
	// else would have been reported as well.
	late := map[string]*touch{}
	for name, t := range s.again {
		if s.touched[name] == nil && !busy && now.Sub(t.last) >= lookAgainAfter {
			late[name] = t
			delete(s.again, name)
		}
	}
	s.lookAt(ctx, late)
}

// settleNow looks at every door that is still to be looked at, before the
// sensor forgets who was there.
func (s *Sensor) settleNow(ctx context.Context) {
	s.tellAttempts(s.touched, s.lookAt(ctx, s.touched))
	s.lookAt(ctx, s.again)
	clear(s.touched)
	clear(s.again)
}

// lookAt finds out what changed at the given paths, tells it, and returns
// which of them are not as they were.
func (s *Sensor) lookAt(ctx context.Context, ready map[string]*touch) map[string]bool {
	changed := map[string]bool{}
	if len(ready) == 0 {
		return changed
	}
	changes, err := s.compare(ready)
	if err == nil {
		err = s.tell(ctx, changes, func(name string) *touch {
			if t := ready[name]; t != nil {
				return t
			}
			return unseen
		})
	}
	if err != nil {
		s.try("look at changed doors", err)
		// Nobody knows, so none of them is said to be as it was.
		for name := range ready {
			changed[name] = true
		}
		return changed
	}
	for _, c := range changes {
		changed[c.Path] = true
	}
	return changed
}

// compare finds out how the given paths differ from what is known. It adds
// what lies in a new or removed folder to ready.
func (s *Sensor) compare(ready map[string]*touch) ([]scan.Change, error) {
	fresh := scan.Snapshot{}
	old := scan.Snapshot{}
	for name := range ready {
		d, ok := scan.DoorFor(s.doors, name)
		if !ok {
			continue
		}
		file, err := s.Host.Look(name, d, s.state.Files, s.store)
		if err != nil {
			return nil, err
		}
		if was, known := s.state.Files[name]; known {
			old[name] = was
		}
		if file != nil {
			fresh[name] = *file
			// A new folder brings what was put into it before it was known.
			if _, known := s.state.Files[name]; !known && file.IsFolder() && d.Tree {
				inside, err := s.Host.Take([]scan.Door{{Path: name, Class: d.Class, Tree: true, Bulk: d.Bulk}}, s.state.Files, s.store)
				if err != nil {
					return nil, err
				}
				for below, file := range inside {
					if _, known := s.state.Files[below]; !known {
						fresh[below] = file
						if ready[below] == nil {
							ready[below] = ready[name]
						}
					}
				}
			}
			continue
		}
		// What was in a folder went with it.
		for below, was := range s.state.Files {
			if strings.HasPrefix(below, name+"/") {
				old[below] = was
				if ready[below] == nil {
					ready[below] = ready[name]
				}
			}
		}
	}
	return scan.Compare(old, fresh), nil
}

// asKnownNow corrects whose change it was, when a login turned out to be
// somebody else's while the door was left to settle.
func (s *Sensor) asKnownNow(t *touch) *touch {
	origin, err := strconv.ParseUint(t.author.Origin, 16, 64)
	if err != nil {
		return t
	}
	author, ok := s.whoLoggedIn(origin)
	if !ok || author.Kind == t.author.Kind {
		return t
	}
	corrected := *t
	corrected.author = author
	if author.Kind == fact.Owner {
		corrected.outcome, corrected.rule = fact.Seen, ""
	}
	return &corrected
}

// unseen stands for a change nobody was seen making.
var unseen = &touch{author: fact.Author{Kind: fact.Unknown}, outcome: fact.Seen}

// tellAttempts tells of doors that someone without the right to went for, and
// that are nevertheless as they were. They may have been changed and put back.
func (s *Sensor) tellAttempts(ready map[string]*touch, changed map[string]bool) {
	for name, t := range ready {
		if t.author.Kind != fact.Stranger && t.author.Kind != fact.Service && t.author.Kind != fact.Robot {
			continue
		}
		if changed[name] {
			continue
		}
		d, ok := scan.DoorFor(s.doors, name)
		if !ok || d.Class == fact.Config {
			continue
		}
		f := fact.Fact{
			Kind: fact.DoorChanged, Outcome: t.outcome, Rule: t.rule, Author: t.author, Steps: t.steps,
			Door: &fact.Door{Class: d.Class, Change: fact.Untouched, Path: name},
		}
		s.recordOnce(repeatKey(f), f)
	}
}

// tell turns changes into facts and brings the state up to date.
func (s *Sensor) tell(ctx context.Context, changes []scan.Change, by func(string) *touch) error {
	if len(changes) == 0 {
		return nil
	}
	upgraded, owners, err := s.packageChanges(changes)
	if err != nil {
		return err
	}
	folded := map[string]int{}
	var upgrader *fact.Fact
	newDoors := false
	for _, change := range changes {
		t := s.asKnownNow(by(change.Path))
		author, steps := t.author, t.steps
		s.apply(change)
		if change.After != nil && change.Before == nil && (change.After.IsFolder() || change.Class == fact.Accounts) {
			newDoors = true
		}
		// A folder is news through what is in it.
		if (change.After != nil && change.After.IsFolder() && change.Before == nil) ||
			(change.Before != nil && change.Before.IsFolder() && change.After == nil) {
			continue
		}
		f, err := s.describeChange(ctx, change)
		if err != nil {
			return err
		}
		f.Author, f.Steps, f.Loose, f.Rule = author, steps, author.Kind == fact.Unknown, t.rule
		if t.outcome != "" {
			f.Outcome = t.outcome
		}
		if byPackages(steps) || owners[change.Path] != "" {
			if upgrader == nil {
				upgrader = &fact.Fact{Kind: fact.PackagesChanged, Outcome: fact.Seen, Author: author, Steps: steps, Loose: f.Loose, Packages: upgraded}
			}
			if !opensAWay(f.Door) {
				folded[author.Origin]++
				continue
			}
		}
		if ref, ok := s.remember(author, change); ok {
			s.recordWith(f, ref)
		} else {
			s.record(f)
		}
	}
	if upgrader != nil && len(upgraded) > 0 {
		s.record(*upgrader)
	}
	if newDoors || slices.ContainsFunc(changes, func(c scan.Change) bool {
		return c.Path == "/etc/passwd" || strings.HasPrefix(c.Path, "/etc/ssh/")
	}) {
		author, steps := unseen.author, []fact.Step(nil)
		if len(changes) > 0 {
			t := s.asKnownNow(by(changes[0].Path))
			author, steps = t.author, t.steps
		}
		if err := s.findDoors(ctx, author, steps); err != nil {
			return err
		}
	}
	return s.pushDoors()
}

// findDoors looks for doors again. What is behind one that was not known is
// taken as it is, because it was not a door when it was put there. Only a way
// in is told, with whoever brought the door about.
func (s *Sensor) findDoors(ctx context.Context, author fact.Author, steps []fact.Step) error {
	doors, err := s.Host.Doors(ctx, s.deployFolders(), s.unusualPrograms())
	if err != nil {
		return err
	}
	var fresh []scan.Door
	for _, d := range doors {
		if !slices.Contains(s.doors, d) {
			fresh = append(fresh, d)
		}
	}
	s.doors = doors
	if len(fresh) == 0 {
		return nil
	}
	found, err := s.Host.Take(fresh, s.state.Files, s.store)
	if err != nil {
		return err
	}
	for name, file := range found {
		if _, known := s.state.Files[name]; known {
			continue
		}
		change := scan.Change{Path: name, Class: file.Class, Change: fact.Added, After: &file}
		s.apply(change)
		if file.IsFolder() {
			continue
		}
		f, err := s.describeChange(ctx, change)
		if err != nil {
			return err
		}
		if opensAWay(f.Door) {
			f.Author, f.Steps, f.Loose = author, steps, author.Kind == fact.Unknown
			if ref, ok := s.remember(author, change); ok {
				s.recordWith(f, ref)
			} else {
				s.record(f)
			}
		}
	}
	return nil
}

func byPackages(steps []fact.Step) bool {
	return slices.ContainsFunc(steps, func(step fact.Step) bool {
		return slices.Contains([]string{"/usr/bin/dpkg", "/usr/bin/apt", "/usr/bin/apt-get", "/usr/bin/unattended-upgrade"}, step.Program)
	})
}

// opensAWay reports whether a change is worth telling even when a package
// brought it.
func opensAWay(d *fact.Door) bool {
	return slices.ContainsFunc(d.Details, func(detail fact.Detail) bool {
		switch detail.What {
		case fact.KeyDetail, fact.AccountDetail, fact.MemberDetail, fact.SudoDetail, fact.WeakerDetail, fact.PreloadDetail:
			return true
		case fact.SetuidDetail:
			return detail.Change == fact.Added
		}
		return false
	})
}

// packageChanges returns the packages that changed since last time, and which
// of the changed files belong to them.
func (s *Sensor) packageChanges(changes []scan.Change) ([]fact.Package, map[string]string, error) {
	installed, err := s.Host.Packages()
	if err != nil {
		// Not every system uses dpkg. Its files are then judged one by one.
		return nil, nil, nil //nolint:nilerr
	}
	changed := scan.ComparePackages(s.state.Packages, installed)
	s.state.Packages = installed
	if len(changed) == 0 {
		return nil, nil, nil
	}
	names := make([]string, 0, len(changes))
	for _, change := range changes {
		names = append(names, change.Path)
	}
	owners, err := s.Host.PackageOf(names)
	if err != nil {
		return nil, nil, err
	}
	for name, owner := range owners {
		if !slices.ContainsFunc(changed, func(p fact.Package) bool { return p.Name == owner || strings.HasPrefix(p.Name, owner+":") }) {
			delete(owners, name)
		}
	}
	return changed, owners, nil
}

func (s *Sensor) apply(change scan.Change) {
	s.dirty = true
	if change.Before != nil {
		key := keyOf(*change.Before)
		delete(s.byInode, scanInode{device: uint64(key.Device), inode: key.Inode})
	}
	if change.After == nil {
		delete(s.state.Files, change.Path)
		return
	}
	s.state.Files[change.Path] = *change.After
	key := keyOf(*change.After)
	s.byInode[scanInode{device: uint64(key.Device), inode: key.Inode}] = change.Path
}

func (s *Sensor) describeChange(ctx context.Context, change scan.Change) (fact.Fact, error) {
	door := &fact.Door{Class: change.Class, Change: change.Change, Path: change.Path}
	var before, after []byte
	readable := true
	if change.Before != nil {
		door.Before = change.Before.Digest
		if !change.Before.Bulk && !change.Before.IsFolder() {
			content, err := s.store.Version(change.Before.Digest)
			before, readable = content, err == nil
		}
	}
	if change.After != nil {
		door.After = change.After.Digest
		if !change.After.IsFolder() && !change.After.Bulk {
			content, err := s.store.Version(change.After.Digest)
			after, readable = content, readable && err == nil
		} else if change.After.Bulk && door.After == "" {
			if digest, err := s.Host.Digest(change.Path); err == nil {
				door.After = digest
			}
		}
	}
	if readable && door.Before != door.After {
		door.Details = scan.Describe(change.Path, change.Class, before, after)
	}
	if change.After != nil && change.After.Setuid() && (change.Before == nil || !change.Before.Setuid()) {
		door.Details = append(door.Details, fact.Detail{Change: fact.Added, What: fact.SetuidDetail, Name: change.Path})
	}
	if change.Before != nil && change.After != nil && rights(*change.Before) != rights(*change.After) {
		door.Details = append(door.Details, fact.Detail{Change: fact.Modified, What: fact.ModeDetail, Name: change.Path, Extra: rights(*change.After)})
	}
	if strings.HasPrefix(change.Path, "/etc/ssh/") {
		settings := s.Host.LoginSettings(ctx)
		door.Details = append(door.Details, scan.CompareSettings(s.settings, settings)...)
		if len(settings) > 0 {
			s.settings, s.state.Settings = settings, settings
		}
	}
	return fact.Fact{Kind: fact.DoorChanged, Outcome: fact.Seen, Door: door}, nil
}

func rights(file scan.File) string {
	return fmt.Sprintf("%04o, owner %d:%d", file.Mode&0o7777, file.UID, file.GID)
}

// remember keeps what is needed to put a change back.
func (s *Sensor) remember(author fact.Author, change scan.Change) (*changeRef, bool) {
	if author.Origin == "" {
		return nil, false
	}
	const most = 500
	list := s.state.Changes[author.Origin]
	if len(list) >= most {
		return nil, false
	}
	s.state.Changes[author.Origin] = append(list, versioned{Path: change.Path, At: s.Now(), Before: change.Before, After: change.After})
	return &changeRef{origin: author.Origin, index: len(list)}, true
}

// lookAround takes stock when the sensor starts.
func (s *Sensor) lookAround(ctx context.Context, first bool) error {
	if err := s.knowContainers(ctx, first); err != nil {
		s.try("look at the containers", err)
	}
	doors, err := s.Host.Doors(ctx, s.deployFolders(), s.unusualPrograms())
	if err != nil {
		return err
	}
	s.doors = doors
	now, err := s.Host.Take(doors, s.state.Files, s.store)
	if err != nil {
		return err
	}
	s.settings = s.state.Settings
	if first {
		s.state.Files = now
		s.indexInodes()
		s.settings = s.Host.LoginSettings(ctx)
		s.state.Settings = s.settings
		if s.state.Packages, err = s.Host.Packages(); err != nil {
			s.Log.Info("this host has no Debian packages to compare with", "error", err)
		}
		if err := s.scanPorts(ctx); err != nil {
			return err
		}
		return errors.Join(s.survey(ctx), s.pushDoors())
	}
	s.indexInodes()
	written, err := s.told()
	if err != nil {
		return err
	}
	// The kernel may have seen who it was, and what it saw waits in its
	// buffer. Only what that leaves open was seen by nobody.
	for _, change := range s.leaveOut(scan.Compare(s.state.Files, now), written) {
		s.suspects[change.Path] = s.Now()
	}
	s.try("find the logins that were missed", s.findMissedLogins(ctx, written))
	return nil
}

// leaveOut accepts the changes that the journal already tells of. They were
// written down just before the sensor stopped, and its state was not.
func (s *Sensor) leaveOut(changes []scan.Change, written []fact.Fact) []scan.Change {
	last := map[string]string{}
	for _, f := range written {
		if f.Kind == fact.DoorChanged && f.Door != nil && f.Outcome != fact.Refused {
			last[f.Door.Path] = f.Door.After
		}
	}
	return slices.DeleteFunc(changes, func(change scan.Change) bool {
		after, known := last[change.Path]
		if !known {
			return false
		}
		now := ""
		if change.After != nil {
			now = change.After.Digest
			if now == "" && !change.After.IsFolder() {
				now, _ = s.Host.Digest(change.Path)
			}
		}
		if now != after {
			return false
		}
		s.apply(change)
		return true
	})
}

// scanDoors compares every door with what is known. A difference may be a
// change whose report is on its way, so it is only suspected at first.
func (s *Sensor) scanDoors(ctx context.Context) error {
	if err := errors.Join(s.findDoors(ctx, unseen.author, nil), s.pushTrees()); err != nil {
		return err
	}
	now, err := s.Host.Take(s.doors, s.state.Files, s.store)
	if err != nil {
		return err
	}
	for _, change := range scan.Compare(s.state.Files, now) {
		if s.touched[change.Path] == nil && s.again[change.Path] == nil && s.suspects[change.Path].IsZero() {
			s.suspects[change.Path] = s.Now()
		}
	}
	return s.pushDoors()
}

// scanSetuid looks for programs anywhere that run with their owner's rights.
func (s *Sensor) scanSetuid() error {
	now, err := s.Host.Setuid()
	if err != nil {
		return err
	}
	before := s.state.Setuid
	s.state.Setuid = now
	s.dirty = true
	if before == nil {
		return nil
	}
	for name := range now {
		if _, known := before[name]; known {
			continue
		}
		// Those in the usual folders are doors already.
		if _, ok := scan.DoorFor(s.doors, name); ok {
			continue
		}
		s.record(fact.Fact{
			Kind: fact.DoorChanged, Author: fact.Author{Kind: fact.Unknown}, Outcome: fact.Seen, Loose: true,
			Door: &fact.Door{
				Class: fact.Setuid, Change: fact.Added, Path: name,
				Details: []fact.Detail{{Change: fact.Added, What: fact.SetuidDetail, Name: name}},
			},
		})
	}
	return nil
}

// pushDoors gives the kernel the doors: folders by inode, files by folder and
// name so that they are found again when replaced, and files by inode so that
// another link to them changes nothing.
func (s *Sensor) pushDoors() error {
	byInode := map[kernel.InodeKey]uint32{}
	byName := map[kernel.NameKey]uint32{}
	for name, file := range s.state.Files {
		number := s.doorValue(name, file.Class)
		switch {
		case file.IsFolder():
			if file.Entries {
				byInode[keyOf(file)] = number
			}
		case !file.Bulk && file.Class != fact.Config:
			// The kernel forgets a file that is deleted. One that went since
			// it was looked at must not be brought back, because its number
			// may belong to another file by now.
			if key, ok := s.inodeOf(name); ok && key == keyOf(file) {
				byInode[key] = number
			}
		}
		if file.IsFolder() || file.Class == fact.Config {
			continue
		}
		folder, known := s.state.Files[path.Dir(name)]
		if known && folder.Entries && folder.Class == file.Class {
			continue
		}
		s.nameDoor(byName, name, number)
	}
	// Doors that do not exist yet are known by name alone.
	for _, d := range s.doors {
		if _, exists := s.state.Files[d.Path]; !exists || (d.Folder || d.Tree) {
			s.nameDoor(byName, d.Path, s.doorValue(d.Path, d.Class))
		}
	}
	if err := s.Kernel.SetDoors(byInode); err != nil {
		return err
	}
	if err := s.Kernel.SetNamedDoors(byName); err != nil {
		return err
	}
	return s.pushAbove()
}

// pushAbove tells the kernel the folders that must not be moved away, because
// there are doors below them.
func (s *Sensor) pushAbove() error {
	above := map[kernel.InodeKey]uint32{}
	seen := map[string]bool{}
	note := func(name string, class fact.DoorClass) {
		for folder := path.Dir(name); folder != "/" && folder != "." && !seen[folder]; folder = path.Dir(folder) {
			seen[folder] = true
			if key, ok := s.inodeOf(folder); ok {
				above[key] = doorNumbers[class]
			}
		}
	}
	for _, d := range s.doors {
		if d.Class != fact.Config {
			note(d.Path+"/x", d.Class)
		}
	}
	trees, err := s.Host.Trees()
	if err != nil {
		return err
	}
	for _, tree := range trees {
		if tree.Class != "" {
			note(tree.Path+"/x", tree.Class)
		}
	}
	return s.Kernel.SetAbove(above)
}

// nodeService is the unit of the part of Vigil that tells the owner, and
// nodeFolders are where it keeps its own files.
const nodeService = "vigil-node"

var nodeFolders = []string{"/var/lib/vigil/node", "/var/lib/vigil/node/journal", "/run/vigil-node"}

// doorValue is a door's class for the kernel. A service may change a program
// that nobody but itself runs, and the node its own folders.
func (s *Sensor) doorValue(name string, class fact.DoorClass) uint32 {
	if service := s.belongsTo(name); service != "" {
		return kernel.OnlyFor(doorNumbers[class], s.number(service))
	}
	return doorNumbers[class]
}

// belongsTo returns the one service that may change what is behind a door.
func (s *Sensor) belongsTo(name string) string {
	if by := s.state.Runs[name]; len(by) == 1 {
		return by[0]
	}
	if slices.Contains(nodeFolders, name) {
		return nodeService
	}
	return ""
}

// isOwn reports whether a service changed something of its own. The kernel
// says nothing about that, except in the first moments of a control group,
// when it does not know yet whose it is.
func (s *Sensor) isOwn(a fact.Author, name string) bool {
	return a.Kind == fact.Service && (s.belongsTo(name) == a.Name || s.belongsTo(path.Dir(name)) == a.Name)
}

func (s *Sensor) nameDoor(doors map[kernel.NameKey]uint32, name string, number uint32) {
	folder, ok := s.inodeOf(path.Dir(name))
	if !ok {
		return
	}
	if key, ok := kernel.NewNameKey(folder, path.Base(name)); ok {
		doors[key] = number
	}
}
