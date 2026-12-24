// Package groups finds out what a control group is: a unit, a container or a
// login's session.
package groups

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
)

// Root is where control groups are mounted.
const Root = "/sys/fs/cgroup"

// Kind is what a control group belongs to.
type Kind int

const (
	// Folder is a group that only holds others.
	Folder Kind = iota
	Unit
	UserUnit
	Container
	Session
	System
)

// Group is a control group.
type Group struct {
	// ID is the number the kernel knows it by.
	ID   uint64
	Path string
	Kind Kind
	// Name is the unit's name, the container's ID or the session's number.
	Name string
	// User is the account a session or a user's unit belongs to.
	User string
}

var (
	container = regexp.MustCompile(`(?:^|/)(?:docker-|cri-containerd-|libpod-)?([0-9a-f]{64})(?:\.scope)?(?:/|$)`)
	// build is a step of an image build. BuildKit writes the group the way
	// systemd takes it, slice:prefix:name, also where nobody translates it, and
	// its IDs are not Docker's.
	build = regexp.MustCompile(`(?:^|/)[^/:]+:docker:([0-9a-z]{20,})(?:/|$)`)
	// cutContainer is a container's group with the end of its name missing.
	cutContainer = regexp.MustCompile(`^(?:docker-|cri-containerd-|libpod-)([0-9a-f]{12,})`)
	session      = regexp.MustCompile(`/user-(\d+)\.slice/session-([^/]+)\.scope`)
	userUnit     = regexp.MustCompile(`/user@(\d+)\.service/(?:.*/)?([^/]+\.(?:service|scope))`)
	manager      = regexp.MustCompile(`/user@(\d+)\.service`)
	unit         = regexp.MustCompile(`/([^/]+\.(?:service|scope|socket|mount|swap))(?:/|$)`)
)

// Classify says what the group at a path below the root is.
func Classify(name string) Group {
	g := Group{Path: name}
	if m := container.FindStringSubmatch(name); m != nil {
		g.Kind, g.Name = Container, m[1]
		return g
	}
	if m := build.FindStringSubmatch(name); m != nil {
		g.Kind, g.Name = Container, m[1]
		return g
	}
	if m := session.FindStringSubmatch(name); m != nil {
		g.Kind, g.User, g.Name = Session, m[1], m[2]
		return g
	}
	if m := userUnit.FindStringSubmatch(name); m != nil {
		g.Kind, g.User, g.Name = UserUnit, m[1], strings.TrimSuffix(m[2], ".service")
		if g.Name == "init.scope" {
			g.Name = "user manager"
		}
		return g
	}
	if m := manager.FindStringSubmatch(name); m != nil {
		g.Kind, g.User, g.Name = UserUnit, m[1], "user manager"
		return g
	}
	if name == "/init.scope" || name == "/" {
		g.Kind, g.Name = System, "systemd"
		return g
	}
	if m := unit.FindStringSubmatch(name); m != nil {
		g.Kind, g.Name = Unit, strings.TrimSuffix(m[1], ".service")
		return g
	}
	return g
}

// Gone says what a group was that no longer exists, by its name alone.
func Gone(name string) Group {
	if strings.HasPrefix(name, "session-") {
		return Classify("/user.slice/user-0.slice/" + name)
	}
	g := Classify("/system.slice/" + name)
	if m := cutContainer.FindStringSubmatch(name); m != nil && g.Kind != Container {
		// The kernel had no room for all of it. Runtimes take the beginning
		// of an ID as well.
		g.Kind, g.Name = Container, m[1]
	}
	if g.Name == "" {
		g.Name = name
	}
	return g
}

// Walk returns every control group by its number.
func Walk(root string) (map[uint64]Group, error) {
	found := map[uint64]Group{}
	err := filepath.WalkDir(root, func(full string, entry fs.DirEntry, err error) error {
		if err != nil {
			// Groups come and go while we look.
			if errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENODEV) {
				return nil
			}
			return err
		}
		if !entry.IsDir() {
			return nil
		}
		info, err := entry.Info()
		if err != nil {
			return nil //nolint:nilerr // It went away.
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok {
			return errors.New("the system gives no details about control groups")
		}
		name := "/" + strings.TrimPrefix(strings.TrimPrefix(full, root), "/")
		g := Classify(name)
		g.ID = stat.Ino
		found[stat.Ino] = g
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("list the control groups: %w", err)
	}
	return found, nil
}

// OfProcess returns the path of a process's control group.
func OfProcess(proc string, pid int) (string, error) {
	content, err := os.ReadFile(filepath.Join(proc, strconv.Itoa(pid), "cgroup"))
	if err != nil {
		return "", fmt.Errorf("read the control group of process %d: %w", pid, err)
	}
	for line := range strings.Lines(string(content)) {
		if name, ok := strings.CutPrefix(strings.TrimSpace(line), "0::"); ok {
			return path.Clean(name), nil
		}
	}
	return "", fmt.Errorf("process %d is in no control group", pid)
}

// Processes returns the processes in a group and the groups below it.
func Processes(root, name string) ([]int, error) {
	var pids []int
	err := filepath.WalkDir(filepath.Join(root, name), func(full string, entry fs.DirEntry, err error) error {
		if err != nil || !entry.IsDir() {
			return ignoreGone(err)
		}
		content, err := os.ReadFile(filepath.Join(full, "cgroup.procs"))
		if err != nil {
			return ignoreGone(err)
		}
		for _, field := range strings.Fields(string(content)) {
			pid, err := strconv.Atoi(field)
			if err != nil {
				return fmt.Errorf("read the processes of %s: %w", name, err)
			}
			pids = append(pids, pid)
		}
		return nil
	})
	return pids, err
}

func ignoreGone(err error) error {
	if errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENODEV) {
		return nil
	}
	return err
}

// Freeze pauses or resumes every process in a group.
func Freeze(root, name string, frozen bool) error {
	value := "0"
	if frozen {
		value = "1"
	}
	if err := os.WriteFile(filepath.Join(root, name, "cgroup.freeze"), []byte(value), 0); err != nil {
		return fmt.Errorf("pause or resume %s: %w", name, err)
	}
	return nil
}
