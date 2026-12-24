package scan

import (
	"context"
	"crypto/md5" //nolint:gosec // dpkg's own lists use MD5; see Prove.
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/mmrzaf/vigil/internal/fact"
)

// proven are the classes of doors that packages deliver.
var proven = []fact.DoorClass{
	fact.Programs, fact.Libraries, fact.Units, fact.Jobs, fact.LoginRule, fact.Startup, fact.Boot, fact.Sudo, fact.Firewall, fact.Sources,
}

// IsProven reports whether Prove looks at a file. The owner's laptop asks the
// same question about the files in a package.
func IsProven(name string) bool {
	for _, d := range fixedDoors {
		if !slices.Contains(proven, d.Class) {
			continue
		}
		switch {
		case name == d.Path, d.Tree && strings.HasPrefix(name, d.Path+"/"), d.Folder && path.Dir(name) == d.Path:
			return true
		}
	}
	return false
}

// made are files that a package's own scripts write, so that no package
// lists them, and what they hold differs from host to host.
var made = []struct{ pattern, by string }{
	{"/etc/ssh/ssh_host_*_key", "openssh-server"}, {"/etc/ssh/ssh_host_*_key.pub", "openssh-server"},
	{"/etc/pam.d/common-*", "libpam-runtime"},
	{"/boot/initrd.img-*", "initramfs-tools"}, {"/boot/grub/*", "grub-common"}, {"/boot/grub/*/*", "grub-common"},
	{"/etc/modprobe.d/*.dpkg-bak", "dpkg"},
}

func madeBy(name string) string {
	for _, m := range made {
		if ok, err := path.Match(m.pattern, name); ok && err == nil {
			return m.by
		}
	}
	return ""
}

// Prove compares the files that decide what runs and who gets in with what
// the host's own package lists say. Those lists are kept on the host and use
// MD5, so this finds mistakes and careless intruders: one with root could
// have edited the lists too. With contents, it also returns digests of
// everything the packages delivered, for a comparison with the packages
// themselves on a machine the intruder does not hold.
func (h Host) Prove(ctx context.Context, contents bool) (fact.Proof, error) {
	moved, err := h.diversions()
	if err != nil {
		return fact.Proof{}, err
	}
	// delivered has the path a package gave a file that was moved.
	owner, sums, delivered := map[string]string{}, map[string]string{}, map[string]string{}
	if err := h.listed(func(pkg, name string) { owner[moved.place(pkg, name)] = pkg }); err != nil {
		return fact.Proof{}, err
	}
	if err := h.summed(func(pkg, name, sum string) {
		place := moved.place(pkg, name)
		sums[place] = sum
		if place != RealName(name) {
			delivered[place] = RealName(name)
		}
	}); err != nil {
		return fact.Proof{}, err
	}
	settings, err := h.packageSettings()
	if err != nil {
		return fact.Proof{}, err
	}

	var proof fact.Proof
	digests := map[string]string{}
	seen := map[string]bool{}
	for _, d := range fixedDoors {
		if !slices.Contains(proven, d.Class) {
			continue
		}
		look := func(name string, info fs.FileInfo) error {
			if err := ctx.Err(); err != nil {
				return err
			}
			// Links are made by the system all the time. One in the place of
			// a file that a package delivered is another matter.
			if seen[name] || info.IsDir() || slices.Contains(ephemeral, name) || (!info.Mode().IsRegular() && sums[name] == "") {
				return nil
			}
			seen[name] = true
			weak, strong, err := h.digests(name, info)
			if errors.Is(err, fs.ErrNotExist) {
				return nil
			}
			if err != nil {
				return err
			}
			proof.Files++
			finding := fact.Finding{Path: name, Package: owner[name], Digest: hex.EncodeToString(strong)}
			setting, isSetting := settings[name]
			switch {
			case weak == sums[name] || weak == setting:
				digests[name] = base64.RawStdEncoding.EncodeToString(strong[:16])
				proof.Matching++
				return nil
			case isSetting:
				finding.Doubt = fact.Edited
			case sums[name] != "":
				finding.Doubt = fact.Differs
				digests[name] = base64.RawStdEncoding.EncodeToString(strong[:16])
			case madeBy(name) != "":
				proof.Matching++
				return nil
			default:
				finding.Doubt = fact.NoPackage
			}
			proof.Findings = append(proof.Findings, finding)
			return nil
		}
		for _, name := range h.expand(d.Path) {
			d.Path = name
			if err := h.walk(d, look); err != nil {
				return fact.Proof{}, err
			}
		}
	}
	for name := range sums {
		if IsProven(name) && !seen[name] {
			proof.Files++
			proof.Findings = append(proof.Findings, fact.Finding{Path: name, Package: owner[name], Doubt: fact.Missing})
		}
	}
	slices.SortFunc(proof.Findings, func(a, b fact.Finding) int { return strings.Compare(a.Path, b.Path) })
	if contents {
		proof.Contents, err = h.contents(owner, sums, digests, delivered)
	}
	return proof, err
}

// contents lists what the host holds of each package, in the order of the
// paths the package gave its files. Settings are left out: they are meant to
// be changed.
func (h Host) contents(owner, sums, digests, delivered map[string]string) ([]fact.Contents, error) {
	installed, err := h.Packages()
	if err != nil {
		return nil, err
	}
	inPackage := func(name string) string {
		if from, ok := delivered[name]; ok {
			return from
		}
		return name
	}
	names := slices.SortedFunc(maps.Keys(sums), func(a, b string) int { return strings.Compare(inPackage(a), inPackage(b)) })
	held := map[string]*strings.Builder{}
	for _, name := range names {
		if !IsProven(inPackage(name)) {
			continue
		}
		pkg := owner[name]
		if held[pkg] == nil {
			held[pkg] = &strings.Builder{}
		}
		digest := digests[name]
		if digest == "" {
			digest = fact.MissingDigest
		}
		held[pkg].WriteString(digest)
	}
	list := make([]fact.Contents, 0, len(held))
	for _, pkg := range slices.Sorted(maps.Keys(held)) {
		if pkg != "" {
			list = append(list, fact.Contents{Package: pkg, Version: installed[pkg], Digests: held[pkg].String()})
		}
	}
	return list, nil
}

func (h Host) digests(name string, info fs.FileInfo) (weak string, strong []byte, err error) {
	old, sum := md5.New(), sha256.New() //nolint:gosec // see Prove.
	both := io.MultiWriter(old, sum)
	if !info.Mode().IsRegular() {
		target, err := os.Readlink(h.at(name))
		if err != nil {
			return "", nil, err
		}
		fmt.Fprint(both, "link to "+target)
		return hex.EncodeToString(old.Sum(nil)), sum.Sum(nil), nil
	}
	file, err := os.Open(h.at(name))
	if err != nil {
		return "", nil, err
	}
	defer file.Close()
	if _, err := io.Copy(both, file); err != nil {
		return "", nil, fmt.Errorf("read %s: %w", name, err)
	}
	return hex.EncodeToString(old.Sum(nil)), sum.Sum(nil), nil
}

// packageSettings returns the digests of the settings that packages
// delivered: those dpkg knows, and those that packages manage with ucf.
func (h Host) packageSettings() (map[string]string, error) {
	status, err := h.read(dpkg + "/status")
	if err != nil {
		return nil, fmt.Errorf("read the packages' settings: %w", err)
	}
	settings := map[string]string{}
	inside := false
	for line := range strings.Lines(string(status)) {
		line = strings.TrimRight(line, "\n")
		if !strings.HasPrefix(line, " ") {
			inside = line == "Conffiles:"
			continue
		}
		if fields := strings.Fields(line); inside && len(fields) >= 2 {
			settings[RealName(fields[0])] = fields[1]
		}
	}
	managed, err := h.read("/var/lib/ucf/hashfile")
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("read the packages' settings: %w", err)
	}
	for line := range strings.Lines(string(managed)) {
		if sum, name, ok := strings.Cut(strings.TrimSpace(line), "  "); ok {
			settings[strings.TrimSpace(name)] = sum
		}
	}
	return settings, nil
}

type diversion struct{ to, by string }

// diversions are the files that one package has others move out of its way, by
// the exact name that dpkg looks for: one for /lib/x says nothing about a
// package that delivers /usr/lib/x.
type diversions map[string]diversion

// place returns where dpkg put a file of a package.
func (d diversions) place(pkg, name string) string {
	pkg, _, _ = strings.Cut(pkg, ":")
	if moved, ok := d[name]; ok && moved.by != pkg {
		return RealName(moved.to)
	}
	return RealName(name)
}

func (h Host) diversions() (diversions, error) {
	content, err := h.read(dpkg + "/diversions")
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read the moved files: %w", err)
	}
	lines := strings.Split(strings.TrimRight(string(content), "\n"), "\n")
	moved := diversions{}
	for i := 0; i+2 < len(lines); i += 3 {
		moved[lines[i]] = diversion{to: lines[i+1], by: lines[i+2]}
	}
	return moved, nil
}

// Running is a program that runs.
type Running struct {
	PID int
	// Program is its path, as it sees it itself.
	Program string
	// Gone is set when its file was replaced or deleted since.
	Gone bool
	// Changed is when the program's file last changed.
	Changed time.Time
}

// Running returns what every process on the host runs. The kernel's own are
// left out.
func (h Host) Running() ([]Running, error) {
	processes, err := filepath.Glob(h.at("/proc/[0-9]*/exe"))
	if err != nil {
		return nil, fmt.Errorf("list the processes: %w", err)
	}
	var list []Running
	for _, link := range processes {
		program, err := os.Readlink(link)
		if err != nil {
			continue
		}
		var r Running
		if _, err := fmt.Sscan(filepath.Base(filepath.Dir(link)), &r.PID); err != nil {
			continue
		}
		r.Program, r.Gone = strings.CutSuffix(program, " (deleted)")
		if info, err := os.Stat(link); err == nil {
			if stat, ok := info.Sys().(*syscall.Stat_t); ok {
				r.Changed = time.Unix(stat.Ctim.Unix())
			}
		}
		list = append(list, r)
	}
	return list, nil
}
