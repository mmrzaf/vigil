package scan

import (
	"bufio"
	"bytes"
	"crypto/md5" //nolint:gosec // dpkg's own lists use MD5; see Verify.
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/mmrzaf/vigil/internal/fact"
)

const dpkg = "/var/lib/dpkg"

// Packages returns the installed packages and their versions. A package name
// carries its architecture when several are installed.
func (h Host) Packages() (map[string]string, error) {
	content, err := h.read(dpkg + "/status")
	if err != nil {
		return nil, fmt.Errorf("read the installed packages: %w", err)
	}
	return parsePackages(content)
}

func parsePackages(content []byte) (map[string]string, error) {
	installed := map[string]string{}
	var name, version, status, arch, multi string
	flush := func() {
		if name != "" && strings.HasSuffix(status, " installed") {
			if multi == "same" {
				name += ":" + arch
			}
			installed[name] = version
		}
		name, version, status, arch, multi = "", "", "", "", ""
	}
	scanner := bufio.NewScanner(bytes.NewReader(content))
	scanner.Buffer(nil, 1<<20)
	for scanner.Scan() {
		line := scanner.Text()
		if line == "" {
			flush()
			continue
		}
		field, value, ok := strings.Cut(line, ": ")
		if !ok || strings.HasPrefix(line, " ") {
			continue
		}
		switch field {
		case "Package":
			name = value
		case "Version":
			version = value
		case "Status":
			status = value
		case "Architecture":
			arch = value
		case "Multi-Arch":
			multi = value
		}
	}
	flush()
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read the installed packages: %w", err)
	}
	return installed, nil
}

// ComparePackages returns what was installed, changed and removed, by name.
func ComparePackages(before, after map[string]string) []fact.Package {
	var changes []fact.Package
	for name, version := range after {
		if before[name] != version {
			changes = append(changes, fact.Package{Name: name, Before: before[name], After: version})
		}
	}
	for name, version := range before {
		if _, still := after[name]; !still {
			changes = append(changes, fact.Package{Name: name, Before: version})
		}
	}
	slices.SortFunc(changes, func(a, b fact.Package) int { return strings.Compare(a.Name, b.Name) })
	return changes
}

// PackagesBusy reports whether dpkg is at work, so that the files it is
// replacing are looked at once and not one by one.
func (h Host) PackagesBusy() bool {
	updates, err := os.ReadDir(h.at(dpkg + "/updates"))
	return err == nil && len(updates) > 0
}

// listed calls visit with every file a package's list names. Lists of files
// that were moved from /bin to /usr/bin still use the old name.
func (h Host) listed(visit func(pkg, name string)) error {
	lists, err := filepath.Glob(h.at(dpkg + "/info/*.list"))
	if err != nil {
		return fmt.Errorf("find the packages' lists: %w", err)
	}
	for _, list := range lists {
		content, err := os.ReadFile(list)
		if err != nil {
			return fmt.Errorf("read a package's list: %w", err)
		}
		pkg := strings.TrimSuffix(filepath.Base(list), ".list")
		for line := range strings.Lines(string(content)) {
			visit(pkg, realName(strings.TrimRight(line, "\n")))
		}
	}
	return nil
}

// realName follows the links that made /bin, /sbin and /lib part of /usr.
func realName(name string) string {
	for _, moved := range []string{"/bin/", "/sbin/", "/lib/", "/lib64/"} {
		if strings.HasPrefix(name, moved) {
			return "/usr" + name
		}
	}
	return name
}

// PackageOf returns which package each of the given files belongs to.
func (h Host) PackageOf(names []string) (map[string]string, error) {
	wanted := map[string]bool{}
	for _, name := range names {
		wanted[name] = true
	}
	owners := map[string]string{}
	err := h.listed(func(pkg, name string) {
		if wanted[name] {
			owners[name] = pkg
		}
	})
	return owners, err
}

// Finding is a file that nothing explains, or that is not what its package
// delivered.
type Finding struct {
	Path string
	// Package is the package it belongs to, or empty.
	Package string
	Why     string
}

// Account of what was compared by Verify.
type Proof struct {
	Files    int
	Matching int
	Findings []Finding
}

// Verify compares the programs and libraries in the given folders with what
// the host's own package lists say. Those lists are kept on the host and use
// MD5, so this finds mistakes and careless intruders. An intruder with root
// can edit the lists too.
func (h Host) Verify(folders []string) (Proof, error) {
	owner := map[string]string{}
	if err := h.listed(func(pkg, name string) { owner[name] = pkg }); err != nil {
		return Proof{}, err
	}
	sums, err := h.packageSums()
	if err != nil {
		return Proof{}, err
	}
	var proof Proof
	for _, folder := range folders {
		entries, err := os.ReadDir(h.at(folder))
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return Proof{}, fmt.Errorf("look into %s: %w", folder, err)
		}
		for _, entry := range entries {
			if !entry.Type().IsRegular() {
				continue
			}
			name := path.Join(folder, entry.Name())
			proof.Files++
			pkg, known := owner[name]
			if !known {
				proof.Findings = append(proof.Findings, Finding{Path: name, Why: "belongs to no package"})
				continue
			}
			want, listed := sums[name]
			if !listed {
				proof.Findings = append(proof.Findings, Finding{Path: name, Package: pkg, Why: "its package lists no digest"})
				continue
			}
			got, err := h.md5(name)
			if errors.Is(err, fs.ErrNotExist) {
				proof.Files--
				continue
			}
			if err != nil {
				return Proof{}, err
			}
			if got != want {
				proof.Findings = append(proof.Findings, Finding{Path: name, Package: pkg, Why: "differs from its package"})
				continue
			}
			proof.Matching++
		}
	}
	return proof, nil
}

func (h Host) packageSums() (map[string]string, error) {
	lists, err := filepath.Glob(h.at(dpkg + "/info/*.md5sums"))
	if err != nil {
		return nil, fmt.Errorf("find the packages' digests: %w", err)
	}
	sums := map[string]string{}
	for _, list := range lists {
		content, err := os.ReadFile(list)
		if err != nil {
			return nil, fmt.Errorf("read a package's digests: %w", err)
		}
		for line := range strings.Lines(string(content)) {
			sum, name, ok := strings.Cut(strings.TrimRight(line, "\n"), "  ")
			if ok {
				sums[realName("/"+name)] = sum
			}
		}
	}
	return sums, nil
}

func (h Host) md5(name string) (string, error) {
	file, err := os.Open(h.at(name))
	if err != nil {
		return "", err
	}
	defer file.Close()
	sum := md5.New() //nolint:gosec // see Verify.
	if _, err := io.Copy(sum, file); err != nil {
		return "", fmt.Errorf("read %s: %w", name, err)
	}
	return hex.EncodeToString(sum.Sum(nil)), nil
}
