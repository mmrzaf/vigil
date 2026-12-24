package scan

import (
	"bufio"
	"bytes"
	"fmt"
	"os"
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

// listed calls visit with every file a package's list names, as the list
// writes it: some files in /usr/bin are still listed under /bin.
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
			visit(pkg, strings.TrimRight(line, "\n"))
		}
	}
	return nil
}

// RealName follows the links that made /bin, /sbin and /lib part of /usr.
func RealName(name string) string {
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
		if name = RealName(name); wanted[name] {
			owners[name] = pkg
		}
	})
	return owners, err
}

// summed calls visit with the digest of every file a package delivered, by the
// name the package's list writes.
func (h Host) summed(visit func(pkg, name, sum string)) error {
	lists, err := filepath.Glob(h.at(dpkg + "/info/*.md5sums"))
	if err != nil {
		return fmt.Errorf("find the packages' digests: %w", err)
	}
	for _, list := range lists {
		content, err := os.ReadFile(list)
		if err != nil {
			return fmt.Errorf("read a package's digests: %w", err)
		}
		pkg := strings.TrimSuffix(filepath.Base(list), ".md5sums")
		for line := range strings.Lines(string(content)) {
			sum, name, ok := strings.Cut(strings.TrimRight(line, "\n"), "  ")
			if ok {
				visit(pkg, "/"+name, sum)
			}
		}
	}
	return nil
}
