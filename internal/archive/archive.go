// Package archive compares what a host holds of its packages with the
// packages themselves. It runs on the owner's machine, which fetches them
// with apt and has apt check their signatures. An intruder on the host can
// edit the host's own lists, and not these.
package archive

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"

	"github.com/mmrzaf/vigil/internal/fact"
	"github.com/mmrzaf/vigil/internal/sensor/scan"
)

// Archive fetches packages and remembers what was in them.
type Archive struct {
	// Folder is where apt works and what was learned is kept.
	Folder string
	// Sources is a file with other sources than this machine's own, for a
	// host with another release.
	Sources string
	// Progress is told how far a comparison is.
	Progress func(done, all int)
}

// Result is what comparing one package came to.
type Result struct {
	Package string
	Version string
	Files   int
	// Wrong are the files that are not what the package delivers.
	Wrong []string
	// Unchecked says why the package could not be compared.
	Unchecked string
}

// file is one file of a package.
type file struct {
	Path   string `json:"path"`
	Digest string `json:"digest"`
}

// atOnce is how many packages are fetched together.
const atOnce = 30

// Compare checks everything a host said it holds.
func (a *Archive) Compare(ctx context.Context, contents []fact.Contents) ([]Result, error) {
	for _, tool := range []string{"apt-get", "apt-cache", "dpkg-deb"} {
		if _, err := exec.LookPath(tool); err != nil {
			return nil, fmt.Errorf("comparing with the packages themselves needs %s on this machine", tool)
		}
	}
	if err := a.prepare(); err != nil {
		return nil, err
	}
	results := make([]Result, len(contents))
	var fetch []int
	for i, c := range contents {
		results[i] = Result{Package: c.Package, Version: c.Version}
		if known, err := a.known(c); err == nil {
			compare(&results[i], c, known)
			continue
		}
		fetch = append(fetch, i)
	}
	if len(fetch) == 0 {
		return results, nil
	}
	if _, err := a.apt(ctx, "apt-get", "update", "-qq"); err != nil {
		return nil, fmt.Errorf("fetch the list of packages: %w", err)
	}
	names := make([]string, 0, len(fetch))
	for _, i := range fetch {
		names = append(names, contents[i].Package)
	}
	offered, err := a.offered(ctx, names)
	if err != nil {
		return nil, err
	}
	fetch = slices.DeleteFunc(fetch, func(i int) bool {
		if slices.Contains(offered[contents[i].Package], contents[i].Version) {
			return false
		}
		results[i].Unchecked = "this version is not in the archives this machine uses"
		return true
	})
	done := 0
	for batch := range slices.Chunk(fetch, atOnce) {
		wanted := make([]fact.Contents, 0, len(batch))
		for _, i := range batch {
			wanted = append(wanted, contents[i])
		}
		if err := a.learn(ctx, wanted); err != nil {
			return nil, err
		}
		for _, i := range batch {
			known, err := a.known(contents[i])
			if err != nil {
				results[i].Unchecked = "the package could not be read"
				continue
			}
			compare(&results[i], contents[i], known)
		}
		if done += len(batch); a.Progress != nil {
			a.Progress(done, len(fetch))
		}
	}
	return results, nil
}

// compare puts the host's digests beside those of the package.
func compare(r *Result, held fact.Contents, known []file) {
	r.Files = len(known)
	if len(held.Digests) != len(known)*fact.DigestLength {
		r.Unchecked = "the host's own list of its files is not the package's"
		return
	}
	for i, f := range known {
		if held.Digests[i*fact.DigestLength:(i+1)*fact.DigestLength] != f.Digest {
			r.Wrong = append(r.Wrong, f.Path)
		}
	}
}

// prepare gives apt a place of its own. It uses this machine's sources and
// keys, and touches nothing of this machine's packages.
func (a *Archive) prepare() error {
	for _, folder := range []string{"state/lists/partial", "cache/archives/partial", "packages", "known"} {
		if err := os.MkdirAll(filepath.Join(a.Folder, folder), 0o700); err != nil {
			return fmt.Errorf("prepare a place for packages: %w", err)
		}
	}
	settings := []string{
		option("Dir::State", filepath.Join(a.Folder, "state")),
		option("Dir::State::status", filepath.Join(a.Folder, "state/status")),
		option("Dir::Cache", filepath.Join(a.Folder, "cache")),
		option("Acquire::Languages", "none"),
		option("Acquire::GzipIndexes", "true"),
		option("Acquire::AllowInsecureRepositories", "false"),
		option("APT::Get::AllowUnauthenticated", "false"),
	}
	if a.Sources != "" {
		settings = append(settings, option("Dir::Etc::sourcelist", a.Sources), option("Dir::Etc::sourceparts", "/dev/null"))
	}
	for name, content := range map[string]string{"apt.conf": strings.Join(settings, "\n") + "\n", "state/status": ""} {
		if err := os.WriteFile(filepath.Join(a.Folder, name), []byte(content), 0o600); err != nil {
			return fmt.Errorf("prepare a place for packages: %w", err)
		}
	}
	return nil
}

func option(name, value string) string { return fmt.Sprintf("%s %q;", name, value) }

func (a *Archive) apt(ctx context.Context, name string, args ...string) ([]byte, error) {
	command := exec.CommandContext(ctx, name, args...)
	command.Dir = filepath.Join(a.Folder, "packages")
	command.Env = append(os.Environ(), "APT_CONFIG="+filepath.Join(a.Folder, "apt.conf"), "LC_ALL=C")
	return output(command)
}

func output(command *exec.Cmd) ([]byte, error) {
	var errs bytes.Buffer
	command.Stderr = &errs
	out, err := command.Output()
	if err != nil {
		return nil, fmt.Errorf("%s: %w: %s", filepath.Base(command.Path), err, fact.Cut(strings.TrimSpace(errs.String()), 400))
	}
	return out, nil
}

// offered returns the versions the archives have of each package.
func (a *Archive) offered(ctx context.Context, names []string) (map[string][]string, error) {
	versions := map[string][]string{}
	for batch := range slices.Chunk(names, 200) {
		out, err := a.apt(ctx, "apt-cache", append([]string{"madison"}, batch...)...)
		if err != nil {
			return nil, fmt.Errorf("look packages up: %w", err)
		}
		for line := range strings.Lines(string(out)) {
			fields := strings.Split(line, "|")
			if len(fields) < 3 {
				continue
			}
			name, version := strings.TrimSpace(fields[0]), strings.TrimSpace(fields[1])
			versions[name] = append(versions[name], version)
		}
	}
	// The answers leave the architecture out.
	for _, name := range names {
		if short, _, ok := strings.Cut(name, ":"); ok {
			versions[name] = versions[short]
		}
	}
	return versions, nil
}

// learn fetches packages, notes what is in them and removes them again.
func (a *Archive) learn(ctx context.Context, wanted []fact.Contents) error {
	args := []string{"download", "-qq"}
	for _, c := range wanted {
		args = append(args, c.Package+"="+c.Version)
	}
	folder := filepath.Join(a.Folder, "packages")
	defer clean(folder)
	if _, err := a.apt(ctx, "apt-get", args...); err != nil {
		return fmt.Errorf("fetch packages: %w", err)
	}
	fetched, err := filepath.Glob(filepath.Join(folder, "*.deb"))
	if err != nil {
		return fmt.Errorf("find the fetched packages: %w", err)
	}
	for _, name := range fetched {
		pkg, version, files, err := Open(ctx, name)
		if err != nil {
			return err
		}
		for _, c := range wanted {
			if short, _, _ := strings.Cut(c.Package, ":"); short != pkg || c.Version != version {
				continue
			}
			content, err := json.Marshal(files)
			if err != nil {
				return fmt.Errorf("note what is in %s: %w", pkg, err)
			}
			if err := os.WriteFile(a.note(c), content, 0o600); err != nil {
				return fmt.Errorf("note what is in %s: %w", pkg, err)
			}
		}
	}
	return nil
}

func clean(folder string) {
	entries, err := os.ReadDir(folder)
	if err != nil {
		return
	}
	for _, entry := range entries {
		os.Remove(filepath.Join(folder, entry.Name()))
	}
}

func (a *Archive) note(c fact.Contents) string {
	return filepath.Join(a.Folder, "known", url.PathEscape(c.Package+"_"+c.Version)+".json")
}

func (a *Archive) known(c fact.Contents) ([]file, error) {
	content, err := os.ReadFile(a.note(c))
	if err != nil {
		return nil, err
	}
	var files []file
	return files, json.Unmarshal(content, &files)
}

// Open reads a package file. It returns the files Prove looks at on a host,
// in the order of their paths, with the digests they should have.
func Open(ctx context.Context, name string) (pkg, version string, files []file, err error) {
	control, err := members(ctx, name, "--ctrl-tarfile", func(path string) bool { return path == "/control" || path == "/md5sums" })
	if err != nil {
		return "", "", nil, err
	}
	for line := range strings.Lines(string(control["/control"].content)) {
		field, value, _ := strings.Cut(strings.TrimSpace(line), ": ")
		switch field {
		case "Package":
			pkg = value
		case "Version":
			version = value
		}
	}
	if pkg == "" || version == "" {
		return "", "", nil, fmt.Errorf("%s does not say what package it is", filepath.Base(name))
	}
	// The package's own list says which files are not settings. The digests
	// in it are weak, so they are made anew.
	listed := map[string]bool{}
	for line := range strings.Lines(string(control["/md5sums"].content)) {
		if _, path, ok := strings.Cut(strings.TrimRight(line, "\n"), "  "); ok {
			if path = scan.RealName("/" + path); scan.IsProven(path) {
				listed[path] = true
			}
		}
	}
	if len(listed) == 0 {
		return pkg, version, []file{}, nil
	}
	found, err := members(ctx, name, "--fsys-tarfile", func(path string) bool { return listed[scan.RealName(path)] })
	if err != nil {
		return "", "", nil, err
	}
	for path := range listed {
		f := file{Path: path, Digest: fact.MissingDigest}
		if m, ok := found[path]; ok {
			f.Digest = m.digest
		}
		files = append(files, f)
	}
	slices.SortFunc(files, func(a, b file) int { return strings.Compare(a.Path, b.Path) })
	return pkg, version, files, nil
}

type member struct {
	content []byte
	digest  string
}

// maxControl bounds what is kept in memory of one file.
const maxControl = 8 << 20

// members reads files out of one half of a package.
func members(ctx context.Context, name, half string, want func(string) bool) (map[string]member, error) {
	command := exec.CommandContext(ctx, "dpkg-deb", half, name)
	stream, err := command.StdoutPipe()
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", filepath.Base(name), err)
	}
	var errs bytes.Buffer
	command.Stderr = &errs
	if err := command.Start(); err != nil {
		return nil, fmt.Errorf("open %s: %w", filepath.Base(name), err)
	}
	found := map[string]member{}
	digests := map[string]string{}
	reader := tar.NewReader(stream)
	var failure error
	for {
		header, err := reader.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			failure = err
			break
		}
		path := "/" + strings.TrimPrefix(strings.TrimPrefix(header.Name, "./"), "/")
		switch header.Typeflag {
		case tar.TypeReg:
			sum := sha256.New()
			var kept bytes.Buffer
			into := io.Writer(sum)
			if half == "--ctrl-tarfile" {
				into = io.MultiWriter(sum, &limited{&kept, maxControl})
			}
			if _, err := io.Copy(into, reader); err != nil { //nolint:gosec // apt checked the package, and only its digest is kept.
				failure = err
				break
			}
			digest := base64.RawStdEncoding.EncodeToString(sum.Sum(nil)[:16])
			digests[path] = digest
			if want(path) {
				found[scan.RealName(path)] = member{content: kept.Bytes(), digest: digest}
			}
		case tar.TypeLink:
			// The same file under a second name.
			if first := "/" + strings.TrimPrefix(strings.TrimPrefix(header.Linkname, "./"), "/"); want(path) {
				found[scan.RealName(path)] = member{digest: digests[first]}
			}
		}
		if failure != nil {
			break
		}
	}
	// dpkg-deb must not wait for a reader that has gone.
	_, drained := io.Copy(io.Discard, stream)
	if err := errors.Join(failure, drained, command.Wait()); err != nil {
		return nil, fmt.Errorf("read %s: %w: %s", filepath.Base(name), err, strings.TrimSpace(errs.String()))
	}
	return found, nil
}

type limited struct {
	into io.Writer
	left int
}

func (l *limited) Write(p []byte) (int, error) {
	if len(p) > l.left {
		return 0, errors.New("a file in the package is far too large")
	}
	l.left -= len(p)
	return l.into.Write(p)
}
