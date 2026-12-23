package internal_test

import (
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

const module = "github.com/mmrzaf/vigil/internal/"

// These packages decide. They take values and return values, so that every
// decision can be tested, repeated and explained.
var deciding = []string{"answer", "fact", "habit", "identity", "judge", "story", "trust"}

// What a deciding package may not use: anything that reaches outside.
var outside = []string{"os", "os/exec", "io/fs", "net", "net/http", "syscall", "database/sql", "log", "log/slog", "path/filepath"}

// The part with root does not talk to the internet. systemd takes the means
// away when it runs; this keeps the wish out of the code. HTTP is spoken to
// Docker's local socket and nowhere else.
var internet = []string{"crypto/tls", "net/smtp", "net/http"}

func imports(t *testing.T, folder string) map[string][]string {
	t.Helper()
	found := map[string][]string{}
	err := filepath.WalkDir(folder, func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return err
		}
		file, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.ImportsOnly)
		if err != nil {
			return err
		}
		for _, spec := range file.Imports {
			name, err := strconv.Unquote(spec.Path.Value)
			if err != nil {
				return err
			}
			found[path] = append(found[path], name)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return found
}

func TestDecidingCodeReachesNothingOutside(t *testing.T) {
	for _, name := range deciding {
		files := imports(t, name)
		if len(files) == 0 {
			t.Errorf("there is no package %s", name)
		}
		for path, used := range files {
			for _, imported := range used {
				inside, ours := strings.CutPrefix(imported, module)
				switch {
				case ours && !slices.Contains(deciding, inside):
					t.Errorf("%s uses %s, which does more than decide", path, imported)
				case !ours && strings.Contains(imported, "."):
					t.Errorf("%s uses %s, from another module", path, imported)
				case slices.Contains(outside, imported):
					t.Errorf("%s uses %s", path, imported)
				}
			}
		}
	}
}

func TestTheSensorHasNoCodeForTheInternet(t *testing.T) {
	for path, used := range imports(t, "sensor") {
		for _, imported := range used {
			if slices.Contains(internet, imported) && filepath.Dir(path) != "sensor/docker" {
				t.Errorf("%s uses %s", path, imported)
			}
			inside, ours := strings.CutPrefix(imported, module)
			if ours && slices.Contains([]string{"node", "pager", "link", "writer", "ui"}, strings.Split(inside, "/")[0]) {
				t.Errorf("%s uses %s, which belongs to the node", path, imported)
			}
		}
	}
}
