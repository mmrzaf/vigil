package archive

import (
	"crypto/md5"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/mmrzaf/vigil/internal/fact"
	"github.com/mmrzaf/vigil/internal/sensor/scan"
)

// build makes a package the way Debian does, and puts the same files on a
// made-up host.
func build(t *testing.T, root string, files map[string]string) string {
	t.Helper()
	if _, err := exec.LookPath("dpkg-deb"); err != nil {
		t.Skip("needs dpkg-deb")
	}
	tree := t.TempDir()
	write := func(base, name, content string) {
		full := filepath.Join(base, name)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	var sums, list strings.Builder
	for name, content := range files {
		sum := md5.Sum([]byte(content))
		sums.WriteString(hex.EncodeToString(sum[:]) + "  " + strings.TrimPrefix(name, "/") + "\n")
		list.WriteString(name + "\n")
		write(tree, name, content)
		write(root, scan.RealName(name), content)
	}
	write(tree, "DEBIAN/control", "Package: tools\nVersion: 1:2.0-1\nArchitecture: amd64\nMaintainer: Nobody <nobody@example.com>\nDescription: tools\n")
	write(tree, "DEBIAN/md5sums", sums.String())
	write(root, "/var/lib/dpkg/info/tools.md5sums", sums.String())
	write(root, "/var/lib/dpkg/info/tools.list", list.String())
	write(root, "/var/lib/dpkg/status", "Package: tools\nStatus: install ok installed\nVersion: 1:2.0-1\nArchitecture: amd64\n\n")
	name := filepath.Join(t.TempDir(), "tools.deb")
	if out, err := exec.Command("dpkg-deb", "--root-owner-group", "--build", tree, name).CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	return name
}

func TestAHostIsComparedWithThePackageItself(t *testing.T) {
	root := t.TempDir()
	name := build(t, root, map[string]string{
		"/bin/tool": "tool", "/usr/bin/other": "other", "/usr/lib/systemd/system/tool.service": "[Service]\n", "/usr/share/doc/tools/README": "read me",
	})
	pkg, version, files, err := Open(t.Context(), name)
	if err != nil {
		t.Fatal(err)
	}
	if pkg != "tools" || version != "1:2.0-1" || len(files) != 3 {
		t.Fatalf("read %s %s with %+v", pkg, version, files)
	}

	host := scan.Host{Root: root}
	held := func() fact.Contents {
		proof, err := host.Prove(t.Context(), true)
		if err != nil {
			t.Fatal(err)
		}
		if len(proof.Contents) != 1 {
			t.Fatalf("the host holds %+v", proof.Contents)
		}
		return proof.Contents[0]
	}
	var same Result
	if compare(&same, held(), files); len(same.Wrong) != 0 || same.Unchecked != "" || same.Files != 3 {
		t.Errorf("an untouched host: %+v", same)
	}

	// An intruder who changes a program and the list that would give it away.
	if err := os.WriteFile(filepath.Join(root, "/usr/bin/tool"), []byte("evil"), 0o644); err != nil {
		t.Fatal(err)
	}
	sums := filepath.Join(root, "/var/lib/dpkg/info/tools.md5sums")
	content, err := os.ReadFile(sums)
	if err != nil {
		t.Fatal(err)
	}
	was, is := md5.Sum([]byte("tool")), md5.Sum([]byte("evil"))
	forged := strings.ReplaceAll(string(content), hex.EncodeToString(was[:]), hex.EncodeToString(is[:]))
	if err := os.WriteFile(sums, []byte(forged), 0o644); err != nil {
		t.Fatal(err)
	}
	if proof, err := host.Prove(t.Context(), false); err != nil || len(proof.Findings) != 0 {
		t.Fatalf("the host's own lists should be fooled: %+v, %v", proof.Findings, err)
	}
	var forgedResult Result
	if compare(&forgedResult, held(), files); !slices.Equal(forgedResult.Wrong, []string{"/usr/bin/tool"}) {
		t.Errorf("the package should not be: %+v", forgedResult)
	}

	// One who takes the program off the list instead.
	kept := slices.DeleteFunc(strings.SplitAfter(forged, "\n"), func(line string) bool { return strings.HasSuffix(line, "  bin/tool\n") })
	if err := os.WriteFile(sums, []byte(strings.Join(kept, "")), 0o644); err != nil {
		t.Fatal(err)
	}
	var shortened Result
	if compare(&shortened, held(), files); shortened.Unchecked == "" {
		t.Errorf("a shortened list went unnoticed: %+v", shortened)
	}
}

func TestWhatIsNotAPackageIsAnError(t *testing.T) {
	name := filepath.Join(t.TempDir(), "x.deb")
	if err := os.WriteFile(name, []byte("not a package"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := Open(t.Context(), name); err == nil {
		t.Error("nonsense was read as a package")
	}
}
