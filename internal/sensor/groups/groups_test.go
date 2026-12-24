package groups

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestGone(t *testing.T) {
	if g := Gone("session-83.scope"); g.Kind != Session || g.Name != "83" {
		t.Errorf("a session that ended is %+v", g)
	}
	// The kernel keeps 63 letters of a name.
	if g := Gone("docker-" + strings.Repeat("ab", 28)); g.Kind != Container || g.Name != strings.Repeat("ab", 28) {
		t.Errorf("a container that ended is %+v", g)
	}
	if g := Gone("odd"); g.Name == "" {
		t.Error("a group has no name at all")
	}
	if g := Gone("shop.service"); g.Kind != Unit || g.Name != "shop" {
		t.Errorf("a unit that ended is %+v", g)
	}
}

func TestClassify(t *testing.T) {
	id := strings.Repeat("0a1b2c3d", 8)
	for name, want := range map[string]Group{
		"/system.slice/nginx.service":                         {Kind: Unit, Name: "nginx"},
		"/system.slice/nginx.service/worker":                  {Kind: Unit, Name: "nginx"},
		"/system.slice/system-getty.slice/getty@tty1.service": {Kind: Unit, Name: "getty@tty1"},
		"/system.slice/docker-" + id + ".scope":               {Kind: Container, Name: id},
		"/system.slice/docker-" + id + ".scope/inner":         {Kind: Container, Name: id},
		"/docker/" + id: {Kind: Container, Name: id},
		"/system.slice/system.slice:docker:5lkbtsmnb292pasklgeqbf05j":       {Kind: Container, Name: "5lkbtsmnb292pasklgeqbf05j"},
		"/user.slice/user-1000.slice/session-5.scope":                       {Kind: Session, Name: "5", User: "1000"},
		"/user.slice/user-0.slice/session-c1.scope":                         {Kind: Session, Name: "c1", User: "0"},
		"/user.slice/user-1000.slice/user@1000.service/app.slice/x.service": {Kind: UserUnit, Name: "x", User: "1000"},
		"/user.slice/user-1000.slice/user@1000.service/init.scope":          {Kind: UserUnit, Name: "user manager", User: "1000"},
		"/user.slice/user-1000.slice/user@1000.service":                     {Kind: UserUnit, Name: "user manager", User: "1000"},
		"/init.scope":          {Kind: System, Name: "systemd"},
		"/":                    {Kind: System, Name: "systemd"},
		"/system.slice":        {Kind: Folder},
		"/dev-hugepages.mount": {Kind: Unit, Name: "dev-hugepages.mount"},
	} {
		want.Path = name
		if got := Classify(name); got != want {
			t.Errorf("%s: got %+v, want %+v", name, got, want)
		}
	}
}

func TestWalkAndProcesses(t *testing.T) {
	root := t.TempDir()
	for name, pids := range map[string]string{
		"system.slice/nginx.service": "10\n11\n", "system.slice/nginx.service/worker": "12\n", "init.scope": "1\n",
	} {
		if err := os.MkdirAll(filepath.Join(root, name), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, name, "cgroup.procs"), []byte(pids), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	found, err := Walk(root)
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]int{}
	for id, g := range found {
		if g.ID != id {
			t.Errorf("%s has two numbers", g.Path)
		}
		names[g.Name]++
	}
	if names["nginx"] != 2 || names["systemd"] != 2 {
		t.Errorf("found %v", names)
	}
	pids, err := Processes(root, "/system.slice/nginx.service")
	slices.Sort(pids)
	if err != nil || !slices.Equal(pids, []int{10, 11, 12}) {
		t.Errorf("processes are %v, %v", pids, err)
	}
	if pids, err := Processes(root, "/gone.service"); err != nil || pids != nil {
		t.Errorf("a group that went away gives %v, %v", pids, err)
	}
	if err := os.WriteFile(filepath.Join(root, "init.scope", "cgroup.freeze"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := Freeze(root, "/init.scope", true); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(filepath.Join(root, "init.scope", "cgroup.freeze")); string(got) != "1" {
		t.Errorf("wrote %q", got)
	}
}

func TestOfProcess(t *testing.T) {
	name, err := OfProcess("/proc", os.Getpid())
	if err != nil || !strings.HasPrefix(name, "/") {
		t.Errorf("got %q, %v", name, err)
	}
	if _, err := OfProcess("/proc", -1); err == nil {
		t.Error("a process that does not exist has a group")
	}
}
