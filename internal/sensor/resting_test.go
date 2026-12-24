package sensor

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mmrzaf/vigil/internal/answer"
	"github.com/mmrzaf/vigil/internal/fact"
	"github.com/mmrzaf/vigil/internal/identity"
	"github.com/mmrzaf/vigil/internal/journal"
	"github.com/mmrzaf/vigil/internal/sensor/kernel"
	"github.com/mmrzaf/vigil/internal/story"
)

// refusing returns the rules that refuse, and checks that what the sensor
// signs about them is true.
func (w *world) refusing() string {
	w.t.Helper()
	content, err := os.ReadFile(filepath.Join(w.folder, "journal", StatementFile))
	w.must(err)
	var signed journal.Signed
	w.must(json.Unmarshal(content, &signed))
	statement, err := journal.OpenStatement(identity.OfPrivate(w.key), signed)
	w.must(err)
	var refuse []string
	for number, rule := range ruleNames {
		armed := w.kernel.rules[number] == kernel.ModeArmed
		if armed {
			refuse = append(refuse, string(rule))
		}
		if armed == slices.Contains(statement.Resting, string(rule)) {
			w.t.Errorf("%s refuses: %v, and signed as resting: %v", rule, armed, statement.Resting)
		}
	}
	slices.Sort(refuse)
	return strings.Join(refuse, " ")
}

const everyRule = "doors outbound power program reach self shell stranger"

func armed(t *testing.T) *world {
	t.Helper()
	w := newWorld(t).start()
	w.enrol()
	w.pass(time.Minute)
	w.answer(answer.Answer{Kind: answer.SetRule, Host: "web-1", Mode: answer.Armed})
	w.pass(20 * time.Second)
	if got := w.refusing(); got != everyRule {
		t.Fatalf("armed, only these refuse: %s", got)
	}
	return w
}

// Without the login helper the owner looks like everyone else, and must not be
// kept out for it.
func TestNobodyIsRefusedAsAStrangerWhenLoginsHaveNoLabels(t *testing.T) {
	for name, lose := range map[string]func(*world){
		"the line is gone":         func(w *world) { w.write(pamFile, "session required pam_unix.so\n") },
		"the line is a comment":    func(w *world) { w.write(pamFile, "# "+helperLine) },
		"the file is gone":         func(w *world) { w.must(os.Remove(filepath.Join(w.root, pamFile))) },
		"the program is gone":      func(w *world) { w.must(os.Remove(filepath.Join(w.root, helper))) },
		"the server uses no PAM":   func(w *world) { w.sensor.state.Settings = map[string][]string{"usepam": {"no"}} },
		"the program cannot start": func(w *world) { w.must(os.Chmod(filepath.Join(w.root, helper), 0o644)) },
	} {
		t.Run(name, func(t *testing.T) {
			w := armed(t)
			lose(w)
			w.pass(3 * time.Second)
			if got := w.refusing(); got != strings.TrimSuffix(everyRule, " stranger") {
				t.Errorf("these refuse: %s", got)
			}
			// What to do about it must survive the way into a message.
			remedy := "vigil enroll web-1."
			if name == "the server uses no PAM" {
				remedy = "UsePAM yes in /etc/ssh/sshd_config."
			}
			if f := w.one(fact.RulesRest); f.Rule != fact.RuleStranger || !strings.HasSuffix(story.Say(f), remedy) {
				t.Errorf("told: %s", story.Say(f))
			}
		})
	}
}

// Until somebody finds out whose it is, a session without a label is held by
// the rules for services, and that would keep the owner from putting things
// right.
func TestSessionsAreNotHeldWhenLoginsHaveNoLabels(t *testing.T) {
	w := armed(t)
	held := func(id uint64) bool { return w.kernel.services[id].Flags&kernel.ServiceTrusted == 0 }
	early := w.group("user.slice/user-1000.slice/session-7.scope")
	w.pass(3 * time.Second)
	if !held(early) {
		t.Fatal("a session that missed its label is not held")
	}
	w.write(pamFile, "session required pam_unix.so\n")
	w.pass(3 * time.Second)
	late := w.group("user.slice/user-1000.slice/session-8.scope")
	w.pass(3 * time.Second)
	if held(early) || held(late) {
		t.Errorf("held without the login helper: %v, %v", held(early), held(late))
	}
	if !held(w.service("panel").Origin) {
		t.Error("a service is not held any more")
	}
	w.write(pamFile, helperLine)
	w.pass(3 * time.Second)
	if !held(early) || !held(late) {
		t.Error("with the login helper back a session without a label is not held")
	}
}

func TestStrangersAreRefusedAgainOnceLoginsHaveLabels(t *testing.T) {
	w := armed(t)
	w.write(pamFile, "session required pam_unix.so\n")
	w.pass(3 * time.Second)
	// A restart finds it as it was, and that is not news.
	w.stop()
	w.start()
	w.pass(20 * time.Second)
	if got := w.refusing(); strings.Contains(got, "stranger") {
		t.Errorf("after a restart these refuse: %s", got)
	}
	w.one(fact.RulesRest)
	w.write(pamFile, helperLine+"session required pam_unix.so\n")
	w.pass(3 * time.Second)
	if got := w.refusing(); got != everyRule {
		t.Errorf("with the line back these refuse: %s", got)
	}
}

// A sensor that forgot what is normal would refuse what the host does every
// day.
func TestRulesByHabitRestWhenTheHabitsAreLost(t *testing.T) {
	for name, lose := range map[string]func(*world, string){
		"overwritten": func(w *world, name string) { w.must(os.WriteFile(name, []byte("garbage"), 0o600)) },
		"gone":        func(w *world, name string) { w.must(os.Remove(name)) },
	} {
		t.Run(name, func(t *testing.T) {
			w := armed(t)
			w.stop()
			w.now = w.now.Add(time.Hour)
			lose(w, filepath.Join(w.folder, "sensor", stateName+".json"))
			w.start()
			w.pass(20 * time.Second)
			if got := w.refusing(); got != "self shell stranger" {
				t.Errorf("these refuse: %s", got)
			}
			if f := w.one(fact.RulesRest); !strings.HasSuffix(story.Say(f), "vigil arm web-1.") {
				t.Errorf("told: %s", story.Say(f))
			}
			w.answer(answer.Answer{Kind: answer.SetRule, Host: "web-1", Rule: fact.RuleReach, Mode: answer.Armed})
			w.pass(20 * time.Second)
			if got := w.refusing(); got != "reach self shell stranger" {
				t.Errorf("after arming one rule these refuse: %s", got)
			}
			w.answer(answer.Answer{Kind: answer.SetRule, Host: "web-1", Mode: answer.Armed})
			w.pass(20 * time.Second)
			if got := w.refusing(); got != everyRule {
				t.Errorf("after arming again these refuse: %s", got)
			}
			w.one(fact.RulesRest)
		})
	}
}

// The first time, whoever is logged in installs Vigil. When the sensor merely
// forgot, somebody else may be.
func TestLosingItsMemoryMakesNobodyTheOwner(t *testing.T) {
	w := armed(t)
	w.stop()
	w.must(os.Remove(filepath.Join(w.folder, "sensor", stateName+".json")))
	session := w.group("user.slice/user-1000.slice/session-9.scope")
	w.process(900, 500, "/usr/lib/openssh/sshd-session", "/user.slice/user-1000.slice/session-9.scope")
	w.must(os.WriteFile(filepath.Join(w.groups, "user.slice/user-1000.slice/session-9.scope/cgroup.procs"), []byte("900\n"), 0o600))
	w.start()
	if got := w.kernel.logins[session].Kind; got != kernel.AuthorStranger {
		t.Errorf("somebody nobody knows is %d", got)
	}
}
