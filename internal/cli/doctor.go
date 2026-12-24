package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/mmrzaf/vigil/internal/config"
	"github.com/mmrzaf/vigil/internal/fact"
	"github.com/mmrzaf/vigil/internal/pager"
	"github.com/mmrzaf/vigil/internal/sensor/kernel"
	"github.com/mmrzaf/vigil/internal/sensor/scan"
	"github.com/mmrzaf/vigil/internal/sensor/sshd"
	"github.com/mmrzaf/vigil/internal/view"
)

// check is one thing the doctor looked at.
type check struct {
	What string `json:"what"`
	OK   bool   `json:"ok"`
	Says string `json:"says"`
	// Fix says what to do about it.
	Fix string `json:"fix,omitempty"`
}

func good(what, format string, args ...any) check {
	return check{What: what, OK: true, Says: fmt.Sprintf(format, args...)}
}

func bad(what, fix, format string, args ...any) check {
	return check{What: what, Says: fmt.Sprintf(format, args...), Fix: fix}
}

func runDoctor(ctx context.Context, args []string, s streams) error {
	set := flag.NewFlagSet("", flag.ContinueOnError)
	message := set.Bool("message", false, "")
	asJSON := set.Bool("json", false, "")
	if _, err := parse(set, args, 0, 0); err != nil {
		return err
	}
	where, err := nodePlace()
	if err != nil {
		return err
	}
	onHost := where.answers == ""
	if onHost && os.Geteuid() != 0 {
		return errors.New("only root can look at everything here; try: sudo vigil doctor")
	}
	var checks []check
	if onHost {
		checks = append(checks, checkKernel()...)
		checks = append(checks, checkLogins(ctx)...)
		checks = append(checks, checkDisk(filepath.Dir(sensorFolder)))
	}
	settings, err := config.Load(where.settings, os.Getenv)
	if err != nil {
		if !onHost && errors.Is(err, os.ErrNotExist) {
			return errNoSetup
		}
		checks = append(checks, bad("settings", "correct the file", "%s", err))
	} else {
		checks = append(checks, good("settings", "%s is in order", filepath.Join(where.settings, "vigil.toml")))
		checks = append(checks, checkNode(ctx, onHost)...)
		checks = append(checks, checkMessages(ctx, settings, onHost, *message))
	}
	if *asJSON {
		if err := encode(s.out, checks); err != nil {
			return err
		}
	}
	wrong := 0
	for _, c := range checks {
		mark := "✓"
		if !c.OK {
			mark = "✗"
			wrong++
		}
		if *asJSON {
			continue
		}
		fmt.Fprintf(s.out, "  %s  %-12s %s\n", mark, c.What, fact.Plain(c.Says))
		if c.Fix != "" {
			fmt.Fprintf(s.out, "     %-12s → %s\n", "", c.Fix)
		}
	}
	if wrong > 0 {
		return fmt.Errorf("%s attention", needsAttention(wrong))
	}
	return nil
}

func needsAttention(n int) string {
	if n == 1 {
		return "1 thing needs"
	}
	return strconv.Itoa(n) + " things need"
}

// checkKernel looks at the part that refuses.
func checkKernel() []check {
	const restart = "systemctl restart vigil-sensor; then: journalctl -u vigil-sensor"
	if err := kernel.Supported(); err != nil {
		return []check{bad("kernel", "see the requirements in docs/operations.md", "%s", err)}
	}
	h, err := kernel.Check()
	if err != nil {
		return []check{bad("kernel", restart, "%s", err)}
	}
	var checks []check
	switch {
	case h.Attached < h.Wanted:
		checks = append(checks, bad("kernel", restart, "only %d of %d programs are in place", h.Attached, h.Wanted))
	case !h.Current:
		checks = append(checks, bad("kernel", restart, "the programs are those of another version than %s", binary))
	default:
		checks = append(checks, good("kernel", "%d programs are in place", h.Attached))
	}
	if h.Beat > time.Minute {
		checks = append(checks, bad("sensor", restart, "gave its last sign of life %s ago, so nothing is refused", h.Beat.Round(time.Second)))
	} else {
		says := "is alive, and nothing is refused yet: the rules rehearse"
		if h.Armed > 0 {
			says = fmt.Sprintf("is alive, and %d of %d rules refuse", h.Armed, len(fact.Rules))
		}
		checks = append(checks, good("sensor", "%s", says))
	}
	if h.Dropped > 0 {
		checks = append(checks, check{What: "reports", OK: true, Says: fmt.Sprintf("%d were lost since the host started, because too much happened at once", h.Dropped)})
	}
	return checks
}

// checkLogins finds out whether whoever logs in gets a label.
func checkLogins(ctx context.Context) []check {
	const again = "run vigil enroll again on your laptop"
	var checks []check
	content, err := os.ReadFile(pamFile)
	switch {
	case err != nil:
		checks = append(checks, bad("logins", again, "%s", err))
	case !strings.Contains(string(content), pamLine):
		checks = append(checks, bad("logins", again, "%s has lost Vigil's line, so every login counts as a stranger's", pamFile))
	default:
		checks = append(checks, good("logins", "are labelled before their first command"))
	}
	settings := scan.Local().LoginSettings(ctx)
	if uses := settings["usepam"]; len(uses) > 0 && uses[0] != "yes" {
		checks = append(checks, bad("logins", "set UsePAM yes for the SSH server", "the SSH server does not use PAM, so no login can be labelled"))
	}
	if _, err := os.Stat(sshdDropIn); err != nil {
		checks = append(checks, bad("links", again, "%s is missing, so no other node can connect", sshdDropIn))
	}
	k, err := kernel.Attach()
	if err != nil {
		return checks
	}
	defer k.Close()
	author, err := k.AuthorOf(os.Getpid())
	if err != nil {
		return append(checks, bad("you", "", "%s", err))
	}
	if author.Kind == kernel.AuthorOwner {
		return append(checks, good("you", "are recognised as the owner"))
	}
	says := "count as a service, not as a person"
	if author.Kind == kernel.AuthorStranger {
		says = "count as a stranger"
	}
	fix := "on your laptop: vigil key approve, and see the story about this login"
	if login, ok := sshd.LoginOf(ctx, scan.Local().Run, os.Getppid()); ok && login.Key != "" {
		fix = "on your laptop: vigil key approve " + login.Key + " \"a name\""
	}
	return append(checks, bad("you", fix, "%s", says))
}

// enoughRoom is what a host's journal needs for a good while.
const enoughRoom = 200 << 20

func checkDisk(folder string) check {
	var room unix.Statfs_t
	if err := unix.Statfs(folder, &room); err != nil {
		return bad("disk", "", "%s", err)
	}
	free := room.Bavail * uint64(room.Bsize)
	if free < enoughRoom {
		return bad("disk", "make room; until then nothing new can be written down", "only %d MB are free for the journal", free>>20)
	}
	return good("disk", "has room for the journal")
}

// checkNode looks at the part that copies and tells.
func checkNode(ctx context.Context, onHost bool) []check {
	start := "systemctl --user enable --now vigil-node"
	if onHost {
		start = "systemctl restart vigil-node; then: journalctl -u vigil-node"
	}
	d, err := openDesk(ctx)
	if err != nil {
		return []check{bad("node", start, "%s", err)}
	}
	defer d.close()
	now := time.Now()
	status, err := d.view.Status(ctx, now)
	if err != nil {
		return []check{bad("node", start, "%s", err)}
	}
	if now.Sub(status.NodeAt) > time.Minute {
		return []check{bad("node", start, "does not run; it last did %s", view.Ago(status.NodeAt, now))}
	}
	checks := []check{good("node", "runs")}
	if len(status.Hosts) == 0 {
		return append(checks, bad("hosts", "vigil enroll web-1 deploy@web-1.example.com", "no server is protected yet"))
	}
	for _, h := range status.Hosts {
		checks = append(checks, checkHost(h, now))
	}
	if len(status.Hosts) == 1 && onHost {
		checks = append(checks, good("watchers", "only your laptop notices when this host goes silent; a second host would too"))
	}
	return checks
}

func checkHost(h view.HostStatus, now time.Time) check {
	switch {
	case h.Heard.Missing > 0:
		return bad(h.Name, "on the host: journalctl -u vigil-sensor -u vigil-node", "says it wrote %d more entries than it shows", h.Heard.Missing)
	case h.Silent:
		fix := "on the host: sudo vigil doctor"
		if h.Heard.Error != "" {
			return bad(h.Name, fix, "was last heard %s: %s", view.Ago(h.Heard.At, now), h.Heard.Error)
		}
		return bad(h.Name, fix, "was last heard %s", view.Ago(h.Heard.At, now))
	case h.Heard.Off.Abs() > time.Minute:
		return bad(h.Name, "on the host: timedatectl", "has a clock that is %s off, so orders may count as too late", h.Heard.Off.Abs().Round(time.Second))
	}
	return good(h.Name, "is heard, %s", ruleSummary(h.Rules))
}

func checkMessages(ctx context.Context, settings config.Config, onHost, send bool) check {
	client, err := pager.Client(settings.Proxy)
	if err != nil {
		return bad("messages", "", "%s", err)
	}
	ways := channels(settings, client)
	if len(ways) == 0 {
		if !onHost {
			return good("messages", "are sent by your servers; this machine sends none")
		}
		return bad("messages", "set [telegram] in "+hostSettings+"/vigil.toml and VIGIL_TELEGRAM_TOKEN in "+secretsFile, "this host has no way to reach you")
	}
	names := make([]string, 0, len(ways))
	for _, way := range ways {
		names = append(names, way.Name())
		if !send {
			continue
		}
		name := settings.Name
		if name == "" {
			name = "your laptop"
		}
		if _, err := way.Send(ctx, pager.Message{Text: "👋 This is Vigil on " + name + ". Messages arrive.", Key: "doctor", Level: "notice"}); err != nil {
			return bad("messages", "check the token, the chat and the proxy", "%s does not work: %s", way.Name(), err)
		}
	}
	if send {
		return good("messages", "one was sent by %s", strings.Join(names, " and "))
	}
	return good("messages", "go out by %s; to send one now: vigil doctor --message", strings.Join(names, " and "))
}
