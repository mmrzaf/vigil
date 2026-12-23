package cli

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/mmrzaf/vigil/internal/answer"
	"github.com/mmrzaf/vigil/internal/config"
	"github.com/mmrzaf/vigil/internal/identity"
	"github.com/mmrzaf/vigil/internal/journal"
	"github.com/mmrzaf/vigil/internal/node"
	"github.com/mmrzaf/vigil/internal/node/store"
	"github.com/mmrzaf/vigil/internal/view"
)

// parse reads flags wherever they stand and checks how many words are left.
func parse(set *flag.FlagSet, args []string, least, most int) ([]string, error) {
	set.SetOutput(discard{})
	var words []string
	for {
		if err := set.Parse(args); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return nil, &usageError{"help:"}
			}
			return nil, &usageError{err.Error()}
		}
		if set.NArg() == 0 {
			break
		}
		words = append(words, set.Arg(0))
		args = set.Args()[1:]
	}
	if len(words) < least {
		return nil, &usageError{"something is missing"}
	}
	if most >= 0 && len(words) > most {
		return nil, &usageError{fmt.Sprintf("%q is not expected here", words[most])}
	}
	return words, nil
}

type discard struct{}

func (discard) Write(p []byte) (int, error) { return len(p), nil }

// desk is what the owner's commands work with.
type desk struct {
	place place
	cfg   config.Config
	store *store.Store
	view  *view.View
}

var errNoSetup = errors.New("Vigil is not set up here; run: vigil init") //nolint:staticcheck // A name.

// openDesk opens the node's store on this machine for reading.
func openDesk(ctx context.Context) (*desk, error) {
	where, err := nodePlace()
	if err != nil {
		return nil, err
	}
	settings, err := config.Load(where.settings, os.Getenv)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, errNoSetup
	}
	if err != nil {
		return nil, err
	}
	file, _ := node.ReadFolders(where.folder)
	if _, err := os.Stat(file); err != nil {
		if errors.Is(err, fs.ErrPermission) {
			return nil, errors.New("only root and the group vigil may read what this host recorded; try: sudo vigil")
		}
		return nil, errors.New("the node has not run here yet; start it: systemctl --user start vigil-node")
	}
	kept, err := store.Open(ctx, file, true)
	if err != nil {
		return nil, err
	}
	v, err := view.New(ctx, kept, settings.Owner)
	if err != nil {
		kept.Close()
		return nil, err
	}
	return &desk{place: where, cfg: settings, store: kept, view: v}, nil
}

func (d *desk) close() { d.store.Close() }

// host checks a host's name.
func (d *desk) host(name string) (string, error) {
	if d.view.Book.Hosts[name] != nil {
		return name, nil
	}
	if names := d.view.Book.HostNames(); len(names) > 0 {
		return "", fmt.Errorf("there is no host %q; there is %s", name, strings.Join(names, ", "))
	}
	return "", errors.New("no host is enrolled yet; see: vigil enroll")
}

func ownerKeyFile(where place) string { return where.answers + ".key" }

// pen signs the owner's decisions. Only one is held at a time.
type pen struct {
	journal *journal.Writer
	lock    *os.File
	id      identity.ID
}

// takePen opens the owner's journal for writing.
func takePen(where place) (*pen, error) {
	if where.answers == "" {
		return nil, errors.New("decisions are made on your laptop, not on a host")
	}
	if _, err := os.Stat(ownerKeyFile(where)); errors.Is(err, fs.ErrNotExist) {
		return nil, errNoSetup
	}
	key, err := journal.LoadKey(ownerKeyFile(where))
	if err != nil {
		return nil, err
	}
	return newPen(where, key)
}

func newPen(where place, key ed25519.PrivateKey) (*pen, error) {
	if err := os.MkdirAll(filepath.Dir(where.answers), 0o700); err != nil {
		return nil, fmt.Errorf("make the folder for your decisions: %w", err)
	}
	lock, err := os.OpenFile(where.answers+".lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("take the pen: %w", err)
	}
	if err := unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		lock.Close()
		return nil, errors.New("another vigil command is signing something right now; try again")
	}
	writer, damage, err := journal.OpenWriter(where.answers, key)
	if err != nil {
		lock.Close()
		return nil, err
	}
	if damage != nil {
		writer.Close()
		lock.Close()
		return nil, fmt.Errorf("the journal of your decisions is damaged (%w); the files are in %s. Restore them from a backup before you decide anything else", damage.Cause, damage.Moved)
	}
	return &pen{journal: writer, lock: lock, id: identity.OfPrivate(key)}, nil
}

func (p *pen) sign(answers ...answer.Answer) error {
	bodies := make([]json.RawMessage, 0, len(answers))
	for _, a := range answers {
		body, err := a.Encode()
		if err != nil {
			return err
		}
		bodies = append(bodies, body)
	}
	_, err := p.journal.Append(time.Now(), bodies...)
	return err
}

func (p *pen) close() {
	p.journal.Close()
	p.lock.Close()
}

// decide signs answers with the owner's key.
func (d *desk) decide(answers ...answer.Answer) error {
	_, err := d.decideNumbered(answers...)
	return err
}

// decideNumbered also returns the number of the last answer, by which a host
// refers to it.
func (d *desk) decideNumbered(answers ...answer.Answer) (uint64, error) {
	p, err := takePen(d.place)
	if err != nil {
		return 0, err
	}
	defer p.close()
	err = p.sign(answers...)
	return p.journal.Head().Seq, err
}

func runInit(_ context.Context, args []string, s streams) error {
	if err := noArgs(args); err != nil {
		return err
	}
	where, err := laptopPlace()
	if err != nil {
		return err
	}
	settings := filepath.Join(where.settings, "vigil.toml")
	if _, err := os.Stat(ownerKeyFile(where)); err == nil {
		key, err := journal.LoadKey(ownerKeyFile(where))
		if err != nil {
			return err
		}
		fmt.Fprintf(s.out, "You are set up already. Your public key is\n  %s\nand your settings are in %s\n", identity.OfPrivate(key), settings)
		return nil
	}
	for _, folder := range []string{where.settings, where.folder} {
		if err := os.MkdirAll(folder, 0o700); err != nil {
			return fmt.Errorf("make %s: %w", folder, err)
		}
	}
	key, err := journal.LoadKey(ownerKeyFile(where))
	if err != nil {
		return err
	}
	_, keyFile := node.ReadFolders(where.folder)
	nodeKey, err := journal.LoadKey(keyFile)
	if err != nil {
		return err
	}
	if _, err := os.Stat(settings); errors.Is(err, fs.ErrNotExist) {
		content := fmt.Sprintf(laptopSettings, identity.OfPrivate(key))
		if err := journal.WriteFile(settings, []byte(content), 0o600); err != nil {
			return fmt.Errorf("write your settings: %w", err)
		}
	}
	p, err := newPen(where, key)
	if err != nil {
		return err
	}
	defer p.close()
	if err := p.sign(answer.Answer{Kind: answer.AddLaptop, Node: identity.OfPrivate(nodeKey)}); err != nil {
		return err
	}
	fmt.Fprintf(s.out, `Made the key that signs your decisions: %s
Whoever has it speaks for you. Back it up where only you can reach it.

Your settings are in %s
Next, protect a server:  vigil enroll web-1 deploy@web-1.example.com
`, ownerKeyFile(where), settings)
	return nil
}

const laptopSettings = `# Vigil on your laptop. All settings are described in docs/operations.md.

# Your public key. Hosts believe only what its private half has signed.
owner = "%s"
`

// status

func runStatus(ctx context.Context, args []string, s streams) error {
	set := flag.NewFlagSet("", flag.ContinueOnError)
	asJSON := set.Bool("json", false, "")
	if _, err := parse(set, args, 0, 0); err != nil {
		return err
	}
	d, err := openDesk(ctx)
	if err != nil {
		return err
	}
	defer d.close()
	status, err := d.view.Status(ctx, time.Now())
	if err != nil {
		return err
	}
	if *asJSON {
		return encode(s.out, status)
	}
	printStatus(s.out, status, d.cfg.Zone)
	return nil
}

func ruleSummary(modes map[string]string) string {
	counts := map[string]int{}
	for _, mode := range modes {
		counts[mode]++
	}
	switch {
	case counts["armed"] == len(modes):
		return "armed"
	case counts["armed"] > 0:
		return fmt.Sprintf("%d of %d rules armed", counts["armed"], len(modes))
	case counts["off"] == len(modes):
		return "off"
	}
	return "rehearsing"
}

func ago(t, now time.Time) string {
	d := now.Sub(t)
	switch {
	case t.IsZero():
		return "never"
	case d < 90*time.Second:
		return "just now"
	case d < 90*time.Minute:
		return fmt.Sprintf("%d minutes ago", int(d.Minutes()+0.5))
	case d < 36*time.Hour:
		return fmt.Sprintf("%d hours ago", int(d.Hours()+0.5))
	}
	return fmt.Sprintf("%d days ago", int(d.Hours()/24+0.5))
}

// table writes rows with aligned columns.
func table(rows [][]string) string {
	var widths []int
	for _, row := range rows {
		for i, cell := range row {
			if i == len(widths) {
				widths = append(widths, 0)
			}
			widths[i] = max(widths[i], len([]rune(cell)))
		}
	}
	var text strings.Builder
	for _, row := range rows {
		line := "  "
		for i, cell := range row {
			line += cell
			if i+1 < len(row) {
				line += strings.Repeat(" ", widths[i]-len([]rune(cell))+2)
			}
		}
		text.WriteString(strings.TrimRight(line, " ") + "\n")
	}
	return text.String()
}

func oneOf(word string, words ...string) bool { return slices.Contains(words, word) }
