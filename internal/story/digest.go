package story

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/mmrzaf/vigil/internal/fact"
	"github.com/mmrzaf/vigil/internal/judge"
)

// Digest adds up what happened over a day, or longer.
type Digest struct {
	Hosts    int
	Deploys  int
	Packages int
	Logins   int
	Attempts int
	Refused  int
	// GotIn counts logins of strangers.
	GotIn int
	// Notable are the stories worth a line, and Waiting those that need an
	// answer.
	Notable []*Story
	Waiting []*Story
	// Rehearsing are the hosts that do not refuse yet, with how many things
	// need the owner's word before they can.
	Rehearsing map[string]int
	// Silent are the hosts nobody hears from.
	Silent []string
}

// Count adds a fact.
func (d *Digest) Count(f fact.Fact) {
	switch f.Kind {
	case fact.ContainerStarted:
		if f.Container != nil && f.Container.Previous != "" {
			d.Deploys++
		}
	case fact.PackagesChanged:
		d.Packages += len(f.Packages)
	case fact.LoginStarted:
		switch {
		case f.Author.Kind == fact.Owner && f.Login != nil && f.Login.Why != fact.ConfirmedLater:
			d.Logins++
		case f.Author.Kind == fact.Stranger:
			d.GotIn++
		}
	case fact.LoginsFailed:
		d.Attempts += f.Count
	}
	if f.Outcome == fact.Refused && f.Kind != fact.LoginsFailed && f.Kind != fact.AnswerApplied {
		d.Refused += max(1, f.Count)
	}
}

// Add adds a story that went on during the time the digest is about.
func (d *Digest) Add(s *Story) {
	switch {
	case s.Waiting():
		d.Waiting = append(d.Waiting, s)
	case s.Verdict > judge.Quiet:
		d.Notable = append(d.Notable, s)
	}
}

// Empty reports whether there is nothing worth a message.
func (d *Digest) Empty() bool {
	return d.Deploys == 0 && d.Packages == 0 && d.Logins == 0 && d.Refused == 0 && d.GotIn == 0 &&
		len(d.Notable) == 0 && len(d.Waiting) == 0 && len(d.Silent) == 0
}

// NeedsYou reports whether something in it waits for the owner. A page is sent
// only once, so this is what brings it back.
func (d *Digest) NeedsYou() bool { return len(d.Waiting) > 0 || len(d.Silent) > 0 }

const maxListed = 8

// Text is the digest as it is sent.
func (d *Digest) Text(title string) string {
	var text strings.Builder
	mark := "☀️"
	if d.NeedsYou() {
		mark = "🟠"
	}
	fmt.Fprintf(&text, "%s %s on %s\n", mark, title, plural(d.Hosts, "server"))

	var done []string
	add := func(count int, text string) {
		if count > 0 {
			done = append(done, text)
		}
	}
	add(d.Deploys, plural(d.Deploys, "deploy"))
	add(d.Packages, plural(d.Packages, "package")+" changed")
	add(d.Logins, "you logged in "+times(d.Logins))
	if len(done) > 0 {
		line := strings.Join(done, ", ")
		text.WriteString(strings.ToUpper(line[:1]) + line[1:] + ".\n")
	} else {
		text.WriteString("Nobody changed anything.\n")
	}
	if d.Attempts > 0 {
		result := "none got in"
		if d.GotIn > 0 {
			result = plural(d.GotIn, "stranger") + " got in"
		}
		fmt.Fprintf(&text, "%s, %s.\n", plural(d.Attempts, "failed login"), result)
	} else if d.GotIn > 0 {
		fmt.Fprintf(&text, "%s got in.\n", plural(d.GotIn, "stranger"))
	}
	if d.Refused > 0 {
		fmt.Fprintf(&text, "Refused %s.\n", times(d.Refused))
	}
	for _, host := range d.Silent {
		fmt.Fprintf(&text, "%s has not been heard from.\n", host)
	}
	d.list(&text, "Worth knowing:", d.Notable)
	d.list(&text, "Waiting for you:", d.Waiting)
	if len(d.Notable) == 0 && len(d.Waiting) == 0 && len(d.Silent) == 0 {
		text.WriteString("Nothing unexplained.\n")
	}
	for _, host := range sortedKeys(d.Rehearsing) {
		if waiting := d.Rehearsing[host]; waiting > 0 {
			fmt.Fprintf(&text, "%s is rehearsing. %s your word: vigil arm %s\n", host, needs(waiting), host)
		} else {
			fmt.Fprintf(&text, "%s is rehearsing and refuses nothing yet: vigil arm %s\n", host, host)
		}
	}
	return strings.TrimRight(text.String(), "\n")
}

func (d *Digest) list(text *strings.Builder, title string, stories []*Story) {
	if len(stories) == 0 {
		return
	}
	stories = slices.Clone(stories)
	slices.SortFunc(stories, func(a, b *Story) int { return a.Began.Compare(b.Began) })
	text.WriteString(title + "\n")
	for _, s := range stories[:min(maxListed, len(stories))] {
		fmt.Fprintf(text, "· %s: %s (%s)\n", s.Host, s.Title(), s.ID)
	}
	if more := len(stories) - maxListed; more > 0 {
		fmt.Fprintf(text, "· and %d more: vigil\n", more)
	}
}

func times(count int) string {
	switch count {
	case 1:
		return "once"
	case 2:
		return "twice"
	}
	return Number(count) + " times"
}

func needs(count int) string {
	if count == 1 {
		return "1 thing needs"
	}
	return Number(count) + " things need"
}

func sortedKeys(m map[string]int) []string {
	keys := make([]string, 0, len(m))
	for key := range m {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	return keys
}

// Silence is a host nobody hears from.
type Silence struct {
	Since time.Time
	// Stopped is set when its sensor said goodbye.
	Stopped bool
	// Reachable is set when its node still answers, so that only the sensor
	// can have stopped.
	Reachable bool
	// Hides is set when it gives signs of life and its journal cannot be read.
	Hides bool
}

// Text is the message about it.
func (s Silence) Text(host string, zone *time.Location) string {
	at := s.Since.In(zone).Format("15:04")
	switch {
	case s.Hides:
		return fmt.Sprintf("🔴 %s · Something is missing\nThe sensor runs, but since %s nobody can read what it writes down. Something may be happening there that you are not told about.\nOn the host: journalctl -u vigil-node", host, at)
	case s.Stopped:
		return fmt.Sprintf("🟠 %s · Vigil is switched off\nIt was stopped at %s and has not come back. The rules no longer refuse anything.\nOn the host: systemctl status vigil-sensor", host, at)
	case s.Reachable:
		return fmt.Sprintf("🔴 %s · Vigil was silenced\nThe server is up, but its sensor has said nothing since %s, and it did not say goodbye.\nOn the host: systemctl status vigil-sensor", host, at)
	}
	return fmt.Sprintf("🔴 %s · No sign of life\nNothing has been heard since %s. The server is down, or the connection to it is.", host, at)
}

// BackText replaces it when the host is heard again.
func BackText(host string, since, back time.Time, zone *time.Location) string {
	return fmt.Sprintf("✅ %s · Back\nIt was silent from %s to %s.", host, since.In(zone).Format("15:04"), back.In(zone).Format("15:04"))
}
