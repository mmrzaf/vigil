package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/mmrzaf/vigil/internal/config"
	"github.com/mmrzaf/vigil/internal/fact"
	"github.com/mmrzaf/vigil/internal/judge"
	"github.com/mmrzaf/vigil/internal/story"
	"github.com/mmrzaf/vigil/internal/view"
	"github.com/mmrzaf/vigil/internal/writer"
)

// newWriter returns the configured model, or nil.
func newWriter(settings config.Config) (*writer.Writer, error) {
	if settings.Model.URL == "" {
		return nil, nil
	}
	var proxy func(*http.Request) (*url.URL, error)
	if settings.Proxy != "" {
		through, err := url.Parse(settings.Proxy)
		if err != nil {
			return nil, errors.New("the proxy is not a valid address")
		}
		proxy = http.ProxyURL(through)
	}
	return &writer.Writer{
		URL: settings.Model.URL, Model: settings.Model.Name, Key: settings.ModelKey, Headers: settings.Model.Headers,
		HTTP: writer.Client(proxy), Zone: settings.Zone,
	}, nil
}

// phraser hands the node's stories to the model.
type phraser struct{ writer *writer.Writer }

func (p phraser) Phrase(ctx context.Context, s *story.Story) (string, error) {
	words, err := p.writer.Phrase(ctx, s)
	return words.Text, err
}

func runAsk(ctx context.Context, args []string, s streams) error {
	set := flag.NewFlagSet("", flag.ContinueOnError)
	on := set.String("host", "", "")
	since := set.String("since", "7d", "")
	words, err := parse(set, args, 1, -1)
	if err != nil {
		return err
	}
	question := strings.Join(words, " ")
	d, err := openDesk(ctx)
	if err != nil {
		return err
	}
	defer d.close()
	model, err := newWriter(d.cfg)
	if err != nil {
		return err
	}
	if model == nil {
		return fmt.Errorf("no model is configured. Set [model] in %s/vigil.toml and VIGIL_MODEL_KEY in the file env beside it. Without one, vigil why and vigil log answer from the same journals", d.place.settings)
	}
	from, err := parseSince(*since, time.Now(), d.cfg.Zone)
	if err != nil {
		return err
	}
	hosts := d.view.Book.HostNames()
	if *on != "" {
		host, err := d.host(*on)
		if err != nil {
			return err
		}
		hosts = []string{host}
	} else if named := slices.DeleteFunc(slices.Clone(hosts), func(host string) bool { return !strings.Contains(question, host) }); len(named) > 0 {
		hosts = named
	}
	var found []view.Line
	for _, host := range hosts {
		lines, err := d.view.Log(ctx, host, from, time.Now().Add(time.Hour), isWorthAsking)
		if err != nil {
			return err
		}
		found = append(found, lines...)
	}
	slices.SortStableFunc(found, func(a, b view.Line) int { return a.At.Compare(b.At) })
	found = relevant(question, found)
	if len(found) == 0 {
		fmt.Fprintf(s.out, "Nothing was recorded since %s.\n", from.Format("Mon 2 Jan 15:04"))
		return nil
	}
	fmt.Fprintf(s.err, "Asking %s about %s, with the names taken out …\n", d.cfg.Model.Name, count(len(found), "entry", "entries"))
	reply, err := model.Ask(ctx, question, found)
	if err != nil {
		return err
	}
	fmt.Fprintf(s.out, "%s\n\nThis rests on\n", plainLines(reply.Text))
	evidence := make([]view.Line, 0, len(reply.Cites))
	for _, n := range reply.Cites {
		evidence = append(evidence, found[n-1])
	}
	printLines(s.out, evidence, d.cfg.Zone, len(hosts) > 1)
	return nil
}

// isWorthAsking leaves out what would only fill the question.
func isWorthAsking(f fact.Fact) bool {
	left := []fact.Kind{fact.HabitLearned, fact.HostSurveyed, fact.HostProved, fact.LoginEnded, fact.SensorStarted, fact.SensorStopping}
	return !slices.Contains(left, f.Kind) && !isChatter(f)
}

// mostAsked is how many entries a question comes with.
const mostAsked = 150

// relevant picks the entries for a question: those that share a word with it
// and those that mattered. When none do, the latest have to be enough.
func relevant(question string, lines []view.Line) []view.Line {
	var words []string
	for _, word := range strings.FieldsFunc(strings.ToLower(question), func(r rune) bool { return strings.ContainsRune(" ,;?!\"'()", r) }) {
		if len(word) > 3 && !slices.Contains(small, word) {
			words = append(words, word)
		}
	}
	picked := slices.DeleteFunc(slices.Clone(lines), func(l view.Line) bool {
		if judge.Of(l.Fact).Verdict > judge.Quiet {
			return false
		}
		text := strings.ToLower(story.Say(l.Fact) + " " + story.Who(l.Fact.Author))
		return !slices.ContainsFunc(words, func(word string) bool { return strings.Contains(text, word) })
	})
	if len(picked) == 0 {
		picked = lines
	}
	return picked[max(0, len(picked)-mostAsked):]
}

// small words are in every question.
var small = []string{
	"what", "when", "where", "which", "that", "this", "there", "have", "been", "were", "does", "from", "with", "happened", "anything",
	"last", "week", "night", "today", "yesterday", "server", "servers",
}
