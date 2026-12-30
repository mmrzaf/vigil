package cli

import (
	"context"
	"flag"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/mmrzaf/vigil/internal/answer"
	"github.com/mmrzaf/vigil/internal/fact"
	"github.com/mmrzaf/vigil/internal/habit"
	"github.com/mmrzaf/vigil/internal/judge"
	"github.com/mmrzaf/vigil/internal/story"
	"github.com/mmrzaf/vigil/internal/view"
)

func printStatus(out io.Writer, status view.Status, zone *time.Location) {
	if len(status.Hosts) == 0 {
		fmt.Fprintln(out, "No server is protected yet. Start with: vigil enroll web-1 deploy@web-1.example.com")
		return
	}
	rows := make([][]string, 0, len(status.Hosts))
	var waiting []*story.Story
	for _, h := range status.Hosts {
		mark, heard := "●", "heard "+view.Ago(h.Heard.At, status.At)
		if h.Silent {
			mark, heard = "○", "silent, last "+heard
		}
		note := "nothing is waiting"
		switch {
		case h.Heard.Missing:
			note = "hides something: vigil doctor"
		case len(h.Waiting) > 0:
			note = fmt.Sprintf("%s waiting for you", count(len(h.Waiting), "story", "stories"))
		case h.Undecided > 0:
			note = fmt.Sprintf("%s your word: vigil arm %s", needsWord(h.Undecided), h.Name)
		}
		rows = append(rows, []string{mark, h.Name, ruleSummary(h.Rules), heard, note})
		waiting = append(waiting, h.Waiting...)
	}
	fmt.Fprint(out, table(rows))
	if status.At.Sub(status.NodeAt) > time.Minute {
		fmt.Fprintf(out, "\nThis machine's node last ran %s, so this may be old. Start it: systemctl --user start vigil-node\n", view.Ago(status.NodeAt, status.At))
	}
	if len(waiting) > 0 {
		fmt.Fprintln(out, "\nWaiting for you")
		fmt.Fprint(out, storyTable(waiting, zone))
	}
}

func count(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return story.Number(n) + " " + many
}

func needsWord(n int) string {
	if n == 1 {
		return "1 thing needs"
	}
	return story.Number(n) + " things need"
}

func storyTable(stories []*story.Story, zone *time.Location) string {
	rows := make([][]string, 0, len(stories))
	for _, s := range stories {
		rows = append(rows, []string{s.ID, s.Last.In(zone).Format("Mon 2 Jan 15:04"), s.Host, s.Mark() + " " + s.Title()})
	}
	return table(rows)
}

func runShow(ctx context.Context, args []string, s streams) error {
	set := flag.NewFlagSet("", flag.ContinueOnError)
	asJSON := set.Bool("json", false, "")
	words, err := parse(set, args, 1, 1)
	if err != nil {
		return err
	}
	d, err := openDesk(ctx)
	if err != nil {
		return err
	}
	defer d.close()
	one, err := d.view.Story(ctx, words[0])
	if err != nil {
		return err
	}
	if *asJSON {
		return encode(s.out, one)
	}
	inWords, err := d.view.Words(ctx, one)
	if err != nil {
		return err
	}
	printStory(s.out, one, inWords, d.cfg.Zone)
	return nil
}

func printStory(out io.Writer, s *story.Story, words string, zone *time.Location) {
	fmt.Fprintf(out, "%s %s · %s\n", s.Mark(), fact.Plain(s.Host), s.Title())
	fmt.Fprintf(out, "%s, by %s\n\n", s.Began.In(zone).Format("Monday 2 January")+", "+s.When(zone), story.Who(s.Author))
	if words != "" {
		fmt.Fprintf(out, "%s\n\n", plainLines(words))
	}
	for _, m := range s.Moments {
		fmt.Fprintf(out, "  %s  %s\n", m.At.In(zone).Format("15:04:05"), m.Line())
		if chain := chainOf(m.Fact); chain != "" && m.Verdict > judge.Quiet {
			fmt.Fprintf(out, "            %s\n", chain)
		}
	}
	if s.More > 0 {
		fmt.Fprintf(out, "  and %s that no longer fit; see: vigil log %s\n", count(s.More, "more thing", "more things"), s.Host)
	}
	if len(s.Reasons) > 0 {
		fmt.Fprintln(out, "\nWhy it matters")
		for _, reason := range s.Reasons {
			fmt.Fprintf(out, "  %s (%s, %s)\n", reason.Why, reason.Verdict, reason.Code)
		}
	}
	switch {
	case s.Reply == answer.Mine:
		fmt.Fprintln(out, "\nYou said that this was you.")
	case s.Reply == answer.Intruder:
		fmt.Fprintf(out, "\nYou said that this was an intruder. What to do: vigil intruder %s\n", s.ID)
	case s.Verdict > judge.Quiet:
		fmt.Fprintf(out, "\nWas it you?  vigil mine %s\nIf not:      vigil intruder %s\n", s.ID, s.ID)
		if s.MayBeDeploying() {
			fmt.Fprintf(out, "\nIf it is what deploys your containers, say so once and its deploys no longer ring:\n  vigil deployer %s %s\n", s.Host, view.ShellWord(serviceOf(s.Author)))
		}
	}
}

// plainLines makes text from outside safe to print while keeping its lines.
func plainLines(text string) string {
	lines := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
	for i := range lines {
		lines[i] = fact.Plain(lines[i])
	}
	return strings.Join(lines, "\n")
}

// chainOf shows how an action came about, from the first process to the last.
func chainOf(f fact.Fact) string {
	names := make([]string, 0, len(f.Steps))
	for i := len(f.Steps) - 1; i >= 0; i-- {
		name := f.Steps[i].Program
		if slash := strings.LastIndexByte(name, '/'); slash >= 0 {
			name = name[slash+1:]
		}
		names = append(names, fact.Cut(fact.Plain(name), 40))
	}
	return strings.Join(names, " → ")
}

func parseSince(text string, now time.Time, zone *time.Location) (time.Time, error) {
	now = now.In(zone)
	today := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, zone)
	switch text {
	case "today":
		return today, nil
	case "yesterday":
		return today.AddDate(0, 0, -1), nil
	}
	if days, ok := strings.CutSuffix(text, "d"); ok {
		var n int
		if _, err := fmt.Sscanf(days, "%d", &n); err == nil && n > 0 {
			return now.AddDate(0, 0, -n), nil
		}
	}
	if d, err := time.ParseDuration(text); err == nil && d > 0 {
		return now.Add(-d), nil
	}
	for _, form := range []string{"2006-01-02 15:04", "2006-01-02"} {
		if t, err := time.ParseInLocation(form, text, zone); err == nil {
			return t, nil
		}
	}
	return time.Time{}, &usageError{fmt.Sprintf("%q is not a time; try 3h, 7d, yesterday or 2026-05-04", text)}
}

func runLog(ctx context.Context, args []string, s streams) error {
	set := flag.NewFlagSet("", flag.ContinueOnError)
	since := set.String("since", "24h", "")
	all := set.Bool("all", false, "")
	asJSON := set.Bool("json", false, "")
	words, err := parse(set, args, 1, 1)
	if err != nil {
		return err
	}
	d, err := openDesk(ctx)
	if err != nil {
		return err
	}
	defer d.close()
	host, err := d.host(words[0])
	if err != nil {
		return err
	}
	from, err := parseSince(*since, time.Now(), d.cfg.Zone)
	if err != nil {
		return err
	}
	lines, err := d.view.Log(ctx, host, from, time.Now().Add(time.Hour), func(f fact.Fact) bool {
		return *all || (f.Kind != fact.HabitLearned && f.Kind != fact.HostSurveyed && !isChatter(f))
	})
	if err != nil {
		return err
	}
	if *asJSON {
		for _, line := range lines {
			if err := encode(s.out, line); err != nil {
				return err
			}
		}
		return nil
	}
	if len(lines) == 0 {
		fmt.Fprintf(s.out, "Nothing was recorded on %s since %s.\n", host, from.Format("Mon 2 Jan 15:04"))
		return nil
	}
	printLines(s.out, lines, d.cfg.Zone, false)
	return nil
}

// isChatter is what only matters when looking closely.
func isChatter(f fact.Fact) bool {
	return f.Kind == fact.ProgramStarted && f.Outcome == fact.Seen && judge.Of(f).Verdict == judge.Quiet
}

func printLines(out io.Writer, lines []view.Line, zone *time.Location, withHost bool) {
	day := ""
	for _, line := range lines {
		at := line.At.In(zone)
		if today := at.Format("Monday 2 January 2006"); today != day {
			day = today
			fmt.Fprintf(out, "%s\n", day)
		}
		where := ""
		if withHost {
			where = fact.Plain(line.Host) + "  "
		}
		text := story.Say(line.Fact)
		if line.Fact.Count > 1 && line.Fact.Kind != fact.LoginsFailed && line.Fact.Kind != fact.SensorBlind {
			text = strings.TrimSuffix(text, ".") + fmt.Sprintf(" (%s more times).", story.Number(line.Fact.Count))
		}
		who := story.Who(line.Fact.Author)
		if line.Fact.Author.Probably {
			who = "probably " + who
		}
		if line.Fact.Author.Via != "" {
			who += ", through " + fact.Plain(line.Fact.Author.Via)
		}
		fmt.Fprintf(out, "  %s  %s%-24s %s\n", at.Format("15:04:05"), where, who, text)
	}
}

func runWhy(ctx context.Context, args []string, s streams) error {
	set := flag.NewFlagSet("", flag.ContinueOnError)
	on := set.String("host", "", "")
	asJSON := set.Bool("json", false, "")
	words, err := parse(set, args, 1, 1)
	if err != nil {
		return err
	}
	d, err := openDesk(ctx)
	if err != nil {
		return err
	}
	defer d.close()
	hosts := d.view.Book.HostNames()
	if *on != "" {
		host, err := d.host(*on)
		if err != nil {
			return err
		}
		hosts = []string{host}
	}
	var found []view.Line
	for _, host := range hosts {
		lines, err := d.view.Why(ctx, host, words[0])
		if err != nil {
			return err
		}
		found = append(found, lines...)
	}
	if *asJSON {
		return encode(s.out, found)
	}
	if len(found) == 0 {
		fmt.Fprintf(s.out, "Nothing is recorded about %s. It has not changed since Vigil came, or Vigil does not watch it.\n", fact.Plain(words[0]))
		return nil
	}
	// The last one is the answer; the rest is its history.
	last := found[0]
	for _, line := range found {
		if line.At.After(last.At) {
			last = line
		}
	}
	at := last.At.In(d.cfg.Zone)
	fmt.Fprintf(s.out, "%s\n%s, %s, by %s\n", story.Say(last.Fact), fact.Plain(last.Host), at.Format("Monday 2 January 2006 15:04"), describeAuthor(last.Fact.Author))
	if chain := chainOf(last.Fact); chain != "" {
		fmt.Fprintf(s.out, "%s\n", chain)
	}
	if len(found) > 1 {
		fmt.Fprintln(s.out, "\nIts history")
		const most = 20
		if len(found) > most {
			found = found[len(found)-most:]
		}
		printLines(s.out, found, d.cfg.Zone, len(hosts) > 1)
	}
	return nil
}

func describeAuthor(a fact.Author) string {
	who := story.Who(a)
	if a.Via != "" {
		who += ", through " + fact.Plain(a.Via)
	}
	if a.Probably {
		who = "probably " + who + "; others could have asked at the same time"
	}
	return who
}

func runDoors(ctx context.Context, args []string, s streams) error {
	set := flag.NewFlagSet("", flag.ContinueOnError)
	asJSON := set.Bool("json", false, "")
	words, err := parse(set, args, 1, 1)
	if err != nil {
		return err
	}
	d, err := openDesk(ctx)
	if err != nil {
		return err
	}
	defer d.close()
	host, err := d.host(words[0])
	if err != nil {
		return err
	}
	doors, err := d.view.Doors(ctx, host)
	if err != nil {
		return err
	}
	if *asJSON {
		return encode(s.out, doors)
	}
	for _, group := range []struct {
		title string
		items []view.DoorItem
		none  string
	}{
		{"Keys that open an account", doors.Keys, "none"},
		{"Accounts somebody can use", doors.Accounts, "none"},
		{"Who may become somebody else", doors.Sudo, "nobody, through sudo"},
		{"Listening to the outside, unless a firewall keeps it closed", doors.Ports, "nothing"},
		{"Containers that can control the host", doors.Containers, "none"},
		{"Services that can control the host", doors.Strong, "none"},
		{"Changed while nobody was watching", doors.Loose, ""},
	} {
		if len(group.items) == 0 {
			if group.none != "" {
				fmt.Fprintf(s.out, "%s\n  %s\n\n", group.title, group.none)
			}
			continue
		}
		fmt.Fprintln(s.out, group.title)
		rows := make([][]string, 0, len(group.items))
		for _, item := range group.items {
			mark := " "
			about := item.About
			if item.Odd != "" {
				mark = "!"
				about = strings.TrimPrefix(about+" · "+item.Odd, " · ")
			}
			rows = append(rows, []string{mark, fact.Plain(item.Name), fact.Plain(about)})
		}
		fmt.Fprintln(s.out, table(rows))
	}
	fmt.Fprintf(s.out, "As of %s.\n", doors.Taken.In(d.cfg.Zone).Format("Mon 2 Jan 15:04"))
	return nil
}

func runHabits(ctx context.Context, args []string, s streams) error {
	set := flag.NewFlagSet("", flag.ContinueOnError)
	asJSON := set.Bool("json", false, "")
	words, err := parse(set, args, 1, 2)
	if err != nil {
		return err
	}
	d, err := openDesk(ctx)
	if err != nil {
		return err
	}
	defer d.close()
	host, err := d.host(words[0])
	if err != nil {
		return err
	}
	items, err := d.view.Habits(ctx, host)
	if err != nil {
		return err
	}
	if len(words) == 2 {
		kept := items[:0]
		for _, item := range items {
			if item.Service == words[1] {
				kept = append(kept, item)
			}
		}
		items = kept
	}
	if *asJSON {
		return encode(s.out, items)
	}
	if len(words) == 2 {
		printHabits(s.out, items)
		return nil
	}
	printServices(s.out, host, items)
	return nil
}

// printServices tells what every service does, in a few lines each.
func printServices(out io.Writer, host string, items []view.HabitItem) {
	if len(items) == 0 {
		fmt.Fprintln(out, "Nothing has been learned yet.")
		return
	}
	services := map[string][]view.HabitItem{}
	for _, item := range items {
		services[item.Service] = append(services[item.Service], item)
	}
	names := slices.Sorted(maps.Keys(services))
	for _, name := range names {
		fmt.Fprintln(out, fact.Plain(name))
		runs := map[habit.Phase][]string{}
		for _, item := range services[name] {
			if item.State == habit.Waiting {
				fmt.Fprintf(out, "  ! %s, which needs your word:\n      vigil allow %s %s %s\n", fact.Plain(view.Explain(item.Habit)), host, view.ShellWord(name), view.ShellWord(item.Habit.String()))
				continue
			}
			if item.Habit.Kind == habit.Program {
				runs[item.Habit.Phase] = append(runs[item.Habit.Phase], fact.Plain(item.Habit.What))
				continue
			}
			fmt.Fprintf(out, "  %s\n", fact.Plain(view.Explain(item.Habit)))
		}
		for _, phase := range []struct {
			phase habit.Phase
			when  string
		}{{habit.Running, "runs"}, {habit.Startup, "while it starts, runs"}, {habit.OnRequest, "when asked from outside, runs"}} {
			if programs := runs[phase.phase]; len(programs) > 0 {
				fmt.Fprintf(out, "  %s %s\n", phase.when, strings.Join(programs, ", "))
			}
		}
	}
	fmt.Fprintf(out, "\nTo take one of them back: vigil habits %s <service> shows how each is written, and vigil forget takes it.\n", host)
}

func printHabits(out io.Writer, items []view.HabitItem) {
	if len(items) == 0 {
		fmt.Fprintln(out, "Nothing has been learned yet.")
		return
	}
	items = slices.Clone(items)
	slices.SortStableFunc(items, func(a, b view.HabitItem) int { return strings.Compare(a.Service, b.Service) })
	last := ""
	for _, item := range items {
		if item.Service != last {
			last = item.Service
			fmt.Fprintln(out, fact.Plain(last))
		}
		state := ""
		switch item.State {
		case habit.Waiting:
			state = "  needs your word"
		case habit.Allowed:
			state = "  allowed by you"
		case habit.Learned:
		}
		fmt.Fprintf(out, "  %-52s %s%s\n", fact.Plain(view.Explain(item.Habit)), fact.Plain(item.Habit.String()), state)
	}
}
