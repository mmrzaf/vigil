package ui

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"html/template"
	"slices"
	"strings"
	"time"

	"github.com/mmrzaf/vigil/internal/answer"
	"github.com/mmrzaf/vigil/internal/fact"
	"github.com/mmrzaf/vigil/internal/habit"
	"github.com/mmrzaf/vigil/internal/judge"
	"github.com/mmrzaf/vigil/internal/story"
	"github.com/mmrzaf/vigil/internal/version"
	"github.com/mmrzaf/vigil/internal/view"
)

const defaultRange = "24h"

type span struct {
	Name  string
	Label string
	long  time.Duration
	// step is how far apart the times on the axis are.
	step   time.Duration
	format string
}

var ranges = map[string]span{
	"6h":  {"6h", "6 hours", 6 * time.Hour, time.Hour, "15:04"},
	"24h": {"24h", "Day", 24 * time.Hour, 3 * time.Hour, "15:04"},
	"7d":  {"7d", "Week", 7 * 24 * time.Hour, 24 * time.Hour, "Mon 2"},
	"30d": {"30d", "Month", 30 * 24 * time.Hour, 5 * 24 * time.Hour, "2 Jan"},
}

var rangeOrder = []string{"6h", "24h", "7d", "30d"}

// Screen is everything on the page.
type Screen struct {
	Now     time.Time
	Version string
	Zone    string
	Ask     question
	Ranges  []span
	Pulse   Pulse
	Waiting []Card
	Axis    []Tick
	Hosts   []Lane
	Why     *Answer
}

// Pulse is how everything is, in one sentence.
type Pulse struct {
	Level  string
	Title  string
	Detail string
}

// Card is a story that waits for the owner.
type Card struct {
	Story *story.Story
	Open  bool
	Link  string
}

// Tick is a time on the axis, as a share of its width.
type Tick struct {
	At    string
	Label string
}

// Lane is one host.
type Lane struct {
	Name  string
	Level string
	Heard string
	Rules string
	// Armed holds how each rule is set, for the ones who look closer.
	Modes   []Mode
	Note    string
	Threads []Thread
	// Quiet names the authors who did nothing worth a line.
	Quiet []string
	Open  *Detail
	Parts []Part
	Part  *PartView
}

// Mode is how one rule is set.
type Mode struct{ Rule, Mode string }

// Thread is what one author did over time.
type Thread struct {
	Kind  fact.AuthorKind
	Name  string
	Marks []Mark
}

// Mark is a story on the time line. A login is as wide as it was long.
type Mark struct {
	X, W  string
	Point bool
	Level string
	Label string
	Link  string
	Open  bool
}

// Detail is a story, opened.
type Detail struct {
	Story   *story.Story
	Moments []Moment
	Close   string
	// Commands are what the owner can do about it, on the command line.
	Commands []Command
}

// Moment is one thing in an opened story.
type Moment struct {
	At      time.Time
	Text    string
	Chain   []string
	Matters bool
	Refused bool
}

// Command is something to type, and what it does.
type Command struct{ Text, Does string }

// Part is a view of a host that can be opened below its lane.
type Part struct {
	Name, Label, Link string
	Open              bool
	// Odd counts what deserves a look.
	Odd int
}

// PartView is an opened part.
type PartView struct {
	Name   string
	Taken  time.Time
	Groups []Group
	Empty  string
}

// Group is a list with a title.
type Group struct {
	Title string
	None  string
	Items []view.DoorItem
}

// Answer is what the journals know about one thing.
type Answer struct {
	Asked string
	Lines []view.Line
	Last  *view.Line
	Close string
}

func (s *Server) build(ctx context.Context, q question) (*Screen, error) {
	v, err := s.View(ctx)
	if err != nil {
		return nil, err
	}
	now := s.Now().In(s.Zone)
	status, err := v.Status(ctx, now)
	if err != nil {
		return nil, err
	}
	chosen := ranges[q.Range]
	from := now.Add(-chosen.long)
	stories, err := v.Stories(ctx, "", from)
	if err != nil {
		return nil, err
	}
	screen := &Screen{
		Now: now, Version: version.String(), Zone: s.Zone.String(), Ask: q, Pulse: pulse(status), Axis: axis(from, now, chosen),
	}
	for _, name := range rangeOrder {
		screen.Ranges = append(screen.Ranges, ranges[name])
	}
	var open *story.Story
	if q.Story != "" {
		// A story that is no longer there is simply not shown.
		if open, err = v.Story(ctx, q.Story); err != nil {
			open = nil
		}
	}
	for _, h := range status.Hosts {
		for _, one := range h.Waiting {
			isOpen := open != nil && open.ID == one.ID
			screen.Waiting = append(screen.Waiting, Card{Story: one, Open: isOpen, Link: q.With("story", one.ID)})
		}
		lane, err := s.lane(ctx, v, q, h, stories, open, from, now)
		if err != nil {
			return nil, err
		}
		screen.Hosts = append(screen.Hosts, lane)
	}
	slices.SortStableFunc(screen.Waiting, func(a, b Card) int { return b.Story.Last.Compare(a.Story.Last) })
	if q.Why != "" {
		if screen.Why, err = why(ctx, v, q); err != nil {
			return nil, err
		}
	}
	return screen, nil
}

// pulse sums everything up. The worst comes first.
func pulse(status view.Status) Pulse {
	waiting, silent, armed := 0, []string{}, 0
	for _, h := range status.Hosts {
		waiting += len(h.Waiting)
		if h.Silent || h.Heard.Missing > 0 {
			silent = append(silent, h.Name)
		}
		if isArmed(h.Rules) {
			armed++
		}
	}
	servers := fmt.Sprintf("%d servers", len(status.Hosts))
	if len(status.Hosts) == 1 {
		servers = "1 server"
	}
	switch {
	case len(status.Hosts) == 0:
		return Pulse{"quiet", "Nothing is protected yet", "Start with: vigil enroll web-1 deploy@web-1.example.com"}
	case waiting == 1:
		return Pulse{"page", "1 story is waiting for you", "It is below, with what you can do."}
	case waiting > 1:
		return Pulse{"page", fmt.Sprintf("%d stories are waiting for you", waiting), "The latest is first."}
	case status.At.Sub(status.NodeAt) > time.Minute:
		return Pulse{"notice", "This machine's node does not run", "What you see may be old. Start it: systemctl --user start vigil-node"}
	case len(silent) > 0:
		return Pulse{"page", "Nothing is heard from " + strings.Join(silent, " and "), "See: vigil doctor"}
	case armed == len(status.Hosts):
		return Pulse{"good", "All quiet", servers + ", refusing what does not belong"}
	case armed == 0:
		return Pulse{"good", "All quiet", servers + ", still rehearsing"}
	}
	return Pulse{"good", "All quiet", fmt.Sprintf("%s, %d of them armed", servers, armed)}
}

func isArmed(rules map[string]string) bool {
	for _, mode := range rules {
		if mode == string(answer.Armed) {
			return true
		}
	}
	return false
}

// share is how far along the axis a time is.
func share(at, from, to time.Time) float64 {
	x := float64(at.Sub(from)) / float64(to.Sub(from)) * 100
	return min(100, max(0, x))
}

func percent(x float64) string { return fmt.Sprintf("%.3f%%", x) }

// axis puts times at round hours and days, as the clock on the wall has them.
func axis(from, now time.Time, chosen span) []Tick {
	first := time.Date(from.Year(), from.Month(), from.Day(), 0, 0, 0, 0, from.Location())
	var ticks []Tick
	for i := 0; ; i++ {
		at := first.Add(time.Duration(i) * chosen.step)
		if chosen.step >= 24*time.Hour {
			at = first.AddDate(0, 0, i*int(chosen.step/(24*time.Hour)))
		}
		if at.After(now) {
			return ticks
		}
		// A label at the very edge would be cut off.
		if x := share(at, from, now); x > 1.5 && x < 97 {
			ticks = append(ticks, Tick{At: percent(x), Label: at.Format(chosen.format)})
		}
	}
}

func (s *Server) lane(ctx context.Context, v *view.View, q question, h view.HostStatus, stories []*story.Story, open *story.Story, from, now time.Time) (Lane, error) {
	lane := Lane{Name: h.Name, Rules: "rehearsing", Level: "good", Heard: "heard " + ago(h.Heard.At, now)}
	if isArmed(h.Rules) {
		lane.Rules = "armed"
	}
	for _, rule := range fact.Rules {
		mode := h.Rules[string(rule)]
		lane.Modes = append(lane.Modes, Mode{Rule: string(rule), Mode: mode})
		if lane.Rules == "armed" && mode != string(answer.Armed) {
			lane.Rules = "partly armed"
		}
	}
	switch {
	case h.Heard.Missing > 0:
		lane.Level, lane.Note = "page", fmt.Sprintf("says it wrote %d more entries than it shows", h.Heard.Missing)
	case h.Silent:
		lane.Level, lane.Heard = "page", "silent, last heard "+ago(h.Heard.At, now)
	case len(h.Waiting) > 0:
		lane.Level = "page"
	case h.Undecided > 0:
		lane.Note = fmt.Sprintf("%s your word before you arm it", needs(h.Undecided))
	}
	lane.Threads, lane.Quiet = threads(q, h.Name, stories, open, from, now)
	if open != nil && open.Host == h.Name {
		lane.Open = detail(q, open)
	}
	for _, part := range []struct{ name, label string }{{"doors", "Who can get in"}, {"habits", "What services do"}, {"proof", "What nothing explains"}} {
		isOpen := q.Host == h.Name && q.Part == part.name
		link := q.With("host", h.Name, "part", part.name)
		if isOpen {
			link = q.With("host", "", "part", "")
		}
		lane.Parts = append(lane.Parts, Part{Name: part.name, Label: part.label, Link: link, Open: isOpen})
		if !isOpen {
			continue
		}
		var err error
		if lane.Part, err = openPart(ctx, v, h.Name, part.name); err != nil {
			return lane, err
		}
	}
	return lane, nil
}

func needs(n int) string {
	if n == 1 {
		return "1 thing needs"
	}
	return fmt.Sprintf("%d things need", n)
}

// kindOrder puts those the owner looks for first.
var kindOrder = []fact.AuthorKind{fact.Stranger, fact.Unknown, fact.Service, fact.Robot, fact.Owner, fact.System}

// mostThreads keeps a busy host readable.
const mostThreads = 9

// threads sorts a host's stories by who they are about.
func threads(q question, host string, stories []*story.Story, open *story.Story, from, now time.Time) ([]Thread, []string) {
	byName := map[string]*Thread{}
	worst := map[string]judge.Verdict{}
	for _, one := range stories {
		if one.Host != host {
			continue
		}
		name := threadName(one)
		t := byName[name]
		if t == nil {
			t = &Thread{Kind: one.Author.Kind, Name: name}
			byName[name] = t
		}
		began, last := share(one.Began, from, now), share(one.Last, from, now)
		if one.Login != nil && !one.Ended {
			last = 100
		}
		mark := Mark{
			X: percent(began), W: percent(max(last-began, 0.5)), Point: one.Login == nil && last-began < 0.8, Level: level(one),
			Label: one.Title() + ", " + one.When(now.Location()), Link: q.With("story", one.ID), Open: open != nil && open.ID == one.ID,
		}
		t.Marks = append(t.Marks, mark)
		worst[name] = max(worst[name], one.Verdict)
	}
	all := make([]*Thread, 0, len(byName))
	for _, t := range byName {
		// What matters is drawn last, on top.
		slices.SortStableFunc(t.Marks, func(a, b Mark) int { return cmp.Compare(rank(a), rank(b)) })
		all = append(all, t)
	}
	slices.SortFunc(all, func(a, b *Thread) int {
		return cmp.Or(cmp.Compare(worst[b.Name], worst[a.Name]),
			cmp.Compare(slices.Index(kindOrder, a.Kind), slices.Index(kindOrder, b.Kind)), strings.Compare(a.Name, b.Name))
	})
	var shown []Thread
	var quiet []string
	for _, t := range all {
		if len(shown) < mostThreads || worst[t.Name] > judge.Quiet {
			shown = append(shown, *t)
		} else {
			quiet = append(quiet, t.Name)
		}
	}
	return shown, quiet
}

// threadName puts all strangers into one thread: each login of one is a new
// person as far as anybody knows.
func threadName(s *story.Story) string {
	switch s.Author.Kind {
	case fact.Stranger:
		return "strangers"
	case fact.Unknown:
		return "nobody known"
	case fact.System:
		return "the system"
	}
	return story.Who(s.Author)
}

func rank(m Mark) int {
	order := slices.Index([]string{"quiet", "notice", "held", "page"}, m.Level)
	if m.Open {
		order += 10
	}
	return order
}

// level is how a story is drawn.
func level(s *story.Story) string {
	switch {
	case s.Reply == answer.Mine, s.Verdict == judge.Quiet:
		return "quiet"
	case s.Verdict == judge.Notice:
		return "notice"
	case s.Held():
		return "held"
	}
	return "page"
}

func detail(q question, s *story.Story) *Detail {
	d := &Detail{Story: s, Close: q.With("story", "")}
	for _, m := range s.Moments {
		moment := Moment{At: m.At, Text: m.Line(), Matters: m.Verdict > judge.Quiet, Refused: m.Fact.Outcome == fact.Refused}
		if moment.Matters {
			for _, step := range slices.Backward(m.Fact.Steps) {
				moment.Chain = append(moment.Chain, fact.Plain(step.Program))
			}
		}
		d.Moments = append(d.Moments, moment)
	}
	if s.Reply == "" && s.Verdict > judge.Quiet {
		d.Commands = append(d.Commands, Command{"vigil mine " + s.ID, "it was you, or it is as it should be"},
			Command{"vigil intruder " + s.ID, "it was not: how to hold them and what to clean up"})
	}
	if s.Verdict == judge.Page && s.Reply != answer.Mine {
		if s.Frozen {
			d.Commands = append(d.Commands, Command{"vigil thaw " + s.ID, "let the author's processes go on"})
		} else if !s.Ended {
			d.Commands = append(d.Commands, Command{"vigil freeze " + s.ID, "pause everything the author runs"})
		}
	}
	changed := slices.ContainsFunc(s.Moments, func(m story.Moment) bool {
		return m.Fact.Kind == fact.DoorChanged && m.Fact.Outcome != fact.Refused && m.Fact.Door != nil && m.Fact.Door.Change != fact.Untouched
	})
	if changed && !s.Undone {
		d.Commands = append(d.Commands, Command{"vigil undo " + s.ID, "see what would be put back"})
	}
	return d
}

func openPart(ctx context.Context, v *view.View, host, name string) (*PartView, error) {
	switch name {
	case "doors":
		doors, err := v.Doors(ctx, host)
		if errors.Is(err, view.ErrNoSurvey) {
			return &PartView{Name: name, Empty: "This host has not been looked over yet."}, nil
		}
		if err != nil {
			return nil, err
		}
		strong := slices.DeleteFunc(slices.Clone(doors.Containers), func(c view.DoorItem) bool { return c.Odd == "" })
		return &PartView{Name: name, Taken: doors.Taken, Groups: []Group{
			{"Keys that open an account", "none", doors.Keys}, {"Accounts somebody can use", "none", doors.Accounts},
			{"Who may become somebody else", "nobody, through sudo", doors.Sudo}, {"Open to the outside", "nothing", doors.Ports},
			{"Containers that can control the host", "none", strong}, {"Services that can control the host", "none", doors.Strong},
		}}, nil
	case "habits":
		return habitsPart(ctx, v, host)
	case "proof":
		return proofPart(ctx, v, host)
	}
	return nil, nil
}

func habitsPart(ctx context.Context, v *view.View, host string) (*PartView, error) {
	items, err := v.Habits(ctx, host)
	if err != nil {
		return nil, err
	}
	part := &PartView{Name: "habits", Empty: "Nothing has been learned yet."}
	waiting := Group{Title: "Needs your word", None: "nothing"}
	byService := map[string]*Group{}
	var names []string
	for _, item := range items {
		says := view.DoorItem{Name: view.Explain(item.Habit)}
		switch item.State {
		case habit.Waiting:
			waiting.Items = append(waiting.Items, view.DoorItem{
				Name: item.Service + " " + view.Explain(item.Habit), About: "vigil allow " + host + " " + quoteWord(item.Service) + " " + quoteWord(item.Habit.String()), Odd: "refused once armed",
			})
			continue
		case habit.Allowed:
			says.About = "allowed by you"
		case habit.Learned:
		}
		g := byService[item.Service]
		if g == nil {
			g = &Group{Title: item.Service}
			byService[item.Service] = g
			names = append(names, item.Service)
		}
		g.Items = append(g.Items, says)
	}
	if len(items) == 0 {
		return part, nil
	}
	part.Groups = append(part.Groups, waiting)
	slices.Sort(names)
	for _, name := range names {
		part.Groups = append(part.Groups, *byService[name])
	}
	return part, nil
}

func quoteWord(text string) string {
	if !strings.ContainsAny(text, " '\"\\$`!*?[](){}<>|&;#~") {
		return text
	}
	return "'" + strings.ReplaceAll(text, "'", `'\''`) + "'"
}

func proofPart(ctx context.Context, v *view.View, host string) (*PartView, error) {
	proof, err := v.Proof(ctx, host, 0)
	if err != nil {
		return nil, err
	}
	if proof == nil {
		return &PartView{Name: "proof", Empty: "Nobody has compared this host with its packages yet. Do it with: vigil prove " + host}, nil
	}
	part := &PartView{Name: "proof", Taken: proof.At}
	list := func(title, none string, findings []view.Finding) {
		g := Group{Title: title, None: none}
		for _, f := range findings {
			item := view.DoorItem{Name: f.Path, About: view.ExplainDoubt(f.Finding)}
			switch {
			case f.Vouched:
				item.About += ", and you said it is as it should be"
			case f.By != nil:
				item.About += ", changed by " + story.Who(*f.By)
			}
			if f.IsGrave() && !f.Vouched && f.By == nil {
				item.Odd = "look at this"
			}
			g.Items = append(g.Items, item)
		}
		part.Groups = append(part.Groups, g)
	}
	list("Nothing explains", "nothing; everything is accounted for", proof.Unexplained)
	if len(proof.Explained) > 0 {
		list("Not from a package, and explained", "", proof.Explained)
	}
	if len(proof.Stale) > 0 {
		list("Still running from before their file was replaced", "", proof.Stale)
	}
	return part, nil
}

// mostLines is enough history for one question.
const mostLines = 30

func why(ctx context.Context, v *view.View, q question) (*Answer, error) {
	a := &Answer{Asked: q.Why, Close: q.With("why", "")}
	for _, host := range v.Book.HostNames() {
		lines, err := v.Why(ctx, host, q.Why)
		if err != nil {
			return nil, err
		}
		a.Lines = append(a.Lines, lines...)
	}
	slices.SortStableFunc(a.Lines, func(x, y view.Line) int { return y.At.Compare(x.At) })
	if len(a.Lines) > 0 {
		a.Last = &a.Lines[0]
		a.Lines = a.Lines[1:min(len(a.Lines), mostLines)]
	}
	return a, nil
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

func functions(zone *time.Location) template.FuncMap {
	return template.FuncMap{
		"dict":  func(lane Lane, axis []Tick) map[string]any { return map[string]any{"Lane": lane, "Axis": axis} },
		"plain": fact.Plain,
		"say":   func(f fact.Fact) string { return story.Say(f) },
		"who":   func(a fact.Author) string { return story.Who(a) },
		"clock": func(t time.Time) string { return t.In(zone).Format("15:04:05") },
		"day":   func(t time.Time) string { return t.In(zone).Format("Mon 2 Jan 15:04") },
		"stamp": func(t time.Time) string { return t.Format(time.RFC3339) },
		"when":  func(s *story.Story) string { return s.When(zone) },
		"level": level,
	}
}
