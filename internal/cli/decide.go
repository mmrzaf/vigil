package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/mmrzaf/vigil/internal/answer"
	"github.com/mmrzaf/vigil/internal/fact"
	"github.com/mmrzaf/vigil/internal/habit"
	"github.com/mmrzaf/vigil/internal/respond"
	"github.com/mmrzaf/vigil/internal/story"
	"github.com/mmrzaf/vigil/internal/trust"
	"github.com/mmrzaf/vigil/internal/view"
)

// orderLasts is how long an instruction to act is valid. A host that is
// reached much later should not do what was meant for now.
const orderLasts = time.Hour

func (d *desk) story(ctx context.Context, prefix string) (*story.Story, error) {
	s, err := d.view.Story(ctx, prefix)
	if err != nil {
		return nil, err
	}
	if d.view.Book.Hosts[s.Host] == nil {
		return nil, fmt.Errorf("%s is no longer one of your hosts", s.Host)
	}
	return s, nil
}

func runMine(ctx context.Context, args []string, s streams) error {
	set := flag.NewFlagSet("", flag.ContinueOnError)
	always := set.Bool("always", false, "")
	words, err := parse(set, args, 1, 1)
	if err != nil {
		return err
	}
	d, err := openDesk(ctx)
	if err != nil {
		return err
	}
	defer d.close()
	one, err := d.story(ctx, words[0])
	if err != nil {
		return err
	}
	answers := []answer.Answer{{Kind: answer.Mine, Host: one.Host, Story: one.ID, Origin: one.Author.Origin, Seen: one.LastSeq}}
	said := []string{"Noted: that was you."}
	if *always {
		more, text, err := trustFromNowOn(one)
		if err != nil {
			return err
		}
		answers, said = append(answers, more...), append(said, text...)
	}
	if err := d.decide(ctx, answers...); err != nil {
		return err
	}
	fmt.Fprintln(s.out, strings.Join(said, "\n"))
	return nil
}

// trustFromNowOn returns what has to be decided so that the same thing is not
// asked about again.
func trustFromNowOn(s *story.Story) ([]answer.Answer, []string, error) {
	var (
		answers []answer.Answer
		said    []string
	)
	if s.Login != nil {
		address, err := netip.ParseAddr(s.Login.Address)
		if s.Login.Why == fact.UnknownKey && s.Login.Key != "" {
			name := "key used by " + fact.Plain(s.Login.User)
			answers = append(answers, answer.Answer{Kind: answer.ApproveKey, Key: s.Login.Key, Name: name, Role: answer.Person})
			key := view.ShellWord(fact.Plain(s.Login.Key))
			said = append(said, fmt.Sprintf("The key %s counts as yours on every host from now on. Give it a better name: vigil key approve %s \"new laptop\"", fact.Plain(s.Login.Key), key))
		}
		if err == nil && !address.IsLoopback() {
			place := trust.PlaceOf(address)
			answers = append(answers, answer.Answer{Kind: answer.ApprovePlace, Place: place})
			said = append(said, fmt.Sprintf("Logins from %s are expected from now on.", place))
		}
	}
	if s.Author.Kind == fact.Service || s.Author.Kind == fact.Robot {
		name := serviceOf(s.Author)
		for _, m := range s.Moments {
			h, ok := habit.Of(m.Fact)
			if !ok || h.Kind == habit.Port {
				continue
			}
			answers = append(answers, answer.Answer{Kind: answer.AllowHabit, Host: s.Host, Service: name, Habit: h.String()})
			said = append(said, fmt.Sprintf("On %s, %s now %s whenever it likes.", s.Host, fact.Plain(name), fact.Plain(view.Explain(h))))
		}
	}
	if len(answers) == 0 {
		return nil, nil, errors.New("there is nothing here to trust from now on; leave out --always")
	}
	return answers, said, nil
}

func runIntruder(ctx context.Context, args []string, s streams) error {
	words, err := parse(flag.NewFlagSet("", flag.ContinueOnError), args, 1, 1)
	if err != nil {
		return err
	}
	d, err := openDesk(ctx)
	if err != nil {
		return err
	}
	defer d.close()
	one, err := d.story(ctx, words[0])
	if err != nil {
		return err
	}
	fmt.Fprintf(s.out, "%s · %s\n\n%s", one.Host, one.Title(), respond.Text(respond.Sheet(one)))
	if one.Reply == answer.Intruder {
		return nil
	}
	return d.decide(ctx, answer.Answer{Kind: answer.Intruder, Host: one.Host, Story: one.ID, Origin: one.Author.Origin, Seen: one.LastSeq})
}

func runOrder(kind answer.Kind) func(context.Context, []string, streams) error {
	return func(ctx context.Context, args []string, s streams) error {
		set := flag.NewFlagSet("", flag.ContinueOnError)
		confirm := set.Bool("confirm", false, "")
		words, err := parse(set, args, 1, 1)
		if err != nil {
			return err
		}
		d, err := openDesk(ctx)
		if err != nil {
			return err
		}
		defer d.close()
		one, err := d.story(ctx, words[0])
		if err != nil {
			return err
		}
		if kind == answer.Undo {
			if done, err := explainUndo(s.out, one, *confirm); done || err != nil {
				return err
			}
		}
		known, err := d.known(ctx, one.Host)
		if err != nil {
			return err
		}
		order := answer.Answer{
			Kind: kind, Host: one.Host, Story: one.ID, Origin: one.Author.Origin, Until: time.Now().Add(orderLasts),
		}
		if kind == answer.Undo {
			order.Seen = one.LastSeq
		}
		if err := d.decide(ctx, order); err != nil {
			return err
		}
		return d.await(ctx, s.out, one.Host, known, one.ID)
	}
}

// explainUndo shows what would be put back. Without --confirm that is all.
func explainUndo(out io.Writer, s *story.Story, confirm bool) (bool, error) {
	var names []string
	for _, m := range s.Moments {
		if f := m.Fact; f.Kind == fact.DoorChanged && f.Outcome != fact.Refused && f.Door != nil && f.Door.Change != fact.Untouched {
			line := fmt.Sprintf("  %s  %s", fact.Plain(f.Door.Path), strings.TrimSuffix(story.Say(f), "."))
			if !slices.Contains(names, line) {
				names = append(names, line)
			}
		}
	}
	if len(names) == 0 {
		return true, errors.New("this author changed nothing that can be put back")
	}
	if confirm {
		return false, nil
	}
	fmt.Fprintf(out, "This puts back, on %s, what was changed here:\n%s\n\nAnything that was changed again since is left alone. To do it:\n  vigil undo %s --confirm\n",
		s.Host, strings.Join(names, "\n"), s.ID)
	return true, nil
}

// awaitFor is how long a command waits to hear what the host did.
const awaitFor = 20 * time.Second

// known returns how far a host's journal has come here. What the host says
// about an order comes after that. The time says nothing: clocks differ.
func (d *desk) known(ctx context.Context, host string) (uint64, error) {
	head, err := d.store.Head(ctx, d.view.Book.Hosts[host].Sensor)
	return head.Seq, err
}

// said returns what a host has said since then.
func (d *desk) said(ctx context.Context, host string, known uint64, match func(fact.Fact) bool) ([]view.Line, error) {
	lines, err := d.view.Log(ctx, host, time.Now().Add(-24*time.Hour), time.Now().Add(24*time.Hour), match)
	return slices.DeleteFunc(lines, func(l view.Line) bool { return l.Seq <= known }), err
}

// await waits for the host's word that it did what it was told.
func (d *desk) await(ctx context.Context, out io.Writer, host string, known uint64, storyID string) error {
	fmt.Fprintf(out, "Signed. Waiting for %s …\n", host)
	for deadline := time.Now().Add(awaitFor); time.Now().Before(deadline); {
		lines, err := d.said(ctx, host, known, func(f fact.Fact) bool {
			return f.Story == storyID && (f.Kind == fact.StoryFrozen || f.Kind == fact.StoryThawed || f.Kind == fact.StoryUndone || f.Kind == fact.AnswerApplied)
		})
		if err != nil {
			return err
		}
		if len(lines) > 0 {
			f := lines[len(lines)-1].Fact
			if f.Outcome == fact.Refused {
				return fmt.Errorf("%s did not do it: %s", host, fact.Plain(f.Text))
			}
			fmt.Fprintln(out, story.Say(f))
			return nil
		}
		wait(ctx, 300*time.Millisecond)
		if ctx.Err() != nil {
			return ctx.Err()
		}
	}
	fmt.Fprintf(out, "%s has not answered yet. It will do it as soon as it hears of it, within the next hour.\n", host)
	return nil
}

func runRules(mode answer.Mode) func(context.Context, []string, streams) error {
	return func(ctx context.Context, args []string, s streams) error {
		set := flag.NewFlagSet("", flag.ContinueOnError)
		confirm := set.Bool("confirm", false, "")
		words, err := parse(set, args, 1, 1+len(fact.Rules))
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
		var answers []answer.Answer
		for _, name := range words[1:] {
			if !slices.Contains(fact.Rules, fact.Rule(name)) {
				names := make([]string, 0, len(fact.Rules))
				for _, rule := range fact.Rules {
					names = append(names, string(rule))
				}
				return fmt.Errorf("there is no rule %q; there is %s", name, strings.Join(names, ", "))
			}
			answers = append(answers, answer.Answer{Kind: answer.SetRule, Host: host, Rule: fact.Rule(name), Mode: mode})
		}
		if len(answers) == 0 {
			answers = []answer.Answer{{Kind: answer.SetRule, Host: host, Mode: mode}}
		}
		if mode == answer.Armed && !*confirm {
			return d.beforeArming(ctx, s.out, host, words)
		}
		known, err := d.known(ctx, host)
		if err != nil {
			return err
		}
		if err := d.decide(ctx, answers...); err != nil {
			return err
		}
		if heard, err := d.awaitRules(ctx, host, known, answers); err != nil {
			return err
		} else if !heard {
			fmt.Fprintf(s.out, "%s has not confirmed it, so it goes on as before. It will change as soon as it hears of this. See: vigil\n", host)
			return nil
		}
		fmt.Fprintf(s.out, "%s: %s\n", host, map[answer.Mode]string{
			answer.Armed:      "what is not normal is refused from now on.\nTo go back: vigil rehearse " + host,
			answer.Rehearsing: "nothing is refused, and everything is still recorded.",
		}[mode])
		return nil
	}
}

// awaitRules waits until a host has set the rules it was told to.
func (d *desk) awaitRules(ctx context.Context, host string, known uint64, answers []answer.Answer) (bool, error) {
	for deadline := time.Now().Add(awaitFor); time.Now().Before(deadline) && ctx.Err() == nil; wait(ctx, 100*time.Millisecond) {
		lines, err := d.said(ctx, host, known, func(f fact.Fact) bool { return f.Kind == fact.RuleSet })
		if err != nil || areSet(answers, lines) {
			return err == nil, err
		}
	}
	return false, ctx.Err()
}

// areSet reports whether a host has confirmed every rule.
func areSet(answers []answer.Answer, lines []view.Line) bool {
	for _, a := range answers {
		if !slices.ContainsFunc(lines, func(l view.Line) bool {
			return l.Fact.Author.Kind == fact.Owner && l.Fact.Rule == a.Rule && strings.HasSuffix(l.Fact.Text, " is "+string(a.Mode))
		}) {
			return false
		}
	}
	return true
}

const wholeWeek = 7 * 24 * time.Hour

// beforeArming shows what a host has learned and what would be refused.
func (d *desk) beforeArming(ctx context.Context, out io.Writer, host string, words []string) error {
	items, err := d.view.Habits(ctx, host)
	if err != nil {
		return err
	}
	watched := time.Since(d.view.Book.Hosts[host].Since)
	var undecided, strong []view.HabitItem
	learned := 0
	for _, item := range items {
		switch {
		case item.State == habit.Waiting:
			undecided = append(undecided, item)
		case item.Strong && item.State == habit.Learned:
			strong = append(strong, item)
		default:
			learned++
		}
	}
	fmt.Fprintf(out, "%s has been watched for %s.\n", host, count(int(watched.Hours()/24), "day", "days"))
	if watched < wholeWeek {
		fmt.Fprintln(out, "Jobs that run once a week have not all been seen yet. You can arm now, or wait.")
	}
	if len(undecided) > 0 {
		fmt.Fprintln(out, "\nThis would be refused. If it is how things should be, allow it:")
		for _, item := range undecided {
			fmt.Fprintf(out, "  %s %s\n      vigil allow %s %s %s\n", fact.Plain(item.Service), fact.Plain(view.Explain(item.Habit)), host, view.ShellWord(item.Service), view.ShellWord(item.Habit.String()))
		}
	}
	if len(strong) > 0 {
		fmt.Fprintln(out, "\nThis goes on, because it was there from the start. Look whether it should be:")
		for _, item := range strong {
			fmt.Fprintf(out, "  %s %s\n      to stop it: vigil forget %s %s %s\n", fact.Plain(item.Service), fact.Plain(view.Explain(item.Habit)), host, view.ShellWord(item.Service), view.ShellWord(item.Habit.String()))
		}
	}
	fmt.Fprintf(out, "\n%s were learned and go on: vigil habits %s\n", count(learned, "ordinary habit", "ordinary habits"), host)
	fmt.Fprintf(out, "\nTo refuse everything else from now on:\n  vigil arm %s --confirm\n", strings.Join(words, " "))
	return nil
}

func runHabit(kind answer.Kind) func(context.Context, []string, streams) error {
	return func(ctx context.Context, args []string, s streams) error {
		words, err := parse(flag.NewFlagSet("", flag.ContinueOnError), args, 3, 3)
		if err != nil {
			return err
		}
		h, err := habit.Parse(words[2])
		if err != nil {
			return &usageError{err.Error()}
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
		if !slices.ContainsFunc(items, func(item view.HabitItem) bool { return item.Service == words[1] }) {
			return fmt.Errorf("%s has no service %q; see: vigil habits %s", host, words[1], host)
		}
		if err := d.decide(ctx, answer.Answer{Kind: kind, Host: host, Service: words[1], Habit: h.String()}); err != nil {
			return err
		}
		if kind == answer.AllowHabit {
			fmt.Fprintf(s.out, "On %s, %s now %s.\n", host, fact.Plain(words[1]), fact.Plain(view.Explain(h)))
		} else {
			fmt.Fprintf(s.out, "Forgotten. The next time %s %s on %s, it counts as new.\n", fact.Plain(words[1]), fact.Plain(view.Explain(h)), host)
		}
		return nil
	}
}

// serviceOf is the name an author's habits are kept under.
func serviceOf(a fact.Author) string {
	if a.Kind == fact.Robot {
		return "robot " + a.Name
	}
	return a.Name
}

func runDeployer(ctx context.Context, args []string, s streams) error {
	set := flag.NewFlagSet("", flag.ContinueOnError)
	revoke := set.Bool("revoke", false, "")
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
	deployers := d.view.Book.Hosts[host].Deployers
	if len(words) == 1 {
		if *revoke {
			return &usageError{"say which service no longer deploys"}
		}
		printDeployers(s.out, host, deployers, items)
		return nil
	}
	name := words[1]
	if *revoke {
		if !slices.Contains(deployers, name) {
			return fmt.Errorf("%s is not a deployer on %s", name, host)
		}
		if err := d.decide(ctx, answer.Answer{Kind: answer.RemoveDeployer, Host: host, Service: name}); err != nil {
			return err
		}
		fmt.Fprintf(s.out, "On %s, %s no longer deploys for you. What it does to containers is news again.\n", host, fact.Plain(name))
		return nil
	}
	if !slices.ContainsFunc(items, func(item view.HabitItem) bool { return item.Service == name }) {
		return fmt.Errorf("%s has no service %q; see: vigil habits %s", host, name, host)
	}
	if err := d.decide(ctx, answer.Answer{Kind: answer.AddDeployer, Host: host, Service: name}); err != nil {
		return err
	}
	fmt.Fprintf(s.out, "On %s, %s now deploys for you: it may use Docker, change deployment files and run new programs without a message.\n", host, fact.Plain(name))
	fmt.Fprintln(s.out, "Whoever breaks into it can do the same, so say this only of what really deploys. Everything is still recorded.")
	return nil
}

func printDeployers(out io.Writer, host string, deployers []string, items []view.HabitItem) {
	if len(deployers) == 0 {
		fmt.Fprintf(out, "You have not named any service that deploys on %s.\n", host)
	}
	for _, name := range deployers {
		fmt.Fprintf(out, "%s deploys for you.\n  to stop it: vigil deployer %s %s --revoke\n", fact.Plain(name), host, view.ShellWord(name))
	}
	var others []string
	for _, item := range items {
		if item.Habit.Kind == habit.Reach && habit.OfDeployer(item.Habit) && !slices.Contains(deployers, item.Service) && !slices.Contains(others, item.Service) {
			others = append(others, item.Service)
		}
	}
	if len(others) == 0 {
		return
	}
	fmt.Fprintln(out, "\nThese use Docker as well. If one of them is what deploys your containers, say so:")
	for _, name := range others {
		fmt.Fprintf(out, "  vigil deployer %s %s\n", host, view.ShellWord(name))
	}
}

func runKey(ctx context.Context, args []string, s streams) error {
	set := flag.NewFlagSet("", flag.ContinueOnError)
	on := set.String("host", "", "")
	robot := set.Bool("robot", false, "")
	words, err := parse(set, args, 0, 3)
	if err != nil {
		return err
	}
	d, err := openDesk(ctx)
	if err != nil {
		return err
	}
	defer d.close()
	if *on != "" {
		if _, err := d.host(*on); err != nil {
			return err
		}
	}
	switch {
	case len(words) == 0:
		rows := make([][]string, 0, len(d.view.Book.Keys))
		for _, key := range d.view.Book.Keys {
			where := "every host"
			if key.Host != "" {
				where = "only " + key.Host
			}
			rows = append(rows, []string{fact.Plain(key.Name), string(key.Role), where, key.Fingerprint})
		}
		if len(rows) == 0 {
			fmt.Fprintln(s.out, "You have not approved any key.")
			return nil
		}
		fmt.Fprint(s.out, table(rows))
		return nil
	case words[0] == "approve" && len(words) == 3:
		role := answer.Person
		if *robot {
			role = answer.RobotRole
		}
		if err := d.decide(ctx, answer.Answer{Kind: answer.ApproveKey, Key: words[1], Name: words[2], Role: role, Host: *on}); err != nil {
			return err
		}
		fmt.Fprintf(s.out, "Approved “%s”.\n", fact.Plain(words[2]))
		return nil
	case words[0] == "revoke" && len(words) == 2:
		if _, known := d.view.Book.KeyOn(*on, words[1]); !known {
			return errors.New("this key is not approved; see: vigil key")
		}
		if err := d.decide(ctx, answer.Answer{Kind: answer.RevokeKey, Key: words[1], Host: *on}); err != nil {
			return err
		}
		fmt.Fprintln(s.out, "Revoked. Whoever is logged in with it is a stranger now. It still opens the account until you take it out of authorized_keys.")
		return nil
	}
	return &usageError{"say approve with a fingerprint and a name, or revoke with a fingerprint"}
}

func runPlace(ctx context.Context, args []string, s streams) error {
	set := flag.NewFlagSet("", flag.ContinueOnError)
	on := set.String("host", "", "")
	words, err := parse(set, args, 0, 2)
	if err != nil {
		return err
	}
	d, err := openDesk(ctx)
	if err != nil {
		return err
	}
	defer d.close()
	if len(words) == 0 {
		rows := make([][]string, 0, len(d.view.Book.Places))
		for _, place := range d.view.Book.Places {
			what, where := "expected", "every host"
			if place.Shared {
				what = "shared, vouches for nobody"
			}
			if place.Host != "" {
				where = "only " + place.Host
			}
			rows = append(rows, []string{place.Prefix.String(), what, where})
		}
		if len(rows) == 0 {
			fmt.Fprintln(s.out, "No place is known yet. Logins count as yours where your laptop's Vigil is connected from.")
			return nil
		}
		fmt.Fprint(s.out, table(rows))
		return nil
	}
	kinds := map[string]answer.Kind{"approve": answer.ApprovePlace, "share": answer.SharePlace, "revoke": answer.RevokePlace}
	kind, ok := kinds[words[0]]
	if !ok || len(words) != 2 {
		return &usageError{"say approve, share or revoke, and an address or network"}
	}
	place, err := netip.ParsePrefix(words[1])
	if err != nil {
		address, wrong := netip.ParseAddr(words[1])
		if wrong != nil {
			return &usageError{fmt.Sprintf("%q is not an address or a network such as 198.51.100.0/24", words[1])}
		}
		place = netip.PrefixFrom(address, address.BitLen())
	}
	if err := d.decide(ctx, answer.Answer{Kind: kind, Place: place.Masked(), Host: *on}); err != nil {
		return err
	}
	fmt.Fprintf(s.out, "%s: %s.\n", place.Masked(), map[answer.Kind]string{
		answer.ApprovePlace: "logins from there with your keys are expected",
		answer.SharePlace:   "many people come from there, so it vouches for nobody",
		answer.RevokePlace:  "no longer known",
	}[kind])
	return nil
}
