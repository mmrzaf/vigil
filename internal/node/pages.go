package node

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/mmrzaf/vigil/internal/answer"
	"github.com/mmrzaf/vigil/internal/fact"
	"github.com/mmrzaf/vigil/internal/identity"
	"github.com/mmrzaf/vigil/internal/journal"
	"github.com/mmrzaf/vigil/internal/judge"
	"github.com/mmrzaf/vigil/internal/pager"
	"github.com/mmrzaf/vigil/internal/story"
	"github.com/mmrzaf/vigil/internal/view"
)

// order returns the nodes in the order they tell the owner about a host. The
// host itself is nearest, and the laptop may be asleep.
func (n *Node) order(host string, skip identity.ID) []identity.ID {
	book := n.Book()
	var order []identity.ID
	add := func(id identity.ID) {
		if id != "" && id != skip && !slices.Contains(order, id) {
			order = append(order, id)
		}
	}
	if h := book.Hosts[host]; h != nil {
		add(h.Node)
	}
	for _, name := range book.HostNames() {
		add(book.Hosts[name].Node)
	}
	for _, laptop := range book.Laptops {
		add(laptop)
	}
	return order
}

func (n *Node) rank(host string, skip identity.ID) int {
	order := n.order(host, skip)
	if rank := slices.Index(order, n.id); rank >= 0 {
		return rank
	}
	return len(order)
}

// laptopFollows is how long the owner's laptop may take to connect after its
// owner has logged in from the same new place. That settles whose login it was.
const laptopFollows = 2 * time.Minute

type subject struct {
	pager.Subject
	receipts []pager.Receipt
	rank     int
}

func (n *Node) subjects() []subject {
	var all []subject
	for _, s := range n.engine.All() {
		key := answer.StoryKey(s.Host, s.ID)
		if s.Verdict == judge.Quiet && n.records[key] == nil {
			continue
		}
		text := s.Message(n.Config.Zone, n.wordsFor(s))
		over := s.Reply != ""
		if over {
			text = answered(text, s.Reply)
		}
		var patience time.Duration
		if s.IsOnlyUnconfirmed() {
			patience = laptopFollows
		}
		all = append(all, subject{
			Subject:  pager.Subject{Key: key, Host: s.Host, Level: s.Verdict, Alarms: s.Alarms(), Text: text, Over: over, Last: s.Last, Patience: patience},
			receipts: n.receipts[key], rank: n.rank(s.Host, ""),
		})
	}
	for host, quiet := range n.silences {
		all = append(all, n.aboutSilence(host, quiet))
	}
	slices.SortFunc(all, func(a, b subject) int {
		if a.Level != b.Level {
			return int(b.Level - a.Level)
		}
		return strings.Compare(a.Key, b.Key)
	})
	return all
}

func answered(text string, reply answer.Kind) string {
	if reply == answer.Mine {
		return "✅ " + strings.TrimLeft(text, "🔴🟠🛡· ") + "\nYou said: that was me."
	}
	return text + "\nYou said: an intruder."
}

// tell sends what is due.
func (n *Node) tell(ctx context.Context) error {
	if len(n.Channels) == 0 {
		return nil
	}
	now := n.Now()
	changed := false
	for _, s := range n.subjects() {
		record := n.records[s.Key]
		if record == nil {
			record = &pager.Record{}
			n.records[s.Key] = record
			changed = true
		}
		record.Notice(s.Subject, now)
		action := pager.Plan(now, s.Subject, *record, s.receipts, s.rank)
		if action == pager.Nothing {
			continue
		}
		changed = true
		err := n.send(ctx, s.Subject, record, action)
		if err == nil {
			continue
		}
		record.Tries++
		record.After = now.Add(pager.Backoff(record.Tries, err))
		n.Log.Error("cannot tell the owner", "about", s.Key, "error", err, "again", record.After)
		var refused *pager.Refused
		if !errors.As(err, &refused) {
			// The way out is blocked for everything else too. The next round
			// comes soon enough.
			break
		}
	}
	if !changed {
		return nil
	}
	for key, record := range n.records {
		if now.Sub(record.Noticed) > remembered {
			delete(n.records, key)
		}
	}
	return n.Store.SetNote(ctx, recordsNote, n.records)
}

// send carries out an action over every channel. One that works is enough.
func (n *Node) send(ctx context.Context, s pager.Subject, record *pager.Record, action pager.Action) error {
	message := pager.Message{Text: s.Text, Silent: action == pager.SendSilent, Key: s.Key, Host: s.Host, Level: s.Level.String()}
	var errs []error
	worked := false
	for _, channel := range n.Channels {
		var err error
		if action == pager.Edit {
			ref, ok := record.Refs[channel.Name()]
			if !ok {
				continue
			}
			err = channel.Edit(ctx, ref, message)
		} else {
			var ref string
			if ref, err = channel.Send(ctx, message); err == nil {
				if record.Refs == nil {
					record.Refs = map[string]string{}
				}
				record.Refs[channel.Name()] = ref
			}
		}
		if err != nil {
			errs = append(errs, err)
			continue
		}
		worked = true
	}
	if !worked && len(errs) > 0 {
		if action == pager.Edit {
			// A message that cannot be changed any more stays as it is.
			record.Text, record.Edited = s.Text, n.Now()
		}
		return errs[0]
	}
	for _, err := range errs {
		n.Log.Warn("one of the ways to the owner failed", "error", err)
	}
	record.Text, record.Edited = s.Text, n.Now()
	record.Tries, record.After = 0, time.Time{}
	if action == pager.Edit {
		return nil
	}
	receipt := pager.Receipt{Key: s.Key, Alarms: s.Alarms, Level: s.Level, At: n.Now()}
	n.receipts[s.Key] = append(n.receipts[s.Key], receipt)
	// If this fails the owner hears it twice, which beats not at all.
	return n.write(ctx, note{Kind: toldNote, Receipt: &receipt})
}

// silence is a host nobody hears from.
type silence struct {
	key       string
	since     time.Time
	stopped   bool
	reachable bool
	// hides is set for a host that gives signs of life and does not show
	// what happened on it.
	hides bool
	back  time.Time
}

// missing is what a host says it wrote and does not show.
type missing struct {
	// reached is how far this node got, and since when it gets no further.
	reached uint64
	since   time.Time
}

const (
	// quietAfter is several times the pace of the signs of life.
	quietAfter = 150 * time.Second
	// stoppedAfter leaves time for an upgrade or a restart.
	stoppedAfter = 10 * time.Minute
	// backFor is how long the news that a host is back is kept up to date.
	backFor = time.Hour
)

// isHiding reports whether a host has long said that its journal goes on
// further than anyone gets to see.
func (n *Node) isHiding(name string, sensor identity.ID) bool {
	posted, ok := n.board.Latest(sensor)
	if !ok {
		return false
	}
	reached := n.reached[sensor]
	if reached >= posted.Statement.Head.Seq {
		delete(n.behind, name)
		return false
	}
	// Copying a long journal for the first time takes a while and moves on.
	stuck, known := n.behind[name]
	if !known || reached > stuck.reached {
		stuck = missing{reached: reached, since: n.Now()}
		n.behind[name] = stuck
	}
	return n.Now().Sub(stuck.since) >= quietAfter
}

// listen notices hosts that went silent, and those that came back.
func (n *Node) listen() {
	now := n.Now()
	isolated := n.isIsolated()
	for name, host := range n.Book().Hosts {
		heard, stopping := n.started, false
		key := silenceKey(name, 0, time.Time{})
		if posted, ok := n.board.Latest(host.Sensor); ok {
			heard, stopping = posted.Arrived, posted.Statement.Stopping
			key = silenceKey(name, posted.Statement.Head.Seq, posted.Statement.At)
		}
		limit := quietAfter
		if stopping {
			limit = stoppedAfter
		}
		quiet := n.silences[name]
		hides := n.isHiding(name, host.Sensor)
		if now.Sub(heard) < limit && !hides {
			if quiet != nil && quiet.back.IsZero() {
				quiet.back = now
			}
			if quiet != nil && now.Sub(quiet.back) > backFor {
				delete(n.silences, name)
			}
			continue
		}
		// Cut off from everyone, this node knows nothing about the others.
		if isolated && host.Node != n.id {
			continue
		}
		if quiet == nil || !quiet.back.IsZero() {
			if quiet != nil {
				delete(n.records, quiet.key)
			}
			quiet = &silence{key: key, since: heard}
			if hides {
				quiet.since = n.behind[name].since
			}
			n.silences[name] = quiet
			// What was said about an earlier silence is over.
			delete(n.records, quiet.key)
		}
		quiet.stopped, quiet.reachable = stopping && !hides, host.Node == n.id || n.isUp(name)
		quiet.hides = hides && now.Sub(heard) < limit
	}
	for name := range n.silences {
		if n.Book().Hosts[name] == nil {
			delete(n.silences, name)
		}
	}
}

// isIsolated reports whether a laptop has no link at all. A laptop goes to
// sleep, changes networks and loses them; a server should not.
func (n *Node) isIsolated() bool {
	if n.Config.Name != "" {
		return false
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	for _, state := range n.links {
		if state.Up {
			return false
		}
	}
	return true
}

func (n *Node) isUp(host string) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.links[host].Up
}

// silenceKey names one silence. The last signed sign of life makes the same
// episode on every node, whatever their clocks say.
func silenceKey(host string, seq uint64, at time.Time) string {
	if at.IsZero() {
		return fmt.Sprintf("silent/%s/%d", host, seq)
	}
	return fmt.Sprintf("silent/%s/%d/%d", host, seq, at.UnixNano())
}

func (n *Node) aboutSilence(host string, quiet *silence) subject {
	s := subject{Subject: pager.Subject{
		Key: quiet.key, Host: host, Level: judge.Page, Alarms: []string{"silent"}, Last: n.Now(),
		Text: story.Silence{Since: quiet.since, Stopped: quiet.stopped, Reachable: quiet.reachable, Hides: quiet.hides}.Text(host, n.Config.Zone),
	}}
	if quiet.stopped {
		s.Level, s.Alarms = judge.Notice, nil
	}
	if !quiet.back.IsZero() {
		s.Over, s.Text = true, story.BackText(host, quiet.since, quiet.back, n.Config.Zone)
	}
	var skip identity.ID
	if h := n.Book().Hosts[host]; h != nil && !quiet.reachable {
		skip = h.Node
	}
	s.rank = n.rank(host, skip)
	// Receipts for an earlier silence have another key and say nothing
	// about this one.
	s.receipts = append(s.receipts, n.receipts[s.Key]...)
	return s
}

const (
	// digestTurn is how long each node waits for the one before it.
	digestTurn = 2 * time.Minute
	// digestStale is when a digest is no longer worth sending.
	digestStale = 6 * time.Hour
)

// sendDigest sends the daily digest when its time has come.
func (n *Node) sendDigest(ctx context.Context) error {
	if n.Config.DigestAt < 0 || len(n.Channels) == 0 || len(n.Book().Hosts) == 0 {
		return nil
	}
	now := n.Now().In(n.Config.Zone)
	// Built from the clock and not by adding hours, so that it is right on
	// the days the clocks change.
	hour, minute := int(n.Config.DigestAt/time.Hour), int(n.Config.DigestAt%time.Hour/time.Minute)
	due := time.Date(now.Year(), now.Month(), now.Day(), hour, minute, 0, 0, n.Config.Zone)
	day := due.Format("2006-01-02")
	if now.Before(due) {
		return nil
	}
	// Nodes that start at the same time, long after it was due, still take
	// turns.
	if n.digestDay != day {
		n.digestDay, n.digestSeen = day, now
	}
	mine := n.digestSeen.Add(time.Duration(n.rank("", "")) * digestTurn)
	if n.digests[day] || now.Before(mine) || now.Sub(due) > digestStale || now.Before(n.digestAfter) {
		return nil
	}
	digest, err := n.digest(ctx, due.AddDate(0, 0, -1), due)
	if err != nil {
		return err
	}
	// A quiet day needs no message. Once a week one comes all the same, to
	// say that somebody is still watching.
	if digest.Empty() && now.Weekday() != time.Monday {
		n.digests[day] = true
		return nil
	}
	message := pager.Message{Text: digest.Text("Yesterday"), Silent: !digest.NeedsYou(), Key: "digest/" + day, Level: judge.Quiet.String()}
	var last error
	for _, channel := range n.Channels {
		if _, err := channel.Send(ctx, message); err != nil {
			last = err
			continue
		}
		n.digests[day] = true
	}
	if !n.digests[day] {
		n.digestTries++
		n.digestAfter = n.Now().Add(pager.Backoff(n.digestTries, last))
		n.Log.Error("cannot send the digest", "error", last, "again", n.digestAfter)
		return nil
	}
	n.digestTries = 0
	return n.write(ctx, note{Kind: digestNote, Day: day})
}

func (n *Node) digest(ctx context.Context, from, to time.Time) (*story.Digest, error) {
	book := n.Book()
	v := &view.View{Store: n.Store, Book: book, Owner: n.Config.Owner}
	digest := &story.Digest{Hosts: len(book.Hosts), Rehearsing: map[string]int{}}
	for _, name := range book.HostNames() {
		host := book.Hosts[name]
		if err := n.Store.Between(ctx, host.Sensor, from, to, func(entry journal.Entry) (bool, error) {
			if f, err := fact.Decode(entry.Body); err == nil {
				digest.Count(f)
			}
			return true, nil
		}); err != nil {
			return nil, err
		}
		if !slices.ContainsFunc(fact.Rules, func(rule fact.Rule) bool { return host.Rules[rule] == answer.Armed }) {
			waiting, err := v.Waiting(ctx, name)
			if err != nil {
				return nil, err
			}
			digest.Rehearsing[name] = waiting
		}
		if quiet := n.silences[name]; quiet != nil && quiet.back.IsZero() {
			digest.Silent = append(digest.Silent, name)
		}
	}
	for _, s := range n.engine.All() {
		if s.Waiting() || (!s.Last.Before(from) && s.Last.Before(to)) {
			digest.Add(s)
		}
	}
	return digest, nil
}
