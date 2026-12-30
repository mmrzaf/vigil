// Package story puts together everything one author did, so that the owner
// reads one story and not ten alerts.
package story

import (
	"cmp"
	"crypto/sha256"
	"encoding/base32"
	"encoding/binary"
	"slices"
	"strings"
	"time"

	"github.com/mmrzaf/vigil/internal/answer"
	"github.com/mmrzaf/vigil/internal/fact"
	"github.com/mmrzaf/vigil/internal/habit"
	"github.com/mmrzaf/vigil/internal/judge"
)

// Moment is one thing in a story, or the same thing several times.
type Moment struct {
	Seq     uint64        `json:"seq"`
	At      time.Time     `json:"at"`
	Fact    fact.Fact     `json:"fact"`
	Verdict judge.Verdict `json:"verdict"`
	Times   int           `json:"times"`
	// Again is when it last happened, if that was more than once.
	Again time.Time `json:"again,omitzero"`
	// AgainSeq is the number of that entry.
	AgainSeq uint64 `json:"again_seq,omitempty"`
	// Seqs remembers every other entry that repeated this moment, so a
	// replay through the middle of the story is not counted again.
	Seqs []uint64 `json:"seqs,omitempty"`
}

// Reason is why a story has its verdict.
type Reason struct {
	Code    string        `json:"code"`
	Verdict judge.Verdict `json:"verdict"`
	Why     string        `json:"why"`
}

// Story is everything one author did in one go.
type Story struct {
	ID     string      `json:"id"`
	Host   string      `json:"host"`
	Author fact.Author `json:"author"`
	// Lane keeps a service's trouble apart from its work.
	Lane  string    `json:"lane"`
	Began time.Time `json:"began"`
	Last  time.Time `json:"last"`
	// LastSeq is the number of its last journal entry.
	LastSeq uint64        `json:"last_seq"`
	Verdict judge.Verdict `json:"verdict"`
	Reasons []Reason      `json:"reasons,omitempty"`
	Moments []Moment      `json:"moments"`
	// More counts what no longer fits.
	More   int         `json:"more,omitempty"`
	Login  *fact.Login `json:"login,omitempty"`
	Ended  bool        `json:"ended,omitempty"`
	Frozen bool        `json:"frozen,omitempty"`
	Undone bool        `json:"undone,omitempty"`
	Reply  answer.Kind `json:"reply,omitempty"`
	// Answered is the last journal entry the owner had seen when replying.
	Answered uint64 `json:"answered,omitempty"`
	// Replied is when the owner said so.
	Replied time.Time `json:"replied,omitzero"`
}

const (
	work    = "work"
	trouble = "trouble"

	maxMoments = 100
	// workGap separates two deploys by the same pipeline.
	workGap = 10 * time.Minute
	// troubleGap keeps a program that tries the same thing all day in one
	// story.
	troubleGap = 24 * time.Hour
	unseenGap  = 10 * time.Minute
)

// Engine builds stories from facts. It is deterministic: the same journals
// give the same stories on every node.
type Engine struct {
	stories  map[string]*Story
	open     map[string]*Story
	answered map[string][]*Story
}

// All returns every story the engine knows, in no order.
func (e *Engine) All() []*Story {
	all := make([]*Story, 0, len(e.stories))
	for _, s := range e.stories {
		all = append(all, s)
	}
	return all
}

// NewEngine returns an engine that goes on from stories built earlier.
func NewEngine(earlier []*Story) *Engine {
	e := &Engine{stories: map[string]*Story{}, open: map[string]*Story{}, answered: map[string][]*Story{}}
	slices.SortFunc(earlier, func(a, b *Story) int { return a.Began.Compare(b.Began) })
	for _, s := range earlier {
		e.stories[key(s.Host, s.ID)] = s
		e.open[s.group()] = s
		if s.Reply != "" {
			e.rememberAnswer(s)
		}
	}
	return e
}

func (e *Engine) rememberAnswer(s *Story) {
	list := e.answered[s.group()]
	list = slices.DeleteFunc(list, func(old *Story) bool { return old == s })
	list = append(list, s)
	slices.SortStableFunc(list, func(a, b *Story) int { return cmp.Compare(a.Answered, b.Answered) })
	e.answered[s.group()] = list
}

func key(host, id string) string { return answer.StoryKey(host, id) }

func (s *Story) group() string { return group(s.Host, s.Author, s.Lane) }

// group names what belongs together: one login, or one service's work or
// trouble. A login stays one story when it turns out to be somebody else's.
func group(host string, author fact.Author, lane string) string {
	switch author.Kind {
	case fact.Owner, fact.Stranger, fact.Robot:
		return strings.Join([]string{host, "login", author.Origin}, "\x00")
	}
	return strings.Join([]string{host, string(author.Kind), lane, author.Name}, "\x00")
}

// Add tells the engine about a fact. It returns the story it belongs to, or
// nil when it belongs to none.
func (e *Engine) Add(host string, seq uint64, at time.Time, f fact.Fact) *Story {
	judgement := judge.Of(f)
	lane := work
	if judgement.Verdict > judge.Quiet {
		lane = trouble
	}
	loggedIn := f.Author.Kind == fact.Owner || f.Author.Kind == fact.Stranger || f.Author.Kind == fact.Robot
	if loggedIn {
		lane = work
	} else if lane == work && !tells(f.Kind) {
		return nil
	}

	g := group(host, f.Author, lane)
	var s *Story
	for _, covered := range e.answered[g] {
		if covered.Answered >= seq {
			s = covered
			break
		}
	}
	if s == nil {
		s = e.open[g]
	}
	if s == nil || s.isOver(seq, at, loggedIn) {
		s = &Story{
			ID: storyID(host, seq, at), Host: host, Author: f.Author, Lane: lane, Began: at, Last: at,
		}
		e.stories[key(host, s.ID)] = s
		e.open[g] = s
	}
	s.add(seq, at, f, judgement)
	return s
}

// tells reports whether something unremarkable is still worth a story of its
// own when a service or the system did it.
func tells(kind fact.Kind) bool {
	switch kind {
	case fact.ContainerStarted, fact.ContainerRemoved, fact.PackagesChanged, fact.DoorChanged:
		return true
	}
	return false
}

func (s *Story) isOver(seq uint64, at time.Time, loggedIn bool) bool {
	if loggedIn {
		return false
	}
	gap := workGap
	switch {
	case s.Author.Kind == fact.Unknown:
		gap = unseenGap
	case s.Lane == trouble:
		if s.Reply != "" {
			return seq > s.Answered
		}
		gap = troubleGap
	}
	return at.Sub(s.Last) > gap
}

// storyID is short enough to type and the same on every node.
func storyID(host string, seq uint64, at time.Time) string {
	sum := sha256.New()
	sum.Write([]byte(host))
	sum.Write([]byte{0})
	var number [16]byte
	binary.BigEndian.PutUint64(number[:8], seq)
	binary.BigEndian.PutUint64(number[8:], uint64(at.UnixNano()))
	sum.Write(number[:])
	// No letters that look like digits.
	const alphabet = "0123456789abcdefghjkmnpqrstvwxyz"
	return base32.NewEncoding(alphabet).EncodeToString(sum.Sum(nil))[:5]
}

func (s *Story) add(seq uint64, at time.Time, f fact.Fact, judgement judge.Judgement) {
	if at.After(s.Last) {
		s.Last = at
	}
	s.LastSeq = max(s.LastSeq, seq)
	switch f.Kind {
	case fact.LoginStarted:
		s.Login = f.Login
		// A login that was confirmed later belongs to its new author, and
		// the question who it is has been answered.
		if s.Author.Kind == fact.Stranger && f.Author.Kind != fact.Stranger {
			s.Reasons = slices.DeleteFunc(s.Reasons, func(r Reason) bool { return slices.Contains(whoIsIt, r.Code) })
		}
		s.Author = f.Author
	case fact.LoginEnded:
		s.Ended = true
	case fact.StoryFrozen:
		s.Frozen = true
	case fact.StoryThawed:
		s.Frozen = false
	case fact.StoryUndone:
		s.Undone = true
	}
	s.explain(judgement)
	s.settle()

	// A sensor holds back what repeats and sends the count later.
	times := 1
	if f.Count > 0 && f.Kind != fact.LoginsFailed && f.Kind != fact.SensorBlind {
		times = f.Count
	}
	same := signature(f)
	for i := range s.Moments {
		if signature(s.Moments[i].Fact) == same {
			m := &s.Moments[i]
			if m.Seq == seq || m.AgainSeq == seq || slices.Contains(m.Seqs, seq) {
				return
			}
			if m.AgainSeq != 0 && !slices.Contains(m.Seqs, m.AgainSeq) {
				m.Seqs = append(m.Seqs, m.AgainSeq)
			}
			m.Times += times
			m.Again, m.AgainSeq = at, seq
			return
		}
	}
	moment := Moment{Seq: seq, At: at, Fact: f, Verdict: judgement.Verdict, Times: times}
	if len(s.Moments) < maxMoments {
		s.Moments = append(s.Moments, moment)
		return
	}
	s.More++
	// Something that matters takes the place of something that does not.
	for i := len(s.Moments) - 1; i > 0; i-- {
		if s.Moments[i].Verdict < moment.Verdict {
			s.Moments = append(slices.Delete(s.Moments, i, i+1), moment)
			return
		}
	}
}

// whoIsIt are the reasons that only ask whose login it is.
var whoIsIt = []string{"unconfirmed-login", "stranger-login", "login-after-attempts", "already-there"}

// IsOnlyUnconfirmed reports whether all there is to the story is an approved
// key in a new place.
func (s *Story) IsOnlyUnconfirmed() bool {
	return len(s.Reasons) == 1 && s.Reasons[0].Code == "unconfirmed-login"
}

// MayBeDeploying reports whether a service did what a deployer does, so that
// the owner may want to say that it is one.
func (s *Story) MayBeDeploying() bool {
	if s.Author.Kind != fact.Service && s.Author.Kind != fact.Robot {
		return false
	}
	return slices.ContainsFunc(s.Moments, func(m Moment) bool {
		h, ok := habit.Of(m.Fact)
		return ok && m.Verdict > judge.Quiet && h.Kind == habit.Reach && habit.OfDeployer(h)
	}) || slices.ContainsFunc(s.Reasons, func(r Reason) bool { return r.Code == "service-gave-control" })
}

// settle works out the verdict from the reasons and the owner's reply.
func (s *Story) settle() {
	s.Verdict = judge.Quiet
	if s.Reply == answer.Mine {
		return
	}
	for _, reason := range s.Reasons {
		s.Verdict = max(s.Verdict, reason.Verdict)
	}
	if s.Reply == answer.Intruder {
		s.Verdict = judge.Page
	}
}

// signature is equal for two facts that would read the same.
func signature(f fact.Fact) string { return string(f.Kind) + "\x00" + Say(f) }

// Answer records the owner's reply to a story and returns the stories that
// changed. What a service did after the last entry the owner had seen is not
// covered, even if it arrived here before the reply. It becomes a story of its
// own. Clocks do not matter: the laptop's and the host's are never the same.
func (e *Engine) Answer(host, id string, reply answer.Reply) []*Story {
	s := e.stories[key(host, id)]
	if s == nil {
		return nil
	}
	s.Reply, s.Replied, s.Answered = reply.Kind, reply.At, reply.Seen
	changed := []*Story{s}
	if later := s.splitAfter(reply.Seen); later != nil {
		e.stories[key(host, later.ID)] = later
		if e.open[s.group()] == s {
			e.open[s.group()] = later
		}
		changed = append(changed, later)
	}
	e.rememberAnswer(s)
	s.settle()
	return changed
}

// splitAfter takes what a service did after an entry out of its story. A login
// stays one story: the reply is about who it is.
func (s *Story) splitAfter(seen uint64) *Story {
	switch s.Author.Kind {
	case fact.Owner, fact.Stranger, fact.Robot:
		return nil
	case fact.Service, fact.System, fact.Unknown:
	}
	var before, after []Moment
	for _, m := range s.Moments {
		switch {
		case m.Seq > seen:
			after = append(after, m)
		case m.AgainSeq > seen:
			before = append(before, m)
			after = append(after, Moment{Seq: m.AgainSeq, At: m.Again, Fact: m.Fact, Verdict: m.Verdict, Times: 1})
		default:
			before = append(before, m)
		}
	}
	if len(before) == 0 || len(after) == 0 {
		return nil
	}
	slices.SortStableFunc(after, func(a, b Moment) int { return cmp.Compare(a.Seq, b.Seq) })
	later := &Story{ID: storyID(s.Host, after[0].Seq, after[0].At), Host: s.Host, Author: s.Author, Lane: s.Lane, Began: after[0].At, Last: s.Last, LastSeq: s.LastSeq, Moments: after}
	s.Moments, s.Reasons, s.Last, s.LastSeq = before, nil, s.Began, seen
	for _, m := range before {
		s.Last = latest(s.Last, m.At)
		if m.AgainSeq <= seen {
			s.Last = latest(s.Last, m.Again)
		}
		s.explain(judge.Of(m.Fact))
	}
	for _, m := range after {
		later.explain(judge.Of(m.Fact))
	}
	later.settle()
	return later
}

func latest(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}

// explain adds a reason that is not there yet.
func (s *Story) explain(j judge.Judgement) {
	if j.Verdict > judge.Quiet && !slices.ContainsFunc(s.Reasons, func(r Reason) bool { return r.Code == j.Code }) {
		s.Reasons = append(s.Reasons, Reason{Code: j.Code, Verdict: j.Verdict, Why: j.Why})
	}
}

// Forget drops stories that ended before a time.
func (e *Engine) Forget(before time.Time) (dropped []*Story) {
	for k, s := range e.stories {
		if s.Last.Before(before) {
			delete(e.stories, k)
			if e.open[s.group()] == s {
				delete(e.open, s.group())
			}
			if list := e.answered[s.group()]; len(list) > 0 {
				list = slices.DeleteFunc(list, func(old *Story) bool { return old == s })
				if len(list) == 0 {
					delete(e.answered, s.group())
				} else {
					e.answered[s.group()] = list
				}
			}
			dropped = append(dropped, s)
		}
	}
	return dropped
}

// Waiting reports whether the story still needs the owner.
func (s *Story) Waiting() bool { return s.Verdict == judge.Page && s.Reply == "" }

// Alarms returns the codes that make a sound. A new one is a new sound.
func (s *Story) Alarms() []string {
	var codes []string
	if s.Reply == answer.Mine {
		return nil
	}
	for _, reason := range s.Reasons {
		if reason.Verdict == judge.Page {
			codes = append(codes, reason.Code)
		}
	}
	return codes
}

// Held reports whether everything in the story that matters was refused.
func (s *Story) Held() bool {
	refused := false
	for _, m := range s.Moments {
		if m.Verdict == judge.Quiet || m.Fact.Kind == fact.LoginStarted {
			continue
		}
		if m.Fact.Outcome != fact.Refused {
			return false
		}
		refused = true
	}
	return refused
}
