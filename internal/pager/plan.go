package pager

import (
	"math"
	"slices"
	"time"

	"github.com/mmrzaf/vigil/internal/judge"
)

// Subject is something the owner may have to hear about.
type Subject struct {
	Key   string
	Host  string
	Level judge.Verdict
	// Alarms are the reasons to make a sound. A new one is a new sound.
	Alarms []string
	Text   string
	// Over is set when it needs the owner no longer: answered, or gone.
	Over bool
	Last time.Time
	// Patience is how long to wait before a silent message, for something that
	// may explain itself.
	Patience time.Duration
}

// Receipt is a node's word that it told the owner.
type Receipt struct {
	Key    string        `json:"key"`
	Alarms []string      `json:"alarms,omitempty"`
	Level  judge.Verdict `json:"level"`
	At     time.Time     `json:"at"`
}

// Record is what this node remembers about a subject.
type Record struct {
	// Noticed is when the subject first looked as it does now, by its level
	// and alarms.
	Noticed time.Time     `json:"noticed"`
	Level   judge.Verdict `json:"level"`
	Alarms  []string      `json:"alarms,omitempty"`
	// Refs are the messages this node sent, by channel.
	Refs   map[string]string `json:"refs,omitempty"`
	Text   string            `json:"text,omitempty"`
	Edited time.Time         `json:"edited,omitzero"`
	// Tries and After space out attempts that fail.
	Tries int       `json:"tries,omitempty"`
	After time.Time `json:"after,omitzero"`
}

// Notice updates the record with how the subject looks now.
func (r *Record) Notice(s Subject, now time.Time) {
	if r.Noticed.IsZero() || s.Level > r.Level || !subset(s.Alarms, r.Alarms) {
		r.Noticed = now
		r.Tries, r.After = 0, time.Time{}
	}
	r.Level, r.Alarms = s.Level, slices.Clone(s.Alarms)
}

func subset(part, whole []string) bool {
	return !slices.ContainsFunc(part, func(p string) bool { return !slices.Contains(whole, p) })
}

// Action is what to do about a subject now.
type Action int

const (
	Nothing Action = iota
	SendSilent
	SendLoud
	Edit
)

const (
	// turn is how long each node waits for the one before it.
	turn = 45 * time.Second
	// Something that happened long ago is history, not news. This matters
	// when a node was off or is new.
	noticeStale = 2 * time.Hour
	pageStale   = 24 * time.Hour
	// editEvery keeps a story that grows quickly from flooding the channel.
	editEvery = 5 * time.Second
)

// Plan decides what this node does about a subject. rank is its turn: zero
// for the node that goes first. A page is sent once for each alarm. The daily
// digest has what nobody answered.
func Plan(now time.Time, s Subject, r Record, receipts []Receipt, rank int) Action {
	edit := Nothing
	if len(r.Refs) > 0 && r.Text != s.Text && now.Sub(r.Edited) >= editEvery {
		edit = Edit
	}
	if s.Over || s.Level == judge.Quiet || now.Before(r.After) {
		return edit
	}
	mine := r.Noticed.Add(time.Duration(rank) * turn)

	if s.Level == judge.Notice {
		if len(receipts) == 0 && !now.Before(mine.Add(s.Patience)) && now.Sub(s.Last) < noticeStale {
			return SendSilent
		}
		return edit
	}

	var told []string
	paged := false
	for _, receipt := range receipts {
		if receipt.Level != judge.Page {
			continue
		}
		told = append(told, receipt.Alarms...)
		paged = true
	}
	if (!paged || !subset(s.Alarms, told)) && !now.Before(mine) && now.Sub(s.Last) < pageStale {
		return SendLoud
	}
	return edit
}

// Backoff returns when to try again after a failure, a little later each
// time.
func Backoff(tries int, err error) time.Duration {
	if later, ok := err.(*Later); ok { //nolint:errorlint // Channels return it as it is.
		return later.After
	}
	if _, refused := err.(*Refused); refused { //nolint:errorlint // As above.
		return time.Hour
	}
	wait := 5 * time.Second * time.Duration(math.Pow(2, float64(min(tries, 7))))
	return min(wait, 10*time.Minute)
}
