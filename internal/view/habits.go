// Package view answers questions from the journals a node holds.
package view

import (
	"context"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/mmrzaf/vigil/internal/answer"
	"github.com/mmrzaf/vigil/internal/fact"
	"github.com/mmrzaf/vigil/internal/habit"
	"github.com/mmrzaf/vigil/internal/identity"
	"github.com/mmrzaf/vigil/internal/journal"
	"github.com/mmrzaf/vigil/internal/node/store"
)

// View reads a node's store.
type View struct {
	Store *store.Store
	Book  *answer.Book
	Owner identity.ID
}

// New reads the owner's decisions from a store.
func New(ctx context.Context, s *store.Store, owner identity.ID) (*View, error) {
	book := answer.NewBook()
	err := s.Between(ctx, owner, time.Unix(0, 0), time.Unix(1<<33, 0), func(entry journal.Entry) (bool, error) {
		if a, err := answer.Decode(entry.Body); err == nil {
			book.Apply(entry.At, a)
		}
		return true, nil
	})
	if err != nil {
		return nil, err
	}
	return &View{Store: s, Book: book, Owner: owner}, nil
}

// facts calls visit for a host's facts in a span of time.
func (v *View) facts(ctx context.Context, host string, from, to time.Time, visit func(journal.Entry, fact.Fact) bool) error {
	h := v.Book.Hosts[host]
	if h == nil {
		return nil
	}
	return v.Store.Between(ctx, h.Sensor, from, to, func(entry journal.Entry) (bool, error) {
		f, err := fact.Decode(entry.Body)
		if err != nil {
			// Written by a newer version. Everything else still counts.
			return true, nil //nolint:nilerr
		}
		return visit(entry, f), nil
	})
}

var forever = time.Unix(1<<33, 0)

// HabitItem is something a service does.
type HabitItem struct {
	Service string
	Habit   habit.Habit
	State   habit.State
	First   time.Time
	// Strong is set for what gives the service power over the host.
	Strong bool
}

// Habits returns what the services of a host do, those that need the owner's
// word first.
func (v *View) Habits(ctx context.Context, host string) ([]HabitItem, error) {
	found := map[string]*HabitItem{}
	err := v.facts(ctx, host, time.Unix(0, 0), forever, func(entry journal.Entry, f fact.Fact) bool {
		if f.Kind == fact.AnswerApplied && f.Outcome == fact.Seen {
			maps.DeleteFunc(found, func(_ string, item *HabitItem) bool { return item.Habit.ForgottenBy(item.Service, f.Text) })
			return true
		}
		if f.Kind != fact.HabitLearned {
			return true
		}
		h, err := habit.Parse(f.Text)
		if err != nil {
			return true
		}
		service := f.Author.Name
		if f.Author.Kind == fact.Robot {
			service = "robot " + service
		}
		state := habit.Learned
		if f.Outcome == fact.WouldRefuse {
			state = habit.Waiting
		}
		key := service + "\x00" + h.String()
		if item := found[key]; item != nil {
			item.State = state
			return true
		}
		found[key] = &HabitItem{Service: service, Habit: h, State: state, First: entry.At, Strong: isStrong(h)}
		return true
	})
	if err != nil {
		return nil, err
	}
	if h := v.Book.Hosts[host]; h != nil {
		for service, allowed := range h.Allowed {
			for _, text := range allowed {
				h, err := habit.Parse(text)
				if err != nil {
					continue
				}
				key := service + "\x00" + h.String()
				if item := found[key]; item != nil {
					item.State = habit.Allowed
				} else {
					found[key] = &HabitItem{Service: service, Habit: h, State: habit.Allowed, Strong: isStrong(h)}
				}
			}
		}
	}
	items := make([]HabitItem, 0, len(found))
	for _, item := range found {
		// The word that a service deploys covers what deploying takes.
		if h := v.Book.Hosts[host]; h != nil && item.State == habit.Waiting && habit.OfDeployer(item.Habit) && slices.Contains(h.Deployers, item.Service) {
			item.State = habit.Allowed
		}
		items = append(items, *item)
	}
	slices.SortFunc(items, func(a, b HabitItem) int {
		if waits := boolRank(a.State == habit.Waiting, b.State == habit.Waiting); waits != 0 {
			return waits
		}
		if strong := boolRank(a.Strong, b.Strong); strong != 0 {
			return strong
		}
		return strings.Compare(a.Service+"\x00"+a.Habit.String(), b.Service+"\x00"+b.Habit.String())
	})
	return items, nil
}

func isStrong(h habit.Habit) bool {
	switch h.Kind {
	case habit.Door, habit.Power:
		return true
	case habit.Reach:
		return h.What != string(fact.Bus)
	case habit.Program, habit.Outbound, habit.Port:
	}
	return false
}

func boolRank(a, b bool) int {
	switch {
	case a == b:
		return 0
	case a:
		return -1
	}
	return 1
}

// Waiting counts the habits that need the owner's word.
func (v *View) Waiting(ctx context.Context, host string) (int, error) {
	items, err := v.Habits(ctx, host)
	if err != nil {
		return 0, err
	}
	count := 0
	for _, item := range items {
		if item.State == habit.Waiting {
			count++
		}
	}
	return count, nil
}
