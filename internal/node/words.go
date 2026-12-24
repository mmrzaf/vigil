package node

import (
	"context"
	"time"

	"github.com/mmrzaf/vigil/internal/answer"
	"github.com/mmrzaf/vigil/internal/judge"
	"github.com/mmrzaf/vigil/internal/story"
	"github.com/mmrzaf/vigil/internal/view"
)

// Phraser puts a story into words. It may take minutes and may fail.
type Phraser interface {
	Phrase(ctx context.Context, s *story.Story) (string, error)
}

const (
	// calm is how long a story has to be quiet before it is put into words.
	calm = 20 * time.Second
	// phraseAgain is how long to wait after a model failed.
	phraseAgain = 10 * time.Minute
	// phraseTries is how often a model may fail on one story.
	phraseTries = 3
	// phrasesPerDay keeps a flood of stories from becoming a flood of
	// requests.
	phrasesPerDay = 40
)

// phrasing is what the node remembers about asking.
type phrasing struct {
	tries int
	after time.Time
}

// phrased is a finished phrase on its way back to the thinking loop.
type phrased struct {
	key    string
	weight int
	text   string
	err    error
}

// wantWords starts putting one waiting story into words, if there is one and
// nothing else is being phrased. The message about it went out before.
func (n *Node) wantWords(ctx context.Context) {
	if n.Phraser == nil || n.phrasing {
		return
	}
	now := n.Now()
	day := now.Format("2006-01-02")
	if n.phraseDay != day {
		n.phraseDay, n.phrasesToday = day, 0
	}
	if n.phrasesToday >= phrasesPerDay {
		return
	}
	for _, s := range n.engine.All() {
		key := answer.StoryKey(s.Host, s.ID)
		had := n.phraseTries[key]
		if s.Verdict != judge.Page || s.Reply != "" || now.Sub(s.Last) < calm || now.Sub(s.Last) > remembered ||
			n.words[key].Weight == s.Weight() || had.tries >= phraseTries || now.Before(had.after) {
			continue
		}
		n.phrasing = true
		n.phrasesToday++
		// The loop goes on changing the story while the model thinks.
		copied := *s
		copied.Moments = append([]story.Moment(nil), s.Moments...)
		weight := s.Weight()
		n.tasks.Go(func() {
			text, err := n.Phraser.Phrase(ctx, &copied)
			select {
			case n.phrases <- phrased{key: key, weight: weight, text: text, err: err}:
			case <-ctx.Done():
			}
		})
		return
	}
}

// takeWords keeps what the model came back with.
func (n *Node) takeWords(ctx context.Context) error {
	select {
	case got := <-n.phrases:
		n.phrasing = false
		if got.err != nil {
			had := n.phraseTries[got.key]
			n.phraseTries[got.key] = phrasing{tries: had.tries + 1, after: n.Now().Add(phraseAgain)}
			n.Log.Warn("a story stays without words", "story", got.key, "error", got.err)
			return nil //nolint:nilerr // A story without words is as good a story.
		}
		delete(n.phraseTries, got.key)
		n.words[got.key] = view.Words{Text: got.text, Weight: got.weight, At: n.Now()}
		for key, words := range n.words {
			if n.Now().Sub(words.At) > remembered {
				delete(n.words, key)
			}
		}
		return n.Store.SetNote(ctx, view.WordsNote, n.words)
	default:
		return nil
	}
}

// wordsFor returns the words for a story as it is now.
func (n *Node) wordsFor(s *story.Story) string {
	if words := n.words[answer.StoryKey(s.Host, s.ID)]; words.Weight == s.Weight() {
		return words.Text
	}
	return ""
}
