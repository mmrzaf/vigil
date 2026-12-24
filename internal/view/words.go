package view

import (
	"context"
	"time"

	"github.com/mmrzaf/vigil/internal/answer"
	"github.com/mmrzaf/vigil/internal/story"
)

// WordsNote is where a node keeps the stories a model put into words.
const WordsNote = "words"

// Words tell a story in a few sentences. They come from a model and were held
// against the facts.
type Words struct {
	Text string `json:"text"`
	// Weight is how much of the story there was when it was put into words.
	Weight int       `json:"weight"`
	At     time.Time `json:"at"`
}

// Words returns the words for a story, or nothing when there are none or the
// story has gone on since.
func (v *View) Words(ctx context.Context, s *story.Story) (string, error) {
	all := map[string]Words{}
	if _, err := v.Store.Note(ctx, WordsNote, &all); err != nil {
		return "", err
	}
	if words := all[answer.StoryKey(s.Host, s.ID)]; words.Weight == s.Weight() {
		return words.Text, nil
	}
	return "", nil
}
