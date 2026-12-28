package sensor

import (
	"time"

	"github.com/mmrzaf/vigil/internal/fact"
)

// stalledAfter is how long the disk may take before the owner hears of it. A
// busy disk takes a second or two.
const stalledAfter = 10 * time.Second

// onDisk does work that waits for the disk, and notes when that took long.
func (s *Sensor) onDisk(work func() error) error {
	began := s.Now()
	s.waiting.Store(true)
	err := work()
	s.waiting.Store(false)
	if took := s.Now().Sub(began); took >= stalledAfter {
		s.record(fact.Fact{Kind: fact.DiskStalled, Author: vigil, Outcome: fact.Seen, Text: took.Round(time.Second).String()})
	}
	return err
}

// WaitsForDisk reports whether the sensor stands still because the disk does.
func (s *Sensor) WaitsForDisk() bool { return s.waiting.Load() }
