package sensor

import (
	"testing"
	"time"

	"github.com/mmrzaf/vigil/internal/fact"
	"github.com/mmrzaf/vigil/internal/judge"
)

func TestASlowJournalIsTold(t *testing.T) {
	w := newWorld(t).start()
	w.enrol()
	w.sensor.record(fact.Fact{Kind: fact.SensorStarted, Author: vigil, Outcome: fact.Seen})
	w.sensor.Now = func() time.Time { w.now = w.now.Add(20 * time.Second); return w.now }
	w.sensor.flush()
	w.sensor.Now = func() time.Time { return w.now }
	w.sensor.flush()
	w.one(fact.DiskStalled)
}

func TestASlowDiskIsTold(t *testing.T) {
	w := newWorld(t).start()
	w.enrol()
	w.must(w.sensor.onDisk(func() error {
		if !w.sensor.WaitsForDisk() {
			t.Error("nobody can tell that it waits")
		}
		w.now = w.now.Add(3 * time.Second)
		return nil
	}))
	if w.sensor.WaitsForDisk() || len(w.of(fact.DiskStalled)) != 0 {
		t.Error("a busy disk is news")
	}
	w.must(w.sensor.onDisk(func() error { w.now = w.now.Add(50 * time.Second); return nil }))
	w.sensor.flush()
	if f := w.one(fact.DiskStalled); f.Text != "50s" || judge.Of(f).Verdict != judge.Notice {
		t.Errorf("recorded %+v", f)
	}
}
