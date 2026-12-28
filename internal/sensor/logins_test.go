package sensor

import (
	"testing"
	"time"

	"github.com/mmrzaf/vigil/internal/answer"
	"github.com/mmrzaf/vigil/internal/sensor/kernel"
)

func TestTheLaptopConfirmsWhoWasThereBeforeIt(t *testing.T) {
	link, fingerprint := publicKey("link")
	known, _ := publicKey("laptop")
	other, _ := publicKey("intruder")
	w := newWorld(t).start()
	w.enrol()
	w.answer(answer.Answer{Kind: answer.ApproveKey, Key: fingerprint, Name: "laptop link", Role: answer.Laptop})
	w.must(w.login(611, "deploy", "203.0.113.50", known))
	w.must(w.login(612, "deploy", "203.0.113.51", known))
	w.must(w.login(613, "deploy", "203.0.113.50", other))
	w.must(w.login(610, "vigil", "203.0.113.50", link))
	for pid, want := range map[int]kernel.AuthorKind{611: kernel.AuthorOwner, 612: kernel.AuthorStranger, 613: kernel.AuthorStranger} {
		if got := w.kernel.authors[pid].Kind; got != want {
			t.Errorf("login %d is %d", pid, got)
		}
	}
	// Leaving a place does not make a stranger of who is still at work there.
	w.exit(610)
	w.pass(6 * time.Second)
	w.must(w.login(614, "vigil", "203.0.113.52", link))
	if got := w.kernel.authors[611].Kind; got != kernel.AuthorOwner {
		t.Error("the owner became a stranger when the laptop moved on")
	}
}
