package story

import (
	"testing"
	"time"

	"github.com/mmrzaf/vigil/internal/fact"
)

func TestAQuietDay(t *testing.T) {
	d := Digest{Hosts: 2}
	if !d.Empty() {
		t.Error("a day without anything is not empty")
	}
	for range 3 {
		d.Count(fact.Fact{Kind: fact.ContainerStarted, Container: &fact.Container{Previous: "a", ImageID: "b"}})
	}
	d.Count(fact.Fact{Kind: fact.PackagesChanged, Packages: make([]fact.Package, 14)})
	for range 4 {
		d.Count(fact.Fact{Kind: fact.LoginStarted, Author: owner, Login: &fact.Login{Why: fact.KnownPlace}})
	}
	d.Count(fact.Fact{Kind: fact.LoginStarted, Author: owner, Login: &fact.Login{Why: fact.ConfirmedLater}})
	d.Count(fact.Fact{Kind: fact.LoginsFailed, Outcome: fact.Refused, Count: 1200})
	d.Count(fact.Fact{Kind: fact.LoginsFailed, Outcome: fact.Refused, Count: 4})
	want := `☀️ Yesterday on 2 servers
3 deploys, 14 packages changed, you logged in 4 times.
1,204 failed logins, none got in.
Nothing unexplained.`
	if got := d.Text("Yesterday"); got != want {
		t.Errorf("got\n%s", got)
	}
}

func TestADayWithTrouble(t *testing.T) {
	d := Digest{Hosts: 1, Rehearsing: map[string]int{"web-1": 2}, Silent: []string{"db-1"}}
	stranger := newTeller().tell(strangerLogin())
	added := newTeller().tell(addKey(owner, fact.Seen))
	d.Add(stranger)
	d.Add(added)
	d.Count(fact.Fact{Kind: fact.LoginStarted, Author: stranger.Author, Login: &fact.Login{}})
	d.Count(sudo(stranger.Author, fact.Refused))
	want := `🟠 Yesterday on 1 server
Nobody changed anything.
1 stranger got in.
Refused once.
db-1 has not been heard from.
Worth knowing:
· web-1: New SSH key (` + added.ID + `)
Waiting for you:
· web-1: A stranger logged in (` + stranger.ID + `)
web-1 is rehearsing. 2 things need your word: vigil arm web-1`
	if got := d.Text("Yesterday"); got != want {
		t.Errorf("got\n%s", got)
	}
}

func TestSilence(t *testing.T) {
	at := time.Date(2026, 5, 4, 3, 12, 0, 0, time.UTC)
	if got := (Silence{Since: at, Reachable: true}).Text("web-1", time.UTC); got != "🔴 web-1 · Vigil was silenced\nThe server is up, but its sensor has said nothing since 03:12, and it did not say goodbye.\nOn the host: systemctl status vigil-sensor" {
		t.Error(got)
	}
	if got := BackText("web-1", at, at.Add(20*time.Minute), time.UTC); got != "✅ web-1 · Back\nIt was silent from 03:12 to 03:32." {
		t.Error(got)
	}
}
