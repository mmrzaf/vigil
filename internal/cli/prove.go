package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"time"

	"github.com/mmrzaf/vigil/internal/answer"
	"github.com/mmrzaf/vigil/internal/archive"
	"github.com/mmrzaf/vigil/internal/fact"
	"github.com/mmrzaf/vigil/internal/story"
	"github.com/mmrzaf/vigil/internal/view"
)

const (
	// proveFor is how long a host gets to compare its files. Reading every
	// program from a slow disk takes a while.
	proveFor = 5 * time.Minute
	// vouchWithin is how old a comparison may be to be vouched for.
	vouchWithin = 24 * time.Hour
)

func runProve(ctx context.Context, args []string, s streams) error {
	set := flag.NewFlagSet("", flag.ContinueOnError)
	deep := set.Bool("deep", false, "")
	accept := set.Bool("accept", false, "")
	asJSON := set.Bool("json", false, "")
	words, err := parse(set, args, 1, 1)
	if err != nil {
		return err
	}
	d, err := openDesk(ctx)
	if err != nil {
		return err
	}
	defer d.close()
	host, err := d.host(words[0])
	if err != nil {
		return err
	}
	if *accept {
		return d.vouch(ctx, s.out, host)
	}
	number, err := d.decideNumbered(answer.Answer{Kind: answer.Prove, Host: host, Contents: *deep, Until: time.Now().Add(orderLasts)})
	if err != nil {
		return err
	}
	fmt.Fprintf(s.err, "Signed. %s is comparing its files with its packages …\n", host)
	proof, err := d.awaitProof(ctx, host, number)
	if err != nil {
		return err
	}
	if *asJSON {
		return encode(s.out, proof)
	}
	d.printProof(s.out, host, proof)
	if !*deep {
		fmt.Fprintf(s.out, "\nThis went by the package lists on %s, which somebody with root could have changed.\nTo compare with the packages themselves: vigil prove %s --deep\n", host, host)
		return nil
	}
	return d.compareDeeply(ctx, s, host, proof.Contents)
}

// awaitProof waits for the host's answer.
func (d *desk) awaitProof(ctx context.Context, host string, number uint64) (*view.Proof, error) {
	since := time.Now().Add(-time.Second)
	for deadline := time.Now().Add(proveFor); time.Now().Before(deadline) && ctx.Err() == nil; wait(ctx, 500*time.Millisecond) {
		proof, err := d.view.Proof(ctx, host, number)
		if err != nil || proof != nil {
			return proof, err
		}
		refused, err := d.view.Log(ctx, host, since, time.Now().Add(time.Hour), func(f fact.Fact) bool {
			return f.Kind == fact.AnswerApplied && f.Outcome == fact.Refused && strings.HasPrefix(f.Text, "prove")
		})
		if err != nil {
			return nil, err
		}
		if len(refused) > 0 {
			return nil, fmt.Errorf("%s could not do it: %s", host, fact.Plain(refused[0].Fact.Text))
		}
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	return nil, fmt.Errorf("%s has not answered; is it silent? See: vigil", host)
}

func (d *desk) printProof(out io.Writer, host string, proof *view.Proof) {
	fmt.Fprintf(out, "%s, %s\n", host, proof.At.In(d.cfg.Zone).Format("Monday 2 January 15:04"))
	fmt.Fprintf(out, "%s of %s that decide what runs and who gets in are as their packages delivered them.\n", story.Number(proof.Matching), count(proof.Files, "file", "files"))
	fmt.Fprintf(out, "%s looked at.\n", wasOrWere(proof.Running, "running program", "running programs"))
	if len(proof.Unexplained) == 0 {
		fmt.Fprintln(out, "\nEverything else has an explanation.")
	} else {
		fmt.Fprintln(out, "\nNothing explains")
		fmt.Fprint(out, d.findings(proof.Unexplained))
		if proof.More > 0 {
			fmt.Fprintf(out, "  and %s that did not fit\n", count(proof.More, "more", "more"))
		}
		fmt.Fprintf(out, "\nIf you know them, this takes them as they are now: vigil prove %s --accept\n", host)
	}
	if len(proof.Explained) > 0 {
		fmt.Fprintln(out, "\nNot from a package, and explained")
		fmt.Fprint(out, d.findings(proof.Explained))
	}
	if len(proof.Stale) > 0 {
		fmt.Fprintln(out, "\nStill running from before their file was replaced; a restart brings them up to date")
		fmt.Fprint(out, d.findings(proof.Stale))
	}
}

func wasOrWere(n int, one, many string) string {
	if n == 1 {
		return "1 " + one + " was"
	}
	return story.Number(n) + " " + many + " were"
}

func (d *desk) findings(list []view.Finding) string {
	rows := make([][]string, 0, len(list))
	for _, f := range list {
		mark := " "
		if f.IsGrave() && f.By == nil && !f.Vouched {
			mark = "!"
		}
		about := map[fact.Doubt]string{
			fact.NoPackage: "belongs to no package", fact.Differs: "is not what " + f.Package + " delivered", fact.Edited: "was changed since it was installed",
			fact.Missing: "is gone, and " + f.Package + " delivered it", fact.AddedLater: "is not from the container's image",
			fact.NoFile: "runs from memory and has no file", fact.Replaced: "",
		}[f.Doubt]
		if f.Service != "" {
			about = strings.TrimPrefix(about+", runs in "+f.Service, ", ")
		}
		who := "from before Vigil came, or in a place it does not watch"
		switch {
		case f.Vouched:
			who = "you said it is as it should be"
		case f.By != nil:
			who = story.Who(*f.By) + ", " + f.At.In(d.cfg.Zone).Format("2 Jan 15:04")
		case f.Doubt == fact.Replaced:
			who = ""
		}
		rows = append(rows, []string{mark, fact.Plain(f.Path), fact.Plain(about), fact.Plain(who)})
	}
	return table(rows)
}

// vouch signs that what the last comparison could not explain is as it
// should be.
func (d *desk) vouch(ctx context.Context, out io.Writer, host string) error {
	proof, err := d.view.Proof(ctx, host, 0)
	if err != nil {
		return err
	}
	if proof == nil || time.Since(proof.At) > vouchWithin {
		return fmt.Errorf("look at it first: vigil prove %s", host)
	}
	answers := proof.Vouch(host)
	if len(answers) == 0 {
		return errors.New("there is nothing to accept")
	}
	if err := d.decide(answers...); err != nil {
		return err
	}
	files := 0
	for _, a := range answers {
		files += len(a.Files)
	}
	fmt.Fprintf(out, "Noted: %s on %s as found on %s. A change to one of them is news again.\n",
		wasOrWere(files, "file", "files")+" taken", host, proof.At.In(d.cfg.Zone).Format("2 Jan 15:04"))
	return nil
}

// compareDeeply compares what the host holds with packages fetched here.
func (d *desk) compareDeeply(ctx context.Context, s streams, host string, contents []fact.Contents) error {
	fmt.Fprintf(s.err, "\nFetching %s from the archives to compare with. The first time takes a few minutes …\n", count(len(contents), "package", "packages"))
	packages := &archive.Archive{
		Folder: filepath.Join(d.place.folder, "archive"), Sources: d.cfg.ArchiveSources,
		Progress: func(done, all int) { fmt.Fprintf(s.err, "  %d of %d\n", done, all) },
	}
	results, err := packages.Compare(ctx, contents)
	if err != nil {
		return err
	}
	files, wrong, unchecked := 0, [][]string{}, map[string][]string{}
	for _, r := range results {
		switch {
		case r.Unchecked != "":
			unchecked[r.Unchecked] = append(unchecked[r.Unchecked], r.Package)
			continue
		case len(r.Wrong) > 0:
			for _, name := range r.Wrong {
				wrong = append(wrong, []string{"!", fact.Plain(name), "is not what " + r.Package + " " + r.Version + " delivers"})
			}
		}
		files += r.Files
	}
	fmt.Fprintf(s.out, "\nCompared with the packages themselves: %s from %s.\n",
		count(files, "file", "files"), count(len(results)-countAll(unchecked), "package", "packages"))
	if len(wrong) == 0 {
		fmt.Fprintln(s.out, "Every one of them is genuine.")
	} else {
		fmt.Fprint(s.out, table(wrong))
	}
	for why, names := range unchecked {
		fmt.Fprintf(s.out, "Not compared, because %s: %s\n", why, strings.Join(names, ", "))
	}
	return nil
}

func countAll(lists map[string][]string) int {
	n := 0
	for _, list := range lists {
		n += len(list)
	}
	return n
}
