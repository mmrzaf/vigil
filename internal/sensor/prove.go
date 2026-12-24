package sensor

import (
	"context"
	"fmt"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/mmrzaf/vigil/internal/fact"
	"github.com/mmrzaf/vigil/internal/sensor/groups"
	"github.com/mmrzaf/vigil/internal/sensor/scan"
)

// place is what runs in a control group.
type place struct {
	name string
	// container is when the container started, or zero for what runs on the
	// host itself.
	container time.Time
}

// prove compares the host with its packages, as the owner asked. Reading
// every program takes a while, so it is done beside everything else.
func (s *Sensor) prove(ctx context.Context, id uint64, contents bool) {
	places := map[string]place{}
	for _, r := range s.running {
		p := place{name: r.name}
		if r.container != nil {
			p.container = r.started
		}
		places[r.group.Path] = p
	}
	s.tasks.Go(func() {
		proof, err := s.Host.Prove(ctx, contents)
		if err == nil {
			err = lookAtRunning(s.Host, places, &proof)
		}
		// Ending is the only thing that keeps the sensor from hearing this.
		_ = s.Do(ctx, func() {
			if err != nil {
				s.record(fact.Fact{Kind: fact.AnswerApplied, Outcome: fact.Refused, Author: owner, Text: "prove: " + err.Error()})
				return
			}
			for _, part := range split(id, proof) {
				s.record(fact.Fact{Kind: fact.HostProved, Outcome: fact.Seen, Author: vigil, Proof: &part})
			}
		})
	})
}

// lookAtRunning adds what runs without a file that explains it.
func lookAtRunning(host scan.Host, places map[string]place, proof *fact.Proof) error {
	running, err := host.Running()
	if err != nil {
		return err
	}
	programs := make([]string, 0, len(running))
	for _, r := range running {
		programs = append(programs, r.Program)
	}
	owners, err := host.PackageOf(programs)
	if err != nil {
		return err
	}
	proof.Running = len(running)
	var found []fact.Finding
	for _, r := range running {
		group, err := groups.OfProcess(filepath.Join(host.Root, "proc"), r.PID)
		if err != nil {
			// It ended while we were looking.
			continue
		}
		where := placeOf(places, group)
		f := fact.Finding{Path: r.Program, Service: where.name}
		inContainer := !where.container.IsZero()
		switch {
		case strings.HasPrefix(r.Program, "/memfd:"):
			f.Doubt = fact.NoFile
		case inContainer && r.Changed.After(where.container):
			f.Doubt = fact.AddedLater
		case r.Gone:
			f.Doubt = fact.Replaced
		case !inContainer && owners[r.Program] == "":
			f.Doubt = fact.NoPackage
		default:
			continue
		}
		if f.Doubt != fact.Replaced {
			// Read through the process, so that it is the program that runs,
			// wherever it lies and even if its file is gone.
			f.Digest, _ = host.Digest(fmt.Sprintf("/proc/%d/exe", r.PID))
		}
		if !slices.Contains(found, f) {
			found = append(found, f)
		}
	}
	for _, f := range found {
		// A program that was found as a file already only gets to say where
		// it runs.
		if i := slices.IndexFunc(proof.Findings, func(known fact.Finding) bool {
			return known.Path == f.Path && known.Service == "" && f.Doubt == fact.NoPackage
		}); i >= 0 {
			proof.Findings[i].Service = f.Service
			continue
		}
		proof.Findings = append(proof.Findings, f)
	}
	return nil
}

func placeOf(places map[string]place, group string) place {
	for name := group; ; name = path.Dir(name) {
		if p, ok := places[name]; ok {
			return p
		}
		if name == "/" || name == "." {
			return place{name: group}
		}
	}
}

// Limits on one entry of the journal, far enough below what it may hold.
const (
	findingsInPart = 80
	contentsInPart = 20 << 10
	mostFindings   = 2000
)

// split cuts a proof into parts that fit into the journal.
func split(id uint64, whole fact.Proof) []fact.Proof {
	first := fact.Proof{Files: whole.Files, Matching: whole.Matching, Running: whole.Running}
	findings := whole.Findings
	if len(findings) > mostFindings {
		first.More = len(findings) - mostFindings
		findings = findings[:mostFindings]
	}
	parts := []fact.Proof{first}
	for chunk := range slices.Chunk(findings, findingsInPart) {
		parts = append(parts, fact.Proof{Findings: chunk})
	}
	size := contentsInPart
	for _, c := range whole.Contents {
		if size += len(c.Digests) + len(c.Package) + len(c.Version) + 50; size > contentsInPart {
			parts = append(parts, fact.Proof{})
			size = 0
		}
		last := &parts[len(parts)-1]
		last.Contents = append(last.Contents, c)
	}
	for i := range parts {
		parts[i].ID, parts[i].Part, parts[i].Parts = id, i+1, len(parts)
	}
	return parts
}
