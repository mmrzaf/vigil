package view

import (
	"context"
	"slices"
	"strings"
	"time"

	"github.com/mmrzaf/vigil/internal/answer"
	"github.com/mmrzaf/vigil/internal/fact"
	"github.com/mmrzaf/vigil/internal/journal"
)

// Proof is a host compared with its packages, with what the journals know
// about each thing the packages do not explain.
type Proof struct {
	At time.Time `json:"at"`
	// ID is the number of the owner's answer that asked for it.
	ID       uint64 `json:"id"`
	Files    int    `json:"files"`
	Matching int    `json:"matching"`
	Running  int    `json:"running"`
	More     int    `json:"more,omitempty"`

	// Unexplained is what nothing accounts for.
	Unexplained []Finding `json:"unexplained"`
	// Explained is what a good author did or the owner vouched for.
	Explained []Finding `json:"explained"`
	// Stale are programs that still run although their file was replaced.
	Stale []Finding `json:"stale"`

	Contents []fact.Contents `json:"-"`
}

// Finding is something a package does not explain.
type Finding struct {
	fact.Finding
	// By is who last changed it, when a journal knows.
	By *fact.Author `json:"by,omitempty"`
	At time.Time    `json:"at,omitzero"`
	// Vouched is set when the owner said it is as it should be.
	Vouched bool `json:"vouched,omitempty"`
}

// Proof returns the comparison an answer asked for, or the latest when the
// number is zero. It returns nil until all of it has arrived.
func (v *View) Proof(ctx context.Context, host string, id uint64) (*Proof, error) {
	type last struct {
		author fact.Author
		at     time.Time
		digest string
	}
	parts := map[uint64][]fact.Proof{}
	changed := map[string]last{}
	var latest uint64
	at := map[uint64]time.Time{}
	err := v.facts(ctx, host, time.Unix(0, 0), forever, func(entry journal.Entry, f fact.Fact) bool {
		switch {
		case f.Kind == fact.HostProved && f.Proof != nil:
			parts[f.Proof.ID] = append(parts[f.Proof.ID], *f.Proof)
			at[f.Proof.ID] = entry.At
			if len(parts[f.Proof.ID]) == f.Proof.Parts {
				latest = f.Proof.ID
			}
		case f.Kind == fact.DoorChanged && f.Door != nil && f.Outcome != fact.Refused && f.Door.Change != fact.Untouched:
			changed[f.Door.Path] = last{author: f.Author, at: entry.At, digest: f.Door.After}
		}
		return true
	})
	if err != nil {
		return nil, err
	}
	if id == 0 {
		id = latest
	}
	all := parts[id]
	if len(all) == 0 || len(all) != all[0].Parts {
		return nil, nil
	}
	vouched := map[string]string{}
	if h := v.Book.Hosts[host]; h != nil {
		vouched = h.Vouched
	}
	proof := &Proof{At: at[id], ID: id}
	for _, part := range all {
		proof.Files, proof.Matching, proof.Running = proof.Files+part.Files, proof.Matching+part.Matching, proof.Running+part.Running
		proof.More += part.More
		proof.Contents = append(proof.Contents, part.Contents...)
		for _, f := range part.Findings {
			found := Finding{Finding: f}
			if change, ok := changed[f.Path]; ok {
				found.By, found.At = &change.author, change.at
			}
			switch {
			case f.Doubt == fact.Replaced:
				proof.Stale = append(proof.Stale, found)
			case found.state() != "" && vouched[f.Path] == found.state():
				found.Vouched = true
				proof.Explained = append(proof.Explained, found)
			case found.By != nil && isGood(*found.By) && changed[f.Path].digest == f.Digest:
				proof.Explained = append(proof.Explained, found)
			default:
				proof.Unexplained = append(proof.Unexplained, found)
			}
		}
	}
	slices.SortStableFunc(proof.Unexplained, func(a, b Finding) int {
		if grave := boolRank(a.IsGrave(), b.IsGrave()); grave != 0 {
			return grave
		}
		return strings.Compare(a.Path, b.Path)
	})
	return proof, nil
}

// isGood reports whether an author may change what decides who gets in.
func isGood(a fact.Author) bool { return a.Kind == fact.Owner || a.Kind == fact.System }

// IsGrave reports whether a finding is how a break-in looks, as opposed to
// something somebody may simply have installed or set.
func (f Finding) IsGrave() bool {
	switch f.Doubt {
	case fact.Differs, fact.Missing, fact.AddedLater, fact.NoFile:
		return true
	case fact.NoPackage:
		return f.Service != ""
	case fact.Edited, fact.Replaced:
	}
	return false
}

// state is what the owner vouches for: what the file holds, or that it is
// gone. It is empty when neither is known.
func (f Finding) state() string {
	if f.Doubt == fact.Missing {
		return fact.MissingDigest
	}
	return f.Digest
}

// Vouch returns the answers that take what a proof could not explain as it
// is.
func (p *Proof) Vouch(host string) []answer.Answer {
	const inOne = 150
	var answers []answer.Answer
	files := map[string]string{}
	flush := func() {
		if len(files) > 0 {
			answers = append(answers, answer.Answer{Kind: answer.Vouch, Host: host, Files: files})
			files = map[string]string{}
		}
	}
	for _, f := range p.Unexplained {
		state := f.state()
		if state == "" {
			continue
		}
		files[f.Path] = state
		if len(files) == inOne {
			flush()
		}
	}
	flush()
	return answers
}
