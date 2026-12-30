package sensor

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/mmrzaf/vigil/internal/answer"
	"github.com/mmrzaf/vigil/internal/fact"
	"github.com/mmrzaf/vigil/internal/habit"
	"github.com/mmrzaf/vigil/internal/journal"
	"github.com/mmrzaf/vigil/internal/sensor/groups"
	"github.com/mmrzaf/vigil/internal/sensor/scan"
)

const answersName = "answers.entries"

type ownerAnswer struct {
	seq uint64
	at  time.Time
	a   answer.Answer
}

// loadAnswers reads the owner's answers that arrived before. Each is checked
// again, so that editing the file gains nothing.
func (s *Sensor) loadAnswers() error {
	file, err := os.Open(filepath.Join(s.StateFolder, answersName))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read the owner's answers: %w", err)
	}
	defer file.Close()
	lines := bufio.NewScanner(file)
	lines.Buffer(nil, 2*journal.MaxLine)
	for lines.Scan() {
		var signed journal.Signed
		if json.Unmarshal(lines.Bytes(), &signed) != nil {
			// A line cut short by a crash comes again from the node.
			break
		}
		if _, err := s.follow(signed); err != nil {
			s.record(fact.Fact{
				Kind: fact.AnswerRefused, Outcome: fact.Refused, Author: fact.Author{Kind: fact.Unknown},
				Text: fmt.Sprintf("the answers kept on this host were changed: %v", err),
			})
			break
		}
	}
	if err := lines.Err(); err != nil {
		return fmt.Errorf("read the owner's answers: %w", err)
	}
	return nil
}

// follow checks an entry of the owner's journal and adds it to the book.
func (s *Sensor) follow(signed journal.Signed) (*ownerAnswer, error) {
	entry, head, err := journal.Follow(s.Owner, s.ownerHead, signed)
	if err != nil {
		return nil, err
	}
	// The chain goes on even past an answer this version cannot use.
	s.ownerHead = head
	a, err := answer.Decode(entry.Body)
	if err != nil {
		s.Log.Warn("an answer cannot be used", "entry", entry.Seq, "error", err)
		return &ownerAnswer{seq: entry.Seq, at: entry.At}, nil
	}
	s.book.Apply(entry.At, a)
	return &ownerAnswer{seq: entry.Seq, at: entry.At, a: a}, nil
}

// Answers takes entries of the owner's journal from the node and returns how
// far the sensor has got. The node is not trusted: it can hold answers back
// but not make them.
func (s *Sensor) Answers(ctx context.Context, entries []journal.Signed) (journal.Head, error) {
	// All of them are taken in before any is acted on, because the later ones
	// can change what the earlier ones mean.
	var taken []*ownerAnswer
	var refused error
	for _, signed := range entries {
		got, err := s.follow(signed)
		if errors.Is(err, journal.ErrDuplicate) {
			continue
		}
		if errors.Is(err, journal.ErrGap) {
			break
		}
		if err != nil {
			s.recordOnce("answer refused", fact.Fact{
				Kind: fact.AnswerRefused, Outcome: fact.Refused,
				Author: fact.Author{Kind: fact.Unknown}, Text: err.Error(),
			})
			refused = err
			break
		}
		if err := s.onDisk(func() error { return s.keepAnswer(signed) }); err != nil {
			refused = err
			break
		}
		taken = append(taken, got)
	}
	for _, got := range taken {
		s.act(ctx, got)
	}
	if len(taken) > 0 {
		s.judgeAgain()
		s.try("see which rules rest", s.reviewRules())
	}
	return s.ownerHead, refused
}

func (s *Sensor) keepAnswer(signed journal.Signed) error {
	line, err := json.Marshal(signed)
	if err != nil {
		return fmt.Errorf("keep an answer: %w", err)
	}
	file, err := os.OpenFile(filepath.Join(s.StateFolder, answersName), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("keep an answer: %w", err)
	}
	defer file.Close()
	if _, err := file.Write(append(line, '\n')); err != nil {
		return fmt.Errorf("keep an answer: %w", err)
	}
	if err := file.Sync(); err != nil {
		return fmt.Errorf("keep an answer: %w", err)
	}
	return nil
}

// catchUp does what an answer asked for just before the sensor stopped.
func (s *Sensor) catchUp(ctx context.Context) {
	if s.state.Answered >= s.ownerHead.Seq {
		return
	}
	// What counts from now on is in the book already. Only instructions to
	// act are left, and those say themselves how long they are valid.
	file, err := os.ReadFile(filepath.Join(s.StateFolder, answersName))
	if err != nil {
		return
	}
	for line := range strings.Lines(string(file)) {
		var signed journal.Signed
		if json.Unmarshal([]byte(line), &signed) != nil {
			break
		}
		entry, err := journal.Open(s.Owner, signed)
		if err != nil || entry.Seq <= s.state.Answered {
			continue
		}
		if a, err := answer.Decode(entry.Body); err == nil {
			s.act(ctx, &ownerAnswer{seq: entry.Seq, at: entry.At, a: a})
		}
	}
}

// act carries out what an answer means for this host now.
func (s *Sensor) act(ctx context.Context, got *ownerAnswer) {
	defer func() {
		s.state.Answered = got.seq
		s.dirty = true
	}()
	a := got.a
	if a.Host != "" && a.Host != s.Name {
		return
	}
	if a.Origin != "" {
		// The owner has dealt with what this author did. The next time is
		// news again and not a repetition.
		maps.DeleteFunc(s.recent, func(_ string, r *repeat) bool { return r.fact.Author.Origin == a.Origin })
		if origin, err := strconv.ParseUint(a.Origin, 16, 64); err == nil {
			s.try("have the kernel report an author again", s.Kernel.ReportAgain(origin))
		}
	}
	if a.Acts() && s.Now().After(a.Until) {
		s.record(fact.Fact{
			Kind: fact.AnswerApplied, Outcome: fact.Refused, Author: owner, Story: a.Story,
			Text: string(a.Kind) + " came too late",
		})
		return
	}
	switch a.Kind {
	case answer.SetRule:
		s.try("set a rule", s.pushRules())
		name := string(a.Rule)
		if name == "" {
			name = "every rule"
		}
		s.record(fact.Fact{Kind: fact.RuleSet, Outcome: fact.Seen, Author: owner, Rule: a.Rule, Text: name + " is " + string(a.Mode)})
	case answer.AddHost:
		s.try("set the rules", s.pushRules())
	case answer.AllowHabit, answer.ForgetHabit:
		s.changeHabit(a)
	case answer.AddDeployer, answer.RemoveDeployer:
		s.changeDeployer(a)
	case answer.Mine:
		s.claim(a)
	case answer.Freeze, answer.Thaw:
		s.freeze(a, a.Kind == answer.Freeze)
	case answer.Undo:
		s.undo(ctx, a)
	case answer.Prove:
		s.prove(ctx, got.seq, a.Contents)
	case answer.ApproveKey, answer.RevokeKey, answer.ApprovePlace, answer.RevokePlace, answer.SharePlace,
		answer.RemoveHost, answer.AddLaptop, answer.Intruder, answer.SetRecovery, answer.Vouch:
		// These change what counts, and there is nothing to do right now.
	}
}

var owner = fact.Author{Kind: fact.Owner}

// judgeAgain looks at everyone who is logged in with the owner's new words in
// mind.
func (s *Sensor) judgeAgain() {
	for origin, l := range s.state.Logins {
		// Whoever was confirmed by hand stays confirmed until they leave,
		// unless the key itself was revoked.
		if l.Login.Why == fact.ConfirmedLater || l.Login.Why == fact.RecoveryCode {
			if _, approved := s.book.KeyOn(s.Name, l.Login.Key); approved || l.Login.Key == "" {
				continue
			}
		}
		// How the ones from before Vigil got in is not always known.
		if l.Login.Why == fact.BeforeVigil && l.Login.Key == "" {
			continue
		}
		author, judged := s.judge(l.Login)
		if author.Kind == l.Author.Kind && author.Name == l.Author.Name {
			continue
		}
		s.try("give a login its new author", s.become(origin, l, author, judged))
	}
}

// claim makes a login the owner's after "that was me".
func (s *Sensor) claim(a answer.Answer) {
	for origin, l := range s.state.Logins {
		if l.Author.Origin == a.Origin && l.Author.Kind == fact.Stranger {
			name := orElse(l.Login.KeyName, "confirmed")
			confirmed := l.Login
			confirmed.Why = fact.ConfirmedLater
			s.try("give a login back to its owner", s.become(origin, l, fact.Author{Kind: fact.Owner, Name: name}, confirmed))
		}
	}
}

func (s *Sensor) changeHabit(a answer.Answer) {
	h, err := habit.Parse(a.Habit)
	if err != nil {
		s.record(fact.Fact{Kind: fact.AnswerApplied, Outcome: fact.Refused, Author: owner, Text: err.Error()})
		return
	}
	if a.Kind == answer.AllowHabit {
		s.state.Ledger.Allow(a.Service, h, s.Now())
		s.record(fact.Fact{Kind: fact.AnswerApplied, Outcome: fact.Seen, Author: owner, Text: string(a.Kind) + " " + a.Service + " " + h.String()})
	} else {
		s.state.Ledger.Forget(a.Service, h)
		s.recordForgotten(a.Service, h)
	}
	s.try("tell the kernel the programs", s.Kernel.SetPrograms(s.programs()))
	s.try("update the services", s.pushServices())
}

// freeze pauses or resumes what an author runs.
func (s *Sensor) freeze(a answer.Answer, frozen bool) {
	kind := fact.StoryThawed
	if frozen {
		kind = fact.StoryFrozen
	}
	name, author, err := s.findAuthor(a.Origin)
	if err == nil {
		err = groups.Freeze(s.GroupsFolder, name, frozen)
	}
	if err != nil {
		s.record(fact.Fact{Kind: fact.AnswerApplied, Outcome: fact.Refused, Author: owner, Story: a.Story, Text: err.Error()})
		return
	}
	for _, l := range s.state.Logins {
		if l.Author.Origin == a.Origin {
			l.Frozen = frozen
		}
	}
	s.record(fact.Fact{Kind: kind, Outcome: fact.Seen, Author: author, Story: a.Story})
}

// findAuthor returns the control group everything of an author runs in.
func (s *Sensor) findAuthor(origin string) (string, fact.Author, error) {
	for _, l := range s.state.Logins {
		if l.Author.Origin == origin {
			if l.Path == "" {
				return "", l.Author, errors.New("this login has no session of its own to pause")
			}
			return l.Path, l.Author, nil
		}
	}
	for id, r := range s.running {
		if originName(id) == origin {
			name, ok := s.groupPath(id)
			if !ok {
				return "", fact.Author{}, fmt.Errorf("%s cannot be paused without taking the host down", r.name)
			}
			return name, fact.Author{Kind: fact.Service, Name: r.name, Origin: origin}, nil
		}
	}
	return "", fact.Author{}, errors.New("this author is no longer running")
}

// undo puts back the doors an author changed. A door that was changed again
// by somebody else is left alone, and said so.
func (s *Sensor) undo(_ context.Context, a answer.Answer) {
	type span struct{ first, last versioned }
	spans := map[string]*span{}
	var order []string
	for _, change := range s.state.Changes[a.Origin] {
		if a.Seen > 0 && (change.Seq == 0 || change.Seq > a.Seen) {
			continue
		}
		if known := spans[change.Path]; known != nil {
			known.last = change
			continue
		}
		spans[change.Path] = &span{first: change, last: change}
		order = append(order, change.Path)
	}
	if len(order) == 0 {
		s.record(fact.Fact{
			Kind: fact.AnswerApplied, Outcome: fact.Refused, Author: owner, Story: a.Story,
			Text: "nothing to undo: this author changed no doors that were kept",
		})
		return
	}
	var restored, left []string
	// The newest first, so that a file comes back before its folder goes.
	for _, name := range slices.Backward(order) {
		if err := s.restore(name, spans[name].first.Before, spans[name].last.After); err != nil {
			left = append(left, fmt.Sprintf("%s (%v)", name, err))
			continue
		}
		restored = append(restored, name)
		// The kernel does not report what the sensor does.
		s.touch(name, fact.Fact{Author: vigil, Outcome: fact.Seen})
	}
	text := fmt.Sprintf("put back %s", list(restored))
	if len(left) > 0 {
		text += "; left alone " + list(left)
	}
	author := fact.Author{Kind: fact.Unknown, Origin: a.Origin}
	if l := s.loginByName(a.Origin); l != nil {
		author = l.Author
	}
	kind, outcome := fact.StoryUndone, fact.Seen
	if len(restored) == 0 {
		kind, outcome = fact.AnswerApplied, fact.Refused
	}
	s.record(fact.Fact{Kind: kind, Outcome: outcome, Author: author, Story: a.Story, Text: text})
}

func (s *Sensor) loginByName(origin string) *login {
	for _, l := range s.state.Logins {
		if l.Author.Origin == origin {
			return l
		}
	}
	return nil
}

func list(names []string) string {
	if len(names) == 0 {
		return "nothing"
	}
	return strings.Join(names, ", ")
}

// restore brings one door back to what it was, if it is still as the author
// left it.
func (s *Sensor) restore(name string, before, after *scan.File) error {
	d, ok := scan.DoorFor(s.doors, name)
	if !ok {
		return errors.New("no longer a door")
	}
	now, err := s.Host.Look(name, d, nil, nil)
	if err != nil {
		return err
	}
	if !sameState(now, after) {
		return errors.New("changed again since")
	}
	full := filepath.Join(s.Host.Root, name)
	if before == nil {
		if err := os.Remove(full); err != nil {
			return fmt.Errorf("cannot be removed: %w", err)
		}
		return nil
	}
	if before.IsFolder() {
		if err := os.MkdirAll(full, fs.FileMode(before.Mode&0o777)); err != nil {
			return fmt.Errorf("cannot be made again: %w", err)
		}
		return s.setRights(full, before)
	}
	if after != nil && before.Digest == after.Digest && before.Digest != "" {
		return s.setRights(full, before)
	}
	if before.Bulk {
		return errors.New("too large to keep; reinstall its package")
	}
	content, err := s.store.Version(before.Digest)
	if err != nil {
		return err
	}
	return s.write(full, content, before)
}

// sameState compares what a door is with what it was left as.
func sameState(now, left *scan.File) bool {
	if now == nil || left == nil {
		return now == nil && left == nil
	}
	if now.IsFolder() && left.IsFolder() {
		return true
	}
	if left.Digest == "" {
		return now.Inode == left.Inode && now.Touched == left.Touched
	}
	return now.Digest == left.Digest && now.Mode == left.Mode
}

func (s *Sensor) setRights(full string, file *scan.File) error {
	if err := os.Lchown(full, int(file.UID), int(file.GID)); err != nil {
		return fmt.Errorf("cannot be given back: %w", err)
	}
	// Changing the owner takes the setuid bits away, so the mode comes last.
	if err := os.Chmod(full, modeOf(file.Mode)); err != nil {
		return fmt.Errorf("cannot be given its rights back: %w", err)
	}
	return nil
}

func modeOf(mode uint32) fs.FileMode {
	m := fs.FileMode(mode & 0o777)
	for bit, flag := range map[uint32]fs.FileMode{0o4000: fs.ModeSetuid, 0o2000: fs.ModeSetgid, 0o1000: fs.ModeSticky} {
		if mode&bit != 0 {
			m |= flag
		}
	}
	return m
}

func (s *Sensor) write(full string, content []byte, file *scan.File) error {
	folder := path.Dir(full)
	const link = 0o120000
	if file.Mode&0o170000 == link {
		temporary := filepath.Join(folder, ".vigil-"+path.Base(full))
		if err := os.Symlink(strings.TrimPrefix(string(content), "link to "), temporary); err != nil {
			return fmt.Errorf("cannot be linked again: %w", err)
		}
		return os.Rename(temporary, full)
	}
	temporary, err := os.CreateTemp(folder, ".vigil-*")
	if err != nil {
		return fmt.Errorf("cannot be written: %w", err)
	}
	defer os.Remove(temporary.Name())
	_, err = temporary.Write(content)
	if err := errors.Join(err, temporary.Sync(), temporary.Close()); err != nil {
		return fmt.Errorf("cannot be written: %w", err)
	}
	if err := s.setRights(temporary.Name(), file); err != nil {
		return err
	}
	if err := os.Rename(temporary.Name(), full); err != nil {
		return fmt.Errorf("cannot be put in place: %w", err)
	}
	return nil
}

// liftFor is how long the recovery code keeps the rules from refusing.
const liftFor = time.Hour

// Recover checks a recovery code. The right one makes the caller's login the
// owner's and lifts every rule for an hour.
func (s *Sensor) Recover(pid int, code string) error {
	host := s.book.Hosts[s.Name]
	if host == nil || host.Recovery == "" {
		return errors.New("this host has no recovery code")
	}
	if !s.every("recovery", 3*time.Second) {
		return errors.New("too many tries; wait a moment")
	}
	if subtle.ConstantTimeCompare([]byte(DigestOfCode(code)), []byte(host.Recovery)) != 1 {
		s.recordOnce("recovery refused", fact.Fact{
			Kind: fact.AnswerRefused, Outcome: fact.Refused,
			Author: fact.Author{Kind: fact.Unknown}, Text: "a wrong recovery code was tried",
		})
		return errors.New("this is not the recovery code")
	}
	s.lifted = s.Now().Add(liftFor)
	if err := s.pushRules(); err != nil {
		return err
	}
	name, err := groups.OfProcess(filepath.Join(s.Host.Root, "proc"), pid)
	if err != nil {
		return err
	}
	for origin, l := range s.state.Logins {
		if l.Path != "" && l.Path == name {
			recovered := l.Login
			recovered.Why = fact.RecoveryCode
			return s.become(origin, l, fact.Author{Kind: fact.Owner, Name: "recovery code"}, recovered)
		}
	}
	s.record(fact.Fact{
		Kind: fact.LoginStarted, Outcome: fact.Seen, Author: fact.Author{Kind: fact.Owner, Name: "recovery code"},
		Login: &fact.Login{User: "someone at the console", Why: fact.RecoveryCode},
	})
	return nil
}

// DigestOfCode returns the digest a recovery code is kept as. The code is
// random and long, so a plain digest is enough. How it is typed does not
// matter.
func DigestOfCode(code string) string {
	plain := strings.Map(func(r rune) rune {
		if r == '-' || r == ' ' || r == '\n' || r == '\r' {
			return -1
		}
		return r
	}, strings.ToLower(code))
	sum := sha256.Sum256([]byte("vigil recovery code\x00" + plain))
	return hex.EncodeToString(sum[:])
}
