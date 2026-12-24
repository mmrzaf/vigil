package sensor

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/mmrzaf/vigil/internal/answer"
	"github.com/mmrzaf/vigil/internal/fact"
)

const (
	pamFile = "/etc/pam.d/sshd"
	helper  = "/usr/bin/vigil"
	// withoutPAM is the one reason that setting Vigil up again does not remove.
	withoutPAM = "the SSH server does not use PAM"
)

// byHabit are the rules that go by what a service normally does.
var byHabit = []fact.Rule{fact.RuleProgram, fact.RuleDoors, fact.RuleReach, fact.RuleOutbound, fact.RulePower}

// rests reports whether a rule lets everything through although the owner
// armed it, because the sensor does not have what the rule goes by. Refusing
// anyway would hit the owner's own logins, or what the host does every day.
func (s *Sensor) rests(rule fact.Rule) bool {
	if rule == fact.RuleStranger {
		return s.state.Unlabelled != ""
	}
	// An order to arm is about the habits the owner had seen by then. One from
	// before this sensor looked at the host for the first time is about habits
	// it does not have: the host was set up anew, or its memory was lost.
	host := s.book.Hosts[s.Name]
	return slices.Contains(byHabit, rule) && host != nil && host.Set[rule].Before(s.state.Since)
}

// checkHelper finds out whether logins still get their label.
func (s *Sensor) checkHelper() error {
	why, err := s.whyUnlabelled()
	if err != nil {
		return err
	}
	if why != s.state.Unlabelled {
		s.state.Unlabelled, s.dirty = why, true
		if err := s.pushServices(); err != nil {
			return err
		}
	}
	return s.reviewRules()
}

// whyUnlabelled says what keeps logins from being labelled, or nothing.
func (s *Sensor) whyUnlabelled() (string, error) {
	content, err := os.ReadFile(filepath.Join(s.Host.Root, pamFile))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return "", err
	}
	called := false
	for line := range strings.Lines(string(content)) {
		line = strings.TrimSpace(line)
		called = called || (strings.HasPrefix(line, "session") && strings.HasSuffix(line, helper+" session"))
	}
	if !called {
		return pamFile + " has lost Vigil's line", nil
	}
	if info, err := os.Stat(filepath.Join(s.Host.Root, helper)); errors.Is(err, fs.ErrNotExist) {
		return helper + " is gone", nil
	} else if err != nil {
		return "", err
	} else if info.Mode()&0o111 == 0 {
		return helper + " cannot be started", nil
	}
	if uses := s.state.Settings["usepam"]; len(uses) > 0 && uses[0] != "yes" {
		return withoutPAM, nil
	}
	return "", nil
}

// reviewRules looks at which rules rest, and tells when that changed.
func (s *Sensor) reviewRules() error {
	var resting []fact.Rule
	if host := s.book.Hosts[s.Name]; host != nil {
		for _, rule := range fact.Rules {
			if host.Rules[rule] == answer.Armed && s.rests(rule) {
				resting = append(resting, rule)
			}
		}
	}
	before := s.state.Resting
	if slices.Equal(resting, before) {
		return nil
	}
	s.state.Resting, s.dirty = resting, true
	had, has := slices.Contains(before, fact.RuleStranger), slices.Contains(resting, fact.RuleStranger)
	switch {
	case has && !had:
		remedy := "vigil enroll " + s.Name
		if s.state.Unlabelled == withoutPAM {
			remedy = "UsePAM yes in /etc/ssh/sshd_config"
		}
		s.record(fact.Fact{Kind: fact.RulesRest, Outcome: fact.Seen, Author: vigil, Rule: fact.RuleStranger,
			Text: s.state.Unlabelled + ". To put it right: " + remedy})
	case had && !has:
		s.record(fact.Fact{Kind: fact.RuleSet, Outcome: fact.Seen, Author: vigil, Rule: fact.RuleStranger, Text: "logins are known again, and strangers are refused"})
	}
	isByHabit := func(rule fact.Rule) bool { return slices.Contains(byHabit, rule) }
	if slices.ContainsFunc(resting, isByHabit) && !slices.ContainsFunc(before, isByHabit) {
		s.record(fact.Fact{Kind: fact.RulesRest, Outcome: fact.Seen, Author: vigil,
			Text: "what is normal here has to be learned again. In a few days: vigil arm " + s.Name})
	}
	return errors.Join(s.pushRules(), s.signEnd(false))
}
