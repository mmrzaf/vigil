package scan

import (
	"os"
	"path"
	"slices"
	"strings"

	"github.com/mmrzaf/vigil/internal/fact"
	"github.com/mmrzaf/vigil/internal/redact"
)

// Password says how an account's password can be used.
type Password string

const (
	NoPassword    Password = ""
	SetPassword   Password = "set"
	EmptyPassword Password = "empty"
)

// Person is an account somebody can use.
type Person struct {
	Account
	Password Password
	// Strong lists the account's groups that give control of the host.
	Strong []string
}

// People returns the accounts that somebody can log in to or that have the
// rights of root.
func (h Host) People() ([]Person, error) {
	accounts, err := h.Accounts()
	if err != nil {
		return nil, err
	}
	shadow, err := h.read("/etc/shadow")
	if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	members, err := h.read("/etc/group")
	if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	passwords := map[string]Password{}
	for _, item := range readPasswords(shadow) {
		passwords[item.id] = SetPassword
		if item.value == "" {
			passwords[item.id] = EmptyPassword
		}
	}
	strong := map[string][]string{}
	for _, item := range readMembers(members) {
		if item.detail.What == fact.MemberDetail {
			strong[item.detail.Name] = append(strong[item.detail.Name], item.detail.Extra)
		}
	}
	var people []Person
	for _, account := range accounts {
		if !account.CanLogIn() && account.UID != "0" {
			continue
		}
		people = append(people, Person{Account: account, Password: passwords[account.Name], Strong: strong[account.Name]})
	}
	return people, nil
}

// SudoRule is a rule that lets somebody act as another account.
type SudoRule struct {
	Rule string
	File string
}

// SudoRules returns the rules in force. Settings and included files are not
// rules.
func (h Host) SudoRules() ([]SudoRule, error) {
	files := []string{"/etc/sudoers"}
	entries, err := os.ReadDir(h.at("/etc/sudoers.d"))
	if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	for _, entry := range entries {
		// sudo itself passes over these names.
		if !strings.Contains(entry.Name(), ".") && !strings.HasSuffix(entry.Name(), "~") {
			files = append(files, path.Join("/etc/sudoers.d", entry.Name()))
		}
	}
	var rules []SudoRule
	for _, name := range files {
		content, err := h.read(name)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return nil, err
		}
		for _, item := range readSudo(content) {
			first, _, _ := strings.Cut(item.id, " ")
			if strings.HasPrefix(first, "Defaults") || strings.HasSuffix(first, "_Alias") ||
				slices.Contains([]string{"@include", "@includedir", "#include", "#includedir"}, first) {
				continue
			}
			rules = append(rules, SudoRule{Rule: redact.Text(item.id), File: name})
		}
	}
	return rules, nil
}
