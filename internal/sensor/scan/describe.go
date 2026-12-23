package scan

import (
	"crypto/sha256"
	"encoding/base64"
	"path"
	"slices"
	"strings"

	"github.com/mmrzaf/vigil/internal/fact"
	"github.com/mmrzaf/vigil/internal/redact"
)

// item is one thing a door file says. Two versions of a file are compared by
// their items.
type item struct {
	// id tells items apart; an item with the same id and another value has
	// been modified.
	id     string
	value  string
	detail fact.Detail
}

// Describe says what changed inside a door between two versions of its
// content. A missing version is nil. Not every file has parts to speak of.
func Describe(name string, class fact.DoorClass, before, after []byte) []fact.Detail {
	read := reader(name, class)
	if read == nil {
		return nil
	}
	old, now := map[string]item{}, map[string]item{}
	var order []string
	for _, i := range read(before) {
		old[i.id] = i
	}
	for _, i := range read(after) {
		if _, twice := now[i.id]; !twice {
			order = append(order, i.id)
		}
		now[i.id] = i
	}
	var details []fact.Detail
	for _, id := range order {
		i := now[id]
		was, known := old[id]
		switch {
		case !known:
			i.detail.Change = fact.Added
		case was.value != i.value:
			i.detail.Change = fact.Modified
		default:
			continue
		}
		details = append(details, i.detail)
	}
	var gone []fact.Detail
	for id, i := range old {
		if _, still := now[id]; !still {
			i.detail.Change = fact.Removed
			gone = append(gone, i.detail)
		}
	}
	slices.SortFunc(gone, func(a, b fact.Detail) int { return strings.Compare(a.Name, b.Name) })
	return append(details, gone...)
}

func reader(name string, class fact.DoorClass) func([]byte) []item {
	switch {
	case name == "/etc/passwd":
		return readAccounts
	case name == "/etc/shadow":
		return readPasswords
	case name == "/etc/group":
		return readMembers
	case class == fact.Sudo:
		return readSudo
	case class == fact.Keys && strings.Contains(path.Base(name), "authorized_keys"):
		return func(content []byte) []item { return readKeys(name, content) }
	case strings.HasPrefix(name, "/etc/pam.d/"):
		return readLogin
	case class == fact.Units:
		return func(content []byte) []item { return readUnit(name, content) }
	case name == "/etc/crontab" || strings.HasPrefix(name, "/etc/cron.d/") || strings.HasPrefix(name, "/var/spool/cron/"):
		return readJobs
	case name == "/etc/ld.so.preload":
		return readPreload
	}
	return nil
}

func readAccounts(content []byte) []item {
	var items []item
	for _, account := range parseAccounts(content) {
		i := item{id: account.Name, value: account.UID + ":" + account.Home + ":" + account.Shell}
		i.detail = fact.Detail{What: fact.AccountDetail, Name: account.Name}
		switch {
		case account.UID == "0":
			i.detail.Extra = "root rights"
		case account.CanLogIn():
			i.detail.Extra = "can log in"
		default:
			i.detail.What, i.detail.Extra = fact.ServiceAccount, "cannot log in"
		}
		items = append(items, i)
	}
	return items
}

// readPasswords reports which accounts have a password that works. The hash
// is compared and never shown.
func readPasswords(content []byte) []item {
	var items []item
	for line := range lines(content) {
		fields := strings.Split(line, ":")
		if len(fields) < 2 || fields[1] == "" || strings.HasPrefix(fields[1], "!") || strings.HasPrefix(fields[1], "*") {
			// An empty password is one that anybody knows.
			if len(fields) < 2 || fields[1] != "" {
				continue
			}
		}
		extra := "password"
		if fields[1] == "" {
			extra = "an empty password"
		}
		items = append(items, item{id: fields[0], value: fields[1],
			detail: fact.Detail{What: fact.AccountDetail, Name: fields[0], Extra: extra}})
	}
	return items
}

// strongGroups give their members control of the host.
var strongGroups = []string{"root", "sudo", "wheel", "admin", "docker", "lxd", "incus-admin", "libvirt", "disk", "shadow", "kmem", "vigil"}

func readMembers(content []byte) []item {
	var items []item
	for line := range lines(content) {
		fields := strings.Split(line, ":")
		if len(fields) < 4 || fields[3] == "" {
			continue
		}
		what := fact.GroupMember
		if slices.Contains(strongGroups, fields[0]) {
			what = fact.MemberDetail
		}
		for member := range strings.SplitSeq(fields[3], ",") {
			items = append(items, item{id: fields[0] + "/" + member,
				detail: fact.Detail{What: what, Name: member, Extra: fields[0]}})
		}
	}
	return items
}

func readSudo(content []byte) []item {
	var items []item
	joined := strings.ReplaceAll(string(content), "\\\n", " ")
	for line := range strings.Lines(joined) {
		line = strings.Join(strings.Fields(line), " ")
		// Files may be included with a line that begins like a comment.
		if line == "" || (strings.HasPrefix(line, "#") && !strings.HasPrefix(line, "#include")) {
			continue
		}
		items = append(items, item{id: line, detail: fact.Detail{What: fact.SudoDetail, Name: redact.Text(line)}})
	}
	return items
}

func readKeys(name string, content []byte) []item {
	owner := keyOwner(name)
	var items []item
	for line := range lines(content) {
		key, ok := ParseKey(line)
		if !ok {
			items = append(items, item{id: line, detail: fact.Detail{What: fact.KeyDetail, Name: "unreadable line", Extra: owner}})
			continue
		}
		// The comment is whatever the writer of the line liked, so the
		// fingerprint is always there to tell keys apart.
		extra := owner + " (" + key.Type + " " + key.Fingerprint
		if key.Command != "" {
			extra += ", only for " + redact.Text(key.Command)
		}
		label := key.Comment
		if label == "" {
			label = "without a name"
		}
		items = append(items, item{id: key.Fingerprint, value: key.Options,
			detail: fact.Detail{What: fact.KeyDetail, Name: label, Extra: extra + ")"}})
	}
	return items
}

// keyOwner guesses whose keys a file holds from where it is.
func keyOwner(name string) string {
	folder := path.Dir(name)
	if path.Base(folder) == ".ssh" {
		folder = path.Dir(folder)
	}
	if path.Base(folder) == "authorized_keys.d" {
		return path.Base(name)
	}
	return path.Base(folder)
}

// Key is a line of an authorized_keys file.
type Key struct {
	Type        string
	Fingerprint string
	Comment     string
	Options     string
	// Command is the only program the key may run, when it is limited to one.
	Command string
}

// Limited reports whether the key can do less than its account.
func (k Key) Limited() bool {
	return k.Command != "" || strings.Contains(","+k.Options+",", ",restrict,")
}

// HeldKey is a key and the account it opens.
type HeldKey struct {
	Account string
	Key     Key
}

// Keys returns every key that opens an account, as the doors have it.
func (h Host) Keys(doors []Door) []HeldKey {
	var keys []HeldKey
	for _, d := range doors {
		if d.Class != fact.Keys || !strings.Contains(path.Base(d.Path), "authorized_keys") {
			continue
		}
		content, err := h.read(d.Path)
		if err != nil {
			continue
		}
		for line := range lines(content) {
			if key, ok := ParseKey(line); ok {
				keys = append(keys, HeldKey{Account: keyOwner(d.Path), Key: key})
			}
		}
	}
	return keys
}

var keyTypes = []string{
	"ssh-ed25519", "ssh-rsa", "ssh-dss", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521",
	"sk-ssh-ed25519@openssh.com", "sk-ecdsa-sha2-nistp256@openssh.com",
}

// ParseKey reads one line of an authorized_keys file.
func ParseKey(line string) (Key, bool) {
	options, rest := "", line
	if first, _, _ := strings.Cut(line, " "); !isKeyType(first) {
		options, rest = cutOptions(line)
	}
	fields := strings.Fields(rest)
	if len(fields) < 2 || !isKeyType(fields[0]) {
		return Key{}, false
	}
	blob, err := base64.StdEncoding.DecodeString(fields[1])
	if err != nil || len(blob) == 0 {
		return Key{}, false
	}
	key := Key{Type: fields[0], Fingerprint: Fingerprint(blob), Comment: strings.Join(fields[2:], " "), Options: options}
	for option := range splitOptions(options) {
		if name, value, ok := strings.Cut(option, "="); ok && strings.EqualFold(name, "command") {
			key.Command = strings.Trim(value, `"`)
		}
	}
	return key, true
}

func isKeyType(text string) bool {
	return slices.Contains(keyTypes, strings.TrimSuffix(text, "-cert-v01@openssh.com"))
}

// Fingerprint returns the form of a key's digest that ssh shows.
func Fingerprint(blob []byte) string {
	sum := sha256.Sum256(blob)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}

// cutOptions splits a line at the first space outside quotes.
func cutOptions(line string) (options, rest string) {
	quoted := false
	for i := 0; i < len(line); i++ {
		switch line[i] {
		case '\\':
			i++
		case '"':
			quoted = !quoted
		case ' ', '\t':
			if !quoted {
				return line[:i], strings.TrimSpace(line[i:])
			}
		}
	}
	return line, ""
}

func splitOptions(options string) func(func(string) bool) {
	return func(yield func(string) bool) {
		quoted, start := false, 0
		for i := 0; i < len(options); i++ {
			switch options[i] {
			case '\\':
				i++
			case '"':
				quoted = !quoted
			case ',':
				if !quoted {
					if !yield(options[start:i]) {
						return
					}
					start = i + 1
				}
			}
		}
		if start < len(options) {
			yield(options[start:])
		}
	}
}

func readLogin(content []byte) []item {
	var items []item
	for line := range lines(content) {
		line = strings.Join(strings.Fields(line), " ")
		what := fact.SettingDetail
		if strings.Contains(line, "pam_permit.so") || strings.Contains(line, "nullok") {
			what = fact.WeakerDetail
		}
		items = append(items, item{id: line, detail: fact.Detail{What: what, Name: redact.Text(line)}})
	}
	return items
}

func readUnit(name string, content []byte) []item {
	if content == nil {
		return nil
	}
	var runs []string
	joined := strings.ReplaceAll(string(content), "\\\n", " ")
	for line := range strings.Lines(joined) {
		key, value, ok := strings.Cut(strings.TrimSpace(line), "=")
		if ok && strings.HasPrefix(strings.TrimSpace(key), "Exec") && strings.TrimSpace(value) != "" {
			runs = append(runs, strings.Join(strings.Fields(value), " "))
		}
	}
	i := item{id: name, value: string(content), detail: fact.Detail{What: fact.UnitDetail, Name: path.Base(name)}}
	if strings.HasSuffix(path.Dir(name), ".d") {
		i.detail.Name = path.Base(path.Dir(name)) + "/" + path.Base(name)
	}
	if len(runs) > 0 {
		i.detail.Extra = redact.Text(runs[0])
	}
	return []item{i}
}

func readJobs(content []byte) []item {
	var items []item
	for line := range lines(content) {
		line = strings.Join(strings.Fields(line), " ")
		// Variables at the top of the file are not jobs.
		if name, _, ok := strings.Cut(line, "="); ok && !strings.ContainsAny(name, " */@") {
			continue
		}
		items = append(items, item{id: line, detail: fact.Detail{What: fact.JobDetail, Name: redact.Text(line)}})
	}
	return items
}

func readPreload(content []byte) []item {
	var items []item
	for line := range lines(content) {
		for library := range strings.FieldsFuncSeq(line, func(r rune) bool { return r == ' ' || r == ':' || r == '\t' }) {
			items = append(items, item{id: library, detail: fact.Detail{What: fact.PreloadDetail, Name: library}})
		}
	}
	return items
}

// watchedSettings are the login settings that decide who gets in, with the
// value that lets in the fewest.
var watchedSettings = map[string]string{
	"permitrootlogin":              "no",
	"passwordauthentication":       "no",
	"kbdinteractiveauthentication": "no",
	"permitemptypasswords":         "no",
	"hostbasedauthentication":      "no",
	"permituserenvironment":        "no",
	"ignorerhosts":                 "yes",
	"strictmodes":                  "yes",
	"pubkeyauthentication":         "",
	"allowusers":                   "",
	"allowgroups":                  "",
	"denyusers":                    "",
	"authorizedkeysfile":           "",
	"authorizedkeyscommand":        "none",
	"trustedusercakeys":            "none",
	"port":                         "",
	"usepam":                       "",
}

// CompareSettings says how the settings sshd uses changed.
func CompareSettings(before, after map[string][]string) []fact.Detail {
	// A host whose sshd did not answer has no settings, which says nothing
	// about what changed.
	if len(before) == 0 || len(after) == 0 {
		return nil
	}
	var details []fact.Detail
	for name, strictest := range watchedSettings {
		old, now := strings.Join(before[name], " "), strings.Join(after[name], " ")
		if old == now {
			continue
		}
		detail := fact.Detail{Change: fact.Modified, What: fact.SettingDetail, Name: name + " " + orNothing(now), Extra: "was " + orNothing(old)}
		weaker := strictest != "" && old == strictest
		// Naming fewer accounts, or none, lets in more.
		if name == "allowusers" || name == "allowgroups" {
			weaker = len(after[name]) == 0 || !subset(after[name], before[name]) && len(before[name]) > 0
		}
		if weaker {
			detail.What = fact.WeakerDetail
		}
		details = append(details, detail)
	}
	slices.SortFunc(details, func(a, b fact.Detail) int { return strings.Compare(a.Name, b.Name) })
	return details
}

func orNothing(text string) string {
	if text == "" {
		return "nothing"
	}
	return text
}

func subset(part, whole []string) bool {
	for _, p := range part {
		if !slices.Contains(whole, p) {
			return false
		}
	}
	return true
}
