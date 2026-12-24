package writer

import (
	"cmp"
	"fmt"
	"net/netip"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/mmrzaf/vigil/internal/fact"
)

// mask replaces what identifies the owner, their servers and whoever visited
// them, and puts it back into a reply.
type mask struct {
	// placeholders by the name they stand for, and names by placeholder.
	placeholders map[string]string
	names        map[string]string
	counts       map[string]int
	// order has the names, the longest first, so that a name inside another
	// does not break it up.
	order []string
}

func newMask() *mask {
	return &mask{placeholders: map[string]string{}, names: map[string]string{}, counts: map[string]int{}}
}

// common are names that say nothing about whose server it is, and that a
// reader needs to understand what happened.
var common = []string{"root", "docker", "systemd", "cron", "ssh", "sshd", "nginx", "caddy", "traefik", "postgres", "postgresql", "redis", "mysql", "vigil", "Vigil", "www-data", "containerd"}

func (m *mask) add(kind, name string) {
	name = strings.TrimSpace(name)
	if len(name) < 2 || slices.Contains(common, name) || m.placeholders[name] != "" {
		return
	}
	m.counts[kind]++
	placeholder := fmt.Sprintf("%s-%d", kind, m.counts[kind])
	m.placeholders[name], m.names[placeholder] = placeholder, name
	m.order = append(m.order, name)
	slices.SortFunc(m.order, func(a, b string) int { return cmp.Or(len(b)-len(a), strings.Compare(a, b)) })
}

// learn takes the names out of a fact.
func (m *mask) learn(host string, f fact.Fact) {
	m.add("server", host)
	switch f.Author.Kind {
	case fact.Service:
		m.service(f.Author.Name)
	case fact.Owner, fact.Stranger, fact.Robot:
		m.add("key", f.Author.Name)
	case fact.System, fact.Unknown:
	}
	if l := f.Login; l != nil {
		m.add("account", l.User)
		m.add("address", l.Address)
		m.add("key", l.KeyName)
		m.add("fingerprint", l.Key)
	}
	if n := f.Network; n != nil {
		m.add("address", n.Address)
	}
	if c := f.Container; c != nil {
		m.service(c.Name)
		image, _, _ := strings.Cut(c.Image, ":")
		m.add("image", image)
	}
	if d := f.Door; d != nil {
		for _, detail := range d.Details {
			switch detail.What {
			case fact.KeyDetail:
				m.add("key", detail.Name)
			case fact.AccountDetail, fact.MemberDetail, fact.ServiceAccount, fact.GroupMember:
				m.add("account", detail.Name)
			case fact.SudoDetail, fact.UnitDetail, fact.JobDetail, fact.SetuidDetail, fact.SettingDetail, fact.WeakerDetail, fact.PreloadDetail, fact.ModeDetail:
			}
		}
	}
}

// service masks a service and the project it belongs to.
func (m *mask) service(name string) {
	m.add("service", name)
	if project, _, ok := strings.Cut(name, "/"); ok {
		m.add("service", project)
	}
}

// What gives somebody away without being named anywhere.
var (
	homes        = regexp.MustCompile(`/home/([^/\s"'”,]+)`)
	mails        = regexp.MustCompile(`[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}`)
	addresses    = regexp.MustCompile(`\b\d{1,3}(?:\.\d{1,3}){3}\b|\b[0-9a-fA-F]{0,4}(?::[0-9a-fA-F]{0,4}){3,7}\b`)
	fingerprints = regexp.MustCompile(`SHA256:[A-Za-z0-9+/=]+`)
	domains      = regexp.MustCompile(`\b(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+(?:com|net|org|io|dev|app|cloud|sh|me|info|biz|xyz|[a-z]{2})\b`)
)

// files end like domains and are none.
var files = []string{".sh", ".py", ".so", ".me", ".pl", ".js", ".rs", ".go", ".md", ".cc", ".io"}

// hide returns the text with every name replaced.
func (m *mask) hide(text string) string {
	for _, found := range homes.FindAllStringSubmatch(text, -1) {
		m.add("account", found[1])
	}
	for _, found := range mails.FindAllString(text, -1) {
		m.add("address", found)
	}
	for _, found := range fingerprints.FindAllString(text, -1) {
		m.add("fingerprint", found)
	}
	for _, found := range addresses.FindAllString(text, -1) {
		if _, err := netip.ParseAddr(found); err == nil {
			m.add("address", found)
		}
	}
	for _, found := range domains.FindAllString(text, -1) {
		if !slices.Contains(files, path.Ext(found)) {
			m.add("domain", found)
		}
	}
	return m.swap(text, m.order, func(name string) string { return m.placeholders[name] })
}

// swap replaces whole words. A name of two letters must not be found inside
// every other word.
func (m *mask) swap(text string, order []string, to func(string) string) string {
	var out strings.Builder
	for i := 0; i < len(text); {
		match := ""
		if i == 0 || !isWord(text[i-1]) {
			for _, name := range order {
				if strings.HasPrefix(text[i:], name) && (i+len(name) == len(text) || !isWord(text[i+len(name)])) {
					match = name
					break
				}
			}
		}
		if match == "" {
			out.WriteByte(text[i])
			i++
			continue
		}
		out.WriteString(to(match))
		i += len(match)
	}
	return out.String()
}

func isWord(b byte) bool {
	return b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' || b >= 0x80
}

var placeholder = regexp.MustCompile(`\b(?:server|service|account|address|key|fingerprint|image|domain)-\d+\b`)

// show puts the names back. A placeholder that was never given out means that
// the reply speaks of something that is not there.
func (m *mask) show(text string) (string, error) {
	var unknown string
	shown := placeholder.ReplaceAllStringFunc(text, func(found string) string {
		name, ok := m.names[found]
		if !ok {
			unknown = found
		}
		return name
	})
	if unknown != "" {
		return "", fmt.Errorf("it speaks of %s, which is not among the facts", unknown)
	}
	return shown, nil
}
