// Package sshd reads what the SSH server says about logins.
package sshd

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/netip"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/mmrzaf/vigil/internal/fact"
	"github.com/mmrzaf/vigil/internal/sensor/scan"
)

// The names the server's processes log under. Newer versions split the work.
var identifiers = []string{"sshd", "sshd-session", "sshd-auth"}

// Names in these messages are chosen by whoever connects and may hold
// anything, even a copy of the rest of the line. The address the server wrote
// is always the last one, which is what a greedy match finds.
var (
	failures = []*regexp.Regexp{
		regexp.MustCompile(`^Failed (?:password|publickey|keyboard-interactive/pam|none) for .* from (\S+) port \d+ ssh2`),
		regexp.MustCompile(`^Invalid user .* from (\S+) port \d+$`),
		regexp.MustCompile(`^(?:Connection (?:closed|reset) by|Disconnected from|Disconnecting) authenticating user .* (\S+) port \d+`),
		regexp.MustCompile(`^error: maximum authentication attempts exceeded for .* from (\S+) port \d+ ssh2`),
		regexp.MustCompile(`^User .* from (\S+) not allowed because `),
	}
	accepted = regexp.MustCompile(`^Accepted (\S+) for (\S+) from (\S+) port \d+ ssh2(?:: \S+ (SHA256:\S+))?`)
)

// Failure returns the address of a failed attempt, if the message is about
// one.
func Failure(message string) (netip.Addr, bool) {
	for _, pattern := range failures {
		if m := pattern.FindStringSubmatch(message); m != nil {
			address, err := netip.ParseAddr(m[1])
			return address.Unmap().WithZone(""), err == nil
		}
	}
	return netip.Addr{}, false
}

// Accepted returns the login a message reports, if it reports one.
func Accepted(message string) (fact.Login, bool) {
	m := accepted.FindStringSubmatch(message)
	if m == nil {
		return fact.Login{}, false
	}
	return fact.Login{Method: m[1], User: m[2], Address: m[3], Key: m[4]}, true
}

// Methods reads the form in which the server tells PAM how somebody proved
// who they are: one line per step, "publickey ssh-ed25519 AAAA…".
func Methods(auth string) (method, fingerprint string) {
	for line := range strings.Lines(auth) {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		method = fields[0]
		if method != "publickey" || len(fields) < 3 {
			continue
		}
		// A key is proof. What else was asked for does not take that away.
		blob, err := base64.StdEncoding.DecodeString(fields[2])
		if err != nil {
			continue
		}
		return method, scan.Fingerprint(blob)
	}
	return method, ""
}

type entry struct {
	Message json.RawMessage `json:"MESSAGE"`
	Time    string          `json:"__REALTIME_TIMESTAMP"`
	PID     string          `json:"_PID"`
	Session string          `json:"_AUDIT_SESSION"`
}

// text returns the message. The journal writes one with odd bytes as a list
// of numbers.
func (e entry) text() string {
	var text string
	if json.Unmarshal(e.Message, &text) == nil {
		return text
	}
	var raw []byte
	var numbers []int
	if json.Unmarshal(e.Message, &numbers) != nil {
		return ""
	}
	for _, n := range numbers {
		raw = append(raw, byte(n))
	}
	return string(raw)
}

// maxLine is far above what the server writes.
const maxLine = 1 << 20

// Follow calls handle for every message the server logs from now on, until
// the context ends.
func Follow(ctx context.Context, handle func(message string)) error {
	args := []string{"--follow", "--lines=0", "--output=json", "--output-fields=MESSAGE", "--quiet"}
	for _, name := range identifiers {
		args = append(args, "--identifier="+name)
	}
	command := exec.CommandContext(ctx, "/usr/bin/journalctl", args...)
	command.WaitDelay = 5 * time.Second
	output, err := command.StdoutPipe()
	if err != nil {
		return fmt.Errorf("follow the SSH server: %w", err)
	}
	if err := command.Start(); err != nil {
		return fmt.Errorf("follow the SSH server: %w", err)
	}
	lines := bufio.NewScanner(output)
	lines.Buffer(nil, maxLine)
	for lines.Scan() {
		var e entry
		if json.Unmarshal(lines.Bytes(), &e) == nil {
			handle(e.text())
		}
	}
	err = command.Wait()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err == nil {
		err = lines.Err()
	}
	return fmt.Errorf("follow the SSH server: the log ended: %w", err)
}

// LoginOf looks up how the session led by a process was let in, for a session
// that was not labelled at login.
func LoginOf(ctx context.Context, run func(context.Context, string, ...string) ([]byte, error), pid int) (fact.Login, bool) {
	output, err := run(ctx, "/usr/bin/journalctl", "--output=json", "--output-fields=MESSAGE", "--quiet", "--boot",
		"--lines=200", fmt.Sprintf("_PID=%d", pid))
	if err != nil {
		return fact.Login{}, false
	}
	var found fact.Login
	ok := false
	for line := range strings.Lines(string(output)) {
		var e entry
		if json.Unmarshal([]byte(line), &e) != nil {
			continue
		}
		// Process numbers are used again, so the latest counts.
		if login, is := Accepted(e.text()); is {
			found, ok = login, true
		}
	}
	return found, ok
}

// Past is a login found in the log afterwards.
type Past struct {
	Login fact.Login
	PID   int
	At    time.Time
	// Session is the number of the session it got, or empty.
	Session string
}

// Since returns the logins that were let in after a time.
func Since(ctx context.Context, run func(context.Context, string, ...string) ([]byte, error), since time.Time) ([]Past, error) {
	args := []string{"--output=json", "--output-fields=MESSAGE,_PID,_AUDIT_SESSION", "--quiet", "--since=@" + strconv.FormatInt(since.Unix(), 10)}
	for _, name := range identifiers {
		args = append(args, "--identifier="+name)
	}
	output, err := run(ctx, "/usr/bin/journalctl", args...)
	if err != nil {
		return nil, fmt.Errorf("read what the SSH server said: %w", err)
	}
	var found []Past
	byPID := map[string]int{}
	for line := range strings.Lines(string(output)) {
		var e entry
		if json.Unmarshal([]byte(line), &e) != nil {
			continue
		}
		if login, ok := Accepted(e.text()); ok {
			pid, errPID := strconv.Atoi(e.PID)
			micros, errTime := strconv.ParseInt(e.Time, 10, 64)
			if errPID != nil || errTime != nil {
				continue
			}
			byPID[e.PID] = len(found)
			found = append(found, Past{Login: login, PID: pid, At: time.UnixMicro(micros)})
			continue
		}
		// The session gets its number a moment after the login was let in.
		if i, ok := byPID[e.PID]; ok && found[i].Session == "" && e.Session != "" && e.Session != noSession {
			found[i].Session = e.Session
		}
	}
	return found, nil
}

// noSession is what the kernel says of a process that belongs to none.
const noSession = "4294967295"

// Attempts counts failed logins by address over the last day.
type Attempts struct {
	byAddress map[netip.Addr][]time.Time
	// since and total cover the time since the last report.
	total     int
	addresses map[netip.Addr]bool
}

const (
	attemptWindow = 24 * time.Hour
	// maxAddresses bounds memory under a flood from many addresses.
	maxAddresses = 20000
	// maxPerAddress is as many as anyone needs to know about.
	maxPerAddress = 1000
)

// Add records a failed attempt.
func (a *Attempts) Add(address netip.Addr, at time.Time) {
	if a.byAddress == nil {
		a.byAddress, a.addresses = map[netip.Addr][]time.Time{}, map[netip.Addr]bool{}
	}
	a.total++
	if len(a.addresses) < maxAddresses {
		a.addresses[address] = true
	}
	times := a.byAddress[address]
	if times == nil && len(a.byAddress) >= maxAddresses {
		a.Expire(at)
		if len(a.byAddress) >= maxAddresses {
			return
		}
	}
	if len(times) >= maxPerAddress {
		times = times[1:]
	}
	a.byAddress[address] = append(times, at)
}

// From returns how often an address failed in the last day.
func (a *Attempts) From(address netip.Addr, now time.Time) int {
	count := 0
	for _, at := range a.byAddress[address.Unmap().WithZone("")] {
		if now.Sub(at) < attemptWindow {
			count++
		}
	}
	return count
}

// Expire forgets addresses that have been quiet for a day.
func (a *Attempts) Expire(now time.Time) {
	for address, times := range a.byAddress {
		if now.Sub(times[len(times)-1]) >= attemptWindow {
			delete(a.byAddress, address)
		}
	}
}

// Report returns the attempts since the last report and starts over.
func (a *Attempts) Report() (total, addresses int) {
	total, addresses = a.total, len(a.addresses)
	a.total = 0
	clear(a.addresses)
	return total, addresses
}
