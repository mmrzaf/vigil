package node

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math/rand/v2"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/mmrzaf/vigil/internal/identity"
	"github.com/mmrzaf/vigil/internal/journal"
	"github.com/mmrzaf/vigil/internal/link"
	"github.com/mmrzaf/vigil/internal/node/store"
	"github.com/mmrzaf/vigil/internal/view"
)

// Around is what surrounds a node on its machine.
type Around struct {
	// Journals are folders of journals written on this machine, with the
	// name of their writer.
	Journals map[identity.ID]string
	// Statement is the file in which this host's sensor gives signs of life.
	Statement string
	Sensor    identity.ID
	// Answers hands entries of the owner's journal to this host's sensor and
	// returns how far it has got. It is nil on the laptop.
	Answers func(ctx context.Context, entries []journal.Signed) (journal.Head, error)
	// Links is where the other side of an SSH connection comes in.
	Links net.Listener
	// Dial opens a link to another node.
	Dial func(ctx context.Context, destination string) (io.ReadWriteCloser, error)
	// Ping is called while everything is well.
	Ping func(ctx context.Context) error
}

// Run runs the node until the context ends.
func (n *Node) Run(ctx context.Context, around Around) error {
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	var tasks sync.WaitGroup
	task := func(work func(context.Context) error) {
		tasks.Go(func() {
			if err := work(ctx); err != nil && ctx.Err() == nil {
				cancel(err)
			}
		})
	}
	for id, folder := range around.Journals {
		task(func(ctx context.Context) error { return n.feed(ctx, id, folder) })
	}
	if around.Statement != "" {
		task(func(ctx context.Context) error { return n.feedStatement(ctx, around.Sensor, around.Statement) })
	}
	if around.Answers != nil {
		task(func(ctx context.Context) error { return n.passAnswers(ctx, around.Answers) })
	}
	if around.Links != nil {
		task(func(ctx context.Context) error { return n.accept(ctx, around.Links) })
	}
	for _, l := range n.Config.Links {
		task(func(ctx context.Context) error {
			n.keepLinked(ctx, l.Name, func(ctx context.Context) (io.ReadWriteCloser, error) { return around.Dial(ctx, l.SSH) })
			return nil
		})
	}
	if around.Ping != nil {
		task(func(ctx context.Context) error { return n.ping(ctx, around.Ping) })
	}
	task(n.thinkOn)
	tasks.Wait()
	if err := context.Cause(ctx); err != nil && !errors.Is(err, context.Canceled) {
		return err
	}
	return nil
}

// thinkOn thinks whenever something is new, and every second, because some
// things only depend on time.
func (n *Node) thinkOn(ctx context.Context) error {
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	pruned := time.Time{}
	for {
		changed := n.Store.Changed()
		if err := n.Think(ctx); err != nil && ctx.Err() == nil {
			if errors.Is(err, errOutOfStep) {
				return err
			}
			n.Log.Error("cannot go over the journals", "error", err)
		}
		if err := n.noteStatus(ctx); err != nil && ctx.Err() == nil {
			n.Log.Error("cannot note how things are", "error", err)
		}
		if n.Now().Sub(pruned) > 24*time.Hour {
			pruned = n.Now()
			before := n.Now().Add(-n.Config.Keep)
			n.engine.Forget(n.Now().Add(-remembered))
			if _, err := n.Store.Forget(ctx, before, n.Config.Owner); err != nil && ctx.Err() == nil {
				n.Log.Error("cannot remove old entries", "error", err)
			}
			if _, err := n.journal.Prune(before); err != nil {
				n.Log.Error("cannot remove old receipts", "error", err)
			}
		}
		select {
		case <-ctx.Done():
			return nil
		case <-changed:
		case <-tick.C:
		}
	}
}

// noteStatus leaves a note about the hosts for the owner's commands, which
// read the store and do not talk to the node.
func (n *Node) noteStatus(ctx context.Context) error {
	if n.Now().Sub(n.noted) < 3*time.Second {
		return nil
	}
	n.noted = n.Now()
	status := view.NodeStatus{At: n.Now(), Hosts: map[string]view.Heard{}}
	links := n.Links()
	for name, host := range n.Book().Hosts {
		heard := view.Heard{Linked: links[name].Up || host.Node == n.id, Error: links[name].Error}
		if posted, ok := n.board.Latest(host.Sensor); ok {
			heard.At, heard.Stopping, heard.Resting = posted.Arrived, posted.Statement.Stopping, posted.Statement.Resting
			if heard.Linked {
				heard.Off = posted.Arrived.Sub(posted.Statement.At)
			}
			if stuck, behind := n.behind[name]; behind && n.Now().Sub(stuck.since) >= quietAfter {
				heard.Missing = true
			}
		}
		status.Hosts[name] = heard
	}
	return n.Store.SetNote(ctx, view.StatusNote, status)
}

func pause(ctx context.Context, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

// feedEvery is how soon an entry written on this machine is picked up.
const feedEvery = 300 * time.Millisecond

// feed copies a journal that is written on this machine into the store.
func (n *Node) feed(ctx context.Context, id identity.ID, folder string) error {
	head, err := n.Store.Head(ctx, id)
	if err != nil {
		return err
	}
	reader := journal.OpenReader(folder, head.Seq)
	defer func() { reader.Close() }()
	failed := ""
	for {
		entries, err := reader.Next(readAtOnce)
		if err == nil && len(entries) > 0 {
			var taken store.Taken
			taken, err = n.Store.Take(ctx, id, entries, true)
			if err == nil && taken.Forked != nil {
				n.Forked(id, *taken.Forked)
			}
			if err == nil && len(entries) == readAtOnce {
				continue
			}
			if err != nil {
				// What was read is not in the store, so it is read again.
				if head, unknown := n.Store.Head(ctx, id); unknown == nil {
					reader.Close()
					reader = journal.OpenReader(folder, head.Seq)
				} else {
					err = errors.Join(err, unknown)
				}
			}
		}
		if err != nil && !errors.Is(err, fs.ErrNotExist) && ctx.Err() == nil && err.Error() != failed {
			failed = err.Error()
			n.Log.Error("cannot read a journal on this machine", "folder", folder, "error", err)
		}
		if !pause(ctx, feedEvery) {
			return nil
		}
	}
}

func (n *Node) feedStatement(ctx context.Context, id identity.ID, name string) error {
	for {
		content, err := os.ReadFile(name)
		var signed journal.Signed
		if err == nil && json.Unmarshal(content, &signed) == nil {
			if _, err := n.board.Post(id, signed, n.Now()); err != nil {
				n.Log.Error("this host's sign of life is not genuine", "error", err)
			}
		}
		if !pause(ctx, 5*time.Second) {
			return nil
		}
	}
}

// passAnswers hands the owner's decisions to the sensor on this host.
func (n *Node) passAnswers(ctx context.Context, give func(context.Context, []journal.Signed) (journal.Head, error)) error {
	reached := journal.Head{}
	asked := false
	for {
		changed := n.Store.Changed()
		entries, _, err := n.Store.After(ctx, n.Config.Owner, reached.Seq, 100)
		if err != nil && ctx.Err() == nil {
			return err
		}
		if len(entries) > 0 || !asked {
			if !asked {
				entries = nil
			}
			request, done := context.WithTimeout(ctx, 20*time.Second)
			head, err := give(request, entries)
			done()
			switch {
			case err != nil:
				if ctx.Err() == nil {
					n.Log.Warn("the sensor does not take answers now", "error", err)
				}
				asked = false
				if !pause(ctx, 5*time.Second) {
					return nil
				}
				continue
			case !asked || head.Seq > reached.Seq:
				asked, reached = true, head
				continue
			}
		}
		select {
		case <-ctx.Done():
			return nil
		case <-changed:
		case <-time.After(30 * time.Second):
			// The sensor may have started over.
			asked = false
		}
	}
}

func (n *Node) side() *link.Side {
	return &link.Side{Owner: n.Config.Owner, Node: n.id, Store: n.Store, Board: n.board, Known: n.Known, Forked: n.Forked, Now: n.Now}
}

// accept serves nodes that dialled this one.
func (n *Node) accept(ctx context.Context, listener net.Listener) error {
	stop := context.AfterFunc(ctx, func() { listener.Close() })
	defer stop()
	const most = 32
	slots := make(chan struct{}, most)
	var guests sync.WaitGroup
	defer guests.Wait()
	for {
		conn, err := listener.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("accept a link: %w", err)
		}
		select {
		case slots <- struct{}{}:
		default:
			conn.Close()
			continue
		}
		guests.Go(func() {
			defer func() { <-slots }()
			defer conn.Close()
			var who string
			side := n.side()
			side.Met = func(id identity.ID) {
				if who = n.Book().Journals()[id]; who != "" {
					n.setLink(who, true, nil)
				}
			}
			err := side.Run(ctx, conn)
			if who != "" {
				n.setLink(who, false, err)
			}
		})
	}
}

func (n *Node) setLink(name string, up bool, err error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	state := LinkState{Up: up, Since: n.Now()}
	if err != nil {
		state.Error = err.Error()
	}
	if old, ok := n.links[name]; ok && old.Up == up {
		state.Since = old.Since
	}
	n.links[name] = state
}

// Links returns how the links are doing.
func (n *Node) Links() map[string]LinkState {
	n.mu.Lock()
	defer n.mu.Unlock()
	states := make(map[string]LinkState, len(n.links))
	for name, state := range n.links {
		states[name] = state
	}
	return states
}

const (
	redialFirst = 2 * time.Second
	// redialMost is well below the time after which a host counts as silent.
	redialMost = time.Minute
)

// keepLinked dials another node again and again.
func (n *Node) keepLinked(ctx context.Context, name string, dial func(context.Context) (io.ReadWriteCloser, error)) {
	wait := redialFirst
	for {
		began := n.Now()
		conn, err := dial(ctx)
		if err == nil {
			side := n.side()
			side.Met = func(identity.ID) { n.setLink(name, true, nil) }
			err = side.Run(ctx, conn)
			conn.Close()
			if explained, ok := conn.(interface{ Err() error }); ok && explained.Err() != nil {
				err = explained.Err()
			}
		}
		if ctx.Err() != nil {
			return
		}
		n.setLink(name, false, err)
		if n.Now().Sub(began) > time.Minute {
			wait = redialFirst
		}
		n.Log.Info("the link broke", "to", name, "error", err, "again", wait)
		// Two nodes that lost each other should not both dial in step.
		if !pause(ctx, wait/2+rand.N(wait)) { //nolint:gosec // Not a secret.
			return
		}
		wait = min(wait*2, redialMost)
	}
}

// ping calls an outside watcher while the node hears its own sensor.
func (n *Node) ping(ctx context.Context, call func(context.Context) error) error {
	for {
		if len(n.Book().Hosts) > 0 && n.ownSensorLives() {
			if err := call(ctx); err != nil && ctx.Err() == nil {
				n.Log.Warn("cannot reach the outside watcher", "error", err)
			}
		}
		if !pause(ctx, time.Minute) {
			return nil
		}
	}
}

func (n *Node) ownSensorLives() bool {
	host := n.Book().Hosts[n.Config.Name]
	if host == nil {
		return true
	}
	posted, ok := n.board.Latest(host.Sensor)
	return ok && !posted.Statement.Stopping && n.Now().Sub(posted.Arrived) < quietAfter
}

// Ping returns a call to an outside watcher.
func Ping(client *http.Client, address string) func(context.Context) error {
	return func(ctx context.Context) error {
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
		if err != nil {
			return errors.New("the address of the outside watcher is malformed")
		}
		response, err := client.Do(request)
		if err != nil {
			// The address is a secret of sorts.
			return errors.New("the outside watcher does not answer")
		}
		defer response.Body.Close()
		if _, err := io.Copy(io.Discard, io.LimitReader(response.Body, 1<<16)); err != nil {
			return errors.New("the outside watcher broke off")
		}
		if response.StatusCode >= 300 {
			return fmt.Errorf("the outside watcher says %s", response.Status)
		}
		return nil
	}
}

// remote is a link through ssh.
type remote struct {
	io.Reader
	io.WriteCloser
	command *exec.Cmd
	stderr  *bytes.Buffer
	once    sync.Once
	err     error
}

// Close implements io.Closer.
func (r *remote) Close() error {
	r.once.Do(func() {
		r.WriteCloser.Close()
		if err := r.command.Wait(); err != nil {
			text := bytes.TrimSpace(r.stderr.Bytes())
			if len(text) > 300 {
				text = text[len(text)-300:]
			}
			r.err = fmt.Errorf("ssh: %w: %s", err, text)
		}
	})
	return nil
}

// Err returns why ssh ended, in its own words.
func (r *remote) Err() error { return r.err }

// DialSSH opens a link through the ssh program, with the configuration of
// whoever runs the node. The other side runs the link command, whatever this
// one asks for.
func DialSSH(options ...string) func(context.Context, string) (io.ReadWriteCloser, error) {
	return func(ctx context.Context, destination string) (io.ReadWriteCloser, error) {
		args := append([]string{
			"-T", "-o", "BatchMode=yes", "-o", "ConnectTimeout=20", "-o", "ServerAliveInterval=15", "-o", "ServerAliveCountMax=3",
			"-o", "ClearAllForwardings=yes", "-o", "RequestTTY=no",
		}, options...)
		// Links come in on an account of their own, whoever the owner is
		// there.
		destination, isURL := strings.CutPrefix(destination, "ssh://")
		if at := strings.LastIndexByte(destination, '@'); at >= 0 {
			destination = destination[at+1:]
		}
		if isURL {
			destination = "ssh://" + destination
		}
		command := exec.CommandContext(ctx, "ssh", append(args, "-l", "vigil", "--", destination, "vigil", "link")...)
		command.WaitDelay = 5 * time.Second
		stderr := &bytes.Buffer{}
		command.Stderr = &capped{to: stderr, left: 16 << 10}
		in, err := command.StdinPipe()
		if err != nil {
			return nil, fmt.Errorf("start ssh: %w", err)
		}
		out, err := command.StdoutPipe()
		if err != nil {
			return nil, fmt.Errorf("start ssh: %w", err)
		}
		if err := command.Start(); err != nil {
			return nil, fmt.Errorf("start ssh: %w", err)
		}
		return &remote{Reader: out, WriteCloser: in, command: command, stderr: stderr}, nil
	}
}

// capped keeps only the beginning of what is written.
type capped struct {
	to   io.Writer
	left int
}

func (c *capped) Write(p []byte) (int, error) {
	keep := p[:min(len(p), c.left)]
	c.left -= len(keep)
	if _, err := c.to.Write(keep); err != nil {
		return 0, err
	}
	return len(p), nil
}

// ReadFolders tells where a node keeps things below its folder.
func ReadFolders(folder string) (storeFile, keyFile string) {
	return filepath.Join(folder, "node.db"), filepath.Join(folder, "node.key")
}
