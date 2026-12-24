package sensor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/mmrzaf/vigil/internal/journal"
)

// Where the sensor listens.
const (
	// LoginSocket is for the login helper: root only.
	LoginSocket = "/run/vigil/login.sock"
	// AnswerSocket is for the node: its group only.
	AnswerSocket = "/run/vigil/answers.sock"
	// RecoverSocket is for anyone who knows the recovery code.
	RecoverSocket = "/run/vigil-recover/recover.sock"
)

// LoginRequest is what the login helper sends.
type LoginRequest struct {
	User    string `json:"user"`
	Address string `json:"address"`
	Auth    string `json:"auth"`
}

// AnswerRequest is what the node sends: entries of the owner's journal, or
// none to ask how far the sensor has got.
type AnswerRequest struct {
	Entries []journal.Signed `json:"entries,omitempty"`
}

// AnswerReply says how far the sensor has got.
type AnswerReply struct {
	Head  journal.Head `json:"head"`
	Error string       `json:"error,omitempty"`
}

const (
	maxRequest = 1 << 20
	// It is longer than a login waits for its label.
	requestTimeout = 25 * time.Second
	// maxAtOnce bounds how many callers are served at a time.
	maxAtOnce = 32
)

// Listen opens a local socket with the given rights.
func Listen(name string, mode fs.FileMode, group int) (*net.UnixListener, error) {
	if err := os.MkdirAll(filepath.Dir(name), 0o755); err != nil { //nolint:gosec // Others must reach the recovery socket.
		return nil, fmt.Errorf("make the folder for a socket: %w", err)
	}
	if err := os.Remove(name); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("remove an old socket: %w", err)
	}
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: name, Net: "unix"})
	if err != nil {
		return nil, fmt.Errorf("open a socket: %w", err)
	}
	if err := errors.Join(os.Chown(name, 0, group), os.Chmod(name, mode)); err != nil {
		listener.Close()
		return nil, fmt.Errorf("set the rights of a socket: %w", err)
	}
	return listener, nil
}

// Serve answers callers on a socket until it is closed.
func Serve(listener *net.UnixListener, handle func(pid int, request io.Reader) any) error {
	slots := make(chan struct{}, maxAtOnce)
	for {
		conn, err := listener.AcceptUnix()
		if errors.Is(err, net.ErrClosed) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("accept a caller: %w", err)
		}
		slots <- struct{}{}
		go func() {
			defer func() { <-slots; conn.Close() }()
			if conn.SetDeadline(time.Now().Add(requestTimeout)) != nil {
				return
			}
			pid, err := callerOf(conn)
			if err != nil {
				return
			}
			reply := handle(pid, io.LimitReader(conn, maxRequest))
			if json.NewEncoder(conn).Encode(reply) != nil {
				return
			}
		}()
	}
}

// callerOf returns the process on the other side, as the kernel knows it.
func callerOf(conn *net.UnixConn) (int, error) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return 0, fmt.Errorf("find out who calls: %w", err)
	}
	var (
		who    *unix.Ucred
		asking error
	)
	if err := raw.Control(func(fd uintptr) {
		who, asking = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil {
		return 0, fmt.Errorf("find out who calls: %w", err)
	}
	if asking != nil {
		return 0, fmt.Errorf("find out who calls: %w", asking)
	}
	return int(who.Pid), nil
}

// Reply is what the login helper and the recovery command get.
type Reply struct {
	Error string `json:"error,omitempty"`
}

func replyOf(err error) Reply {
	if err != nil {
		return Reply{Error: err.Error()}
	}
	return Reply{}
}

// OnLogin answers the login helper.
func (s *Sensor) OnLogin(ctx context.Context) func(int, io.Reader) any {
	return func(pid int, request io.Reader) any {
		var r LoginRequest
		if err := json.NewDecoder(request).Decode(&r); err != nil {
			return replyOf(errors.New("the request has the wrong form"))
		}
		var err error
		if waiting := s.Do(ctx, func() {
			err = s.Arrive(ctx, Arrival{Helper: pid, User: r.User, Address: r.Address, Auth: r.Auth})
			if errors.Is(err, fs.ErrNotExist) {
				// The helper has left. The login may be there without a label,
				// so it is looked for at once.
				s.Log.Info("a login did not wait for its label", "user", r.User)
				delete(s.due, "logins")
			} else if err != nil {
				s.Log.Error("cannot label a login", "user", r.User, "error", err)
			}
		}); waiting != nil {
			err = waiting
		}
		return replyOf(err)
	}
}

// OnAnswers answers the node.
func (s *Sensor) OnAnswers(ctx context.Context) func(int, io.Reader) any {
	return func(_ int, request io.Reader) any {
		var r AnswerRequest
		if err := json.NewDecoder(request).Decode(&r); err != nil {
			return AnswerReply{Error: "the request has the wrong form"}
		}
		var reply AnswerReply
		if err := s.Do(ctx, func() {
			head, err := s.Answers(ctx, r.Entries)
			reply.Head = head
			if err != nil {
				reply.Error = err.Error()
			}
		}); err != nil {
			reply.Error = err.Error()
		}
		return reply
	}
}

// OnRecover answers the recovery command.
func (s *Sensor) OnRecover(ctx context.Context) func(int, io.Reader) any {
	return func(pid int, request io.Reader) any {
		var r struct {
			Code string `json:"code"`
		}
		if err := json.NewDecoder(request).Decode(&r); err != nil {
			return replyOf(errors.New("the request has the wrong form"))
		}
		var err error
		if waiting := s.Do(ctx, func() { err = s.Recover(pid, r.Code) }); waiting != nil {
			err = waiting
		}
		return replyOf(err)
	}
}

// Ask sends a request to one of the sensor's sockets and reads the reply.
func Ask(ctx context.Context, socket string, request, reply any) error {
	conn, err := (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, "unix", socket)
	if err != nil {
		return fmt.Errorf("reach the sensor: %w", err)
	}
	defer conn.Close()
	if deadline, ok := ctx.Deadline(); ok {
		if err := conn.SetDeadline(deadline); err != nil {
			return fmt.Errorf("reach the sensor: %w", err)
		}
	}
	if err := json.NewEncoder(conn).Encode(request); err != nil {
		return fmt.Errorf("ask the sensor: %w", err)
	}
	if err := json.NewDecoder(io.LimitReader(conn, maxRequest)).Decode(reply); err != nil {
		return fmt.Errorf("read the sensor's reply: %w", err)
	}
	return nil
}

// ErrOf returns the error in a reply.
func (r Reply) ErrOf() error {
	if r.Error == "" {
		return nil
	}
	return errors.New(strings.TrimSpace(r.Error))
}
