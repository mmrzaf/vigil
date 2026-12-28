package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"

	"github.com/mmrzaf/vigil/internal/config"
	"github.com/mmrzaf/vigil/internal/identity"
	"github.com/mmrzaf/vigil/internal/journal"
	"github.com/mmrzaf/vigil/internal/node"
	"github.com/mmrzaf/vigil/internal/node/store"
	"github.com/mmrzaf/vigil/internal/pager"
	"github.com/mmrzaf/vigil/internal/sensor"
	"github.com/mmrzaf/vigil/internal/sensor/docker"
	"github.com/mmrzaf/vigil/internal/sensor/groups"
	"github.com/mmrzaf/vigil/internal/sensor/kernel"
	"github.com/mmrzaf/vigil/internal/sensor/scan"
	"github.com/mmrzaf/vigil/internal/sensor/sshd"
)

// Where things are on a host.
const (
	hostSettings  = "/etc/vigil"
	sensorFolder  = "/var/lib/vigil/sensor"
	journalFolder = "/var/lib/vigil/journal"
	nodeFolder    = "/var/lib/vigil/node"
	// knownHosts is where the node keeps the SSH keys of other hosts.
	knownHosts = "known_hosts"
	nodeSocket = "/run/vigil-node/node.sock"
	// sensorID holds the sensor's public key, for the node beside it.
	sensorID = journalFolder + "/sensor.id"
	// groupName may read the journal and hand answers to the sensor.
	groupName = "vigil"
)

func noArgs(args []string) error {
	if len(args) > 0 {
		return &usageError{fmt.Sprintf("%q is not expected here", args[0])}
	}
	return nil
}

func runSensor(ctx context.Context, args []string, s streams) error {
	if err := noArgs(args); err != nil {
		return err
	}
	log := newLog(s.err)
	if os.Geteuid() != 0 {
		return errors.New("the sensor needs root")
	}
	if err := kernel.Supported(); err != nil {
		return err
	}
	settings, err := config.Load(hostSettings, func(string) string { return "" })
	if err != nil {
		return err
	}
	if settings.Name == "" {
		return fmt.Errorf("%s/vigil.toml gives this host no name", hostSettings)
	}
	group, err := groupID(groupName)
	if err != nil {
		return err
	}
	if err := prepareFolders(group); err != nil {
		return err
	}
	key, err := journal.LoadKey(filepath.Join(sensorFolder, "key"))
	if err != nil {
		return err
	}
	if err := os.WriteFile(sensorID, []byte(identity.OfPrivate(key)+"\n"), 0o640); err != nil { //nolint:gosec // The node's group reads it.
		return fmt.Errorf("say who the sensor is: %w", err)
	}
	k, err := kernel.Load()
	if err != nil {
		return err
	}
	defer k.Close()
	engine := docker.New(docker.SocketPath)
	guard, err := sensor.New(sensor.Config{
		Name: settings.Name, Owner: settings.Owner, Key: key, JournalFolder: journalFolder, StateFolder: sensorFolder, GroupsFolder: groups.Root,
		Host: scan.Local(), Kernel: k, Docker: engine, Log: log, Now: time.Now, SinceBoot: sinceBoot, Keep: settings.Keep,
	})
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	var tasks sync.WaitGroup
	defer tasks.Wait()
	defer cancel(nil)
	for _, socket := range []struct {
		name   string
		mode   fs.FileMode
		group  int
		handle func(int, io.Reader) any
	}{
		{sensor.LoginSocket, 0o600, 0, guard.OnLogin(ctx)},
		{sensor.AnswerSocket, 0o660, group, guard.OnAnswers(ctx)},
		{sensor.RecoverSocket, 0o666, 0, guard.OnRecover(ctx)},
	} {
		listener, err := sensor.Listen(socket.name, socket.mode, socket.group)
		if err != nil {
			return err
		}
		context.AfterFunc(ctx, func() { listener.Close() })
		tasks.Go(func() {
			if err := sensor.Serve(listener, socket.handle); err != nil {
				cancel(err)
			}
		})
	}
	// The sockets exist now, so that the kernel can be told about them.
	if err := guard.Start(ctx); err != nil {
		return err
	}
	// Logins are labelled from here on, so the SSH server may start.
	notify("READY=1")
	if err := guard.LookAround(ctx); err != nil {
		return err
	}
	facts := make(chan kernel.Fact, 4096)
	context.AfterFunc(ctx, func() {
		if err := k.StopReading(); err != nil {
			log.Error("cannot stop reading from the kernel", "error", err)
		}
	})
	tasks.Go(func() {
		defer close(facts)
		for {
			f, err := k.Next()
			if err != nil {
				if !errors.Is(err, os.ErrClosed) {
					log.Error("cannot read from the kernel", "error", err)
				}
				return
			}
			select {
			case facts <- f:
			case <-ctx.Done():
				return
			}
		}
	})
	events := make(chan docker.Event, 256)
	tasks.Go(func() { followDocker(ctx, engine, events, log) })
	tasks.Go(func() { followLogins(ctx, guard, log) })

	tasks.Go(func() { watchdog(ctx, guard) })
	defer notify("STOPPING=1")
	err = guard.Run(ctx, facts, events)
	if cause := context.Cause(ctx); cause != nil && !errors.Is(cause, context.Canceled) {
		return cause
	}
	return err
}

func groupID(name string) (int, error) {
	group, err := user.LookupGroup(name)
	if err != nil {
		return 0, fmt.Errorf("the group %s does not exist; is the package installed? %w", name, err)
	}
	return strconv.Atoi(group.Gid)
}

// prepareFolders lets the node read the journal and nothing else.
func prepareFolders(group int) error {
	for _, folder := range []struct {
		name  string
		mode  fs.FileMode
		group int
	}{
		{filepath.Dir(sensorFolder), 0o755, 0}, {sensorFolder, 0o700, 0}, {journalFolder, 0o2750, group},
	} {
		if err := os.MkdirAll(folder.name, folder.mode&0o777); err != nil {
			return fmt.Errorf("make %s: %w", folder.name, err)
		}
		if err := os.Chown(folder.name, 0, folder.group); err != nil {
			return fmt.Errorf("give away %s: %w", folder.name, err)
		}
		if err := unix.Chmod(folder.name, uint32(folder.mode)); err != nil {
			return fmt.Errorf("set the rights of %s: %w", folder.name, err)
		}
	}
	return nil
}

func sinceBoot() time.Duration {
	var now unix.Timespec
	if unix.ClockGettime(unix.CLOCK_BOOTTIME, &now) != nil {
		return 0
	}
	return time.Duration(now.Nano())
}

const retryEvery = 10 * time.Second

func followDocker(ctx context.Context, engine *docker.Client, events chan<- docker.Event, log *slog.Logger) {
	since := time.Now()
	said := false
	for ctx.Err() == nil {
		err := engine.Follow(ctx, since, func(e docker.Event) {
			since = e.At.Add(time.Nanosecond)
			select {
			case events <- e:
			case <-ctx.Done():
			}
		})
		// A host without Docker is as good as any other.
		if err != nil && ctx.Err() == nil && !said {
			said = true
			log.Info("Docker cannot be followed; trying again now and then", "error", err)
		}
		if err == nil {
			said = false
		}
		wait(ctx, retryEvery)
	}
}

func followLogins(ctx context.Context, guard *sensor.Sensor, log *slog.Logger) {
	for ctx.Err() == nil {
		err := sshd.Follow(ctx, func(message string) {
			if address, ok := sshd.Failure(message); ok {
				if err := guard.Do(ctx, func() { guard.Failed(address) }); err != nil && ctx.Err() == nil {
					log.Error("cannot count a failed login", "error", err)
				}
			}
		})
		if ctx.Err() == nil {
			log.Warn("cannot follow the SSH server's log", "error", err)
			wait(ctx, retryEvery)
		}
	}
}

func wait(ctx context.Context, d time.Duration) {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
	case <-timer.C:
	}
}

// notify tells systemd how the service is doing.
func notify(state string) {
	name := os.Getenv("NOTIFY_SOCKET")
	if name == "" {
		return
	}
	conn, err := net.DialUnix("unixgram", nil, &net.UnixAddr{Name: name, Net: "unixgram"})
	if err != nil {
		return
	}
	defer conn.Close()
	if _, err := conn.Write([]byte(state)); err != nil {
		return
	}
}

// watchdog reassures systemd as long as the sensor's loop turns. A sensor
// that hangs is started again well before its rules let go. One that waits for
// the disk is not: a new one would wait for the same disk, and what this one
// has not written yet would be lost.
func watchdog(ctx context.Context, guard *sensor.Sensor) {
	limit, err := strconv.Atoi(os.Getenv("WATCHDOG_USEC"))
	if err != nil || limit <= 0 {
		return
	}
	every := time.Duration(limit) * time.Microsecond / 3
	for ctx.Err() == nil {
		turn, done := context.WithTimeout(ctx, every)
		if guard.Do(turn, func() {}) == nil || guard.WaitsForDisk() {
			notify("WATCHDOG=1")
		}
		done()
		wait(ctx, every)
	}
}

// sessionLimit is how long a login waits for its label. PAM calls this
// program with "optional", so a failure never keeps anybody out. It is long
// because a login that goes on without its label is not held to anything until
// the sensor finds it, and a sensor can wait for a slow disk.
const sessionLimit = 20 * time.Second

func runSession(ctx context.Context, _ []string, s streams) error {
	ctx, done := context.WithTimeout(ctx, sessionLimit)
	defer done()
	if os.Getenv("PAM_TYPE") != "open_session" {
		return &usageError{"this is run by PAM when somebody logs in"}
	}
	var reply sensor.Reply
	if err := sensor.Ask(ctx, sensor.LoginSocket, sensor.LoginRequest{
		User: os.Getenv("PAM_USER"), Address: os.Getenv("PAM_RHOST"), Auth: os.Getenv("SSH_AUTH_INFO_0"),
	}, &reply); err != nil {
		return err
	}
	return reply.ErrOf()
}

func runRecover(ctx context.Context, args []string, s streams) error {
	if err := noArgs(args); err != nil {
		return err
	}
	fmt.Fprintln(s.err, "Recovery code:")
	line, err := bufio.NewReader(io.LimitReader(s.in, 256)).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return fmt.Errorf("read the code: %w", err)
	}
	ctx, done := context.WithTimeout(ctx, 10*time.Second)
	defer done()
	var reply sensor.Reply
	if err := sensor.Ask(ctx, sensor.RecoverSocket, map[string]string{"code": strings.TrimSpace(line)}, &reply); err != nil {
		return err
	}
	if err := reply.ErrOf(); err != nil {
		return err
	}
	fmt.Fprintln(s.out, "This login is yours, and nothing is refused for an hour.")
	return nil
}

func runUnload(_ context.Context, args []string, s streams) error {
	if err := noArgs(args); err != nil {
		return err
	}
	if err := kernel.Unload(); err != nil {
		return err
	}
	fmt.Fprintln(s.out, "Vigil's programs are out of the kernel. Nothing is refused or recorded any more.")
	return nil
}

func runNode(ctx context.Context, args []string, s streams) error {
	if err := noArgs(args); err != nil {
		return err
	}
	log := newLog(s.err)
	where, err := nodePlace()
	if err != nil {
		return err
	}
	settings, err := config.Load(where.settings, os.Getenv)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(where.folder, 0o750); err != nil {
		return fmt.Errorf("make the node's folder: %w", err)
	}
	file, keyFile := node.ReadFolders(where.folder)
	key, err := journal.LoadKey(keyFile)
	if err != nil {
		return err
	}
	kept, err := store.Open(ctx, file, false)
	if err != nil {
		return err
	}
	defer kept.Close()
	client, err := pager.Client(settings.Proxy)
	if err != nil {
		return err
	}
	options := node.Options{
		Config: settings, Store: kept, Key: key, Folder: where.folder, Channels: channels(settings, client), Log: log, Now: time.Now,
	}
	model, err := newWriter(settings)
	if err != nil {
		return err
	}
	if model != nil {
		options.Phraser = phraser{model}
	}
	n, err := node.New(ctx, options)
	if err != nil {
		return err
	}
	defer n.Close()

	var dialOptions []string
	if settings.SSHConfig != "" {
		dialOptions = append(dialOptions, "-F", settings.SSHConfig)
	}
	if settings.Name == "" {
		dialOptions = append(dialOptions, "-i", linkKeyFile(where), "-o", "IdentitiesOnly=yes", "-o", "ControlPath=none")
	} else {
		// The first time, a host is believed about who it is, and from then on
		// it has to be the same one. The file is not in .ssh, where an armed
		// host lets no service write, this one included.
		dialOptions = append(dialOptions, "-o", "StrictHostKeyChecking=accept-new", "-o", "UserKnownHostsFile="+filepath.Join(nodeFolder, knownHosts))
	}
	around := node.Around{Journals: map[identity.ID]string{}, Dial: node.DialSSH(dialOptions...)}
	if settings.Name != "" {
		sensorKey, err := os.ReadFile(sensorID)
		if err != nil {
			return fmt.Errorf("find out who this host's sensor is: %w", err)
		}
		around.Sensor = identity.ID(strings.TrimSpace(string(sensorKey)))
		around.Journals[around.Sensor] = journalFolder
		around.Statement = filepath.Join(journalFolder, sensor.StatementFile)
		around.Answers = giveAnswers
		if around.Links, err = listenForLinks(); err != nil {
			return err
		}
	} else {
		around.Journals[settings.Owner] = where.answers
	}
	if settings.PingURL != "" {
		around.Ping = node.Ping(client, settings.PingURL)
	}
	notify("READY=1")
	defer notify("STOPPING=1")
	return n.Run(ctx, around)
}

func channels(settings config.Config, client *http.Client) []pager.Channel {
	var list []pager.Channel
	if settings.TelegramToken != "" {
		list = append(list, &pager.Telegram{Token: settings.TelegramToken, Chat: settings.Telegram.Chat, HTTP: client})
	}
	if settings.WebhookURL != "" {
		list = append(list, &pager.Webhook{URL: settings.WebhookURL, Secret: settings.WebhookSecret, HTTP: client, Now: time.Now})
	}
	return list
}

func giveAnswers(ctx context.Context, entries []journal.Signed) (journal.Head, error) {
	var reply sensor.AnswerReply
	if err := sensor.Ask(ctx, sensor.AnswerSocket, sensor.AnswerRequest{Entries: entries}, &reply); err != nil {
		return journal.Head{}, err
	}
	if reply.Error != "" {
		return reply.Head, errors.New(reply.Error)
	}
	return reply.Head, nil
}

func listenForLinks() (net.Listener, error) {
	if err := os.Remove(nodeSocket); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("remove an old socket: %w", err)
	}
	listener, err := net.Listen("unix", nodeSocket)
	if err != nil {
		return nil, fmt.Errorf("wait for links: %w", err)
	}
	if err := os.Chmod(nodeSocket, 0o600); err != nil {
		listener.Close()
		return nil, fmt.Errorf("wait for links: %w", err)
	}
	return listener, nil
}

// runLink joins an SSH connection to the node on this host. It is the only
// thing a link's key may run, so it takes nothing from the other side but
// what the node's protocol checks.
func runLink(ctx context.Context, _ []string, s streams) error {
	conn, err := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "unix", nodeSocket)
	if err != nil {
		return fmt.Errorf("reach the node on this host: %w", err)
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	sent := make(chan error, 1)
	go func() {
		_, err := io.Copy(conn, s.in)
		if half, ok := conn.(*net.UnixConn); ok {
			err = errors.Join(err, half.CloseWrite())
		}
		sent <- err
	}()
	if _, err := io.Copy(s.out, conn); err != nil && !errors.Is(err, net.ErrClosed) {
		return fmt.Errorf("carry the link: %w", err)
	}
	return nil
}

// place is where a node keeps its things.
type place struct {
	settings string
	folder   string
	// answers is the owner's own journal, on the laptop.
	answers string
}

func nodePlace() (place, error) {
	if _, err := os.Stat(filepath.Join(hostSettings, "vigil.toml")); err == nil {
		return place{settings: hostSettings, folder: nodeFolder}, nil
	}
	return laptopPlace()
}

func laptopPlace() (place, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return place{}, fmt.Errorf("find your home folder: %w", err)
	}
	settings := os.Getenv("XDG_CONFIG_HOME")
	if settings == "" {
		settings = filepath.Join(home, ".config")
	}
	data := os.Getenv("XDG_DATA_HOME")
	if data == "" {
		data = filepath.Join(home, ".local", "share")
	}
	return place{
		settings: filepath.Join(settings, "vigil"), folder: filepath.Join(data, "vigil", "node"), answers: filepath.Join(data, "vigil", "owner"),
	}, nil
}

func encode(out io.Writer, value any) error {
	encoder := json.NewEncoder(out)
	encoder.SetIndent("", "  ")
	encoder.SetEscapeHTML(false)
	return encoder.Encode(value)
}
