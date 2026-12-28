// Package cli is the command line: what the owner types, and the programs
// that run on a host.
package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os/signal"
	"slices"
	"syscall"

	"github.com/mmrzaf/vigil/internal/answer"
	"github.com/mmrzaf/vigil/internal/version"
)

// streams are where a command reads and writes.
type streams struct {
	in  io.Reader
	out io.Writer
	err io.Writer
}

type command struct {
	name string
	args string
	what string
	// host marks what runs on a host and is not typed by a person.
	host bool
	run  func(ctx context.Context, args []string, s streams) error
}

func commands() []command {
	return []command{
		{name: "status", args: "[--json]", what: "How every host is doing; also without any command", run: runStatus},
		{name: "show", args: "<story> [--json]", what: "What happened, who did it and why it matters", run: runShow},
		{name: "why", args: "<path|:port|key|container|package> [--host H] [--json]", what: "Who last changed something, and how", run: runWhy},
		{name: "ask", args: "<question> [--host H] [--since T]", what: "Have a model answer from the journals", run: runAsk},
		{name: "log", args: "<host> [--since T] [--all] [--json]", what: "What happened on a host", run: runLog},
		{name: "doors", args: "<host> [--json]", what: "Who can get in, and what is as good as root", run: runDoors},
		{name: "habits", args: "<host> [service] [--json]", what: "What services normally do", run: runHabits},
		{name: "prove", args: "<host> [--deep] [--accept] [--json]", what: "What on a host its packages do not explain", run: runProve},
		{name: "mine", args: "<story> [--always]", what: "That was me", run: runMine},
		{name: "intruder", args: "<story>", what: "It was not me: how to hold them and what to clean up", run: runIntruder},
		{name: "freeze", args: "<story>", what: "Pause everything the author runs", run: runOrder(answer.Freeze)},
		{name: "thaw", args: "<story>", what: "Let it go on", run: runOrder(answer.Thaw)},
		{name: "undo", args: "<story> [--confirm]", what: "Put back what the author changed", run: runOrder(answer.Undo)},
		{name: "arm", args: "<host> [rule…] [--confirm]", what: "Refuse what is not normal", run: runRules(answer.Armed)},
		{name: "rehearse", args: "<host> [rule…]", what: "Only record what would be refused", run: runRules(answer.Rehearsing)},
		{name: "allow", args: "<host> <service> <habit>", what: "Accept something a service does", run: runHabit(answer.AllowHabit)},
		{name: "forget", args: "<host> <service> <habit>", what: "Take that back", run: runHabit(answer.ForgetHabit)},
		{name: "deployer", args: "<host> [service] [--revoke]", what: "Which services deploy for you", run: runDeployer},
		{name: "key", args: "[approve KEY NAME [--robot] | revoke KEY] [--host H]", what: "Keys that count as yours", run: runKey},
		{name: "place", args: "[approve|share|revoke NETWORK] [--host H]", what: "Where you log in from", run: runPlace},
		{name: "doctor", args: "[--message] [--json]", what: "Whether everything here works, and what to do if not", run: runDoctor},
		{name: "init", what: "Set up Vigil on your laptop", run: runInit},
		{name: "enroll", args: "<name> <ssh destination> [--root PROGRAM] [--confirm]", what: "Protect a server", run: runEnroll},
		{name: "connect", args: "<from> <to> <ssh destination of to>", what: "Let two servers watch each other", run: runConnect},
		{name: "remove", args: "<host> [--confirm]", what: "Stop protecting a server", run: runRemove},
		{name: "sensor", what: "Watch and guard this host (run by systemd)", host: true, run: runSensor},
		{name: "node", what: "Copy journals and tell the owner (run by systemd)", host: true, run: runNode},
		{name: "session", what: "Label a login (run by PAM)", host: true, run: runSession},
		{name: "link", what: "Join an SSH connection to this node (run by sshd)", host: true, run: runLink},
		{name: "setup", args: "--name N --owner KEY --link KEY | --remove", what: "Install Vigil here (run by enroll)", host: true, run: runSetup},
		{name: "recover", what: "Lift the rules with the recovery code", host: true, run: runRecover},
		{name: "unload", what: "Remove Vigil's programs from the kernel", host: true, run: runUnload},
		{name: "version", what: "Print the version", run: func(_ context.Context, _ []string, s streams) error {
			_, err := fmt.Fprintln(s.out, version.String())
			return err
		}},
	}
}

// usageError is a mistake in how a command was typed.
type usageError struct{ text string }

func (u *usageError) Error() string { return u.text }

// Run runs a command and returns the exit status: 0 when it worked, 1 when it
// failed and 2 when it was typed wrong.
func Run(args []string, in io.Reader, out, errs io.Writer) int {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	s := streams{in: in, out: out, err: errs}
	if len(args) == 0 {
		args = []string{"status"}
	}
	if slices.Contains([]string{"help", "--help", "-h"}, args[0]) {
		help(out)
		return 0
	}
	name := args[0]
	if name == "--version" || name == "-v" {
		name = "version"
	}
	for _, c := range commands() {
		if c.name != name {
			continue
		}
		err := c.run(ctx, args[1:], s)
		var usage *usageError
		switch {
		case err == nil, errors.Is(err, flag.ErrHelp):
			return 0
		case errors.As(err, &usage):
			if usage.text == "help:" {
				fmt.Fprintf(out, "%s.\nusage: vigil %s %s\n", c.what, c.name, c.args)
				return 0
			}
			fmt.Fprintf(errs, "%s\nusage: vigil %s %s\n", usage.text, c.name, c.args)
			return 2
		case ctx.Err() != nil:
			return 130
		}
		fmt.Fprintf(errs, "vigil: %s\n", err)
		return 1
	}
	fmt.Fprintf(errs, "vigil: there is no command %q\n", name)
	help(errs)
	return 2
}

func help(out io.Writer) {
	fmt.Fprintln(out, "vigil [command]     vigil <command> --help shows what it takes")
	list := func(title string, host bool) {
		fmt.Fprintf(out, "\n%s\n", title)
		for _, c := range commands() {
			if c.host == host {
				fmt.Fprintf(out, "  %-10s %s\n", c.name, c.what)
			}
		}
	}
	list("Commands", false)
	list("On a host", true)
}

func newLog(out io.Writer) *slog.Logger {
	// systemd adds the time.
	return slog.New(slog.NewTextHandler(out, &slog.HandlerOptions{ReplaceAttr: func(_ []string, a slog.Attr) slog.Attr {
		if a.Key == slog.TimeKey {
			return slog.Attr{}
		}
		return a
	}}))
}
