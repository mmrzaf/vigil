package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"time"

	"github.com/mmrzaf/vigil/internal/ui"
	"github.com/mmrzaf/vigil/internal/view"
)

// runUI shows the screen until it is interrupted.
func runUI(ctx context.Context, args []string, s streams) error {
	set := flag.NewFlagSet("", flag.ContinueOnError)
	port := set.Int("port", 0, "")
	if _, err := parse(set, args, 0, 0); err != nil {
		return err
	}
	d, err := openDesk(ctx)
	if err != nil {
		return err
	}
	defer d.close()
	listener, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(*port)))
	if err != nil {
		return fmt.Errorf("open the screen: %w", err)
	}
	screen, err := ui.New(ui.Options{
		View: func(ctx context.Context) (*view.View, error) { return view.New(ctx, d.store, d.cfg.Owner) },
		Mark: func(ctx context.Context) (string, error) {
			heads, err := d.store.Heads(ctx)
			// Printed in the order of the keys, so the same heads give the
			// same mark.
			return fmt.Sprint(heads), err
		},
		Zone: d.cfg.Zone, Now: time.Now, Log: newLog(s.err),
	}, listener.Addr())
	if err != nil {
		listener.Close()
		return err
	}
	server := &http.Server{Handler: screen.Handler(), ReadHeaderTimeout: 5 * time.Second, BaseContext: func(net.Listener) context.Context { return ctx }}
	context.AfterFunc(ctx, func() { server.Close() })
	fmt.Fprintf(s.out, "Open %s\nStop with Ctrl-C.\n", screen.Address())
	if err := server.Serve(listener); !errors.Is(err, http.ErrServerClosed) {
		return fmt.Errorf("show the screen: %w", err)
	}
	return nil
}
