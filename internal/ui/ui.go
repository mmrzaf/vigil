// Package ui is the one screen, on the owner's laptop. It shows what the
// commands show, reads the same store and changes nothing: decisions are
// signed on the command line.
package ui

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/mmrzaf/vigil/internal/view"
)

//go:embed templates/*.html static/*
var embedded embed.FS

// Options are what the screen works with.
type Options struct {
	// View opens a fresh view of the store: the owner may decide something
	// on the command line at any time.
	View func(context.Context) (*view.View, error)
	// Mark changes when there is something new to show.
	Mark func(context.Context) (string, error)
	Zone *time.Location
	Now  func() time.Time
	Log  *slog.Logger
}

// Server answers the browser.
type Server struct {
	Options
	pages  *template.Template
	static fs.FS
	// key is in the address the command prints. Without it, other accounts
	// on this machine could read along.
	key string
	// hosts are the names this server may be asked for under. Another one
	// means that a web page elsewhere points its own name at this machine.
	hosts []string
}

// New prepares the screen for a listener on this machine.
func New(options Options, address net.Addr) (*Server, error) {
	tcp, ok := address.(*net.TCPAddr)
	if !ok || !tcp.IP.IsLoopback() {
		return nil, errors.New("the screen is only for this machine")
	}
	var key [16]byte
	if _, err := rand.Read(key[:]); err != nil {
		return nil, fmt.Errorf("make a key for the address: %w", err)
	}
	s := &Server{Options: options, key: hex.EncodeToString(key[:])}
	s.hosts = []string{tcp.String(), fmt.Sprintf("localhost:%d", tcp.Port)}
	pages, err := template.New("").Funcs(functions(options.Zone)).ParseFS(embedded, "templates/*.html")
	if err != nil {
		return nil, fmt.Errorf("read the pages: %w", err)
	}
	s.pages = pages
	if s.static, err = fs.Sub(embedded, "static"); err != nil {
		return nil, fmt.Errorf("read the pages' files: %w", err)
	}
	return s, nil
}

// Address is what to open in a browser.
func (s *Server) Address() string { return "http://" + s.hosts[0] + "/?key=" + s.key }

const cookieName = "vigil"

// Handler answers every request.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", s.page)
	mux.HandleFunc("GET /screen", s.fragment)
	mux.HandleFunc("GET /changes", s.changes)
	mux.Handle("GET /static/", http.StripPrefix("/static/", http.FileServerFS(s.static)))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		header := w.Header()
		header.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; "+
			"base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
		header.Set("X-Content-Type-Options", "nosniff")
		header.Set("Referrer-Policy", "no-referrer")
		header.Set("Cross-Origin-Resource-Policy", "same-origin")
		header.Set("Cache-Control", "no-store")
		if !slices.Contains(s.hosts, r.Host) {
			http.Error(w, "This is not the address of the screen.", http.StatusMisdirectedRequest)
			return
		}
		if given := r.URL.Query().Get("key"); given != "" && s.isKey(given) {
			// The key moves from the address into a cookie, so that it does
			// not stay in the browser's history of pages.
			http.SetCookie(w, &http.Cookie{Name: cookieName, Value: s.key, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode})
			query := r.URL.Query()
			query.Del("key")
			http.Redirect(w, r, (&url.URL{Path: r.URL.Path, RawQuery: query.Encode()}).String(), http.StatusSeeOther)
			return
		}
		cookie, err := r.Cookie(cookieName)
		if err != nil || !s.isKey(cookie.Value) {
			http.Error(w, "Open the address that `vigil ui` printed. It holds a key, so that nobody else on this machine can read along.", http.StatusForbidden)
			return
		}
		mux.ServeHTTP(w, r)
	})
}

func (s *Server) isKey(text string) bool {
	return subtle.ConstantTimeCompare([]byte(text), []byte(s.key)) == 1
}

// page is the whole document.
func (s *Server) page(w http.ResponseWriter, r *http.Request) { s.render(w, r, "page") }

// fragment is the part that changes, for a page that is open.
func (s *Server) fragment(w http.ResponseWriter, r *http.Request) { s.render(w, r, "screen") }

func (s *Server) render(w http.ResponseWriter, r *http.Request, name string) {
	screen, err := s.build(r.Context(), parseQuestion(r.URL.Query()))
	if err != nil {
		if r.Context().Err() != nil {
			return
		}
		s.Log.Error("cannot build the screen", "error", err)
		http.Error(w, "The screen could not be built: "+err.Error(), http.StatusInternalServerError)
		return
	}
	var page bytes.Buffer
	if err := s.pages.ExecuteTemplate(&page, name, screen); err != nil {
		s.Log.Error("cannot draw the screen", "error", err)
		http.Error(w, "The screen could not be drawn.", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if _, err := page.WriteTo(w); err != nil {
		return
	}
}

const (
	lookEvery = time.Second
	// breath keeps the connection open and shows the page that this end
	// still runs.
	breath = 15 * time.Second
)

// changes tells an open page when to ask again.
func (s *Server) changes(w http.ResponseWriter, r *http.Request) {
	control := http.NewResponseController(w)
	w.Header().Set("Content-Type", "text/event-stream")
	last, spoke := "", time.Time{}
	tick := time.NewTicker(lookEvery)
	defer tick.Stop()
	for {
		mark, err := s.Mark(r.Context())
		if err != nil {
			if r.Context().Err() == nil {
				s.Log.Error("cannot look for news", "error", err)
			}
			return
		}
		event := ""
		if mark != last {
			event = "event: change\ndata: " + mark + "\n\n"
		} else if time.Since(spoke) > breath {
			event = ": still here\n\n"
		}
		if event != "" {
			if _, err := fmt.Fprint(w, event); err != nil {
				return
			}
			if err := control.Flush(); err != nil {
				return
			}
			last, spoke = mark, time.Now()
		}
		select {
		case <-r.Context().Done():
			return
		case <-tick.C:
		}
	}
}

// question is what the page was asked to show. It is all in the address, so
// that a reload shows the same.
type question struct {
	Range string
	Story string
	Host  string
	Part  string
	Why   string
}

func parseQuestion(query url.Values) question {
	q := question{
		Range: query.Get("range"), Story: query.Get("story"), Host: query.Get("host"), Part: query.Get("part"), Why: strings.TrimSpace(query.Get("why")),
	}
	if _, ok := ranges[q.Range]; !ok {
		q.Range = defaultRange
	}
	return q
}

// With returns the address of the page with something changed.
func (q question) With(pairs ...string) string {
	for i := 0; i+1 < len(pairs); i += 2 {
		switch pairs[i] {
		case "range":
			q.Range = pairs[i+1]
		case "story":
			q.Story, q.Why = pairs[i+1], ""
		case "host":
			q.Host = pairs[i+1]
		case "part":
			q.Part = pairs[i+1]
		case "why":
			q.Why = pairs[i+1]
		}
	}
	query := url.Values{}
	for name, value := range map[string]string{"range": q.Range, "story": q.Story, "host": q.Host, "part": q.Part, "why": q.Why} {
		if value != "" && (name != "range" || value != defaultRange) {
			query.Set(name, value)
		}
	}
	return "/?" + query.Encode()
}
