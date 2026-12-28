package pager

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mmrzaf/vigil/internal/judge"
)

var start = time.Date(2026, 5, 4, 3, 0, 0, 0, time.UTC)

// fleet is a few nodes watching the same story, each with its own way to the
// owner.
type fleet struct {
	now      time.Time
	records  []Record
	works    []bool
	connects bool
	receipts [][]Receipt
	sent     []string
}

func newFleet(works ...bool) *fleet {
	return &fleet{now: start, records: make([]Record, len(works)), works: works, connects: true, receipts: make([][]Receipt, len(works))}
}

// step lets every node act once.
func (f *fleet) step(s Subject) {
	for rank := range f.records {
		r := &f.records[rank]
		r.Notice(s, f.now)
		action := Plan(f.now, s, *r, f.receipts[rank], rank)
		if action == Nothing {
			continue
		}
		if !f.works[rank] {
			r.Tries++
			r.After = f.now.Add(Backoff(r.Tries, errors.New("no route")))
			continue
		}
		r.Text, r.Edited = s.Text, f.now
		f.sent = append(f.sent, fmt.Sprintf("%s node %d %v", f.now.Sub(start), rank, map[Action]string{SendSilent: "silent", SendLoud: "loud", Edit: "edit"}[action]))
		if action == Edit {
			continue
		}
		r.Refs = map[string]string{"telegram": "1"}
		receipt := Receipt{Key: s.Key, Alarms: s.Alarms, Level: s.Level, At: f.now}
		for other := range f.records {
			if other == rank || f.connects {
				f.receipts[other] = append(f.receipts[other], receipt)
			}
		}
	}
}

func (f *fleet) run(d time.Duration, s Subject) {
	for end := f.now.Add(d); f.now.Before(end); f.now = f.now.Add(5 * time.Second) {
		f.step(s)
	}
}

func page(text string, alarms ...string) Subject {
	return Subject{Key: "web-1/abcde", Host: "web-1", Level: judge.Page, Alarms: alarms, Text: text, Last: start}
}

func TestWhoTellsTheOwner(t *testing.T) {
	for name, c := range map[string]struct {
		fleet *fleet
		play  func(*fleet)
		want  []string
	}{
		"the host itself, once": {newFleet(true, true, true), func(f *fleet) {
			f.run(time.Hour, page("a", "x"))
		}, []string{"0s node 0 loud"}},
		"the next one when the host cannot": {newFleet(false, true, true), func(f *fleet) {
			f.run(time.Hour, page("a", "x"))
		}, []string{"45s node 1 loud"}},
		"the last one when nobody else can": {newFleet(false, false, true), func(f *fleet) {
			f.run(time.Hour, page("a", "x"))
		}, []string{"1m30s node 2 loud"}},
		"twice when the nodes cannot talk": {newFleet(true, true), func(f *fleet) {
			f.connects = false
			f.run(time.Hour, page("a", "x"))
		}, []string{"0s node 0 loud", "45s node 1 loud"}},
		"with a new sound when it gets worse": {newFleet(true, true), func(f *fleet) {
			f.run(10*time.Minute, page("a", "x"))
			f.run(10*time.Minute, page("a", "x", "y"))
		}, []string{"0s node 0 loud", "10m0s node 0 loud"}},
		"by changing the message when it only grows": {newFleet(true, true), func(f *fleet) {
			f.run(time.Minute, page("a", "x"))
			f.run(time.Minute, page("b", "x"))
		}, []string{"0s node 0 loud", "1m0s node 0 edit"}},
		"once, however long nobody answers": {newFleet(true, true), func(f *fleet) {
			f.run(3*24*time.Hour, page("a", "x"))
		}, []string{"0s node 0 loud"}},
		"later when it may explain itself": {newFleet(true, true), func(f *fleet) {
			f.run(time.Hour, Subject{Key: "k", Level: judge.Notice, Text: "a", Last: start, Patience: 2 * time.Minute})
		}, []string{"2m0s node 0 silent"}},
		"not at all when it did explain itself": {newFleet(true, true), func(f *fleet) {
			f.run(time.Minute, Subject{Key: "k", Level: judge.Notice, Text: "a", Last: start, Patience: 2 * time.Minute})
			f.run(time.Hour, Subject{Key: "k", Level: judge.Quiet, Text: "b", Last: start})
		}, nil},
		"at once when it gets worse meanwhile": {newFleet(true, true), func(f *fleet) {
			f.run(time.Minute, Subject{Key: "k", Level: judge.Notice, Text: "a", Last: start, Patience: 2 * time.Minute})
			f.run(time.Hour, page("b", "x"))
		}, []string{"1m0s node 0 loud"}},
		"not again once answered": {newFleet(true, true), func(f *fleet) {
			f.run(time.Hour, page("a", "x"))
			over := page("a, answered", "x")
			over.Over = true
			f.run(24*time.Hour, over)
		}, []string{"0s node 0 loud", "1h0m0s node 0 edit"}},
		"silently when it is only worth knowing": {newFleet(true, true), func(f *fleet) {
			f.run(24*time.Hour, Subject{Key: "k", Level: judge.Notice, Text: "a", Last: start})
		}, []string{"0s node 0 silent"}},
		"loudly when a notice becomes a page": {newFleet(true, true), func(f *fleet) {
			f.run(time.Minute, Subject{Key: "k", Level: judge.Notice, Text: "a", Last: start})
			f.run(time.Minute, page("b", "x"))
		}, []string{"0s node 0 silent", "1m0s node 0 loud"}},
		"not at all when it is quiet": {newFleet(true, true), func(f *fleet) {
			f.run(time.Hour, Subject{Key: "k", Level: judge.Quiet, Text: "a", Last: start})
		}, nil},
		"not when it is old news to a node that was off": {newFleet(true), func(f *fleet) {
			f.now = start.Add(48 * time.Hour)
			f.run(time.Hour, page("a", "x"))
			f.run(time.Hour, Subject{Key: "k", Level: judge.Notice, Text: "a", Last: start})
		}, nil},
		"later when the way was blocked for a while": {newFleet(false), func(f *fleet) {
			f.run(20*time.Minute, page("a", "x"))
			f.works[0] = true
			f.run(20*time.Minute, page("a", "x"))
		}, []string{"20m30s node 0 loud"}},
	} {
		t.Run(name, func(t *testing.T) {
			c.play(c.fleet)
			if !slices.Equal(c.fleet.sent, c.want) {
				t.Errorf("sent\n  %s\nwant\n  %s", strings.Join(c.fleet.sent, "\n  "), strings.Join(c.want, "\n  "))
			}
		})
	}
}

func telegram(t *testing.T, handle http.HandlerFunc) *Telegram {
	t.Helper()
	server := httptest.NewServer(handle)
	t.Cleanup(server.Close)
	return &Telegram{Token: "123:secret", Chat: "42", HTTP: server.Client(), Address: server.URL}
}

func TestTelegram(t *testing.T) {
	var got []map[string]any
	var paths []string
	bot := telegram(t, func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
		}
		got, paths = append(got, body), append(paths, r.URL.Path)
		fmt.Fprint(w, `{"ok":true,"result":{"message_id":77}}`)
	})
	ref, err := bot.Send(context.Background(), Message{Text: strings.Repeat("é", 5000), Silent: true})
	if err != nil || ref != "77" {
		t.Fatal(ref, err)
	}
	if err := bot.Edit(context.Background(), ref, Message{Text: "new"}); err != nil {
		t.Fatal(err)
	}
	if paths[0] != "/bot123:secret/sendMessage" || paths[1] != "/bot123:secret/editMessageText" {
		t.Errorf("called %v", paths)
	}
	if got[0]["disable_notification"] != true || len([]rune(got[0]["text"].(string))) != telegramLimit || got[0]["chat_id"] != "42" {
		t.Errorf("sent %v", got[0])
	}
	if got[1]["message_id"] != float64(77) {
		t.Errorf("edited %v", got[1])
	}
}

func TestTelegramFailures(t *testing.T) {
	for name, c := range map[string]struct {
		reply string
		check func(error) bool
	}{
		"blocked by the owner": {`{"ok":false,"error_code":403,"description":"Forbidden: bot was blocked by the user"}`, isRefused},
		"no such chat":         {`{"ok":false,"error_code":400,"description":"Bad Request: chat not found"}`, isRefused},
		"too fast": {`{"ok":false,"error_code":429,"description":"Too Many Requests","parameters":{"retry_after":17}}`, func(err error) bool {
			var later *Later
			return errors.As(err, &later) && later.After == 17*time.Second
		}},
		"broken":   {`{"ok":false,"error_code":502,"description":"Bad Gateway"}`, func(err error) bool { return err != nil && !isRefused(err) }},
		"not JSON": {`<html>`, func(err error) bool { return err != nil && !isRefused(err) }},
	} {
		bot := telegram(t, func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, c.reply) })
		if _, err := bot.Send(context.Background(), Message{Text: "x"}); !c.check(err) {
			t.Errorf("%s: %v", name, err)
		}
	}
	unchanged := telegram(t, func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, `{"ok":false,"error_code":400,"description":"Bad Request: message is not modified: ..."}`)
	})
	if err := unchanged.Edit(context.Background(), "1", Message{}); err != nil {
		t.Errorf("an edit that changes nothing: %v", err)
	}
}

func isRefused(err error) bool {
	var refused *Refused
	return errors.As(err, &refused)
}

func TestErrorsDoNotShowTheToken(t *testing.T) {
	bot := &Telegram{Token: "123:secret", HTTP: &http.Client{Timeout: time.Second}, Address: "http://127.0.0.1:1"}
	if _, err := bot.Send(context.Background(), Message{}); err == nil || strings.Contains(err.Error(), "secret") {
		t.Errorf("the error is %v", err)
	}
	hook := &Webhook{URL: "http://127.0.0.1:1/secret", HTTP: &http.Client{Timeout: time.Second}, Now: time.Now}
	if _, err := hook.Send(context.Background(), Message{}); err == nil || strings.Contains(err.Error(), "secret") {
		t.Errorf("the error is %v", err)
	}
}

func TestWebhook(t *testing.T) {
	status := http.StatusNoContent
	var signature, body string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		signature, body = r.Header.Get("X-Vigil-Signature"), string(raw)
		w.WriteHeader(status)
	}))
	defer server.Close()
	hook := &Webhook{URL: server.URL, Secret: "s", HTTP: server.Client(), Now: func() time.Time { return start }}
	if _, err := hook.Send(context.Background(), Message{Text: "x", Key: "k", Level: "page"}); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(signature, "sha256=") || !strings.Contains(body, `"key":"k"`) {
		t.Errorf("sent %s signed %s", body, signature)
	}
	status = http.StatusGone
	if _, err := hook.Send(context.Background(), Message{}); !isRefused(err) {
		t.Errorf("a refusal is %v", err)
	}
	status = http.StatusBadGateway
	if _, err := hook.Send(context.Background(), Message{}); err == nil || isRefused(err) {
		t.Errorf("a failure is %v", err)
	}
}

func TestBackoffGrowsAndStops(t *testing.T) {
	failed := errors.New("x")
	if a, b := Backoff(1, failed), Backoff(2, failed); a >= b {
		t.Errorf("%s, then %s", a, b)
	}
	if got := Backoff(1000, failed); got != 10*time.Minute {
		t.Errorf("after a thousand tries it waits %s", got)
	}
	if got := Backoff(1, &Later{After: 3 * time.Second}); got != 3*time.Second {
		t.Errorf("told to wait, it waits %s", got)
	}
}
