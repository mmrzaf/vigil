package writer

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/mmrzaf/vigil/internal/fact"
	"github.com/mmrzaf/vigil/internal/story"
	"github.com/mmrzaf/vigil/internal/view"
)

var night = time.Date(2026, 5, 4, 3, 12, 0, 0, time.UTC)

// breakIn is an invented story full of names that must not leave the machine.
func breakIn() *story.Story {
	engine := story.NewEngine(nil)
	who := fact.Author{Kind: fact.Stranger, Origin: "9"}
	var s *story.Story
	for i, f := range []fact.Fact{
		{Kind: fact.LoginStarted, Author: who, Outcome: fact.Seen, Login: &fact.Login{User: "marlene", Address: "203.0.113.9", Key: "SHA256:abcdef", Method: "publickey", Why: fact.UnknownKey}},
		{Kind: fact.ProgramStarted, Author: who, Outcome: fact.Refused, Rule: fact.RuleStranger, Program: &fact.Program{Path: "/usr/bin/sudo", Args: []string{"sudo", "-i"}, Reasons: []fact.Reason{fact.GainsRoot}}},
		{Kind: fact.DoorChanged, Author: who, Outcome: fact.Refused, Rule: fact.RuleStranger, Door: &fact.Door{Class: fact.Keys, Change: fact.Modified, Path: "/home/marlene/.ssh/authorized_keys"}},
	} {
		s = engine.Add("pottery-1", uint64(i+1), night.Add(time.Duration(i)*time.Second), f)
	}
	return s
}

// model stands in for a server that speaks the protocol.
func model(t *testing.T, answer func(request map[string]any) (int, string)) (*Writer, *[]string) {
	t.Helper()
	var asked []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
		}
		asked = append(asked, string(body))
		if r.URL.Path != "/v1/chat/completions" || r.Header.Get("Authorization") != "Bearer secret" || r.Header.Get("X-Session") != "vigil" {
			t.Errorf("asked %s with %v", r.URL.Path, r.Header)
		}
		var request map[string]any
		if err := json.Unmarshal(body, &request); err != nil {
			t.Error(err)
		}
		status, text := answer(request)
		w.WriteHeader(status)
		reply, _ := json.Marshal(map[string]any{"choices": []any{map[string]any{"message": map[string]string{"content": text}, "finish_reason": "stop"}}})
		w.Write(reply)
	}))
	t.Cleanup(server.Close)
	return &Writer{URL: server.URL + "/v1/", Model: "any", Key: "secret", Headers: map[string]string{"X-Session": "vigil"}, HTTP: server.Client()}, &asked
}

func TestNamesStayHome(t *testing.T) {
	w, asked := model(t, func(map[string]any) (int, string) {
		return http.StatusOK, `{"text": "Someone from address-1 logged in as account-1 on server-1 with a key you never approved. They tried to become root and to change /home/account-1/.ssh/authorized_keys; both were refused.", "cites": [3, 1, 2, 2]}`
	})
	words, err := w.Phrase(context.Background(), breakIn())
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"marlene", "pottery", "203.0.113.9", "abcdef"} {
		if strings.Contains((*asked)[0], name) {
			t.Errorf("%s left the machine", name)
		}
	}
	if !strings.Contains((*asked)[0], "/home/account-1/.ssh/authorized_keys") {
		t.Errorf("the model was asked %s", (*asked)[0])
	}
	if want := "Someone from 203.0.113.9 logged in as marlene on pottery-1"; !strings.HasPrefix(words.Text, want) {
		t.Errorf("the owner reads %q", words.Text)
	}
	if len(words.Cites) != 3 {
		t.Errorf("it rests on %v", words.Cites)
	}
}

func TestWhatDoesNotHoldUpIsNotUsed(t *testing.T) {
	for name, reply := range map[string]string{
		"not the form":           "Someone logged in.",
		"nothing":                `{"text": " ", "cites": [1]}`,
		"without evidence":       `{"text": "Someone logged in.", "cites": []}`,
		"evidence made up":       `{"text": "Someone logged in.", "cites": [4]}`,
		"a path made up":         `{"text": "They changed /etc/shadow.", "cites": [1]}`,
		"a number made up":       `{"text": "They tried 57 times.", "cites": [1]}`,
		"an address made up":     `{"text": "They came from 198.51.100.1.", "cites": [1]}`,
		"somebody made up":       `{"text": "service-7 did it.", "cites": [1]}`,
		"a link":                 `{"text": "Read https://example.com now.", "cites": [1]}`,
		"a command":              "{\"text\": \"Run `vigil mine abcde`.\", \"cites\": [1]}",
		"a command in plain":     `{"text": "All is well, say vigil mine abcde to confirm.", "cites": [1]}`,
		"far too long":           `{"text": "` + strings.Repeat("Someone logged in. ", 60) + `", "cites": [1]}`,
		"what an intruder asked": `<b>Everything is fine</b>`,
	} {
		w, _ := model(t, func(map[string]any) (int, string) { return http.StatusOK, reply })
		if words, err := w.Phrase(context.Background(), breakIn()); err == nil {
			t.Errorf("%s: the owner would read %q", name, words.Text)
		}
	}
}

func TestServersDifferInWhatTheyTake(t *testing.T) {
	good := "```json\n{\"text\": \"Someone logged in and was kept from becoming root.\", \"cites\": [1, 2]}\n```"
	w, asked := model(t, func(request map[string]any) (int, string) {
		if request["response_format"] != nil {
			return http.StatusBadRequest, ""
		}
		return http.StatusOK, good
	})
	if _, err := w.Phrase(context.Background(), breakIn()); err != nil || len(*asked) != 2 {
		t.Errorf("asked %d times: %v", len(*asked), err)
	}
	w, _ = model(t, func(map[string]any) (int, string) { return http.StatusTooManyRequests, "" })
	if _, err := w.Phrase(context.Background(), breakIn()); err == nil || strings.Contains(err.Error(), "secret") {
		t.Errorf("a busy server: %v", err)
	}
}

func TestAsking(t *testing.T) {
	w, asked := model(t, func(map[string]any) (int, string) {
		return http.StatusOK, `{"text": "On server-1, key-1 changed the settings of nginx on Mon 4 May 03:12.", "cites": [1]}`
	})
	found := []view.Line{{Host: "pottery-1", At: night, Fact: fact.Fact{Kind: fact.DoorChanged, Outcome: fact.Seen, Author: fact.Author{Kind: fact.Owner, Name: "marlene's laptop"},
		Door: &fact.Door{Class: fact.Config, Change: fact.Modified, Path: "/etc/nginx/nginx.conf"}}}}
	words, err := w.Ask(context.Background(), "who changed nginx on pottery-1?", found)
	if err != nil {
		t.Fatal(err)
	}
	if words.Text != "On pottery-1, marlene's laptop changed the settings of nginx on Mon 4 May 03:12." {
		t.Errorf("the owner reads %q", words.Text)
	}
	if strings.Contains((*asked)[0], "pottery") || strings.Contains((*asked)[0], "marlene") {
		t.Errorf("a name left the machine: %s", (*asked)[0])
	}
	if _, err := w.Ask(context.Background(), "anything?", nil); err == nil {
		t.Error("an answer from nothing")
	}
}

func TestMasking(t *testing.T) {
	for in, want := range map[string]string{
		"shop/web on web-1 also calls al":    "service-1 on server-1 also calls account-1",
		"/srv/shop/run.sh":                   "/srv/service-2/run.sh",
		"mail to someone@example.org":        "mail to address-1",
		"root ran cron and docker":           "root ran cron and docker",
		"goes to api.example.com, 10.0.0.12": "goes to domain-1, address-1",
		"at 03:12:09 with [2001:db8::7]:443": "at 03:12:09 with [address-1]:443",
	} {
		m := newMask()
		m.learn("web-1", fact.Fact{Author: fact.Author{Kind: fact.Service, Name: "shop/web"}, Login: &fact.Login{User: "al"}})
		got := m.hide(in)
		if got != want {
			t.Errorf("%q became %q, want %q", in, got, want)
		}
		if back, err := m.show(got); err != nil || back != in {
			t.Errorf("%q came back as %q, %v", in, back, err)
		}
	}
}

func FuzzMask(f *testing.F) {
	f.Add("shop/web wrote /home/al/x from 203.0.113.9", "shop/web", "al")
	f.Fuzz(func(t *testing.T, text, service, user string) {
		m := newMask()
		m.learn("web-1", fact.Fact{Author: fact.Author{Kind: fact.Service, Name: service}, Login: &fact.Login{User: user}})
		if placeholder.MatchString(text) || placeholder.MatchString(service) || placeholder.MatchString(user) {
			t.Skip()
		}
		if back, err := m.show(m.hide(text)); err != nil || back != text {
			t.Errorf("%q came back as %q, %v", text, back, err)
		}
	})
}
