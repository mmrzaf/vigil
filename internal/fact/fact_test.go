package fact

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestRoundTrip(t *testing.T) {
	want := Fact{
		Kind: DoorChanged, Outcome: Seen,
		Author: Author{Kind: Owner, Name: "laptop", Origin: "login:1"},
		Door:   &Door{Class: Keys, Change: Modified, Path: "/root/.ssh/authorized_keys"},
	}
	body, err := want.Encode()
	if err != nil {
		t.Fatal(err)
	}
	got, err := Decode(body)
	if err != nil {
		t.Fatal(err)
	}
	if got.Door.Path != want.Door.Path || got.Author != want.Author || got.Kind != want.Kind {
		t.Errorf("got %+v", got)
	}
}

func TestRefusesAFactWithoutKindOrAuthor(t *testing.T) {
	for _, body := range []string{`{}`, `{"kind":"door.changed"}`, `{"author":{"kind":"owner"}}`, `[]`, `x`} {
		if _, err := Decode([]byte(body)); err == nil {
			t.Errorf("accepted %s", body)
		}
	}
}

func TestLongTextIsCutAndNotRefused(t *testing.T) {
	f := Fact{Kind: LoginStarted, Author: Author{Kind: Stranger, Name: strings.Repeat("é", 5000)}}
	body, err := f.Encode()
	if err != nil {
		t.Fatal(err)
	}
	got, err := Decode(body)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Author.Name) > maxText || !utf8.ValidString(got.Author.Name) {
		t.Errorf("name has %d bytes, valid: %v", len(got.Author.Name), utf8.ValidString(got.Author.Name))
	}
}

func TestPlainShowsWhatWouldBeObeyed(t *testing.T) {
	for in, want := range map[string]string{
		"ordinary/path é":         "ordinary/path é",
		"\x1b[2Jcleared":          "�[2Jcleared",
		"a\u202egpj.exe":          "a�gpj.exe",
		"two\nlines":              "two�lines",
		"zero\u200bwidth":         "zero�width",
		string([]byte{'a', 0xff}): "a�",
	} {
		if got := Plain(in); got != want {
			t.Errorf("Plain(%q) = %q, want %q", in, got, want)
		}
	}
}

func FuzzDecode(f *testing.F) {
	f.Add([]byte(`{"kind":"door.changed","author":{"kind":"owner"},"door":{"class":"keys","change":"added","path":"/x"}}`))
	f.Fuzz(func(t *testing.T, body []byte) {
		fact, err := Decode(body)
		if err != nil {
			return
		}
		if _, err := fact.Encode(); err != nil && len(body) < maxBody/8 {
			t.Fatalf("a decoded fact cannot be encoded: %v", err)
		}
	})
}

func TestEncodingLeavesTheFactAlone(t *testing.T) {
	long := strings.Repeat("x", 3*maxText)
	login := &Login{User: long}
	body, err := Fact{Kind: LoginStarted, Author: Author{Kind: Owner}, Login: login}.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if login.User != long {
		t.Error("encoding cut what the caller holds")
	}
	if back, err := Decode(body); err != nil || len(back.Login.User) > maxText {
		t.Errorf("the journal holds %d letters, %v", len(back.Login.User), err)
	}
}
