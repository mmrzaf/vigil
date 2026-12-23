package config

import (
	"crypto/ed25519"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mmrzaf/vigil/internal/identity"
)

func owner(t *testing.T) string {
	t.Helper()
	key, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	return string(identity.Of(key))
}

func load(t *testing.T, settings, env string, mode os.FileMode) (Config, error) {
	t.Helper()
	folder := t.TempDir()
	if err := os.WriteFile(filepath.Join(folder, "vigil.toml"), []byte(settings), 0o644); err != nil {
		t.Fatal(err)
	}
	if env != "" {
		if err := os.WriteFile(filepath.Join(folder, "env"), []byte(env), mode); err != nil {
			t.Fatal(err)
		}
	}
	return Load(folder, func(string) string { return "" })
}

func TestDefaults(t *testing.T) {
	c, err := load(t, `owner = "`+owner(t)+`"`, "", 0)
	if err != nil {
		t.Fatal(err)
	}
	if c.DigestAt != 8*time.Hour || c.Keep != 180*24*time.Hour || c.Zone == nil {
		t.Errorf("got %+v", c)
	}
}

func TestEverything(t *testing.T) {
	c, err := load(t, `
name = "web-1"
owner = "`+owner(t)+`"
zone = "Europe/Berlin"
digest = "07:30"
keep = "30d"
proxy = "socks5h://127.0.0.1:1080"
[telegram]
chat = "42"
[model]
url = "https://models.example.com/v1"
name = "small"
headers = { x-session = "vigil" }
[[link]]
name = "db-1"
ssh = "vigil@db-1.example.com"
`, "# secrets\nVIGIL_TELEGRAM_TOKEN=\"abc\"\nVIGIL_MODEL_KEY=k=v\n", 0o640)
	if err != nil {
		t.Fatal(err)
	}
	if c.TelegramToken != "abc" || c.ModelKey != "k=v" || c.DigestAt != 7*time.Hour+30*time.Minute || c.Keep != 30*24*time.Hour ||
		c.Links[0].SSH != "vigil@db-1.example.com" || c.Model.Headers["x-session"] != "vigil" {
		t.Errorf("got %+v", c)
	}
}

func TestMistakesAreExplained(t *testing.T) {
	line := `owner = "` + owner(t) + `"` + "\n"
	for name, c := range map[string]struct {
		settings, env string
		mode          os.FileMode
		want          string
	}{
		"no owner":               {`name = "web-1"`, "", 0, "vigil init"},
		"unknown setting":        {line + `digset = "08:00"`, "", 0, "digset"},
		"not TOML":               {line + `name = `, "", 0, "cannot be read"},
		"bad name":               {line + `name = "Web 1"`, "", 0, "small letters"},
		"bad zone":               {line + `zone = "Mars"`, "", 0, "time zone"},
		"bad time":               {line + `digest = "8am"`, "", 0, "08:00"},
		"too short":              {line + `keep = "1d"`, "", 0, "7d"},
		"chat without token":     {line + "[telegram]\nchat = \"1\"", "", 0, "VIGIL_TELEGRAM_TOKEN"},
		"token without chat":     {line, "VIGIL_TELEGRAM_TOKEN=x", 0o600, "needs a chat"},
		"readable secrets":       {line, "VIGIL_PING_URL=https://example.com", 0o644, "chmod 640"},
		"bad line in secrets":    {line, "VIGIL_PING_URL", 0o600, "line 1"},
		"proxy without scheme":   {line + `proxy = "127.0.0.1:1080"`, "", 0, "proxy"},
		"model without a name":   {line + "[model]\nurl = \"https://x.example.com\"", "", 0, "which model"},
		"link that is an option": {line + "[[link]]\nname = \"a\"\nssh = \"-oProxyCommand=x\"", "", 0, "ssh destination"},
		"the same link twice":    {line + "[[link]]\nname = \"a\"\nssh = \"a\"\n[[link]]\nname = \"a\"\nssh = \"b\"", "", 0, "twice"},
	} {
		_, err := load(t, c.settings, c.env, c.mode)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestErrorsDoNotRepeatSecrets(t *testing.T) {
	_, err := load(t, `owner = "`+owner(t)+`"`, "VIGIL_WEBHOOK_URL=hooks/secret", 0o600)
	if err == nil || strings.Contains(err.Error(), "hooks/secret") {
		t.Errorf("got %v", err)
	}
}
