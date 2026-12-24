// Package config reads the settings of a node. A host works without most of
// them; what they protect is found, not listed.
package config

import (
	"bufio"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/pelletier/go-toml/v2"

	"github.com/mmrzaf/vigil/internal/identity"
)

// Settings are what a person writes in vigil.toml. Secrets are not among
// them: they come from the environment or the file "env" beside it.
type Settings struct {
	// Name is the host's name. The owner's laptop has none.
	Name string `toml:"name"`
	// Owner is the owner's public key, as `vigil init` prints it.
	Owner identity.ID `toml:"owner"`
	// Zone is the time zone messages use.
	Zone string `toml:"zone"`
	// Digest is when the daily digest is sent, or "off".
	Digest string `toml:"digest"`
	// Keep is how long journals are kept: "180d".
	Keep string `toml:"keep"`
	// SSHConfig is a configuration file for ssh, if not the usual one.
	SSHConfig string `toml:"ssh_config"`
	// Proxy is what messages and the model are reached through.
	Proxy string `toml:"proxy"`

	// ArchiveSources is a file with apt sources to compare hosts with, if not
	// this machine's own.
	ArchiveSources string `toml:"archive_sources"`

	Telegram struct {
		Chat string `toml:"chat"`
	} `toml:"telegram"`
	Model struct {
		URL     string            `toml:"url"`
		Name    string            `toml:"name"`
		Headers map[string]string `toml:"headers"`
	} `toml:"model"`
	Links []Link `toml:"link"`
}

// Link is another node to dial.
type Link struct {
	Name string `toml:"name"`
	// SSH is the destination as ssh takes it. Ports, proxies and keys belong
	// in the ssh configuration.
	SSH string `toml:"ssh"`
}

// Secrets come from the environment.
type Secrets struct {
	TelegramToken string
	WebhookURL    string
	WebhookSecret string
	ModelKey      string
	PingURL       string
}

// Config is checked settings with every default filled in.
type Config struct {
	Settings
	Secrets
	Zone *time.Location
	// DigestAt is the time of day of the digest, or negative for none.
	DigestAt time.Duration
	Keep     time.Duration
}

const (
	defaultKeep   = 180 * 24 * time.Hour
	defaultDigest = 8 * time.Hour
)

// Load reads the settings in a folder. getenv is where secrets are looked up
// first.
func Load(folder string, getenv func(string) string) (Config, error) {
	path := filepath.Join(folder, "vigil.toml")
	file, err := os.Open(path)
	if err != nil {
		return Config{}, fmt.Errorf("read the settings: %w", err)
	}
	defer file.Close()
	var c Config
	decoder := toml.NewDecoder(file)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&c.Settings); err != nil {
		var unknown *toml.StrictMissingError
		if errors.As(err, &unknown) {
			return Config{}, fmt.Errorf("%s has settings that do not exist:\n%s", path, unknown.String())
		}
		var wrong *toml.DecodeError
		if errors.As(err, &wrong) {
			return Config{}, fmt.Errorf("%s cannot be read:\n%s", path, wrong.String())
		}
		return Config{}, fmt.Errorf("read %s: %w", path, err)
	}
	fromFile, err := readEnv(filepath.Join(folder, "env"))
	if err != nil {
		return Config{}, err
	}
	secret := func(name string) string {
		if value := getenv(name); value != "" {
			return value
		}
		return fromFile[name]
	}
	c.Secrets = Secrets{
		TelegramToken: secret("VIGIL_TELEGRAM_TOKEN"), WebhookURL: secret("VIGIL_WEBHOOK_URL"), WebhookSecret: secret("VIGIL_WEBHOOK_SECRET"),
		ModelKey: secret("VIGIL_MODEL_KEY"), PingURL: secret("VIGIL_PING_URL"),
	}
	if err := c.check(); err != nil {
		return Config{}, fmt.Errorf("%s: %w", path, err)
	}
	return c, nil
}

// readEnv reads NAME=value lines. The file must be closed to others, because
// it holds secrets.
func readEnv(path string) (map[string]string, error) {
	file, err := os.Open(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read the secrets: %w", err)
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, fmt.Errorf("read the secrets: %w", err)
	}
	if info.Mode().Perm()&0o007 != 0 {
		return nil, fmt.Errorf("%s can be read by everyone; run: chmod 640 %s", path, path)
	}
	values := map[string]string{}
	lines := bufio.NewScanner(file)
	for number := 1; lines.Scan(); number++ {
		line := strings.TrimSpace(lines.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		name, value, ok := strings.Cut(line, "=")
		if !ok {
			return nil, fmt.Errorf("%s, line %d: expected NAME=value", path, number)
		}
		values[strings.TrimSpace(name)] = strings.Trim(strings.TrimSpace(value), `"'`)
	}
	return values, lines.Err()
}

var (
	hostName    = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{0,62}$`)
	destination = regexp.MustCompile(`^(?:ssh://)?[A-Za-z0-9_][A-Za-z0-9_.@:\[\]-]*$`)
)

func (c *Config) check() error {
	if c.Name != "" && !hostName.MatchString(c.Name) {
		return fmt.Errorf("name: %q may hold small letters, digits, dots and dashes", c.Name)
	}
	if _, err := c.Owner.Key(); err != nil {
		return errors.New("owner: put in the line that `vigil init` printed on your laptop")
	}
	if c.ArchiveSources != "" && !filepath.IsAbs(c.ArchiveSources) {
		return errors.New("archive_sources: give the full path of the file")
	}
	var err error
	if c.Zone, err = time.LoadLocation(orElse(c.Settings.Zone, "Local")); err != nil {
		return fmt.Errorf("zone: %q is not a time zone, such as Europe/Berlin", c.Settings.Zone)
	}
	if c.DigestAt, err = parseTime(c.Digest); err != nil {
		return fmt.Errorf("digest: %w", err)
	}
	if c.Keep, err = parseKeep(c.Settings.Keep); err != nil {
		return fmt.Errorf("keep: %w", err)
	}
	if c.Proxy != "" {
		if err := checkURL(c.Proxy, "http", "https", "socks5", "socks5h"); err != nil {
			return fmt.Errorf("proxy: %w", err)
		}
	}
	if (c.Telegram.Chat == "") != (c.TelegramToken == "") {
		return errors.New("telegram: a chat needs VIGIL_TELEGRAM_TOKEN in the file env, and the token needs a chat")
	}
	for name, address := range map[string]string{"VIGIL_WEBHOOK_URL": c.WebhookURL, "VIGIL_PING_URL": c.PingURL} {
		if address != "" {
			if err := checkURL(address, "http", "https"); err != nil {
				return fmt.Errorf("%s: %w", name, err)
			}
		}
	}
	if c.Model.URL != "" {
		if err := checkURL(c.Model.URL, "http", "https"); err != nil {
			return fmt.Errorf("model: url: %w", err)
		}
		if c.Model.Name == "" {
			return errors.New("model: name: say which model to use")
		}
	}
	seen := map[string]bool{}
	for _, link := range c.Links {
		if !hostName.MatchString(link.Name) || seen[link.Name] {
			return fmt.Errorf("link: %q is not a name, or is there twice", link.Name)
		}
		seen[link.Name] = true
		// It becomes an argument of ssh, which would take a dash for an
		// option.
		if !destination.MatchString(link.SSH) {
			return fmt.Errorf("link %s: %q is not an ssh destination", link.Name, link.SSH)
		}
	}
	return nil
}

func orElse(value, other string) string {
	if value == "" {
		return other
	}
	return value
}

func checkURL(text string, schemes ...string) error {
	parsed, err := url.Parse(text)
	if err != nil || parsed.Host == "" {
		// The address may hold a secret, so it is not repeated.
		return errors.New("not a complete address")
	}
	for _, scheme := range schemes {
		if parsed.Scheme == scheme {
			return nil
		}
	}
	return fmt.Errorf("the address has to begin with %s://", strings.Join(schemes, ":// or "))
}

func parseTime(text string) (time.Duration, error) {
	switch text {
	case "":
		return defaultDigest, nil
	case "off":
		return -1, nil
	}
	at, err := time.Parse("15:04", text)
	if err != nil {
		return 0, fmt.Errorf("%q is not a time such as 08:00, or off", text)
	}
	return time.Duration(at.Hour())*time.Hour + time.Duration(at.Minute())*time.Minute, nil
}

func parseKeep(text string) (time.Duration, error) {
	if text == "" {
		return defaultKeep, nil
	}
	days, err := strconv.Atoi(strings.TrimSuffix(text, "d"))
	if err != nil || !strings.HasSuffix(text, "d") || days < 7 || days > 3650 {
		return 0, fmt.Errorf("%q is not a number of days from 7d to 3650d", text)
	}
	return time.Duration(days) * 24 * time.Hour, nil
}
