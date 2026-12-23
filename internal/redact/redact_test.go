package redact

import (
	"slices"
	"strings"
	"testing"
)

// The secrets are put together here so that no scanner takes them for real.
var (
	hex    = strings.Repeat("a1b2c3d4", 8)
	github = "ghp_" + strings.Repeat("Ab1", 12)
	bot    = "123456789:" + strings.Repeat("Ab3-_", 7)
)

func TestSecretsAreRemoved(t *testing.T) {
	for in, secret := range map[string]string{
		"curl -H 'Authorization: Bearer abc.def-ghi' x":     "abc.def-ghi",
		"DB_PASSWORD=hunter2 ./run":                         "hunter2",
		"env API_KEY=\"two words\" run":                     "two words",
		"tool --password hunter2 --verbose":                 "hunter2",
		"tool --password=hunter2":                           "hunter2",
		"tool --db-pass 'my secret' x":                      "my secret",
		"pg_dump postgres://shop:hunter2@db/shop":           "hunter2",
		"mysqldump -u root -phunter2 shop":                  "hunter2",
		"git clone https://x:" + github + "@example.com/a":  github,
		"echo " + github:                                    github,
		"notify " + bot:                                     bot,
		"export K=" + hex:                                   hex,
		"run " + hex + " now":                               hex,
		"-----BEGIN OPENSSH PRIVATE KEY-----\nabc\nx":       "abc",
		"client_secret: hunter2":                            "hunter2",
		"0 3 * * * root RESTIC_PASSWORD=hunter2 restic run": "hunter2",
	} {
		got := Text(in)
		if strings.Contains(got, secret) {
			t.Errorf("%q still shows the secret: %q", in, got)
		}
		if !strings.Contains(got, mark) {
			t.Errorf("%q does not say that something is hidden: %q", in, got)
		}
	}
}

func TestOrdinaryTextStays(t *testing.T) {
	for _, text := range []string{
		"/usr/bin/convert in.png -resize 50% out.png",
		"docker compose -p shop up -d",
		"deploy ALL=(ALL) NOPASSWD: /usr/bin/systemctl",
		"ExecStart=/usr/local/bin/shop serve --port 8080",
		"image sha256:" + hex,
		"SHA256:" + strings.Repeat("Ab1+", 10) + "abc",
		"/srv/apps/shop/releases/2026-05-04T10-00-00Z/public/assets/images",
		"systemctl restart nginx",
		"ssh -p 9011 deploy@web-1",
		"https://example.com/path?page=2",
		"supercalifragilisticexpialidocious_and_some_more_words",
	} {
		if got := Text(text); got != text {
			t.Errorf("%q became %q", text, got)
		}
	}
}

func TestArgs(t *testing.T) {
	for _, c := range []struct{ in, want []string }{
		{[]string{"tool", "--token", "hunter2", "go"}, []string{"tool", "--token", mark, "go"}},
		{[]string{"tool", "--token", "--quiet"}, []string{"tool", "--token", "--quiet"}},
		{[]string{"/usr/bin/mysql", "-phunter2", "-uroot"}, []string{"/usr/bin/mysql", "-p" + mark, "-uroot"}},
		{[]string{"ssh", "-p9011", "web-1"}, []string{"ssh", "-p9011", "web-1"}},
		{[]string{"sh", "-c", "PASSWORD=x run"}, []string{"sh", "-c", "PASSWORD=" + mark + " run"}},
		{nil, []string{}},
	} {
		if got := Args(c.in); !slices.Equal(got, c.want) {
			t.Errorf("%q became %q, want %q", c.in, got, c.want)
		}
	}
}

func FuzzText(f *testing.F) {
	f.Add("a=b --password x postgres://a:b@c")
	f.Fuzz(func(t *testing.T, text string) { Text(text) })
}
