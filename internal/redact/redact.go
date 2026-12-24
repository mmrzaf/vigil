// Package redact removes secrets from text before it is kept. What a program
// was called with is worth recording; the password it was given is not.
package redact

import (
	"regexp"
	"strings"
)

const mark = "[hidden]"

// secretName matches the name of something that holds a secret.
const secretName = `[A-Za-z0-9_.-]*(?:pass(?:word|wd|phrase)?|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|credentials?|auth(?:orization)?|cookie|dsn)[A-Za-z0-9_.-]*` //nolint:gosec // A pattern, not a secret.

var (
	assigned = regexp.MustCompile(`(?i)(` + secretName + `)(\s*[=:]\s*)("[^"]*"|'[^']*'|[^\s"',;&|]+)`)
	flagged  = regexp.MustCompile(`(?i)(--?` + secretName + `)(\s+)("[^"]*"|'[^']*'|[^\s-][^\s]*)`)
	userinfo = regexp.MustCompile(`([A-Za-z][A-Za-z0-9+.-]*://[^\s:/@]*):[^\s@]*@`)
	bearer   = regexp.MustCompile(`(?i)\b(bearer|basic|digest)\s+[A-Za-z0-9._~+/=-]{6,}`)
	// Short options that take a password without a space.
	attached = regexp.MustCompile(`(?i)\b(mysql|mysqldump|mariadb|mysqladmin|sshpass|smbclient)\b([^|;&]*?\s-p)([^\s|;&]+)`)
	// The well-known shapes of keys and tokens.
	shapes = regexp.MustCompile(`\b(?:` +
		`gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{15,}|` +
		`sk-[A-Za-z0-9_-]{16,}|xox[abprs]-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{30,}|` +
		`eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*|[0-9]{8,10}:[A-Za-z0-9_-]{35}` +
		`)`)
	block = regexp.MustCompile(`(?s)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)`)
	// Anything long and random enough to be a key, unless it is a digest that
	// says what it is.
	random = regexp.MustCompile(`(^|[^A-Za-z0-9:_/+-])([A-Za-z0-9+/_-]{40,}={0,2})($|[^A-Za-z0-9_/+-])`)
)

// Text removes secrets from a line of text.
func Text(text string) string {
	text = block.ReplaceAllString(text, mark)
	text = userinfo.ReplaceAllString(text, "$1:"+mark+"@")
	text = shapes.ReplaceAllString(text, mark)
	text = bearer.ReplaceAllString(text, "$1 "+mark)
	text = attached.ReplaceAllString(text, "$1$2"+mark)
	text = assigned.ReplaceAllStringFunc(text, func(found string) string {
		parts := assigned.FindStringSubmatch(found)
		// In a sudo rule these are words of the rule.
		if parts[1] == "NOPASSWD" || parts[1] == "PASSWD" {
			return found
		}
		return parts[1] + parts[2] + mark
	})
	text = flagged.ReplaceAllString(text, "$1$2"+mark)
	return random.ReplaceAllStringFunc(text, func(found string) string {
		parts := random.FindStringSubmatch(found)
		if isPath(parts[2]) || !isMixed(parts[2]) {
			return found
		}
		return parts[1] + mark + parts[3]
	})
}

// isPath reports whether text reads like a path and not like base64.
func isPath(text string) bool {
	pieces := strings.Split(text, "/")
	if len(pieces) < 2 {
		return false
	}
	for _, piece := range pieces {
		if len(piece) >= 40 {
			return false
		}
	}
	return true
}

// isMixed reports whether text has letters and digits, as keys do and long
// words do not.
func isMixed(text string) bool {
	return strings.ContainsAny(text, "0123456789") && strings.ContainsAny(strings.ToLower(text), "abcdefghijklmnopqrstuvwxyz")
}

// Args removes secrets from a program's arguments, including one that is an
// argument of its own after the option that names it.
func Args(args []string) []string {
	clean := make([]string, len(args))
	hide := false
	for i, arg := range args {
		switch {
		case hide && !strings.HasPrefix(arg, "-"):
			clean[i] = mark
		default:
			clean[i] = Text(arg)
		}
		hide = option.MatchString(arg)
	}
	if len(args) > 1 && attachedPrograms[base(args[0])] {
		for i, arg := range args[1:] {
			if strings.HasPrefix(arg, "-p") && len(arg) > 2 && !strings.HasPrefix(arg, "--") {
				clean[i+1] = "-p" + mark
			}
		}
	}
	return clean
}

var (
	option           = regexp.MustCompile(`(?i)^--?` + secretName + `$`)
	attachedPrograms = map[string]bool{"mysql": true, "mysqldump": true, "mariadb": true, "mysqladmin": true, "sshpass": true}
)

func base(path string) string { return path[strings.LastIndexByte(path, '/')+1:] }
