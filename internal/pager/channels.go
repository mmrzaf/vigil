// Package pager sends messages and decides which node sends them.
package pager

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Message is what a channel sends.
type Message struct {
	Text string `json:"text"`
	// Silent messages arrive without a sound.
	Silent bool `json:"silent"`
	// Key, Host and Level are for channels that machines read.
	Key   string `json:"key"`
	Host  string `json:"host,omitempty"`
	Level string `json:"level"`
}

// Channel is a way to reach the owner.
type Channel interface {
	Name() string
	// Send sends a message and returns what is needed to change it later, or
	// nothing if it cannot be changed.
	Send(ctx context.Context, m Message) (ref string, err error)
	Edit(ctx context.Context, ref string, m Message) error
}

// Refused is an error that trying again does not help.
type Refused struct{ Why string }

func (r *Refused) Error() string { return r.Why }

// Later is an error that says when to try again.
type Later struct{ After time.Duration }

func (l *Later) Error() string { return "asked to wait " + l.After.String() }

const (
	sendTimeout = 15 * time.Second
	maxReply    = 1 << 20
	// telegramLimit is the longest message Telegram takes, in characters.
	telegramLimit = 4096
)

// Client returns an HTTP client for messages, going through a proxy if one is
// given: http://, socks5:// or socks5h://.
func Client(proxy string) (*http.Client, error) {
	transport := &http.Transport{
		MaxIdleConns: 4, IdleConnTimeout: time.Minute, TLSHandshakeTimeout: 10 * time.Second, ResponseHeaderTimeout: sendTimeout,
	}
	if proxy != "" {
		through, err := url.Parse(proxy)
		if err != nil {
			return nil, errors.New("the proxy is not a valid address")
		}
		transport.Proxy = http.ProxyURL(through)
	}
	return &http.Client{Transport: transport, Timeout: sendTimeout}, nil
}

// plainError keeps the address out of an error. It holds the bot's token.
func plainError(err error) error {
	var failed *url.Error
	if errors.As(err, &failed) {
		return failed.Err
	}
	return err
}

// Telegram sends to a chat through a bot.
type Telegram struct {
	Token string
	Chat  string
	HTTP  *http.Client
	// Address is the Bot API's; the public one unless set.
	Address string
}

// Name implements Channel.
func (t *Telegram) Name() string { return "telegram" }

type telegramReply struct {
	OK          bool   `json:"ok"`
	Code        int    `json:"error_code"`
	Description string `json:"description"`
	Result      struct {
		MessageID int64 `json:"message_id"`
	} `json:"result"`
	Parameters struct {
		RetryAfter int `json:"retry_after"`
	} `json:"parameters"`
}

func (t *Telegram) call(ctx context.Context, method string, body map[string]any) (telegramReply, error) {
	address := t.Address
	if address == "" {
		address = "https://api.telegram.org"
	}
	encoded, err := json.Marshal(body)
	if err != nil {
		return telegramReply{}, fmt.Errorf("encode a message: %w", err)
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, address+"/bot"+t.Token+"/"+method, bytes.NewReader(encoded))
	if err != nil {
		return telegramReply{}, errors.New("the Telegram token or address is malformed")
	}
	request.Header.Set("Content-Type", "application/json")
	response, err := t.HTTP.Do(request)
	if err != nil {
		return telegramReply{}, fmt.Errorf("reach Telegram: %w", plainError(err))
	}
	defer response.Body.Close()
	var reply telegramReply
	if err := json.NewDecoder(io.LimitReader(response.Body, maxReply)).Decode(&reply); err != nil {
		return telegramReply{}, fmt.Errorf("read Telegram's answer (%s): %w", response.Status, err)
	}
	if reply.OK {
		return reply, nil
	}
	switch {
	case reply.Parameters.RetryAfter > 0:
		return reply, &Later{After: time.Duration(reply.Parameters.RetryAfter) * time.Second}
	case reply.Code == http.StatusUnauthorized, reply.Code == http.StatusForbidden, reply.Code == http.StatusBadRequest, reply.Code == http.StatusNotFound:
		return reply, &Refused{Why: "Telegram refused: " + reply.Description}
	}
	return reply, fmt.Errorf("reach Telegram: %d %s", reply.Code, reply.Description)
}

// Send implements Channel.
func (t *Telegram) Send(ctx context.Context, m Message) (string, error) {
	reply, err := t.call(ctx, "sendMessage", map[string]any{
		"chat_id": t.Chat, "text": cut(m.Text), "disable_notification": m.Silent,
		"link_preview_options": map[string]any{"is_disabled": true},
	})
	if err != nil {
		return "", err
	}
	return strconv.FormatInt(reply.Result.MessageID, 10), nil
}

// Edit implements Channel.
func (t *Telegram) Edit(ctx context.Context, ref string, m Message) error {
	id, err := strconv.ParseInt(ref, 10, 64)
	if err != nil {
		return &Refused{Why: "this message cannot be changed"}
	}
	reply, err := t.call(ctx, "editMessageText", map[string]any{
		"chat_id": t.Chat, "message_id": id, "text": cut(m.Text), "link_preview_options": map[string]any{"is_disabled": true},
	})
	if err != nil && strings.Contains(reply.Description, "message is not modified") {
		return nil
	}
	return err
}

func cut(text string) string {
	runes := []rune(text)
	if len(runes) <= telegramLimit {
		return text
	}
	return string(runes[:telegramLimit-1]) + "…"
}

// Webhook posts messages as JSON to an address.
type Webhook struct {
	URL string
	// Secret signs each message, so that the receiver can tell it is genuine.
	Secret string
	HTTP   *http.Client
	Now    func() time.Time
}

// Name implements Channel.
func (w *Webhook) Name() string { return "webhook" }

// Send implements Channel.
func (w *Webhook) Send(ctx context.Context, m Message) (string, error) {
	return "", w.post(ctx, m)
}

// Edit implements Channel. A changed message is posted again with its key.
func (w *Webhook) Edit(ctx context.Context, _ string, m Message) error { return w.post(ctx, m) }

func (w *Webhook) post(ctx context.Context, m Message) error {
	body, err := json.Marshal(m)
	if err != nil {
		return fmt.Errorf("encode a message: %w", err)
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, w.URL, bytes.NewReader(body))
	if err != nil {
		return errors.New("the webhook's address is malformed")
	}
	request.Header.Set("Content-Type", "application/json")
	if w.Secret != "" {
		at := strconv.FormatInt(w.Now().Unix(), 10)
		mac := hmac.New(sha256.New, []byte(w.Secret))
		mac.Write([]byte(at + "."))
		mac.Write(body)
		request.Header.Set("X-Vigil-Timestamp", at)
		request.Header.Set("X-Vigil-Signature", "sha256="+hex.EncodeToString(mac.Sum(nil)))
	}
	response, err := w.HTTP.Do(request)
	if err != nil {
		return fmt.Errorf("reach the webhook: %w", plainError(err))
	}
	defer response.Body.Close()
	if _, err := io.Copy(io.Discard, io.LimitReader(response.Body, maxReply)); err != nil {
		return fmt.Errorf("read the webhook's answer: %w", err)
	}
	switch {
	case response.StatusCode < 300:
		return nil
	case response.StatusCode == http.StatusTooManyRequests:
		seconds, err := strconv.Atoi(response.Header.Get("Retry-After"))
		if err != nil || seconds <= 0 {
			seconds = 60
		}
		return &Later{After: time.Duration(seconds) * time.Second}
	case response.StatusCode >= 400 && response.StatusCode < 500:
		return &Refused{Why: "the webhook refused: " + response.Status}
	}
	return fmt.Errorf("reach the webhook: %s", response.Status)
}
