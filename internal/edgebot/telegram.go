package edgebot

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/forgepanel/forgepanel/internal/netegress"
)

// telegram.go is the Bot API transport: long-poll getUpdates plus the handful of
// send methods the bot needs. Standard library only, no dependency — the same
// approach as the panel's built-in bot.

const defaultTGBase = "https://api.telegram.org"

type tgClient struct {
	token  string
	base   string
	poll   *http.Client
	send   *http.Client
	offset int64
}

func newTGClient(token string) *tgClient {
	return &tgClient{
		token: token,
		base:  defaultTGBase,
		poll:  netegress.Client(65 * time.Second),
		send:  netegress.Client(20 * time.Second),
	}
}

func (t *tgClient) method(name string) string {
	return t.base + "/bot" + t.token + "/" + name
}

// --- inbound update shapes --------------------------------------------------

type tgFrom struct {
	ID        int64  `json:"id"`
	Username  string `json:"username"`
	FirstName string `json:"first_name"`
	LastName  string `json:"last_name"`
}

func (f tgFrom) displayName() string {
	n := f.FirstName
	if f.LastName != "" {
		n += " " + f.LastName
	}
	return n
}

type tgChat struct {
	ID   int64  `json:"id"`
	Type string `json:"type"` // private, group, supergroup, channel
}

// private reports whether this is a one-to-one chat with the bot. An empty type
// (never sent by Telegram, only by hand-built updates) counts as private.
func (c tgChat) private() bool { return c.Type == "" || c.Type == "private" }

type tgMessage struct {
	MessageID int64   `json:"message_id"`
	From      *tgFrom `json:"from"`
	Chat      tgChat  `json:"chat"`
	Text      string  `json:"text"`
}

type tgCallback struct {
	ID      string     `json:"id"`
	From    tgFrom     `json:"from"`
	Message *tgMessage `json:"message"`
	Data    string     `json:"data"`
}

type tgUpdate struct {
	UpdateID      int64       `json:"update_id"`
	Message       *tgMessage  `json:"message"`
	CallbackQuery *tgCallback `json:"callback_query"`
}

// BotCommand is one entry in the Telegram "/" command menu.
type BotCommand struct {
	Command     string `json:"command"`
	Description string `json:"description"`
}

// SetMyCommands populates the blue "Menu" button and the "/" autocomplete list,
// so a user discovers what the bot can do without reading a wall of help text.
func (t *tgClient) SetMyCommands(ctx context.Context, cmds []BotCommand) error {
	return t.call(ctx, t.send, "setMyCommands", map[string]any{"commands": cmds}, nil)
}

// GetChatMember returns a user's membership status in a chat/channel, one of
// creator, administrator, member, restricted, left, kicked. The bot must be an
// administrator of the chat, or Telegram answers "member list is inaccessible";
// that surfaces as an error so the caller can fail open rather than lock users
// out on a misconfiguration.
func (t *tgClient) GetChatMember(ctx context.Context, chat string, userID int64) (string, error) {
	q := url.Values{}
	q.Set("chat_id", chat)
	q.Set("user_id", strconv.FormatInt(userID, 10))
	var res struct {
		OK     bool `json:"ok"`
		Result struct {
			Status   string `json:"status"`
			IsMember *bool  `json:"is_member"`
		} `json:"result"`
		Description string `json:"description"`
	}
	if err := t.call(ctx, t.send, "getChatMember?"+q.Encode(), nil, &res); err != nil {
		return "", err
	}
	if !res.OK {
		return "", fmt.Errorf("getChatMember: %s", res.Description)
	}
	// A "restricted" member may actually be outside the chat; is_member says which.
	if res.Result.Status == "restricted" && res.Result.IsMember != nil && !*res.Result.IsMember {
		return "left", nil
	}
	return res.Result.Status, nil
}

// GetMe verifies the token and returns the bot's @username.
func (t *tgClient) GetMe(ctx context.Context) (string, error) {
	var res struct {
		OK     bool `json:"ok"`
		Result struct {
			Username string `json:"username"`
		} `json:"result"`
	}
	if err := t.call(ctx, t.send, "getMe", nil, &res); err != nil {
		return "", err
	}
	if !res.OK {
		return "", fmt.Errorf("getMe: telegram rejected the token")
	}
	return res.Result.Username, nil
}

// GetUpdates long-polls for the next batch, advancing the offset.
func (t *tgClient) GetUpdates(ctx context.Context) ([]tgUpdate, error) {
	q := url.Values{}
	q.Set("timeout", "50")
	q.Set("offset", strconv.FormatInt(t.offset, 10))
	q.Set("allowed_updates", `["message","callback_query"]`)
	var res struct {
		OK     bool       `json:"ok"`
		Result []tgUpdate `json:"result"`
	}
	if err := t.call(ctx, t.poll, "getUpdates?"+q.Encode(), nil, &res); err != nil {
		return nil, err
	}
	for _, u := range res.Result {
		if u.UpdateID >= t.offset {
			t.offset = u.UpdateID + 1
		}
	}
	return res.Result, nil
}

// tgMaxText is Telegram's per-message limit, counted in characters.
const tgMaxText = 4096

// splitText cuts s into parts of at most max characters, preferring to break
// after a newline so links and lines stay whole.
func splitText(s string, max int) []string {
	r := []rune(s)
	if len(r) <= max {
		return []string{s}
	}
	var parts []string
	for len(r) > max {
		cut := max
		for i := max - 1; i > max/2; i-- {
			if r[i] == '\n' {
				cut = i + 1
				break
			}
		}
		parts = append(parts, string(r[:cut]))
		r = r[cut:]
	}
	if len(r) > 0 {
		parts = append(parts, string(r))
	}
	return parts
}

// Send delivers one outbound message, with an optional inline keyboard. Text
// over Telegram's limit (a long /config dump, a big subscription list) is sent
// as several messages, with the keyboard on the last one; Telegram would
// otherwise reject the whole message.
func (t *tgClient) Send(ctx context.Context, out Out) error {
	parts := splitText(out.Text, tgMaxText)
	for i, part := range parts {
		o := out
		o.Text = part
		if i < len(parts)-1 {
			o.Buttons = nil
		}
		if err := t.sendOne(ctx, o); err != nil {
			return err
		}
	}
	return nil
}

func (t *tgClient) sendOne(ctx context.Context, out Out) error {
	payload := map[string]any{
		"chat_id":                  out.ChatID,
		"text":                     out.Text,
		"disable_web_page_preview": true,
	}
	if len(out.Buttons) > 0 {
		payload["reply_markup"] = inlineKeyboard(out.Buttons)
	}
	err := t.call(ctx, t.send, "sendMessage", payload, nil)
	if basic, ok := basicButtons(out.Buttons); ok && isBadRequest(err) {
		// Newer button kinds (colour, copy) rejected: resend with plain buttons
		// rather than lose the whole screen.
		payload["reply_markup"] = inlineKeyboard(basic)
		err = t.call(ctx, t.send, "sendMessage", payload, nil)
	}
	return err
}

// inlineKeyboard renders buttons as a Bot API reply_markup.
func inlineKeyboard(buttons [][]Button) map[string]any {
	rows := make([][]map[string]any, 0, len(buttons))
	for _, row := range buttons {
		cells := make([]map[string]any, 0, len(row))
		for _, b := range row {
			cell := map[string]any{"text": b.Text}
			if b.Style != "" {
				cell["style"] = b.Style
			}
			switch {
			case b.URL != "":
				cell["url"] = b.URL
			case b.Copy != "":
				cell["copy_text"] = map[string]string{"text": b.Copy}
			default:
				cell["callback_data"] = b.Data
			}
			cells = append(cells, cell)
		}
		rows = append(rows, cells)
	}
	return map[string]any{"inline_keyboard": rows}
}

// basicButtons strips what older Bot API servers or clients may refuse —
// colours and copy buttons — reporting whether anything changed. The copied
// links are always in the message text as well, so nothing is lost.
func basicButtons(rows [][]Button) ([][]Button, bool) {
	changed := false
	out := make([][]Button, 0, len(rows))
	for _, row := range rows {
		var r []Button
		for _, b := range row {
			if b.Copy != "" {
				changed = true
				continue
			}
			if b.Style != "" {
				b.Style = ""
				changed = true
			}
			r = append(r, b)
		}
		if len(r) > 0 {
			out = append(out, r)
		}
	}
	return out, changed
}

func isBadRequest(err error) bool {
	var api *tgAPIError
	return errors.As(err, &api) && api.Code == 400
}

func notModified(err error) bool {
	var api *tgAPIError
	return errors.As(err, &api) && strings.Contains(api.Description, "message is not modified")
}

// EditMessage replaces a message's text and keyboard in place, so tapping
// through menus updates one screen instead of stacking a new message per tap.
// "message is not modified" (the same screen tapped twice) counts as success.
func (t *tgClient) EditMessage(ctx context.Context, chatID, messageID int64, out Out) error {
	if len([]rune(out.Text)) > tgMaxText {
		return fmt.Errorf("editMessageText: text too long to edit in place")
	}
	payload := map[string]any{
		"chat_id": chatID, "message_id": messageID, "text": out.Text,
		"disable_web_page_preview": true,
	}
	if len(out.Buttons) > 0 {
		payload["reply_markup"] = inlineKeyboard(out.Buttons)
	}
	err := t.call(ctx, t.send, "editMessageText", payload, nil)
	if basic, ok := basicButtons(out.Buttons); ok && isBadRequest(err) && !notModified(err) {
		payload["reply_markup"] = inlineKeyboard(basic)
		err = t.call(ctx, t.send, "editMessageText", payload, nil)
	}
	var api *tgAPIError
	if errors.As(err, &api) && strings.Contains(api.Description, "message is not modified") {
		return nil
	}
	return err
}

// AnswerCallback dismisses the loading spinner on a tapped inline button.
func (t *tgClient) AnswerCallback(ctx context.Context, id, text string) error {
	return t.call(ctx, t.send, "answerCallbackQuery", map[string]any{
		"callback_query_id": id, "text": text,
	}, nil)
}

// DeleteMessage removes a message — used to scrub a /cf credential from history.
func (t *tgClient) DeleteMessage(ctx context.Context, chatID, messageID int64) error {
	return t.call(ctx, t.send, "deleteMessage", map[string]any{
		"chat_id": chatID, "message_id": messageID,
	}, nil)
}

// tgAPIError is a Bot API reply with ok:false: 401 (token revoked), 409 (another
// poller or a webhook), 429 (flood control, with retry_after), 400, … These used
// to decode as an empty success, so the poll loop spun with nothing logged.
type tgAPIError struct {
	Method      string
	Code        int
	Description string
	RetryAfter  int // seconds, from parameters.retry_after on a 429
}

// Error keeps the historical "<method>: <description>" shape the membership gate
// classifies on.
func (e *tgAPIError) Error() string { return e.Method + ": " + e.Description }

// methodName strips a query string: "getChatMember?chat_id=…" → "getChatMember".
func methodName(method string) string {
	name, _, _ := strings.Cut(method, "?")
	return name
}

// redactedErr carries a token-free message while keeping errors.Is/As working.
type redactedErr struct {
	msg string
	err error
}

func (r *redactedErr) Error() string { return r.msg }
func (r *redactedErr) Unwrap() error { return r.err }

// redact strips the bot token out of err. Go's *url.Error embeds the full request
// URL — https://api.telegram.org/bot<TOKEN>/getUpdates — so every network hiccup
// used to write the token into the system journal.
func (t *tgClient) redact(err error) error {
	if err == nil || t.token == "" {
		return err
	}
	var ue *url.Error
	if errors.As(err, &ue) {
		ue.URL = strings.ReplaceAll(ue.URL, t.token, "<token>")
	}
	if msg := err.Error(); strings.Contains(msg, t.token) {
		return &redactedErr{msg: strings.ReplaceAll(msg, t.token, "<token>"), err: err}
	}
	return err
}

// call POSTs (or GETs, when body is nil) a Bot API method and decodes into out.
// Every error it returns is free of the bot token.
func (t *tgClient) call(ctx context.Context, hc *http.Client, method string, body any, out any) error {
	var (
		req *http.Request
		err error
	)
	if body != nil {
		raw, merr := json.Marshal(body)
		if merr != nil {
			return merr
		}
		req, err = http.NewRequestWithContext(ctx, http.MethodPost, t.method(method), bytes.NewReader(raw))
		if req != nil {
			req.Header.Set("Content-Type", "application/json")
		}
	} else {
		req, err = http.NewRequestWithContext(ctx, http.MethodGet, t.method(method), nil)
	}
	if err != nil {
		return t.redact(err)
	}
	resp, err := hc.Do(req)
	if err != nil {
		return t.redact(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))

	// The Bot API answers every call with an envelope; ok:false is an error no
	// matter what the caller wanted decoded.
	var env struct {
		OK          bool   `json:"ok"`
		ErrorCode   int    `json:"error_code"`
		Description string `json:"description"`
		Parameters  struct {
			RetryAfter int `json:"retry_after"`
		} `json:"parameters"`
	}
	if jerr := json.Unmarshal(raw, &env); jerr == nil && !env.OK && (env.ErrorCode != 0 || env.Description != "") {
		code := env.ErrorCode
		if code == 0 {
			code = resp.StatusCode
		}
		return &tgAPIError{Method: methodName(method), Code: code, Description: env.Description, RetryAfter: env.Parameters.RetryAfter}
	}
	if resp.StatusCode/100 != 2 {
		return &tgAPIError{Method: methodName(method), Code: resp.StatusCode, Description: truncateTG(string(raw), 200)}
	}
	if out != nil {
		return json.Unmarshal(raw, out)
	}
	return nil
}

func truncateTG(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
