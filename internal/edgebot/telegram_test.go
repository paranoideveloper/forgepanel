package edgebot

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

const testToken = "123456:SECRET-TOKEN-must-never-be-logged"

func tgAgainst(base string) *tgClient {
	t := newTGClient(testToken)
	t.base = base
	return t
}

// A transport failure used to return Go's *url.Error verbatim, whose text embeds
// https://api.telegram.org/bot<TOKEN>/getUpdates — straight into the journal.
func TestTransportErrorsNeverCarryTheToken(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close() // nothing listens: connection refused

	_, err = tgAgainst("http://" + addr).GetUpdates(context.Background())
	if err == nil {
		t.Fatal("expected a transport error")
	}
	if strings.Contains(err.Error(), "SECRET-TOKEN") {
		t.Fatalf("token leaked into the error: %v", err)
	}
	if !strings.Contains(err.Error(), "<token>") {
		t.Errorf("redacted URL marker missing: %v", err)
	}
}

// ok:false (401 revoked token, 409 second poller/webhook, 429 flood control) used
// to decode as an empty success, so the poll loop spun thousands of times a second.
func TestOkFalseIsAnError(t *testing.T) {
	cases := []struct {
		name      string
		status    int
		body      string
		wantCode  int
		wantRetry int
	}{
		{"409 conflict", 409, `{"ok":false,"error_code":409,"description":"Conflict: terminated by other getUpdates request"}`, 409, 0},
		{"401 revoked", 401, `{"ok":false,"error_code":401,"description":"Unauthorized"}`, 401, 0},
		{"429 flood", 429, `{"ok":false,"error_code":429,"description":"Too Many Requests: retry after 7","parameters":{"retry_after":7}}`, 429, 7},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(c.status)
				_, _ = w.Write([]byte(c.body))
			}))
			defer srv.Close()
			_, err := tgAgainst(srv.URL).GetUpdates(context.Background())
			var api *tgAPIError
			if !errors.As(err, &api) {
				t.Fatalf("want *tgAPIError, got %v", err)
			}
			if api.Code != c.wantCode || api.RetryAfter != c.wantRetry {
				t.Errorf("code=%d retry=%d, want %d/%d", api.Code, api.RetryAfter, c.wantCode, c.wantRetry)
			}
			if strings.Contains(err.Error(), "SECRET-TOKEN") {
				t.Errorf("token leaked: %v", err)
			}
		})
	}
}

func TestGetUpdatesSuccessAdvancesOffset(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"ok":true,"result":[{"update_id":41},{"update_id":42}]}`))
	}))
	defer srv.Close()
	c := tgAgainst(srv.URL)
	ups, err := c.GetUpdates(context.Background())
	if err != nil || len(ups) != 2 {
		t.Fatalf("updates=%d err=%v", len(ups), err)
	}
	if c.offset != 43 {
		t.Errorf("offset = %d, want 43", c.offset)
	}
}

// The membership gate classifies errors by their text; keep the historical
// "getChatMember: <description>" shape.
func TestGetChatMemberErrorKeepsItsShape(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(400)
		_, _ = w.Write([]byte(`{"ok":false,"error_code":400,"description":"Bad Request: member list is inaccessible"}`))
	}))
	defer srv.Close()
	_, err := tgAgainst(srv.URL).GetChatMember(context.Background(), "@ch", 7)
	if err == nil || err.Error() != "getChatMember: Bad Request: member list is inaccessible" {
		t.Fatalf("err = %v", err)
	}
	if !cannotReadMembership(err) {
		t.Error("misconfiguration no longer recognised")
	}
}

func TestPollBackoff(t *testing.T) {
	plain := errors.New("context deadline exceeded")
	wait, next := pollBackoff(plain, time.Second)
	if wait != time.Second || next != 2*time.Second {
		t.Fatalf("first failure: wait=%s next=%s", wait, next)
	}
	// Doubles, capped at a minute.
	b := time.Second
	for i := 0; i < 10; i++ {
		_, b = pollBackoff(plain, b)
	}
	if b != time.Minute {
		t.Fatalf("backoff not capped: %s", b)
	}
	// Telegram's retry_after wins over our own schedule.
	wait, _ = pollBackoff(&tgAPIError{Code: 429, RetryAfter: 7}, time.Second)
	if wait != 7*time.Second {
		t.Fatalf("retry_after ignored: wait=%s", wait)
	}
}

func jsonDecode(r *http.Request, v any) error { return json.NewDecoder(r.Body).Decode(v) }

func TestSendFallsBackToPlainButtonsWhenRejected(t *testing.T) {
	var markups []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		raw, _ := json.Marshal(body["reply_markup"])
		markups = append(markups, string(raw))
		if strings.Contains(string(raw), "copy_text") || strings.Contains(string(raw), "style") {
			w.WriteHeader(400)
			_, _ = w.Write([]byte(`{"ok":false,"error_code":400,"description":"Bad Request: can't parse inline keyboard button"}`))
			return
		}
		_, _ = w.Write([]byte(`{"ok":true,"result":{}}`))
	}))
	defer srv.Close()
	c := tgAgainst(srv.URL)
	err := c.Send(context.Background(), Out{ChatID: 1, Text: "links", Buttons: [][]Button{
		{{Text: "copy", Copy: "https://x/sub"}}, {{Text: "menu", Data: "home", Style: "primary"}},
	}})
	if err != nil {
		t.Fatalf("fallback did not deliver: %v (%v)", err, markups)
	}
	if len(markups) != 2 || strings.Contains(markups[1], "copy_text") || !strings.Contains(markups[1], `"callback_data":"home"`) {
		t.Fatalf("markups = %v", markups)
	}
}
