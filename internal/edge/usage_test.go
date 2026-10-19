package edge

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestDailyRequestsSumsSinceUTCMidnight(t *testing.T) {
	var vars map[string]string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/graphql" || r.Header.Get("Authorization") != "Bearer tok" {
			t.Errorf("unexpected request %s %q", r.URL.Path, r.Header.Get("Authorization"))
		}
		var body struct {
			Variables map[string]string `json:"variables"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		vars = body.Variables
		_, _ = w.Write([]byte(`{"data":{"viewer":{"accounts":[{"workersInvocationsAdaptive":[{"sum":{"requests":135}},{"sum":{"requests":5}}]}]}},"errors":null}`))
	}))
	defer srv.Close()
	c := NewClient("tok", "acct")
	c.BaseURL = srv.URL
	now := time.Date(2026, 10, 1, 15, 4, 5, 0, time.FixedZone("IRST", 12600))
	n, err := c.DailyRequests(context.Background(), now)
	if err != nil || n != 140 {
		t.Fatalf("got %d, %v", n, err)
	}
	if vars["a"] != "acct" || vars["s"] != "2026-10-01T00:00:00Z" || vars["e"] != "2026-10-01T11:34:05Z" {
		t.Errorf("window = %v", vars)
	}
}

func TestDailyRequestsReportsGraphQLErrors(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"data":null,"errors":[{"message":"not authorized for that account"}]}`))
	}))
	defer srv.Close()
	c := NewClient("tok", "acct")
	c.BaseURL = srv.URL
	if _, err := c.DailyRequests(context.Background(), time.Now()); err == nil || !strings.Contains(err.Error(), "not authorized") {
		t.Fatalf("err = %v", err)
	}
}

func TestUpdateWithRequireExistingNeverCreatesAWorker(t *testing.T) {
	var uploads int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPut || r.Method == http.MethodPost {
			uploads++
		}
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"success":false,"errors":[{"code":10007,"message":"workers.api.error.script_not_found"}]}`))
	}))
	defer srv.Close()
	c := NewClient("tok", "acct")
	c.BaseURL = srv.URL
	_, err := Deploy(context.Background(), c, DeploySpec{
		Name: "w", Target: "workers", SecurePath: "path23456789abcdefghijkl",
		Bundle: []byte("export default {}"), Update: true, Force: true, RequireExisting: true, SkipVerify: true,
	})
	if !IsNotFound(err) {
		t.Fatalf("want not-found, got %v", err)
	}
	if uploads != 0 {
		t.Fatalf("%d write calls reached Cloudflare for a Worker that is not there", uploads)
	}
}

func TestScriptExistsReadsJSONSettingsNotTheScriptBody(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/accounts/acct/workers/scripts/live/settings":
			_, _ = w.Write([]byte(`{"success":true,"errors":[],"result":{}}`))
		case "/accounts/acct/workers/scripts/live":
			// What Cloudflare really returns here: the multipart upload.
			w.Header().Set("Content-Type", "multipart/form-data; boundary=x")
			_, _ = w.Write([]byte("--x\r\nContent-Disposition: form-data; name=\"worker.js\"\r\n\r\nexport default {}\r\n--x--"))
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"success":false,"errors":[{"code":10007,"message":"workers.api.error.script_not_found"}]}`))
		}
	}))
	defer srv.Close()
	c := NewClient("tok", "acct")
	c.BaseURL = srv.URL
	if ok, err := c.ScriptExists(context.Background(), "live"); err != nil || !ok {
		t.Fatalf("existing Worker: %v, %v", ok, err)
	}
	if ok, err := c.ScriptExists(context.Background(), "gone"); err != nil || ok {
		t.Fatalf("missing Worker: %v, %v", ok, err)
	}
}
