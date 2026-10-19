package edge

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"
)

// FreeDailyRequests is the Workers free plan's account-wide daily request cap.
// It resets at 00:00 UTC; past it, every Worker on the account answers 1027.
const FreeDailyRequests = 100_000

// DailyRequests returns how many Worker requests the account has served since
// 00:00 UTC today — across ALL its Workers, which is what the free cap counts.
// It reads the GraphQL analytics API, so the token needs Account Analytics:Read.
func (c *Client) DailyRequests(ctx context.Context, now time.Time) (int64, error) {
	const op = "edge.usage"
	if err := c.requireAccount(op); err != nil {
		return 0, err
	}
	now = now.UTC()
	start := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
	body, _ := json.Marshal(map[string]any{
		"query": `query($a:String!,$s:Time!,$e:Time!){viewer{accounts(filter:{accountTag:$a}){` +
			`workersInvocationsAdaptive(limit:10000,filter:{datetime_geq:$s,datetime_leq:$e}){sum{requests}}}}}`,
		"variables": map[string]string{
			"a": c.AccountID, "s": start.Format(time.RFC3339), "e": now.Format(time.RFC3339),
		},
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base()+"/graphql", bytes.NewReader(body))
	if err != nil {
		return 0, &Error{Op: op, Kind: KindValidation, Message: err.Error(), Cause: err}
	}
	req.Header.Set("Authorization", "Bearer "+c.Token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.httpClient().Do(req)
	if err != nil {
		return 0, &Error{Op: op, Kind: KindNetwork, Message: "could not reach the Cloudflare analytics API", Cause: err}
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	var out struct {
		Data struct {
			Viewer struct {
				Accounts []struct {
					Rows []struct {
						Sum struct {
							Requests int64 `json:"requests"`
						} `json:"sum"`
					} `json:"workersInvocationsAdaptive"`
				} `json:"accounts"`
			} `json:"viewer"`
		} `json:"data"`
		Errors []struct {
			Message string `json:"message"`
		} `json:"errors"`
	}
	if err := json.Unmarshal(raw, &out); err != nil || resp.StatusCode/100 != 2 {
		return 0, &Error{Op: op, Kind: KindServer, Status: resp.StatusCode,
			Message: fmt.Sprintf("analytics API answered %d", resp.StatusCode)}
	}
	if len(out.Errors) > 0 {
		return 0, &Error{Op: op, Kind: KindAuth, Message: "analytics: " + out.Errors[0].Message}
	}
	var total int64
	for _, a := range out.Data.Viewer.Accounts {
		for _, r := range a.Rows {
			total += r.Sum.Requests
		}
	}
	return total, nil
}
