package mailbox

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/openclaw/turnwire/internal/guard"
)

func TestGuardEvidenceFitsDurableAudit(t *testing.T) {
	for _, tc := range []struct {
		name             string
		header, response string
		valid            bool
	}{
		{"limit", strings.Repeat("h", 4096), strings.Repeat("r", 4096), true},
		{"large header", strings.Repeat("h", 4097), "resp", false},
		{"large response", "req", strings.Repeat("é", 2048) + "x", false},
		{"invalid header text", string([]byte{0xff}), "resp", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("X-Request-Id", tc.header)
				_ = json.NewEncoder(w).Encode(map[string]any{"model": "fixture", "status": "completed", "id": tc.response,
					"output": []any{map[string]any{"type": "message", "role": "assistant", "content": []any{map[string]string{
						"type": "output_text", "text": `{"classification":"review_ambiguous","explanation":"Local review."}`,
					}}}}})
			}))
			defer server.Close()
			provider, err := guard.NewHTTP(guard.HTTPConfig{Endpoint: server.URL, Model: "fixture"})
			if err != nil {
				t.Fatal(err)
			}
			ep := newEndpoint(t, "a", map[string]string{"b": strings.Repeat("A", 43)}, provider)
			out, err := ep.service.Send(context.Background(), SendInput{Destination: "b", RequestID: "example", Text: "Meeting notes"})
			entries, readErr := ep.log.ReadAll()
			if readErr != nil {
				t.Fatal(readErr)
			}
			if tc.valid {
				if err != nil || out.Status != "review_required" {
					t.Fatalf("valid provider evidence: %s %v", out.Status, err)
				}
				found := false
				for _, e := range entries {
					if e.Type == eventModelGuard && e.Details["provider_request_id"] == tc.header && e.Details["provider_response_id"] == tc.response {
						found = true
					}
				}
				if !found {
					t.Fatal("missing exact provider evidence")
				}
				return
			}
			if err == nil || out.Envelope != nil || len(entries) == 0 {
				t.Fatal("unusable evidence admitted")
			}
			last := entries[len(entries)-1]
			if last.Type != eventGuardFailed || last.ErrorCode != "provider_error" {
				t.Fatalf("last event = %s %s", last.Type, last.ErrorCode)
			}
		})
	}
}
