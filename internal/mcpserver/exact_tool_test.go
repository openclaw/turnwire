package mcpserver

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/openclaw/turnwire/internal/mailbox"
)

type sequenceChannel struct {
	stubChannel
	inbox chan mailbox.InboxInput
}

func (c *sequenceChannel) Inbox(_ context.Context, input mailbox.InboxInput) (mailbox.InboxOutput, error) {
	c.inbox <- input
	return mailbox.InboxOutput{Messages: []mailbox.Message{}, AuditSequence: input.AfterSequence, AuditHead: "test"}, nil
}
func TestExactToolSequenceNumbers(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ch := &sequenceChannel{inbox: make(chan mailbox.InboxInput, 1)}
	st, ct := mcp.NewInMemoryTransports()
	s, err := New(ch, "test").Connect(ctx, st, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	c, err := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "1"}, nil).Connect(ctx, ct, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	for _, tc := range []struct {
		raw  string
		want uint64
	}{
		{"1.0", 1}, {"9007199254740993", 9007199254740993}, {"184467440737095516150e-1", math.MaxUint64},
	} {
		r, err := c.CallTool(ctx, &mcp.CallToolParams{Name: "list_messages", Arguments: json.RawMessage(`{"after_sequence":` + tc.raw + `}`)})
		if err != nil || r.IsError {
			t.Fatalf("cursor %s: %v, %v", tc.raw, r, err)
		}
		if got := (<-ch.inbox).AfterSequence; got != tc.want {
			t.Fatalf("received cursor %d, want %d", got, tc.want)
		}
	}
	for _, bad := range []string{"18446744073709551616", "9007199254740992.1", "-1"} {
		r, err := c.CallTool(ctx, &mcp.CallToolParams{Name: "list_messages", Arguments: json.RawMessage(fmt.Sprintf(`{"after_sequence":%s}`, bad))})
		if err != nil || !r.IsError {
			t.Fatalf("invalid cursor %s: %v, %v", bad, r, err)
		}
		select {
		case <-ch.inbox:
			t.Fatal("invalid cursor reached the mailbox")
		default:
		}
	}
}
