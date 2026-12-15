package mcpserver

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/openclaw/turnwire/internal/testutil"
	"io"
	"math"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/openclaw/turnwire/internal/identity"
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

type signedCheckpointChannel struct {
	stubChannel
	checkpoint identity.Checkpoint
}

func (s *signedCheckpointChannel) Checkpoint() (identity.Checkpoint, error) { return s.checkpoint, nil }

func TestStdioPreservesSignedCheckpointSequence(t *testing.T) {
	signer, err := identity.LoadOrCreate(filepath.Join(testutil.PrivateTempDir(t), "identity"), "fixture", true)
	if err != nil {
		t.Fatal(err)
	}
	hash := strings.Repeat("f", 64)
	cert, err := signer.Checkpoint(math.MaxUint64, hash, hash, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	channel := &signedCheckpointChannel{checkpoint: cert}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	inputReader, input := io.Pipe()
	output, outputWriter := io.Pipe()
	testBudget := testBudgetState(t)
	done := make(chan error, 1)
	go func() {
		done <- run(ctx, channel, "test", inputReader, outputWriter, testBudget, 4096, 1, 60, time.Second)
	}()
	t.Cleanup(func() {
		cancel()
		_ = input.Close()
		_ = output.Close()
		_ = inputReader.Close()
		_ = outputWriter.Close()
		<-done
	})
	raw := `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"audit_checkpoint","arguments":{},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientInfo":{"name":"test","version":"1"},"io.modelcontextprotocol/clientCapabilities":{}}}}`
	if _, err := io.WriteString(input, raw+"\n"); err != nil {
		t.Fatal(err)
	}
	var reply struct {
		ID     int `json:"id"`
		Result struct {
			Certificate identity.Checkpoint `json:"structuredContent"`
		} `json:"result"`
	}
	if err := json.NewDecoder(output).Decode(&reply); err != nil {
		t.Fatal(err)
	}
	got := reply.Result.Certificate
	if reply.ID != 7 || got != cert {
		t.Fatalf("checkpoint changed in transit: sequence %d", got.Sequence)
	}
	if err := identity.VerifyCheckpoint(got); err != nil {
		t.Fatal(err)
	}
}
