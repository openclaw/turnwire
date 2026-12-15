package mcpserver

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"strings"
	"testing"
	"time"
)

func TestStdioExtremeMetadataNumbers(t *testing.T) {
	one := "1" + strings.Repeat("0", 100001) + "e-100001"
	overflow := "0." + strings.Repeat("0", 100000) + "2e100310"
	for _, tc := range []struct {
		name    string
		literal string
		code    int
	}{
		{"finite", one, -32601},        // Modern protocol removes ping.
		{"overflow", overflow, -32602}, // Metadata must decode as binary64 before negotiation.
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			inputReader, input := io.Pipe()
			output, outputWriter := io.Pipe()
			done := make(chan error, 1)
			store := testBudgetState(t)
			go func() {
				done <- Run(ctx, &stubChannel{}, "test", inputReader, outputWriter, store, 1<<20, 1, 60)
			}()
			t.Cleanup(func() {
				cancel()
				_ = input.Close()
				_ = output.Close()
				_ = inputReader.Close()
				_ = outputWriter.Close()
				<-done
			})
			frame := `{"jsonrpc":"2.0","id":7,"method":"ping","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{},"extension":` + tc.literal + `}}}`
			if _, err := io.WriteString(input, frame+"\n"); err != nil {
				t.Fatal(err)
			}
			var reply struct {
				ID    int
				Error *struct{ Code int }
			}
			if err := json.NewDecoder(output).Decode(&reply); err != nil {
				t.Fatal(err)
			}
			if reply.ID != 7 || reply.Error == nil {
				t.Fatalf("missing JSON-RPC error for ID 7")
			}
			if reply.Error.Code != tc.code {
				t.Fatalf("got JSON-RPC error %d, want %d", reply.Error.Code, tc.code)
			}
		})
	}
}

func TestMetadataNormalizationPreservesToolArguments(t *testing.T) {
	raw := "1" + strings.Repeat("0", 100001) + "e-100001"
	args := `{"_meta":{"v":` + raw + `},"text":"quote \" 1e100001"}`
	meta := `{"nested":[` + raw + `],"quoted":"` + raw + `"}`
	frame := `{"jsonrpc":"2.0","id":"id","method":"tools/call","params":{"name":"fixture","arguments":` + args + `,"_me\u0074a":` + meta + "}}\n"
	stream := newStaticLimitedStream(frame, &lockedWriteCloser{}, 1)
	t.Cleanup(func() { _ = stream.Close() })
	data, err := readStreamFrame(stream)
	if err != nil {
		t.Fatal(err)
	}
	var msg struct {
		Params struct {
			Arguments json.RawMessage
			Meta      struct {
				Nested []float64
				Quoted string
			} `json:"_meta"`
		}
	}
	if err := json.Unmarshal(data, &msg); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(msg.Params.Arguments, []byte(args)) || msg.Params.Meta.Quoted != raw ||
		len(msg.Params.Meta.Nested) != 1 || msg.Params.Meta.Nested[0] != 1 {
		t.Fatal("tool arguments, quoted metadata, or numeric metadata changed unexpectedly")
	}
}
