package mcpserver

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"math"
	"math/big"
	"strconv"
	"strings"
	"testing"
	"time"
)

func metadataReplyCode(t *testing.T, frame string) int {
	t.Helper()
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
	if _, err := io.WriteString(input, frame+"\n"); err != nil {
		t.Fatal(err)
	}
	var reply struct {
		ID     int
		Result json.RawMessage
		Error  *struct{ Code int }
	}
	if err := json.NewDecoder(output).Decode(&reply); err != nil {
		t.Fatal(err)
	}
	if reply.ID != 7 || (len(reply.Result) == 0) == (reply.Error == nil) {
		t.Fatal("expected one JSON-RPC result or error for ID 7")
	}
	if reply.Error != nil {
		if reply.Error.Code == 0 {
			t.Fatal("unexpected zero-code JSON-RPC error")
		}
		return reply.Error.Code
	}
	return 0
}

func TestStdioExtremeMetadataNumbers(t *testing.T) {
	one := "1" + strings.Repeat("0", 100001) + "e-100001"
	overflow := "0." + strings.Repeat("0", 100000) + "2e100310"
	zero := "-0e" + strings.Repeat("0", 1000)
	const meta = `"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}`
	const ping = `{"jsonrpc":"2.0","id":7,"method":"ping","params":{` + meta + `,"extension":`
	const retry = `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{` + meta + `},"name":"audit_checkpoint","arguments":{},"inputResponses":{"q":`
	for _, tc := range []struct {
		name, frame string
		code        int
	}{
		{"metadata finite", ping + one + "}}}", -32601},
		{"metadata overflow", ping + overflow + "}}}", -32602},
		{"root finite", retry + `{"roots":[{"uri":"file:///fixture","_meta":{"v":` + one + `}}]}}}}`, 0},
		{"root overflow", retry + `{"roots":[{"uri":"file:///fixture","_meta":{"v":` + overflow + `}}]}}}}`, -32602},
		{"priority valid", retry + `{"role":"assistant","content":{"type":"text","text":"x","annotations":{"priority":0}}}}}}`, 0},
		{"priority overflow", retry + `{"role":"assistant","content":{"type":"text","text":"x","annotations":{"priority":` + overflow + `}}}}}}`, -32602},
		{"integer size valid", retry + `{"role":"assistant","content":{"type":"image","size":0}}}}}`, 0},
		{"integer size", retry + `{"role":"assistant","content":{"type":"image","size":` + zero + `}}}}}`, -32602},
		{"integer byte valid", retry + `{"role":"assistant","content":{"type":"image","data":[0]}}}}}`, 0},
		{"integer byte", retry + `{"role":"assistant","content":{"type":"image","data":[` + zero + `]}}}}}`, -32602},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if code := metadataReplyCode(t, tc.frame); code != tc.code {
				t.Fatalf("got JSON-RPC code %d, want %d", code, tc.code)
			}
		})
	}
}

func TestRetryNumberSpans(t *testing.T) {
	raw := "1" + strings.Repeat("0", 1100) + "e-1100"
	const normalized = "1e0"
	arguments := `"arguments":{"_meta":{"value":` + raw + `}}`
	field := func(key, literal string) string { return `"` + key + `":{"v":` + literal + `,"quoted":"` + raw + `"}` }
	for _, keys := range [][2]string{{"_meta", `inputRespon\u0073es`}, {`inputRespon\u0073es`, "_meta"}} {
		frame := func(left, right string) string {
			return `{"method":"tools\u002fcall","params":{` + field(keys[0], left) + "," + arguments + "," + field(keys[1], right) + "," + field("INPUTRESPONSES", raw) + `}}`
		}
		got, err := normalizeMetadataNumbers([]byte(frame(raw, raw)))
		if err != nil || string(got) != frame(normalized, normalized) {
			t.Fatal("normalizing retry values changed unrelated bytes", err)
		}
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

func TestLongMetadataDecimalsPreserveBinary64(t *testing.T) {
	// Halfway from MaxFloat64 to infinity. Test the tie and either side.
	cutoff := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 1024), new(big.Int).Lsh(big.NewInt(1), 970))
	mantissas := []string{"0", "1", "2", "5", "9007199254740993", "17976931348623157", "17976931348623159",
		new(big.Int).Sub(cutoff, big.NewInt(1)).String(), cutoff.String(), new(big.Int).Add(cutoff, big.NewInt(1)).String()}
	padding := strings.Repeat("0", 1100)
	for _, digits := range mantissas {
		for _, sign := range []string{"", "-"} {
			for _, exponent := range []int{-360, -325, -324, -323, -20, 0, 20, 291, 292, 308, 309} {
				short := sign + digits + "e" + strconv.Itoa(exponent)
				want, wantErr := strconv.ParseFloat(short, 64)
				spellings := []string{
					sign + "0." + padding + digits + "e" + strconv.Itoa(exponent+len(padding)+len(digits)),
				}
				if digits != "0" { // JSON disallows leading zeroes in an integer.
					spellings = append(spellings, sign+digits+padding+"e"+strconv.Itoa(exponent-len(padding)))
				}
				for _, long := range spellings {
					got, err := strconv.ParseFloat(scientificNotation(long), 64)
					if math.Float64bits(got) != math.Float64bits(want) || errors.Is(err, strconv.ErrRange) != errors.Is(wantErr, strconv.ErrRange) {
						t.Fatalf("long spelling of %s parsed as %g (%v); want %g (%v)", short, got, err, want, wantErr)
					}
				}
			}
		}
	}
}
