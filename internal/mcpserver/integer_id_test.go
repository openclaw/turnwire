package mcpserver

import (
	"errors"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
)

func TestExactIntegerIDSpellings(t *testing.T) {
	for input, want := range map[string]string{
		"-0.0e99999999999999999999": "0", "0.001e3": "1", "100e-2": "1",
		"-9.223372036854775808e18": "-9223372036854775808",
		"922337203685477580700e-2": "9223372036854775807", "42.00": "42",
	} {
		got, err := canonicalIntegerID([]byte(input))
		if err != nil || got != want {
			t.Errorf("%s = %q, %v; want %s", input, got, err, want)
		}
	}
	for _, input := range []string{"0.1", "100.01", "1e-1000000", "1e1000000000000000000000", "9223372036854775808", "-9223372036854775809", "999999999999999999999.0"} {
		if _, err := canonicalIntegerID([]byte(input)); !errors.Is(err, errRequestID) {
			t.Errorf("%s: %v", input, err)
		}
	}
}

func TestRequestIDExtensionFields(t *testing.T) {
	const ping = `{"jsonrpc":"2.0","id":7,"method":"ping","ID":"trace"}`
	output := &lockedWriteCloser{}
	stream := newStaticLimitedStream(ping+"\n", output, 1)
	t.Cleanup(func() { _ = stream.Close() })
	request := mustReadOneMessage(t, stream).(*jsonrpc.Request)
	if err := writeResponse(stream, request.ID); err != nil {
		t.Fatal(err)
	}
	assertResponseID(t, []byte(output.String()), mustID(t, 7))
}

func TestRewriteCancellationIDsPreservesOtherFields(t *testing.T) {
	for input, want := range map[string]string{
		`{"id":1.0,"method":"notifications/cancelled","params":{"requestId":9007199254740993e0,"reason":"1.0","RequestId":"extension"}}`: `{"id":1,"method":"notifications/cancelled","params":{"requestId":9007199254740993,"reason":"1.0","RequestId":"extension"}}`,
		`{"params":{"requestId":0.12e2},"method":"notifications/cancelled","id":3e2}`:                                                    `{"params":{"requestId":12},"method":"notifications/cancelled","id":300}`,
		`{"id":"1.0","method":"tools/call","params":{"requestId":0.12e2}}`:                                                               `{"id":"1.0","method":"tools/call","params":{"requestId":0.12e2}}`,
	} {
		got, err := normalizeFrameIDs([]byte(input))
		if err != nil || string(got) != want {
			t.Errorf("got %q (%v), want %s", got, err, want)
		}
	}
}
