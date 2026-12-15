package mcpserver

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/openclaw/turnwire/internal/testutil"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestTransportCallLimit(t *testing.T) {
	for _, test := range []struct {
		model int
		want  int
	}{
		{model: 1, want: 6},
		{model: 8, want: 20},
		{model: math.MaxInt, want: math.MaxInt},
	} {
		got, err := transportCallLimit(test.model)
		if err != nil || got != test.want {
			t.Fatalf("transportCallLimit(%d) = (%d, %v), want (%d, nil)", test.model, got, err, test.want)
		}
	}
	for _, model := range []int{0, -1} {
		if _, err := transportCallLimit(model); err == nil {
			t.Fatalf("transportCallLimit(%d) error = nil, want validation failure", model)
		}
	}
}

func TestSDKReadsValidatedFramesWithTrailingWhitespace(t *testing.T) {
	const frame = `{"jsonrpc":"2.0","id":1,"method":"ping","params":{"label":"keep "}}`
	for _, test := range []struct {
		name   string
		ending string
	}{
		{"LF", " \t\n"},
		{"CRLF", "\t \r\n"},
		{"EOF", " \t"},
	} {
		t.Run(test.name, func(t *testing.T) {
			input := frame + test.ending
			hasNext := strings.HasSuffix(test.ending, "\n")
			if hasNext {
				input += `{"jsonrpc":"2.0","id":2,"method":"ping"}` + "\n"
			}
			stream := newStaticLimitedStream(input, &lockedWriteCloser{}, 2)
			transport := &mcp.IOTransport{Reader: stream, Writer: stream}
			conn, err := transport.Connect(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = conn.Close() })
			msg, err := conn.Read(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			req, ok := msg.(*jsonrpc.Request)
			if !ok || req.ID != mustID(t, 1) || string(req.Params) != `{"label":"keep "}` {
				t.Fatalf("first request = %#v", msg)
			}
			if hasNext {
				msg, err := conn.Read(t.Context())
				if err != nil {
					t.Fatal(err)
				}
				req, ok := msg.(*jsonrpc.Request)
				if !ok || req.ID != mustID(t, 2) {
					t.Fatalf("next request = %#v", msg)
				}
			}
			if _, err := conn.Read(t.Context()); !errors.Is(err, io.EOF) {
				t.Fatalf("final read = %v, want EOF", err)
			}
		})
	}
}

func TestDerivedTransportLimitBoundsOutstandingCalls(t *testing.T) {
	limit, err := transportCallLimit(1)
	if err != nil {
		t.Fatal(err)
	}
	var input strings.Builder
	for i := 0; i <= limit; i++ {
		input.WriteString(callFrame(t, float64(i+1), "tools/call"))
	}
	input.WriteString(notificationFrame(t, "notifications/cancelled"))
	output := &lockedWriteCloser{}
	stream := newStaticLimitedStream(input.String(), output, limit)
	t.Cleanup(func() { _ = stream.Close() })

	for i := 0; i < limit; i++ {
		message := mustReadOneMessage(t, stream)
		request, ok := message.(*jsonrpc.Request)
		if !ok || !request.IsCall() {
			t.Fatalf("admitted message %d = %#v, want call", i, message)
		}
	}
	message := mustReadOneMessage(t, stream)
	request, ok := message.(*jsonrpc.Request)
	if !ok || request.Method != "notifications/cancelled" {
		t.Fatalf("message after overload = %#v, want cancellation", message)
	}
	pending, responding := limiterCounts(stream)
	if pending != limit || responding != 0 {
		t.Fatalf("state = pending %d responding %d, want %d/0", pending, responding, limit)
	}
	assertBusyOutput(t, []byte(output.String()), mustID(t, float64(limit+1)))
}

func TestLargeIntegerRequestIDsRemainDistinct(t *testing.T) {
	const first = "9007199254740992"
	const second = "9007199254740993"
	const overloaded = "9223372036854775807"
	frame := func(id string) string { return `{"jsonrpc":"2.0","method":"ping","id":` + id + "}\n" }
	output := &lockedWriteCloser{}
	stream := newStaticLimitedStream(frame(first)+frame(second+"e0")+frame(overloaded+".000"), output, 2)
	t.Cleanup(func() { _ = stream.Close() })
	a := mustReadOneMessage(t, stream).(*jsonrpc.Request)
	b := mustReadOneMessage(t, stream).(*jsonrpc.Request)
	if _, err := readStreamFrame(stream); !errors.Is(err, io.EOF) {
		t.Fatalf("after busy response: %v", err)
	}
	// Complete in reverse order so each response must retire its own slot.
	for _, call := range []*jsonrpc.Request{b, a} {
		if err := writeResponse(stream, call.ID); err != nil {
			t.Fatal(err)
		}
	}
	decoder := json.NewDecoder(strings.NewReader(output.String()))
	for _, want := range []string{overloaded, second, first} {
		var response struct {
			ID json.RawMessage `json:"id"`
		}
		if err := decoder.Decode(&response); err != nil {
			t.Fatal(err)
		}
		if string(response.ID) != want {
			t.Fatalf("response ID = %s, want %s", response.ID, want)
		}
	}
	pending, responding := limiterCounts(stream)
	if pending != 0 || responding != 0 {
		t.Fatalf("retained %d pending, %d responding", pending, responding)
	}
}

func TestImmediateRequestIDReuseBeforeResponseWriteReturns(t *testing.T) {
	stdin, input := io.Pipe()
	output := newGatedWriteCloser()
	stream := newLimitedStream(stdin, output, 2)
	t.Cleanup(func() {
		_ = stream.Close()
		_ = input.Close()
	})
	id := mustID(t, "reused-id")
	writeAndReadOneMessage(t, input, stream, callFrame(t, id.Raw(), "tools/call"))

	const generations = 100
	for generation := 0; generation < generations; generation++ {
		writeDone := make(chan error, 1)
		go func() { writeDone <- writeResponse(stream, id) }()
		observation := receiveWrite(t, output.visible)
		assertResponseID(t, observation.frame, id)

		if generation+1 < generations {
			message := writeAndReadOneMessage(t, input, stream, callFrame(t, id.Raw(), "tools/call"))
			request, ok := message.(*jsonrpc.Request)
			if !ok || !reflect.DeepEqual(request.ID.Raw(), id.Raw()) {
				t.Fatalf("generation %d reuse = %#v", generation, message)
			}
			pending, responding := limiterCounts(stream)
			if pending != 1 || responding != 1 || pending+responding > stream.maxInFlight {
				t.Fatalf("generation %d state: pending=%d responding=%d", generation, pending, responding)
			}
		}

		close(observation.release)
		if err := <-writeDone; err != nil {
			t.Fatalf("generation %d Write: %v", generation, err)
		}
	}
	pending, responding := limiterCounts(stream)
	if pending != 0 || responding != 0 {
		t.Fatalf("final state: pending=%d responding=%d", pending, responding)
	}
}

func TestIDReuseWaitsForResponseToEnterOutputLane(t *testing.T) {
	stdin, input := io.Pipe()
	output := newGatedWriteCloser()
	stream := newLimitedStream(stdin, output, 2)
	t.Cleanup(func() {
		_ = stream.Close()
		_ = input.Close()
	})
	id := mustID(t, "bounded-reuse")
	writeAndReadOneMessage(t, input, stream, callFrame(t, id.Raw(), "tools/call"))

	writesDone := make(chan error, 2)
	go func() { writesDone <- writeResponse(stream, id) }()
	first := receiveWrite(t, output.visible)

	writeAndReadOneMessage(t, input, stream, callFrame(t, id.Raw(), "tools/call"))
	go func() { writesDone <- writeResponse(stream, id) }()
	waitForLimiterCounts(t, stream, 1, 1)

	inputDone := writePipeFrames(input, callFrame(t, id.Raw(), "tools/call"))
	if _, err := readOneMessage(stream); !errors.Is(err, errDuplicateInFlightRequest) {
		t.Fatalf("same ID while response waits for output lane = %v, want %v", err, errDuplicateInFlightRequest)
	}
	if err := <-inputDone; err != nil {
		t.Fatal(err)
	}
	// The queued response is still pending, so pending plus the response in the
	// output lane remains exactly at the configured cap.
	waitForLimiterCounts(t, stream, 1, 1)

	close(first.release)
	second := receiveWrite(t, output.visible)
	assertResponseID(t, second.frame, id)
	close(second.release)
	for i := 0; i < 2; i++ {
		if err := <-writesDone; err != nil {
			t.Fatalf("response Write %d: %v", i, err)
		}
	}
	pending, responding := limiterCounts(stream)
	if pending != 0 || responding != 0 {
		t.Fatalf("final state: pending=%d responding=%d", pending, responding)
	}
}

func TestRequestLimitedStreamReadsCancellationAtCallCap(t *testing.T) {
	first := mustID(t, float64(1))
	input := callFrame(t, first.Raw(), "tools/call") + notificationFrame(t, "notifications/cancelled")
	output := &lockedWriteCloser{}
	stream := newStaticLimitedStream(input, output, 1)
	t.Cleanup(func() { _ = stream.Close() })

	mustReadOneMessage(t, stream)
	message := mustReadOneMessage(t, stream)
	request, ok := message.(*jsonrpc.Request)
	if !ok || request.Method != "notifications/cancelled" {
		t.Fatalf("second message = %#v, want cancellation", message)
	}
	if err := writeResponse(stream, first); err != nil {
		t.Fatal(err)
	}
	pending, _ := limiterCounts(stream)
	if pending != 0 {
		t.Fatalf("pending calls = %d, want 0", pending)
	}
}

func TestRequestLimitedStreamRejectsOverloadWithoutSDKDispatch(t *testing.T) {
	active := mustID(t, "active")
	overloaded := mustID(t, "overloaded")
	input := callFrame(t, active.Raw(), "tools/call") +
		callFrame(t, overloaded.Raw(), "tools/call") +
		notificationFrame(t, "notifications/cancelled")
	output := &lockedWriteCloser{}
	stream := newStaticLimitedStream(input, output, 1)
	t.Cleanup(func() { _ = stream.Close() })

	first := mustReadOneMessage(t, stream)
	if request, ok := first.(*jsonrpc.Request); !ok || !reflect.DeepEqual(request.ID.Raw(), active.Raw()) {
		t.Fatalf("first message = %#v", first)
	}
	second := mustReadOneMessage(t, stream)
	if request, ok := second.(*jsonrpc.Request); !ok || request.Method != "notifications/cancelled" {
		t.Fatalf("second SDK-visible message = %#v, want cancellation", second)
	}
	assertBusyOutput(t, []byte(output.String()), overloaded)
}

func TestRequestLimitedStreamBoundsNonCallLifetime(t *testing.T) {
	var input strings.Builder
	for i := 0; i <= maxInboundNonCallMessages; i++ {
		input.WriteString(notificationFrame(t, "notifications/cancelled"))
	}
	stream := newStaticLimitedStream(input.String(), &lockedWriteCloser{}, 1)
	t.Cleanup(func() { _ = stream.Close() })
	for i := 0; i < maxInboundNonCallMessages; i++ {
		mustReadOneMessage(t, stream)
	}
	if _, err := readOneMessage(stream); !errors.Is(err, errNonCallBudgetExhausted) {
		t.Fatalf("Read past non-call budget = %v, want %v", err, errNonCallBudgetExhausted)
	}
	if _, err := readOneMessage(stream); !errors.Is(err, io.EOF) {
		t.Fatalf("Read after budget failure = %v, want EOF", err)
	}
}

func TestRequestLimitedStreamAllowsNormalNotifications(t *testing.T) {
	input := notificationFrame(t, "notifications/initialized") +
		notificationFrame(t, "notifications/cancelled") +
		callFrame(t, "after-notifications", "tools/call")
	stream := newStaticLimitedStream(input, &lockedWriteCloser{}, 1)
	t.Cleanup(func() { _ = stream.Close() })
	for _, method := range []string{"notifications/initialized", "notifications/cancelled", "tools/call"} {
		message := mustReadOneMessage(t, stream)
		request, ok := message.(*jsonrpc.Request)
		if !ok || request.Method != method {
			t.Fatalf("message = %#v, want %q", message, method)
		}
	}
}

func TestRequestLimitedStreamCountsInboundResponsesAsNonCalls(t *testing.T) {
	var input strings.Builder
	for i := 0; i <= maxInboundNonCallMessages; i++ {
		input.WriteString(responseFrame(t, float64(i+1)))
	}
	stream := newStaticLimitedStream(input.String(), &lockedWriteCloser{}, 1)
	t.Cleanup(func() { _ = stream.Close() })
	for i := 0; i < maxInboundNonCallMessages; i++ {
		if _, ok := mustReadOneMessage(t, stream).(*jsonrpc.Response); !ok {
			t.Fatalf("message %d is not a response", i)
		}
	}
	if _, err := readOneMessage(stream); !errors.Is(err, errNonCallBudgetExhausted) {
		t.Fatalf("Read past response budget = %v, want %v", err, errNonCallBudgetExhausted)
	}
}

func TestRequestLimitedStreamChargesDuplicateDecodedKeys(t *testing.T) {
	for _, arguments := range []string{
		`{"envelope":{"destination":"other","destination":"work"}}`,
		`{"acknowledgement":{"source":"other","\u0073ource":"work"}}`,
		`{"nested":[{"id":1,"id":2}]}`,
	} {
		frame := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"receive_message","arguments":` + arguments + "}}\n"
		stream := newStaticLimitedStream(frame, &lockedWriteCloser{}, 1)
		budget := testutil.NewWindowBudget(1, time.Minute)
		stream.requestBudget = budget
		t.Cleanup(func() { _ = stream.Close() })
		if data, err := readStreamFrame(stream); err == nil || len(data) != 0 {
			t.Errorf("forwarded ambiguous frame: %q, %v", data, err)
		}
		if allowed, err := budget.Take(time.Now()); allowed || err != nil {
			t.Errorf("budget after ambiguous frame = %v, %v", allowed, err)
		}
	}
}

func TestRequestLimitedStreamPreservesDistinctDictionaryKeys(t *testing.T) {
	frame := `{"jsonrpc":"2.0","id":1,"method":"ping","params":{"_meta":{"key":1,"Key":2},"items":[{"id":1},{"id":2}]}}`
	stream := newStaticLimitedStream(frame+"\n", &lockedWriteCloser{}, 1)
	t.Cleanup(func() { _ = stream.Close() })
	if got, err := readStreamFrame(stream); err != nil || strings.TrimSpace(string(got)) != frame {
		t.Fatalf("reading distinct keys: %s, %v", got, err)
	}
}

func TestRequestLimitedStreamBudgetsSchemaInvalidCallsBeforeSDK(t *testing.T) {
	// A tools/call without params fails typed tool validation, but it must still
	// consume the transport budget before reaching the SDK.
	input := callFrame(t, "invalid-1", "tools/call") + callFrame(t, "invalid-2", "tools/call")
	stream := newStaticLimitedStream(input, &lockedWriteCloser{}, 2)
	stream.requestBudget = testutil.NewWindowBudget(1, time.Minute)
	t.Cleanup(func() { _ = stream.Close() })

	mustReadOneMessage(t, stream)
	if _, err := readStreamFrame(stream); !errors.Is(err, errRequestBudgetExhausted) {
		t.Fatalf("second invalid call error = %v, want %v", err, errRequestBudgetExhausted)
	}
}

func TestRequestLimitedStreamBudgetsMalformedJSONRPCBeforeSDK(t *testing.T) {
	frame := "{\"jsonrpc\":\"1.0\",\"id\":\"bad\",\"method\":\"tools/call\"}\n"
	if _, err := jsonrpc.DecodeMessage([]byte(strings.TrimSpace(frame))); err == nil {
		t.Fatal("test frame unexpectedly decoded as JSON-RPC")
	}
	stream := newStaticLimitedStream(frame+frame, &lockedWriteCloser{}, 2)
	stream.requestBudget = testutil.NewWindowBudget(1, time.Minute)
	t.Cleanup(func() { _ = stream.Close() })

	if got, err := readStreamFrame(stream); err != nil || string(got) != frame {
		t.Fatalf("first malformed frame = (%q, %v)", got, err)
	}
	if _, err := readStreamFrame(stream); !errors.Is(err, errRequestBudgetExhausted) {
		t.Fatalf("second malformed frame error = %v, want %v", err, errRequestBudgetExhausted)
	}
}

func TestRequestLimitedStreamRejectsBatchBeforeForwarding(t *testing.T) {
	input := batchFrame(t,
		&jsonrpc.Request{ID: mustID(t, "first"), Method: "tools/call"},
		&jsonrpc.Request{ID: mustID(t, "second"), Method: "tools/call"},
	)
	output := &lockedWriteCloser{}
	stream := newStaticLimitedStream(input, output, 2)
	t.Cleanup(func() { _ = stream.Close() })

	if _, err := readStreamFrame(stream); !errors.Is(err, errBatchUnsupported) {
		t.Fatalf("batch error = %v, want %v", err, errBatchUnsupported)
	}
	if output.String() != "" {
		t.Fatalf("rejected batch produced output: %q", output.String())
	}
	pending, responding := limiterCounts(stream)
	if pending != 0 || responding != 0 {
		t.Fatalf("rejected batch changed state: pending=%d responding=%d", pending, responding)
	}
}

func TestRequestLimitedStreamRejectsHugeBatchWithoutParsing(t *testing.T) {
	frame := "[" + strings.Repeat("0,", 3<<20) + "0]\n"
	output := &lockedWriteCloser{}
	stream := newRequestLimitedStream(
		newBoundedFrameReadCloser(strings.NewReader(frame), len(frame)),
		output,
		1,
		testMaxOutputBytes,
		testutil.NewWindowBudget(600, time.Minute),
	)
	t.Cleanup(func() { _ = stream.Close() })

	buffer := make([]byte, 1)
	if n, err := stream.Read(buffer); n != 0 || !errors.Is(err, errBatchUnsupported) {
		t.Fatalf("huge batch Read = (%d, %v), want (0, %v)", n, err, errBatchUnsupported)
	}
	if output.String() != "" {
		t.Fatalf("huge batch produced output: %q", output.String())
	}
}

func TestRequestLimitedStreamRejectsOversizedOutput(t *testing.T) {
	output := &lockedWriteCloser{}
	stream := newRequestLimitedStream(
		newBoundedFrameReadCloser(strings.NewReader(""), 1<<20),
		output,
		1,
		64,
		testutil.NewWindowBudget(600, time.Minute),
	)
	if n, err := stream.Write(bytes.Repeat([]byte("x"), 65)); n != 0 || !errors.Is(err, errOutputTooLarge) {
		t.Fatalf("oversized Write = (%d, %v), want (0, %v)", n, err, errOutputTooLarge)
	}
	if output.String() != "" {
		t.Fatalf("oversized output was forwarded: %q", output.String())
	}
}

func TestRequestLimitedStreamWriteFailureUnblocksReaders(t *testing.T) {
	stdin, input := io.Pipe()
	writeFailure := errors.New("stopped stdout")
	output := &errorWriteCloser{err: writeFailure}
	stream := newLimitedStream(stdin, output, 1)
	tracked := &firstError{}
	stream.reportError = tracked.Record
	t.Cleanup(func() {
		_ = stream.Close()
		_ = input.Close()
	})
	id := mustID(t, float64(1))
	writeAndReadOneMessage(t, input, stream, callFrame(t, id.Raw(), "tools/call"))

	readDone := make(chan error, 1)
	go func() {
		_, err := readOneMessage(stream)
		readDone <- err
	}()
	if err := writeResponse(stream, id); !errors.Is(err, writeFailure) {
		t.Fatalf("Write error = %v, want %v", err, writeFailure)
	}
	select {
	case err := <-readDone:
		if err == nil {
			t.Fatal("blocked Read returned nil error after Write failure")
		}
	case <-time.After(time.Second):
		t.Fatal("blocked Read did not stop after Write failure")
	}
	if !errors.Is(tracked.Err(), writeFailure) {
		t.Fatalf("tracked error = %v, want %v", tracked.Err(), writeFailure)
	}
}

func TestRequestLimitedStreamObservesEOFDuringActiveCall(t *testing.T) {
	id := mustID(t, float64(1))
	stream := newStaticLimitedStream(callFrame(t, id.Raw(), "tools/call"), &lockedWriteCloser{}, 1)
	t.Cleanup(func() { _ = stream.Close() })
	mustReadOneMessage(t, stream)
	if _, err := readOneMessage(stream); !errors.Is(err, io.EOF) {
		t.Fatalf("Read at call cap = %v, want EOF", err)
	}
	if _, err := readOneMessage(stream); !errors.Is(err, io.EOF) {
		t.Fatalf("Read after EOF = %v, want EOF", err)
	}
}

func TestRequestLimitedStreamEOFLeavesOutputLaneOpenForActiveResponse(t *testing.T) {
	id := mustID(t, float64(1))
	output := &lockedWriteCloser{}
	stream := newStaticLimitedStream(callFrame(t, id.Raw(), "tools/call"), output, 1)
	t.Cleanup(func() { _ = stream.Close() })
	mustReadOneMessage(t, stream)
	if _, err := readOneMessage(stream); !errors.Is(err, io.EOF) {
		t.Fatalf("terminal Read = %v, want EOF", err)
	}
	if err := writeResponse(stream, id); err != nil {
		t.Fatalf("active response after input EOF: %v", err)
	}
	assertResponseID(t, []byte(output.String()), id)
	pending, responding := limiterCounts(stream)
	if pending != 0 || responding != 0 {
		t.Fatalf("state after EOF response: pending=%d responding=%d", pending, responding)
	}
}

func TestRequestLimitedStreamCloseDiscardsBufferedFrameRemainder(t *testing.T) {
	stream := newStaticLimitedStream(callFrame(t, "buffered", strings.Repeat("m", 1024)), &lockedWriteCloser{}, 1)
	var first [1]byte
	if n, err := stream.Read(first[:]); n != 1 || err != nil {
		t.Fatalf("first partial Read = (%d, %v), want (1, nil)", n, err)
	}
	if err := stream.Close(); err != nil {
		t.Fatal(err)
	}
	buffer := make([]byte, 2048)
	if n, err := stream.Read(buffer); n != 0 || !errors.Is(err, io.EOF) {
		t.Fatalf("Read after Close = (%d, %v), want (0, EOF)", n, err)
	}
}

func TestResponseQueuedBehindBusyOutputDoesNotRetireID(t *testing.T) {
	active := mustID(t, "active")
	overloaded := mustID(t, "overloaded")
	output := newGatedWriteCloser()
	stream := newStaticLimitedStream(
		callFrame(t, active.Raw(), "tools/call")+callFrame(t, overloaded.Raw(), "tools/call"),
		output,
		1,
	)
	t.Cleanup(func() { _ = stream.Close() })
	mustReadOneMessage(t, stream)

	readDone := make(chan error, 1)
	go func() {
		_, err := readOneMessage(stream)
		readDone <- err
	}()
	busy := receiveWrite(t, output.visible)
	assertBusyOutput(t, busy.frame, overloaded)

	responseDone := make(chan error, 1)
	go func() { responseDone <- writeResponse(stream, active) }()
	waitForLimiterCounts(t, stream, 1, 0)
	if _, _, err := stream.admitFrame([]byte(callFrame(t, active.Raw(), "tools/call"))); !errors.Is(err, errDuplicateInFlightRequest) {
		t.Fatalf("same ID while response queued behind busy = %v, want %v", err, errDuplicateInFlightRequest)
	}

	close(busy.release)
	response := receiveWrite(t, output.visible)
	assertResponseID(t, response.frame, active)
	close(response.release)
	if err := <-responseDone; err != nil {
		t.Fatal(err)
	}
	if err := <-readDone; !errors.Is(err, io.EOF) {
		t.Fatalf("Read after busy output = %v, want EOF", err)
	}
}

func TestRequestLimitedStreamBlockedBusyOutputBoundsReadPath(t *testing.T) {
	stdin, input := io.Pipe()
	output := newGatedWriteCloser()
	stream := newLimitedStream(stdin, output, 1)
	t.Cleanup(func() {
		_ = stream.Close()
		_ = input.Close()
	})
	writeAndReadOneMessage(t, input, stream, callFrame(t, "active", "tools/call"))

	inputDone := writePipeFrames(input,
		callFrame(t, "overloaded", "tools/call")+notificationFrame(t, "notifications/cancelled"),
	)
	firstRead := make(chan streamReadResult, 1)
	go func() {
		message, err := readOneMessage(stream)
		firstRead <- streamReadResult{message: message, err: err}
	}()
	busy := receiveWrite(t, output.visible)
	assertBusyOutput(t, busy.frame, mustID(t, "overloaded"))

	secondRead := make(chan streamReadResult, 1)
	go func() {
		message, err := readOneMessage(stream)
		secondRead <- streamReadResult{message: message, err: err}
	}()
	select {
	case result := <-firstRead:
		t.Fatalf("busy Read returned while output blocked: %#v", result)
	case result := <-secondRead:
		t.Fatalf("serialized Read returned while output blocked: %#v", result)
	case <-time.After(50 * time.Millisecond):
	}

	close(busy.release)
	select {
	case result := <-firstRead:
		request, ok := result.message.(*jsonrpc.Request)
		if result.err != nil || !ok || request.Method != "notifications/cancelled" {
			t.Fatalf("Read after busy = (%#v, %v), want cancellation", result.message, result.err)
		}
	case <-time.After(time.Second):
		t.Fatal("busy Read remained blocked")
	}
	if err := <-inputDone; err != nil {
		t.Fatal(err)
	}
	if err := input.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case result := <-secondRead:
		if !errors.Is(result.err, io.EOF) {
			t.Fatalf("serialized Read = (%#v, %v), want EOF", result.message, result.err)
		}
	case <-time.After(time.Second):
		t.Fatal("serialized Read remained blocked")
	}
}

func TestRequestLimitedStreamRejectsDuplicateInFlightID(t *testing.T) {
	id := mustID(t, "same")
	input := callFrame(t, id.Raw(), "first") + callFrame(t, id.Raw(), "duplicate")
	stream := newStaticLimitedStream(input, &lockedWriteCloser{}, 2)
	t.Cleanup(func() { _ = stream.Close() })
	mustReadOneMessage(t, stream)
	if _, err := readOneMessage(stream); !errors.Is(err, errDuplicateInFlightRequest) {
		t.Fatalf("duplicate Read = %v, want %v", err, errDuplicateInFlightRequest)
	}
	if _, err := readOneMessage(stream); !errors.Is(err, io.EOF) {
		t.Fatalf("Read after duplicate = %v, want EOF", err)
	}
}

type streamReadResult struct {
	message jsonrpc.Message
	err     error
}

type rawWriteObservation struct {
	frame   []byte
	release chan struct{}
}

type gatedWriteCloser struct {
	visible   chan rawWriteObservation
	closed    chan struct{}
	closeOnce sync.Once
}

func newGatedWriteCloser() *gatedWriteCloser {
	return &gatedWriteCloser{
		visible: make(chan rawWriteObservation, 256),
		closed:  make(chan struct{}),
	}
}

func (w *gatedWriteCloser) Write(p []byte) (int, error) {
	observation := rawWriteObservation{
		frame:   append([]byte(nil), p...),
		release: make(chan struct{}),
	}
	select {
	case w.visible <- observation:
	case <-w.closed:
		return 0, io.ErrClosedPipe
	}
	select {
	case <-observation.release:
		return len(p), nil
	case <-w.closed:
		return 0, io.ErrClosedPipe
	}
}

func (w *gatedWriteCloser) Close() error {
	w.closeOnce.Do(func() { close(w.closed) })
	return nil
}

type lockedWriteCloser struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (w *lockedWriteCloser) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.b.Write(p)
}

func (w *lockedWriteCloser) Close() error { return nil }

func (w *lockedWriteCloser) String() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.b.String()
}

type errorWriteCloser struct {
	err error
}

func (w *errorWriteCloser) Write([]byte) (int, error) { return 0, w.err }
func (*errorWriteCloser) Close() error                { return nil }

const testMaxOutputBytes = 8 << 20

func newLimitedStream(input io.Reader, output io.WriteCloser, limit int) *requestLimitedStream {
	return newRequestLimitedStream(newBoundedFrameReadCloser(input, 1<<20), output, limit, testMaxOutputBytes, testutil.NewWindowBudget(600, time.Minute))
}

func newStaticLimitedStream(input string, output io.WriteCloser, limit int) *requestLimitedStream {
	return newLimitedStream(strings.NewReader(input), output, limit)
}

func callFrame(t *testing.T, id any, method string) string {
	t.Helper()
	return messageFrame(t, &jsonrpc.Request{ID: mustID(t, id), Method: method})
}

func notificationFrame(t *testing.T, method string) string {
	t.Helper()
	return messageFrame(t, &jsonrpc.Request{Method: method})
}

func responseFrame(t *testing.T, id any) string {
	t.Helper()
	return messageFrame(t, &jsonrpc.Response{ID: mustID(t, id)})
}

func messageFrame(t *testing.T, message jsonrpc.Message) string {
	t.Helper()
	encoded, err := jsonrpc.EncodeMessage(message)
	if err != nil {
		t.Fatal(err)
	}
	return string(encoded) + "\n"
}

func batchFrame(t *testing.T, messages ...jsonrpc.Message) string {
	t.Helper()
	raw := make([]json.RawMessage, 0, len(messages))
	for _, message := range messages {
		encoded, err := jsonrpc.EncodeMessage(message)
		if err != nil {
			t.Fatal(err)
		}
		raw = append(raw, encoded)
	}
	encoded, err := json.Marshal(raw)
	if err != nil {
		t.Fatal(err)
	}
	return string(encoded) + "\n"
}

func mustID(t *testing.T, raw any) jsonrpc.ID {
	t.Helper()
	switch raw.(type) {
	case int, int32, int64:
		raw = json.Number(fmt.Sprint(raw))
	}
	id, err := jsonrpc.MakeID(raw)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func writeResponse(stream *requestLimitedStream, id jsonrpc.ID) error {
	encoded, err := jsonrpc.EncodeMessage(&jsonrpc.Response{ID: id})
	if err != nil {
		return err
	}
	_, err = stream.Write(append(encoded, '\n'))
	return err
}

func readStreamFrame(stream *requestLimitedStream) ([]byte, error) {
	buffer := make([]byte, 1<<20)
	n, err := stream.Read(buffer)
	return append([]byte(nil), buffer[:n]...), err
}

func readOneMessage(stream *requestLimitedStream) (jsonrpc.Message, error) {
	frame, err := readStreamFrame(stream)
	if err != nil {
		return nil, err
	}
	message, decoded, err := decodeJSONRPCFrame(frame)
	if err != nil {
		return nil, err
	}
	if !decoded {
		return nil, errors.New("stream did not return one JSON-RPC message")
	}
	return message, nil
}

func mustReadOneMessage(t *testing.T, stream *requestLimitedStream) jsonrpc.Message {
	t.Helper()
	message, err := readOneMessage(stream)
	if err != nil {
		t.Fatal(err)
	}
	return message
}

func writeAndReadOneMessage(t *testing.T, input *io.PipeWriter, stream *requestLimitedStream, frame string) jsonrpc.Message {
	t.Helper()
	done := writePipeFrames(input, frame)
	message := mustReadOneMessage(t, stream)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	return message
}

func writePipeFrames(input *io.PipeWriter, frames string) <-chan error {
	done := make(chan error, 1)
	go func() {
		_, err := io.WriteString(input, frames)
		done <- err
	}()
	return done
}

func limiterCounts(stream *requestLimitedStream) (int, int) {
	stream.mu.Lock()
	defer stream.mu.Unlock()
	return len(stream.pending), stream.responding
}

func waitForLimiterCounts(t *testing.T, stream *requestLimitedStream, wantPending, wantResponding int) {
	t.Helper()
	deadline := time.Now().Add(time.Second)
	for {
		pending, responding := limiterCounts(stream)
		if pending == wantPending && responding == wantResponding {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("state = pending %d responding %d, want %d/%d", pending, responding, wantPending, wantResponding)
		}
		time.Sleep(time.Millisecond)
	}
}

func receiveWrite(t *testing.T, observations <-chan rawWriteObservation) rawWriteObservation {
	t.Helper()
	select {
	case observation := <-observations:
		return observation
	case <-time.After(time.Second):
		t.Fatal("output write did not start")
		return rawWriteObservation{}
	}
}

func assertResponseID(t *testing.T, frame []byte, want jsonrpc.ID) {
	t.Helper()
	message, decoded, err := decodeJSONRPCFrame(frame)
	if err != nil {
		t.Fatalf("response frame classification: %v", err)
	}
	if !decoded {
		t.Fatalf("response frame = %q", frame)
	}
	response, ok := message.(*jsonrpc.Response)
	if !ok || !reflect.DeepEqual(response.ID.Raw(), want.Raw()) {
		t.Fatalf("response = %#v, want ID %#v", message, want.Raw())
	}
}

func assertBusyOutput(t *testing.T, frame []byte, wantID jsonrpc.ID) {
	t.Helper()
	message, decoded, err := decodeJSONRPCFrame(frame)
	if err != nil {
		t.Fatalf("busy output classification: %v", err)
	}
	if !decoded {
		t.Fatalf("busy output is not JSON-RPC: %q", frame)
	}
	response, ok := message.(*jsonrpc.Response)
	if !ok || !reflect.DeepEqual(response.ID.Raw(), wantID.Raw()) {
		t.Fatalf("busy response for ID %#v not found in %q", wantID.Raw(), frame)
	}
	var wireError *jsonrpc.Error
	if !errors.As(response.Error, &wireError) {
		t.Fatalf("busy response error = %#v", response.Error)
	}
	if wireError.Code != serverBusyCode || wireError.Message != serverBusyMessage || len(wireError.Data) != 0 {
		t.Fatalf("busy error = %#v", wireError)
	}
}

func TestOverloadResponseHonorsOutputLimit(t *testing.T) {
	id := mustID(t, strings.Repeat("\u2028", 20))
	expected, err := encodeBusyResponse(busyResponse(id))
	if err != nil {
		t.Fatal(err)
	}
	input := callFrame(t, "active", "tools/call") + callFrame(t, id.Raw(), "tools/call")
	for _, limit := range []int{len(expected) - 1, len(expected)} {
		output := &lockedWriteCloser{}
		stream := newStaticLimitedStream(input, output, 1)
		stream.maxOutputBytes = limit
		t.Cleanup(func() { _ = stream.Close() })
		mustReadOneMessage(t, stream)
		_, err := stream.Read(make([]byte, 1))
		if limit < len(expected) {
			if !errors.Is(err, errOutputTooLarge) || output.String() != "" {
				t.Fatalf("over-cap busy response: %d bytes, %v", len(output.String()), err)
			}
		} else if !errors.Is(err, io.EOF) || output.String() != string(expected) {
			t.Fatalf("exact-cap busy response: %d bytes, %v", len(output.String()), err)
		}
	}
}
