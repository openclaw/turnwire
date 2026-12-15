package mcpserver

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/openclaw/turnwire/internal/audit"
	"github.com/openclaw/turnwire/internal/budget"
	"github.com/openclaw/turnwire/internal/identity"
	"github.com/openclaw/turnwire/internal/mailbox"
	"github.com/openclaw/turnwire/internal/securestore"
)

const (
	transportControlHeadroom = 4
	shutdownTimeout          = 10 * time.Second
)

// sdkServerClosingCode is the go-sdk JSON-RPC extension used when a handler
// finishes after its peer has closed the read side. The SDK does not export
// its sentinel, but exposes its structured JSON-RPC error through jsonrpc.
const sdkServerClosingCode int64 = -32004

// Channel exposes the complete signed mailbox protocol.
type Channel interface {
	Send(context.Context, mailbox.SendInput) (mailbox.SendOutput, error)
	Receive(context.Context, mailbox.ReceiveInput) (mailbox.ReceiveOutput, error)
	Confirm(context.Context, mailbox.ConfirmInput) (mailbox.ConfirmOutput, error)
	Inbox(context.Context, mailbox.InboxInput) (mailbox.InboxOutput, error)
	Checkpoint() (identity.Checkpoint, error)
}

type shutdowner interface {
	Shutdown(context.Context) error
}

// New creates the text-only Turnwire MCP server.
func New(channel Channel, version string) *mcp.Server {
	server := mcp.NewServer(&mcp.Implementation{
		Name:    "turnwire",
		Title:   "Turnwire",
		Version: version,
	}, &mcp.ServerOptions{
		Instructions: "Transfer only signed, policy-guarded text envelopes between configured Turnwire peers. Carry send_message envelopes to receive_message on the destination, then carry acknowledgements back to confirm_delivery.",
		// Override the SDK's historical default logging capability. Turnwire
		// exposes only its explicitly registered tool over MCP.
		Capabilities: &mcp.ServerCapabilities{},
	})

	nonDestructive := false
	openWorld := true
	addMailboxTool(server, &mcp.Tool{
		Name:        "send_message",
		Title:       "Send message",
		Description: "Guard and sign text for one configured peer. Transfer only a returned released envelope; review_required needs local CLI approval.",
		Annotations: &mcp.ToolAnnotations{
			// Every call appends audit records, so it is neither read-only nor idempotent.
			ReadOnlyHint:    false,
			DestructiveHint: &nonDestructive,
			IdempotentHint:  false,
			OpenWorldHint:   &openWorld,
		},
	}, channel.Send)

	addMailboxTool(server, &mcp.Tool{
		Name: "receive_message", Title: "Receive message",
		Description: "Verify a configured peer's signature, run the inbound guards, and commit the accepted message. Return a signed acknowledgement.",
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: false, DestructiveHint: &nonDestructive, IdempotentHint: false, OpenWorldHint: &openWorld},
	}, channel.Receive)

	addMailboxTool(server, &mcp.Tool{
		Name: "confirm_delivery", Title: "Confirm delivery",
		Description: "Verify and record the destination peer's signed acknowledgement for a released message.",
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: false, DestructiveHint: &nonDestructive, IdempotentHint: false, OpenWorldHint: &openWorld},
	}, channel.Confirm)

	addMailboxTool(server, &mcp.Tool{
		Name: "list_messages", Title: "List messages",
		Description: "Read guard-accepted messages from this endpoint's inbox. Every read is audited.",
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: false, DestructiveHint: &nonDestructive, IdempotentHint: false, OpenWorldHint: &openWorld},
	}, channel.Inbox)

	type checkpointInput struct{}
	closedWorld := false
	addMailboxTool(server, &mcp.Tool{
		Name: "audit_checkpoint", Title: "Audit checkpoint",
		Description: "Return a signed checkpoint of the current local audit-chain head for independent storage and reconciliation.",
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true, DestructiveHint: &nonDestructive, IdempotentHint: false, OpenWorldHint: &closedWorld},
	}, func(context.Context, checkpointInput) (identity.Checkpoint, error) {
		return channel.Checkpoint()
	})

	return server
}

func structuredResult() *mcp.CallToolResult {
	// A non-nil empty content array prevents the SDK from duplicating the
	// structured payload into text content.
	return &mcp.CallToolResult{Content: []mcp.Content{}}
}

// publicToolError is the privacy boundary for failures returned over MCP.
// Underlying errors may contain provider URLs, environment-variable names,
// filesystem paths, or other guard-side details and must remain local.
func publicToolError(err error) error {
	switch {
	case errors.Is(err, mailbox.ErrInvalidInput):
		return errors.New("invalid_input: invalid turnwire input")
	case errors.Is(err, mailbox.ErrConflict):
		return errors.New("request_conflict: request ID conflicts with an existing message")
	case errors.Is(err, mailbox.ErrBusy):
		return errors.New("busy: relay is at capacity; retry later")
	case errors.Is(err, mailbox.ErrRateLimited):
		return errors.New("rate_limited: relay request budget exhausted")
	case errors.Is(err, mailbox.ErrClosed):
		return errors.New("unavailable: relay is shutting down")
	case errors.Is(err, mailbox.ErrUnauthorized):
		return errors.New("unauthorized: peer identity or signature is invalid")
	case errors.Is(err, audit.ErrQuotaExceeded):
		return errors.New("unavailable: audit log quota reached")
	case errors.Is(err, context.DeadlineExceeded):
		return errors.New("timeout: relay request timed out")
	case errors.Is(err, context.Canceled):
		return errors.New("canceled: relay request canceled")
	default:
		return errors.New("turnwire_error: relay request failed")
	}
}

// Run serves Turnwire over the provided stdin/stdout streams until the
// client disconnects or ctx is canceled. Incoming JSON frames are bounded and
// validated before the MCP SDK decodes them. If t also implements Shutdown,
// Run starts that shutdown as soon as transport teardown is observed and waits
// for both the MCP session and relay workers before returning.
func Run(ctx context.Context, channel Channel, version string, stdin io.Reader, stdout io.Writer, openState func() (*securestore.Store, error), maxInputBytes, maxConcurrent, maxRequestsPerMinute int) error {
	return run(ctx, channel, version, stdin, stdout, openState, maxInputBytes, maxConcurrent, maxRequestsPerMinute, shutdownTimeout)
}

func run(ctx context.Context, channel Channel, version string, stdin io.Reader, stdout io.Writer, openState func() (*securestore.Store, error), maxInputBytes, maxConcurrent, maxRequestsPerMinute int, shutdownTimeout time.Duration) (resultErr error) {
	var shutdown *boundedShutdown
	if lifecycle, ok := channel.(shutdowner); ok {
		shutdown = newBoundedShutdown(ctx, lifecycle, shutdownTimeout)
	}
	shutdownHandled := false
	defer func() {
		if shutdown == nil || shutdownHandled {
			return
		}
		if err := shutdown.wait(); err != nil {
			resultErr = errors.Join(resultErr, fmt.Errorf("shutdown relay: %w", err))
		}
	}()

	if stdin == nil {
		return errors.New("MCP input is required")
	}
	if stdout == nil {
		return errors.New("MCP output is required")
	}
	if maxRequestsPerMinute <= 0 {
		return errors.New("MCP request budget must be positive")
	}
	requestBudget, err := budget.OpenFrom(openState, "mcp-frames", maxRequestsPerMinute, time.Minute)
	if err != nil {
		return fmt.Errorf("open MCP request budget: %w", err)
	}
	defer requestBudget.Close()
	limit, err := frameByteLimit(maxInputBytes)
	if err != nil {
		return fmt.Errorf("configure MCP input limit: %w", err)
	}
	callLimit, err := transportCallLimit(maxConcurrent)
	if err != nil {
		return err
	}

	transportErrors := &firstError{}
	stream := newRequestLimitedStream(
		newBoundedFrameReadCloser(stdin, limit),
		nopWriteCloser{Writer: stdout},
		callLimit,
		mailbox.MaxMCPOutputBytes,
		requestBudget,
	)
	stream.reportError = transportErrors.Record
	reader := newTeardownReadCloser(stream)
	runDone := make(chan struct{})
	transport := &mcp.IOTransport{Reader: reader, Writer: stream}
	var sdkTransport mcp.Transport = transport
	if pipe, ok := stdout.(interface{ InterruptWrite() error }); ok {
		connected := make(chan mcp.Connection, 1)
		sdkTransport = &observedTransport{transport, connected}
		sessionCtx, cancel := context.WithCancel(ctx)
		defer cancel()
		ctx = sessionCtx
		stream.reportError = func(err error) {
			transportErrors.Record(err)
			reader.signal(err)
			cancel()
		}
		stream.startBusyWriter(pipe.InterruptWrite, func() { reader.signal(io.EOF) })
		// A half-closed peer may still read replies, but cannot retain a
		// blocked write indefinitely after terminating its input.
		watcherDone := make(chan struct{})
		go func() {
			defer close(watcherDone)
			select {
			case <-runDone:
				return
			case <-ctx.Done():
			case <-reader.Terminated():
				if errors.Is(reader.TerminalError(), io.EOF) {
					timer := time.NewTimer(shutdownTimeout)
					defer timer.Stop()
					select {
					case <-runDone:
						return
					case <-ctx.Done():
					case <-timer.C:
						stream.recordError(fmt.Errorf("drain MCP output: %w", context.DeadlineExceeded))
					}
				}
			}
			stream.recordError(pipe.InterruptWrite())
			// Close the native connection to wake SDK readers and cancel its
			// handlers even if the underlying input read is still blocked.
			select {
			case conn := <-connected:
				_ = conn.Close()
			case <-runDone:
			}
		}()
		defer func() { <-watcherDone }()
	}
	if shutdown != nil {
		go func() {
			select {
			case <-ctx.Done():
			case <-reader.Terminated():
			case <-runDone:
			}
			shutdown.start()
		}()
	}

	runErr := New(channel, version).Run(ctx, sdkTransport)
	close(runDone)
	if stream.busy != nil {
		_ = stream.Close()
		<-stream.busy.done
	}
	var shutdownErr error
	if shutdown != nil {
		shutdownErr = shutdown.wait()
		shutdownHandled = true
	}
	return resolveRunError(runErr, shutdownErr, reader.TerminalError(), transportErrors.Err())
}

type observedTransport struct {
	*mcp.IOTransport
	connected chan<- mcp.Connection
}

func (t *observedTransport) Connect(ctx context.Context) (mcp.Connection, error) {
	conn, err := t.IOTransport.Connect(ctx)
	if err == nil {
		t.connected <- conn
	}
	return conn, err
}

type boundedShutdown struct {
	baseCtx   context.Context
	lifecycle shutdowner
	timeout   time.Duration
	once      sync.Once
	ctx       context.Context
	done      chan struct{}
	err       error
}

func newBoundedShutdown(ctx context.Context, lifecycle shutdowner, timeout time.Duration) *boundedShutdown {
	return &boundedShutdown{baseCtx: ctx, lifecycle: lifecycle, timeout: timeout, done: make(chan struct{})}
}

func (s *boundedShutdown) start() {
	s.once.Do(func() {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(s.baseCtx), s.timeout)
		s.ctx = ctx
		go func() {
			defer cancel()
			s.err = s.lifecycle.Shutdown(ctx)
			close(s.done)
		}()
	})
}

func (s *boundedShutdown) wait() error {
	s.start()
	select {
	case <-s.done:
		return s.err
	case <-s.ctx.Done():
		select {
		case <-s.done:
			return s.err
		default:
			return s.ctx.Err()
		}
	}
}

// resolveRunError normalizes only the SDK's structured server-closing error
// caused by peer EOF. Errors observed at the transport boundary always win,
// even if the SDK races them with its own close sentinel.
func resolveRunError(runErr, shutdownErr, readTerminalErr, transportErr error) error {
	if shutdownErr != nil {
		shutdownErr = fmt.Errorf("shutdown relay: %w", shutdownErr)
	}
	if transportErr != nil {
		if runErr == nil || errors.Is(runErr, transportErr) {
			return errors.Join(transportErr, shutdownErr)
		}
		return errors.Join(runErr, transportErr, shutdownErr)
	}
	if errors.Is(readTerminalErr, io.EOF) && isSDKServerClosing(runErr) {
		return shutdownErr
	}
	return errors.Join(runErr, shutdownErr)
}

func isSDKServerClosing(err error) bool {
	var rpcErr *jsonrpc.Error
	return errors.As(err, &rpcErr) && rpcErr.Code == sdkServerClosingCode
}

type firstError struct {
	mu  sync.Mutex
	err error
}

func (e *firstError) Record(err error) {
	if err == nil {
		return
	}
	e.mu.Lock()
	if e.err == nil {
		e.err = err
	}
	e.mu.Unlock()
}

func (e *firstError) Err() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.err
}

// teardownReadCloser reports the first terminal read or close. The lifecycle
// watcher uses this signal to stop detached relay work while the MCP SDK is
// still waiting for active handlers to finish.
type teardownReadCloser struct {
	inner       io.ReadCloser
	terminated  chan struct{}
	once        sync.Once
	errMu       sync.Mutex
	terminalErr error
}

func newTeardownReadCloser(inner io.ReadCloser) *teardownReadCloser {
	return &teardownReadCloser{inner: inner, terminated: make(chan struct{})}
}

func (r *teardownReadCloser) Read(p []byte) (int, error) {
	n, err := r.inner.Read(p)
	if err != nil {
		r.signal(err)
	}
	return n, err
}

func (r *teardownReadCloser) Close() error {
	r.signal(nil)
	return r.inner.Close()
}

func (r *teardownReadCloser) Terminated() <-chan struct{} {
	return r.terminated
}

func (r *teardownReadCloser) TerminalError() error {
	r.errMu.Lock()
	defer r.errMu.Unlock()
	return r.terminalErr
}

func (r *teardownReadCloser) signal(err error) {
	r.once.Do(func() {
		r.errMu.Lock()
		r.terminalErr = err
		r.errMu.Unlock()
		close(r.terminated)
	})
}

// transportCallLimit leaves bounded protocol headroom above model execution
// concurrency. Each active model call may have one coalesced retry, while the
// fixed allowance keeps ping, discovery, and immediate busy responses live.
func transportCallLimit(maxConcurrent int) (int, error) {
	if maxConcurrent <= 0 {
		return 0, errors.New("MCP concurrency limit must be positive")
	}
	if maxConcurrent > (math.MaxInt-transportControlHeadroom)/2 {
		return math.MaxInt, nil
	}
	return 2*maxConcurrent + transportControlHeadroom, nil
}

type nopWriteCloser struct {
	io.Writer
}

func (nopWriteCloser) Close() error { return nil }
