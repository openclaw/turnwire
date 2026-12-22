// Package cli implements the turnwire command-line interface.
package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"

	"github.com/openclaw/turnwire/internal/buildinfo"
)

type options struct {
	configPath string
	dataDir    string
	quiet      bool
	verbose    bool
	version    bool
}

type commandError struct {
	code     int
	err      error
	reported bool
}

func (e *commandError) Error() string { return e.err.Error() }
func (e *commandError) Unwrap() error { return e.err }

func usageError(format string, args ...any) error {
	return &commandError{code: 2, err: fmt.Errorf(format, args...)}
}

func reportedError(err error) error {
	return &commandError{code: 1, err: err, reported: true}
}

// Run executes one CLI invocation and returns its process exit code.
func Run(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	opts, rest, help, err := parseGlobal(args)
	if err != nil {
		writeError(stderr, err)
		return 2
	}
	if opts.version {
		if len(rest) != 0 {
			writeError(stderr, errors.New("--version does not accept a command"))
			return 2
		}
		if err := writeOutput(stdout, []byte(versionLine())); err != nil {
			writeError(stderr, fmt.Errorf("write version: %w", err))
			return 1
		}
		return 0
	}
	if help || len(rest) == 0 {
		if err := writeRootHelp(stdout); err != nil {
			writeError(stderr, err)
			return 1
		}
		return 0
	}
	if opts.quiet && opts.verbose {
		writeError(stderr, errors.New("--quiet and --verbose cannot be used together"))
		return 2
	}

	command := rest[0]
	commandArgs := rest[1:]
	if len(commandArgs) == 1 && isHelp(commandArgs[0]) {
		commandArgs, command = rest[:1], "help"
	}
	switch command {
	case "help":
		err = runHelp(commandArgs, stdout)
	case "init":
		err = runInit(commandArgs, opts, stdout)
	case "serve":
		err = runServe(ctx, commandArgs, opts, stdin, stdout, stderr)
	case "doctor":
		err = runDoctor(ctx, commandArgs, opts, stdout)
	case "identity":
		err = runIdentity(commandArgs, opts, stdout)
	case "peer":
		err = runPeer(commandArgs, opts, stdout)
	case "approve":
		err = runApprove(commandArgs, opts, stdin, stdout)
	case "checkpoint":
		err = runCheckpoint(commandArgs, opts, stdout)
	case "log":
		err = runLog(commandArgs, opts, stdout)
	case "version":
		err = runVersion(commandArgs, stdout)
	default:
		err = usageError("unknown command %q", command)
	}
	if err == nil {
		return 0
	}

	if commandErr, ok := errors.AsType[*commandError](err); ok {
		if !commandErr.reported {
			writeError(stderr, commandErr.err)
		}
		return commandErr.code
	}
	if isBrokenPipe(err) {
		return 0
	}
	writeError(stderr, err)
	return 1
}

func isHelp(arg string) bool { return arg == "--help" || arg == "-h" || arg == "-help" }

func startsOption(flags *flag.FlagSet, arg string) bool {
	name, prefixed := strings.CutPrefix(arg, "-")
	if !prefixed {
		return false
	}
	name, _, _ = strings.Cut(name, "=")
	return strings.HasPrefix(name, "-") || isHelp(arg) || flags.Lookup(name) != nil
}

// Check each value before flag.Parse consumes a following flag or a duplicate
// replaces it. An explicit = keeps literal values beginning with -- possible.
func parseOptions(flags *flag.FlagSet, args []string) error {
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if !strings.HasPrefix(arg, "-") || arg == "--" || isHelp(arg) {
			break
		}
		name, value, inline := strings.Cut(strings.TrimPrefix(strings.TrimPrefix(arg, "-"), "-"), "=")
		f := flags.Lookup(name)
		if f == nil {
			break
		}
		if b, ok := f.Value.(interface{ IsBoolFlag() bool }); ok && b.IsBoolFlag() {
			continue
		}
		if !inline {
			i++
			if i == len(args) || startsOption(flags, args[i]) {
				return fmt.Errorf("--%s requires a value", name)
			}
			value = args[i]
		}
		if value == "" && (name == "api-key-env" || name == "prompt-cache-retention") {
			continue
		}
		if strings.TrimSpace(value) == "" {
			return fmt.Errorf("--%s requires a non-blank value", name)
		}
	}
	return flags.Parse(args)
}

func parseGlobal(args []string) (options, []string, bool, error) {
	var opts options
	var help bool
	flags := flag.NewFlagSet("turnwire", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	flags.StringVar(&opts.configPath, "config", "", "path to JSON configuration")
	flags.StringVar(&opts.dataDir, "data-dir", "", "directory for local state")
	flags.BoolVar(&opts.quiet, "quiet", false, "suppress nonessential status output")
	flags.BoolVar(&opts.verbose, "verbose", false, "show diagnostic output")
	flags.BoolVar(&opts.version, "version", false, "print build information")
	flags.BoolVar(&help, "help", false, "show help")
	flags.BoolVar(&help, "h", false, "show help")
	if err := parseOptions(flags, args); err != nil {
		return options{}, nil, false, err
	}
	if flags.NArg() == 0 && !opts.version && !help && (opts.configPath != "" || opts.dataDir != "") {
		return options{}, nil, false, errors.New("--config and --data-dir require a path followed by a command")
	}
	return opts, flags.Args(), help, nil
}

func parseFlags(flags *flag.FlagSet, args []string, usage io.Writer, helpText string) ([]string, bool, error) {
	flags.SetOutput(io.Discard)
	if err := parseOptions(flags, args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			if writeErr := writeOutput(usage, []byte(helpText)); writeErr != nil {
				return nil, false, fmt.Errorf("write help: %w", writeErr)
			}
			return nil, true, nil
		}
		return nil, false, usageError("%v", err)
	}
	return flags.Args(), false, nil
}

func requireNoArgs(args []string) error {
	if len(args) != 0 {
		return usageError("unexpected argument %q", args[0])
	}
	return nil
}

func writeError(w io.Writer, err error) {
	fmt.Fprintf(w, "error: %v\n", err)
}

func runHelp(args []string, stdout io.Writer) error {
	if len(args) == 0 {
		return writeRootHelp(stdout)
	}
	if len(args) != 1 {
		return usageError("usage: turnwire help [command]")
	}
	text, ok := commandHelp(args[0])
	if !ok {
		return usageError("unknown command %q", args[0])
	}
	if err := writeOutput(stdout, []byte(text)); err != nil {
		return fmt.Errorf("write help: %w", err)
	}
	return nil
}

func writeRootHelp(w io.Writer) error {
	if err := writeOutput(w, []byte(rootHelp)); err != nil {
		return fmt.Errorf("write help: %w", err)
	}
	return nil
}

func isBrokenPipe(err error) bool {
	return errors.Is(err, io.ErrClosedPipe) || isPlatformBrokenPipe(err)
}

func writeOutput(w io.Writer, data []byte) error {
	err := writeFull(w, data)
	if isBrokenPipe(err) {
		return nil
	}
	return err
}

func writeFull(w io.Writer, data []byte) error {
	written, err := w.Write(data)
	if err != nil {
		return err
	}
	if written != len(data) {
		return io.ErrShortWrite
	}
	return nil
}

func commandHelp(command string) (string, bool) {
	switch command {
	case "init":
		return initHelp, true
	case "serve":
		return serveHelp, true
	case "doctor":
		return doctorHelp, true
	case "identity":
		return identityHelp, true
	case "peer":
		return peerHelp, true
	case "approve":
		return approveHelp, true
	case "checkpoint":
		return checkpointHelp, true
	case "log":
		return logHelp, true
	case "version":
		return versionHelp, true
	case "help":
		return "Usage: turnwire help [command]\n", true
	default:
		return "", false
	}
}

const rootHelp = `Turnwire is a signed, policy-guarded MCP channel between two environments.

Usage:
  turnwire [global flags] <command> [flags]

Commands:
  init       Write a safe configuration and create the audit directory
  serve      Serve signed mailbox tools over MCP stdio
  doctor     Check identities, peers, audit integrity, and guard access
  identity   Show, rotate, or revoke this endpoint's signing identity
  peer       Add, rotate, or remove a trusted peer key
  approve    Locally approve one exact review-required message
  checkpoint Print a signed audit-head checkpoint
  log        List, show, verify, or export audit events
  version    Print build information
  help       Show help for a command

Global flags (must appear before the command):
  --config PATH    JSON configuration path
  --data-dir PATH  Local state directory
  --quiet          Suppress nonessential status output
  --verbose        Show diagnostic output
  --version        Print build information
  -h, --help       Show this help
`

const initHelp = `Usage:
  turnwire [global flags] init [flags]

Flags:
  --force                       Replace an existing configuration
  --identity NAME               Endpoint identity (for example, work or personal)
  --deployment-id ID            Tunnel or custom-app deployment identity
  --endpoint URL                OpenAI Responses endpoint
  --model NAME                  Guard model (default pinned GPT-5.4 snapshot)
  --api-key-env NAME            API key environment variable; empty disables lookup
  --policy TEXT                 Operator channel policy
  --policy-version VERSION      Audited policy version
  --prompt-cache-retention MODE in_memory, 24h, or empty to omit
  --allow-remote[=BOOL]         Permit remote HTTPS (default true)
`

const serveHelp = `Usage:
  turnwire [global flags] serve

Runs signed mailbox tools over MCP stdin/stdout. Protocol output is the only stdout output.
`

const doctorHelp = `Usage:
  turnwire [global flags] doctor [--probe] [--json]

Flags:
  --probe  Send fixed non-user text through the configured guard
  --json   Emit a machine-readable report
`

const logHelp = `Usage:
  turnwire [global flags] log list [--type TYPE] [--conversation ID] [--limit N] [--json]
  turnwire [global flags] log show [--json] ID
  turnwire [global flags] log verify [--json]
  turnwire [global flags] log export --output PATH
`

const versionHelp = `Usage:
  turnwire version [--json]
`

const identityHelp = `Usage:
  turnwire [global flags] identity show [--json]
  turnwire [global flags] identity rotate --force --output PATH
  turnwire [global flags] identity revoke --force --output PATH
`

const peerHelp = `Usage:
  turnwire [global flags] peer add NAME PUBLIC_KEY
  turnwire [global flags] peer rotate NAME ROTATION_FILE
  turnwire [global flags] peer remove --force NAME
`

const approveHelp = `Usage:
  turnwire [global flags] approve [--yes] MESSAGE_ID
`

const checkpointHelp = `Usage:
  turnwire [global flags] checkpoint
`

func versionLine() string {
	return formatVersionLine(buildinfo.Current())
}

func formatVersionLine(info buildinfo.Info) string {
	parts := []string{"turnwire", info.Version}
	details := []string{info.Commit}
	if info.Modified != nil {
		if *info.Modified {
			details = append(details, "modified")
		} else {
			details = append(details, "clean")
		}
	}
	details = append(details, "built "+info.BuildTime, info.GoVersion)
	return strings.Join(parts, " ") + " (" + strings.Join(details, ", ") + ")\n"
}
