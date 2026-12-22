# Changelog

## Unreleased

## 0.2.1 - 2026-12-22

**Highlights:** A blank log filter returned the entire audit log, and a blank path could select an unintended endpoint. Both now produce errors. Every command supports `--help`.

- Reject blank endpoint paths, log filters and operation targets before opening state. All commands, including peer operations and checkpoint, now print help and exit successfully on `--help`.

## 0.2.0 - 2026-12-21

**Highlights:** Pending reviews now require local approval across retries and restarts. Security fixes bind transfer history to the original endpoint and patch vulnerabilities in the Go standard library.

### Approvals and message delivery

- Keep a pending inbound or outbound review binding in force across retries and restarts, including when the provider subsequently allows the message or the process stops before saving the pending file.
- Publish concurrent inbox acceptances in audit sequence order so paginated readers can see every message.
- Refuse to serve a transfer journal under a different local endpoint name, including when the original signing key is still installed.
- Verify the body hash and requested message ID before displaying a pending approval.
- Abort local approval if the review display or confirmation prompt cannot be written, including when the output pipe closes.
- Keep concurrent confirmation retries bound to a single audit receipt.
- Require the complete interactive approval answer to fit the prompt limit so an overlong answer cannot be approved from its prefix.
- Reject damaged approval records with invalid directions or endpoint names before displaying the message or granting approval.
- Reject oversized pending review metadata before storing its body so a later valid review can reuse the message ID.
- Reject alternate signature encodings before binding a message ID or issuing its delivery receipt.
- Enforce the expiry of signed envelopes and receipts even at the largest supported message age.
- Evaluate both timestamp bounds of a signed message or receipt at the same instant so a wall-clock rollback cannot admit stale input.
- Isolate the envelope and acknowledgement returned by mailbox operations so caller edits cannot corrupt later idempotent responses.
- Honor a canceled inbox request before charging its request budget or recording a successful read.
- Close mailbox budget stores when the last worker exits, even if the caller stopped waiting for shutdown.

### Identity and key recovery

- Recover interrupted identity rotations and revocations from the encrypted audit log. Publish the signed certificate after committing the key change and preserve existing outputs on retry.
- Require the revocation checkpoint signer to match the prepared key. When recovering a committed revocation, verify both signatures and identity pins before publishing the saved certificate.
- Preserve the signed revocation certificate when inspecting a plan after key deletion.
- Publish complete identity certificates atomically without overwriting an existing output.
- Keep identity rotation, revocation and recovery bound to the locked audit directory when its configured path moves.
- Reject identity certificate destinations in the audit and approvals directories before changing a key.
- Detect a stored Ed25519 identity whose public half disagrees with its seed before serving or reporting a healthy signer.
- Require the canonical public key in peer pins and rotation certificates. For a previously hand-edited pin with an alternate base64 spelling, verify the peer identity independently and replace the pin with its unpadded public key.
- Reject ambiguous or malformed JSON in peer rotation certificates before replacing the pinned key.
- Reject peer rotation files larger than 64 KiB, including trailing data past a valid certificate.

### MCP transport

- Preserve distinct integer MCP request IDs above 2^53 through admission, cancellation, and replies, including server-busy errors. Equivalent decimal and exponent spellings address the same request.
- Preserve all 64 bits of signed audit sequences and inbox cursors in MCP tool arguments and structured results, including values above 2^53.
- Reject MCP frames with repeated JSON object keys before interpreting a signed transfer or recording its receipt.
- Process MCP cancellations while a slow stdout pipe holds busy replies. Disconnect when the bounded reply queue fills.
- Interrupt a blocked MCP response on process cancellation when a client stops reading its stdout pipe.
- Apply the MCP output-frame limit to overload replies that echo a request ID.
- Handle long scientific numbers in MCP request metadata and tool retry responses consistently across Go versions while preserving tool argument bytes.
- Accept trailing JSON whitespace in valid MCP frames, including the last frame at EOF.

### Audit history and storage

- Require existing audit history and its key when serving, diagnosing, or exporting an initialized endpoint. Reinitializing configuration also preserves the history bound to an existing identity or audit key.
- Publish a redacted audit export only after its signed checkpoint and all entries have been written. Interrupted exports can reuse their intended filename. An occupied destination is rejected before streaming.
- Keep redacted audit exports out of managed state directories and sign them with the identity bound to the opened log.
- Report an incomplete audit scan if the journal shrinks while entries are being verified.
- Preserve the existing audit history when a mailbox fails to reopen. The startup attestation is recorded after mailbox recovery succeeds.
- Sign standalone checkpoints using the identity in the locked audit directory even if another directory replaces its configured pathname.
- Report the genesis hash for an empty verified audit log so it agrees with the signed checkpoint.
- Reject truncated audit keys before opening an AES-256 audit log.
- Allow indexed reads of already verified historical audit records whose physical line length exactly equals the scanner limit.
- Reject an empty ID in `log show` so it cannot select audit entries with no message ID.
- Bind deployment measurements to the running executable so replacing its pathname cannot attest the replacement binary for the old process.
- Initialize approvals and load the service signing key and approvals from the locked endpoint directory even if its configured pathname moves.
- Keep audit encryption keys bound to the same directory as the opened history if the configured path moves.
- Serialize endpoint initializers and keep initial history and key creation bound to the held directory. A creator cannot replace a missing key after another writer has populated the journal.
- Publish new immutable keys and approval records atomically so interrupted writes cannot leave partial values at their final names.
- Fail closed before opening a path when owner-only no-follow opens are unsupported.

### Guard checks and usage limits

- Refuse late guard decisions even when the call deadline expires before cancellation is delivered.
- Apply the payment-card checksum and token boundaries to the same number so unrelated digit strings cannot jointly trigger review.
- Reject an explicitly unfinished verdict message even when the enclosing guard response reports completion.
- Require the exact case-sensitive property names from the guard verdict schema.
- Record a failed guard call when a provider returns identifiers that cannot be saved as audit evidence.
- Record a provider failure when an evaluator returns an unsupported policy decision.
- Report guard HTTP failures as soon as their status arrives, even when the error response body stalls.
- Keep mailbox request, guard-call and MCP frame budgets with the locked endpoint history if its state pathname moves during startup.
- Keep a visible budget debit when directory sync fails so the same retry obeys its limit both before and after restart.
- Prevent clock rollback from spending the next window’s allowance after a failed or interrupted counter write.
- Reject ambiguous or incomplete usage in stored budget counters on restart.
- Preserve the current budget when a new window starts outside the timestamp range the counter can reload.

### Configuration and diagnostics

- Reject duplicate config fields, including case or escape variants, before they can override the endpoint identity, policy or limits.
- Reject invalid UTF-8 and unpaired surrogate escapes in configuration instead of silently changing policy text.
- Require an explicit config document to be a JSON object. An empty object still selects defaults.
- Reject audit directory paths containing a NUL when loading or writing configuration.
- Reject an invalid guard destination port during configuration, before a request can consume a guard-call allowance.
- Ignore relative XDG configuration and state directory overrides on Linux so initialization uses the user's normal home directories.
- Publish a newly created configuration only after its full contents reach disk. A failed initial create can be retried without replacing an incomplete file.
- Serialize peer edits and configuration replacements in the same configuration directory. Retry a contending writer after the active command finishes.
- Preserve a failing doctor exit status when its text or JSON report is piped to a reader that closes early.

### Builds and dependencies

- Build with Go 1.27.5 on Linux and Go 1.26.12 on macOS to fix reachable standard-library vulnerabilities while preserving Go 1.26 source and macOS 12 support.
- Make file logging opt-in for the launchd example so tunnel output never defaults to a shared temporary directory.
- Check the macOS deployment target of every architecture in a universal binary.
- Restore empty and populated macOS keychain search lists during packaging, and stop before importing a key if the original list cannot be read.
- Refresh Go tooling to `golang.org/x/tools` v0.54.0 and CI vulnerability checks to `govulncheck` v1.11.0.
- Refresh OS support to `golang.org/x/sys` v0.51.0, thanks @dependabot. #62
- Update `github.com/google/jsonschema-go` to v0.4.4, thanks @dependabot. #65

### Recovery guidance

- Explain how to retry an interrupted, approved outbound send and interpret its audit events.
- Clarify how the receiver handles an envelope retried after denial or acceptance.
- Document how to retry a local approval after its grant was published but syncing the approvals directory failed.
- Clarify how to check an identity rotation or revocation after writing its status fails.

## 0.1.9 - 2026-12-05

**Highlights:** Address GO-2026-6859 with patched Go toolchains and guard against cancelled MCP requests exhausting admission slots.

- Build with patched Go 1.27.4 on Linux and Go 1.26.11 on macOS to address GO-2026-6859 while preserving Go 1.26 source and macOS 12 support.
- Guard MCP SDK upgrades against cancelled requests exhausting stdio admission slots; retain v1.8.0 while v1.9.0 fails the transport regression test.
- Refresh OAuth2, concurrency, and Go tooling dependencies while preserving Go 1.26 source support.
- Refresh OS support to `golang.org/x/sys` v0.50.0, thanks @dependabot.
- Refresh the pinned Go setup action to v7.1.0 for CI and release builds, thanks @dependabot.

## 0.1.8 - 2026-10-23

**Highlights:** Fix GO-2026-6809 in crypto/x509 with patched Go toolchains while retaining macOS 12 support.

- Build with Go 1.27.3 on Linux and Go 1.26.10 on macOS to reject the disclosed eMudhra incident keys.

- Move macOS tests and releases to Apple Silicon `xcode-27` runners, verify x86_64 binaries under Rosetta, preserve the macOS 12 minimum, and support non-publishing release dry runs.

## 0.1.7 - 2026-10-11

**Highlights:** Oversized local approvals work reliably, with Go security fixes and signed, notarized macOS binaries.

- Preserve local approval of legal messages whose JSON escapes exceed the 2 MiB approval-file limit using bounded, integrity-checked body sidecars; spilled pending reviews require the newer binary after rollback, thanks @SebTardif.
- Build Linux releases with Go 1.27.2 and macOS releases with Go 1.26.9 to address standard-library vulnerabilities while retaining macOS 12 support; pin CI to the same patched toolchains and check reachable vulnerabilities.
- Sign and notarize macOS release binaries with Developer ID before archiving, checksumming, and attesting them.
- Refresh OS and concurrency support to `golang.org/x/sys` v0.49.0 and `golang.org/x/sync` v0.24.0, and update the release artifact actions to improve rate-limit retries, thanks @dependabot.
- Refresh Go tooling to `golang.org/x/tools` v0.51.0 while retaining Go 1.26 source support.

## 0.1.6 - 2026-09-22

**Highlights:** Guard verdicts and local approvals fail closed on ambiguous JSON.

- Fail closed on conflicting or malformed guard output, including duplicate JSON keys, instead of accepting an allow verdict while ignoring denials, refusals, or unexpected tool calls.
- Reject ambiguous local approval records with duplicate JSON fields, including case aliases and escaped spellings, during display, approval checks, and retries.

## 0.1.5 - 2026-09-13

**Highlights:** Release binaries run on macOS 12–14 again.

- Fix the macOS release deployment target so users on macOS 12–14 can run the release binaries again; gate both architectures before publishing.

## 0.1.4 - 2026-09-13

**Highlights:** Accepted inboxes survive local identity rotation, and send/receive results persist across restarts.

- Recover accepted inboxes after local identity rotation and refresh delivery receipts with the current key while preserving their original acceptance proof.
- Preserve complete send and receive results across restarts, including reason codes for approved reviews and older audit logs.
- Reject malformed local approval records consistently, including trailing JSON, invalid text encoding, and unknown fields on retries.
- Honor explicit empty and false init flags, including cache retention and remote-access policy, and reject explicitly empty required settings.
- Apply the log-show display budget to audit details as well as message text, matching log-list accounting.
- Compatibility: source builds now require Go 1.26 to use current Go support libraries after Go 1.25 left upstream support; release binaries retain macOS 12 compatibility.

## 0.1.3 - 2026-09-11

**Highlights:** Reliable guard configuration across peer updates and bounded guard requests.

- Preserve explicit empty and false guard settings during config rewrites, including peer updates, so saved settings do not revert to defaults or invalidate GPT-5.5 configurations.
- Bound default OpenAI guard requests while honoring configured call timeouts, and avoid a panic when DefaultTransport is not *http.Transport, thanks @SebTardif.
- Refresh Go tooling, SBOM generation, and release attestations; test Go 1.25, 1.26, and 1.27 while retaining Go 1.25 source support and macOS 12 release compatibility.

## 0.1.2 - 2026-08-02

- Bound MCP shutdown so a stuck worker cannot hang process exit, thanks @SebTardif.
- Rewrite the README with clearer installation, setup, security, and operations guidance.
- Refresh the release attestation action and Go tooling dependencies.

## 0.1.1 - 2026-08-01

- Update the MCP Go SDK to 1.7.0 with protocol 2026-07-28 compatibility.
- Treat closed stdout pipes as clean CLI pipeline completion, thanks @SebTardif.

## 0.1.0 - 2026-07-27

- Initial release of Turnwire as a signed peer mailbox with outbound and inbound GPT-5.4/GPT-5.5 guards, deterministic secret blocking, local hash-bound approvals, delivery acknowledgements, and bilateral audit receipts.
- Add Ed25519 endpoint identities, trusted-peer configuration, OpenAI request evidence, signed audit checkpoints, and practical Secure MCP Tunnel deployment guidance.
- Harden the channel with exact returned-model pinning, single-classification verdicts, request and model-call budgets, structured-only byte-bounded MCP output, and JSON-RPC batch rejection.
- Encrypt audit text at rest, persist fail-closed request/model budgets across restarts, bind measured deployments into signed checkpoints, and add dual-signed identity rotation, revocation, peer removal, and redacted audit exports.
- Add hardened systemd/launchd tunnel service examples and a tag-only release pipeline producing checksummed archives, CycloneDX SBOMs, and GitHub build-provenance attestations.
