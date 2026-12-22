# Configuration

Turnwire reads one owner-only JSON file. It never loads repository config or
`.env` files.

Default locations:

- macOS config: `~/Library/Application Support/turnwire/config.json`
- macOS state: `~/Library/Application Support/turnwire/`
- Linux config: `${XDG_CONFIG_HOME:-~/.config}/turnwire/config.json`
- Linux state: `${XDG_STATE_HOME:-~/.local/state}/turnwire/`

Linux ignores relative values of `XDG_CONFIG_HOME` and `XDG_STATE_HOME`.

Global `--config PATH` and `--data-dir PATH` overrides precede the command.
Omit optional paths and `log list` filters to use their defaults. Explicit
blank paths, peer names, IDs and filters are errors, even on repeated flags.
Use `--policy=--text` for a literal value beginning with two dashes.
Every command supports `--help` without opening the endpoint.

`init` applies defaults only when a flag is omitted: explicit
`--api-key-env=''`, `--prompt-cache-retention=''`, and `--allow-remote=false`
are preserved. Explicit empty values for required settings are rejected.

## Complete shape

```json
{
  "identity": {
    "name": "work",
    "peers": [
      {
        "name": "personal",
        "public_key": "RAW_BASE64_ED25519_PUBLIC_KEY"
      }
    ]
  },
  "deployment": {
    "id": "turnwire-work"
  },
  "guard": {
    "api": "responses",
    "endpoint": "https://api.openai.com/v1/responses",
    "model": "gpt-5.4-2026-03-05",
    "api_key_env": "OPENAI_API_KEY",
    "allow_remote": true,
    "policy_version": "turnwire-default-v1",
    "policy": "Allow only low-sensitivity coordination text...",
    "prompt_cache_retention": "in_memory"
  },
  "limits": {
    "max_message_bytes": 16384,
    "max_audit_bytes": 268435456,
    "timeout": "120s",
    "max_message_age": "24h",
    "max_concurrent": 1,
    "max_requests_per_minute": 60,
    "max_guard_calls_per_hour": 120
  },
  "audit_dir": "/optional/absolute/owner-only/path"
}
```

Unknown fields rejected. Omitted fields use their defaults. Explicit empty
strings and `false` guard settings are preserved when CLI commands rewrite the
configuration, including peer updates.

## Identity and peers

`identity.name` is the signed endpoint address. `turnwire init` generates
`identity.ed25519` inside owner-only state. The private key never appears in
config or CLI output. `turnwire identity show` prints only the public key.

Each peer binds an allowed name to a raw-base64 Ed25519 public key. Duplicate
names, self-peers, malformed keys, and unconfigured destinations fail closed.
Add peers with `turnwire peer add NAME PUBLIC_KEY`.

`turnwire identity rotate --force --output PATH` records a transition signed by both keys, replaces the local key, and publishes the certificate. Transfer that JSON out of band and run `turnwire peer rotate NAME ROTATION_FILE` on every peer. `turnwire identity revoke --force --output PATH` records a signed certificate and checkpoint, destroys the local key, and publishes the bundle. Remove the peer pin with `turnwire peer remove --force NAME`.

Choose a certificate destination outside the audit and approvals directories. After an interruption, retry the same operation with the original output path. Turnwire can recover the exact signed certificate for a pending, committed key change from the audit log. If an unrelated file blocks publication, choose a fresh path. If recording completion exceeds the audit quota, increase the quota and retry.

Rotation and revocation record completion before printing their status. If writing that status fails, inspect the certificate at the original path. For a rotation, compare its `new_public_key` with the result of `turnwire identity show --json`. A retry at the same path preserves the published certificate. After completion, running rotation with a fresh output path rotates the key again.

Changing the identity name while reusing a private key changes the signed
logical identity. Once the journal contains an outbound proposal or a verified
inbound message, the service requires the original local identity name to replay
it. To use a new name, initialize a separate state directory and update the
peer pins explicitly.

## Deployment identity

`deployment.id` is the operator-declared tunnel/custom-app identity. It enters
every startup attestation and signed checkpoint. Set it to a stable deployment
identifier that matches the OpenAI-side tunnel/app inventory; it is evidence,
not a remote proof that OpenAI associated the correct tunnel.

## Guard

Only non-streaming Responses accepted. Remote traffic is restricted to exactly
`https://api.openai.com/v1/responses`; alternate HTTPS hosts, ports, query
strings, and fragments rejected. HTTP allowed only for literal loopback IPs for
testing. Redirects and ambient proxies disabled.

Every eligible outbound and valid inbound message is untrusted JSON beneath a
fixed classifier instruction. Requests set:

```json
{
  "store": false,
  "background": false,
  "tools": [],
  "text": {
    "format": {
      "type": "json_schema",
      "strict": true
    }
  }
}
```

The model selects one classification from a closed enum. Turnwire maps that
single value to a consistent `allow`, `review`, or `deny` verdict. The response
must identify the exact configured model snapshot and include both OpenAI
response and request IDs. Exactly one assistant message with one verdict text
part is required; reasoning items may accompany it. Multiple verdicts, refusals,
unexpected output items, malformed trailing items, and duplicate JSON keys
(including case aliases) fail closed. Invalid output, a different returned model,
missing evidence, HTTP failure, missing credentials, cancellation, and timeout
produce no envelope. Deterministic secret rules can deny before the API call.

Default: pinned GPT-5.4 with `in_memory` cache retention. Current OpenAI
requirements reject `in_memory` for GPT-5.5; use `24h` or set
`prompt_cache_retention` to `""` to omit it from guard requests. Leaving the
configuration field out uses the `in_memory` default. Init selects
`24h` for GPT-5.5 when the cache-retention flag is omitted. Prefer GPT-5.4 in a dedicated Zero Data Retention project
when lower cache retention matters. Only `gpt-5.4-2026-03-05` and
`gpt-5.5-2026-04-23` are accepted; floating aliases are rejected.

`api_key_env` names an existing environment variable. Its value is never
written or logged. Set it to `""` for a loopback test guard that needs no
authentication. `policy` enters every verdict; increment `policy_version`
whenever its meaning changes. Callers cannot select model or policy.

## Local approval

A `review` creates an immutable pending record beneath owner-only `approvals`.
`turnwire approve MESSAGE_ID` displays exact direction, peers, body hash, and
body, then requires local confirmation. Approval binds to the exact SHA-256
body. MCP has no approval tool.

A body that still fits `max_message_bytes` can expand past the 2 MiB approval
file once JSON escapes it. That body is stored raw in an owner-only file beside
the pending record; missing, malformed, or hash-mismatched bodies fail closed
before display or approval.
v0.1.6 can still read an inline pending record. It cannot read a spilled
record, so rolling back to v0.1.6 leaves those pending reviews unreadable
until the current binary is restored. Approved records stay inline and remain
readable.

Retrying reruns deterministic and model guards. Once the message requires local review, a later model allow still requires the exact pending approval. Approval can override only
`review`, never `deny` or a guard failure. Malformed approval records fail closed,
including extra JSON values, invalid text encoding, unknown fields, and duplicate
JSON keys (including case aliases and escaped spellings).

If `turnwire approve` reports `stored value published without a successful directory sync`,
the grant is already visible. Another process can use it even though the command
returned an error. Its durability across power loss is uncertain. After resolving
the storage error, run `turnwire approve MESSAGE_ID` again for the same message.
Check the displayed direction, peers and body before confirming. A successful
repeat syncs the approvals directory and accepts the matching grant. Then retry
the original tool call.

If the service exits before a reviewed outbound send returns, retry
`send_message` with the same request ID and arguments. Use
`turnwire log show --json REQUEST_ID` to inspect the attempts. An
`approval_consumed` event records that an attempt used the matching grant.
An admitted retry rechecks policy while the outbound request has neither a
`message_blocked` nor an `outbound_released` event. It can record another
`approval_consumed` for the same grant or return a denial. After an outbound
`message_blocked`, an admitted retry returns the recorded denial. After
`outbound_released`, it returns the original signed envelope. Peer confirmation
is recorded separately as `delivery_confirmed`.

On the receiving endpoint, an inbound `message_blocked` records one denied
attempt. The inbox stays empty for that message, and the receiver issues no
acknowledgement. The receiver keeps the signed envelope bound to its message
ID across restart. An admitted retry of that same, still-valid envelope runs
the inbound policy checks again. A different, otherwise valid envelope with
the same ID returns a conflict. After acceptance, an admitted retry of the
same valid envelope skips policy evaluation. It returns the stored receipt
when that receipt verifies with the receiver's current key. After receiver
key rotation, it signs a new receipt for the original acceptance sequence,
audit head, and timestamp.

A released envelope keeps the timestamp of its original proposal. Time spent
waiting for local approval counts toward the receiving endpoint's
`max_message_age`, including on the first delivery attempt.

## Limits

- `max_message_bytes`: exact UTF-8 body; maximum 1 MiB.
- `max_audit_bytes`: encoded audit quota; default 256 MiB, maximum 512 MiB.
- `timeout`: one model guard call.
- `max_message_age`: accepted envelope/acknowledgement age.
- `max_concurrent`: guard operations; default 1, maximum 8.
- `max_requests_per_minute`: all MCP tool operations; default 60, maximum 600.
- `max_guard_calls_per_hour`: combined outbound and inbound model calls;
  default 120, maximum 1000.

Budgets are fixed-window counters persisted and fsynced before admission. They
survive restart. Once a counter rolls over, calls timestamped before the new
window starts are denied until the clock catches up. Corrupt or unwritable
accounting fails closed. MCP additionally rejects JSON-RPC batches, emits only
structured tool results, caps each output frame, and stops `list_messages`
before its encoded result exceeds the fixed protocol ceiling.

Empty/invalid text, NUL, expired or future records, wrong destinations, unknown
peers, bad signatures, body-hash mismatches, replay conflicts, and over-limit
data fail closed.

Committed send and receive results retain their original `reason_code` across
restarts, including locally approved reviews. Returning a cached result does
not rerun the model guard.

## Storage

Config, state, identity keys, approvals, budget counters, `audit.key`, and
`audit.jsonl` must be current-user
owned without group/other access or granting ACLs. Final symlinks rejected.
Components traversed through held, no-follow descriptors. Audit text is
AES-256-GCM encrypted before it enters `audit.jsonl`; hashes and metadata remain
available for verification. The key is a separate owner-only state file, not a
substitute for full-disk encryption or a hardware-backed secret store. Audit
entries are appended and synced before release, acceptance, or acknowledgement
returns.

The log is append-only and SHA-256 hash chained; deleting or truncating it would
also remove replay and delivery state. Do not rotate it destructively. Export
redacted signed metadata periodically, retain the full encrypted state for the
endpoint's lifetime, monitor quota, and decommission into a new identity/state
directory before exhaustion. See the deployment runbook.
