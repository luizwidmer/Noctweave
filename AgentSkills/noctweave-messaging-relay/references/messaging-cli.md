# NoctweaveCLI messaging reference

The CLI requires Direct v5 for live pairing and messaging. It reads retired
Direct v4 relationships and experimental group records from local state.

## Relay diagnostics and local state

```sh
swift run --package-path NoctweaveCore NoctweaveCLI help
swift run --package-path NoctweaveCore NoctweaveCLI endpoint --relay https://relay.example
swift run --package-path NoctweaveCore NoctweaveCLI health --relay http://127.0.0.1:9340
swift run --package-path NoctweaveCore NoctweaveCLI info --relay http://127.0.0.1:9340
```

The health and info commands send `nw.core@2` operations through `/relay`.

```sh
swift run --package-path NoctweaveCore NoctweaveCLI init \
  --display-name "local label" \
  --accept-privacy-policy true \
  --accept-terms-of-use true
swift run --package-path NoctweaveCore NoctweaveCLI status
```

Default state lives in the user's application-support directory. It is
encrypted with an independently protected local rollback anchor. A custom
`--state` path uses a caller-owned private directory. Debug builds offer
`--plaintext true` for disposable fixtures. Names and other persona labels
stay local.

## Direct v5

Use `pair-v5-relay` on both peers with a TLS relay and initialized encrypted
state. Exchange the fresh authority files over an authenticated channel and
transfer the enrollment file confidentially. Send the enrollment digest over
an independently authenticated channel. The pairing result reports the fresh
relationship ID and conversation ID once the application routes are installed.
Use `relationships-v5` to recover the installed relationship ID and relay
address from local state.

```sh
swift run --package-path NoctweaveCore NoctweaveCLI relationships-v5 --state alice.json
swift run --package-path NoctweaveCore NoctweaveCLI send-v5 \
  --state alice.json --relay https://relay.example --relationship <uuid> \
  --transaction <retry-uuid> --text-file message.private
swift run --package-path NoctweaveCore NoctweaveCLI sync-v5 \
  --state bob.json --relay https://relay.example --relationship <uuid>
```

Retry a send with the same transaction UUID and exact message bytes. After
sync, use `receipt-v5` to publish evidence of committed delivery,
`inbox-v5` to export messages to a private file, and `ack-v5` to clear saved
counters locally. A relay acceptance and a peer delivery receipt establish
different events.

`maintain-v5` renews a live receive lease. Use the recovery exchange after
both leases expire or when local sync detects a relay retention gap. The
peers install replacement routes and replay the exact retained envelopes
before resuming sends. Follow the
[CLI enrollment, delivery and recovery commands](../../../NoctweaveDocumentation/noctweave_cli_usage.md#fresh-direct-v5-enrollment)
for flags, retries and continuation files.

## Archives and local removal

Use `relationships` to list retired v4 records and `history --relationship
<uuid> --out <private-file>` to export confirmed local messages. Fresh v5
enrollment establishes an independent relationship with a former peer.
Use `groups`, `group-status`, `group-events` and `group-admissions` for local
inspection of saved experimental group records. The
[Swift public API](../../../NoctweaveDocumentation/noctweave_core_public_api.md)
covers SDK integration separately.

```sh
swift run --package-path NoctweaveCore NoctweaveCLI burn-persona \
  --state alice.json --confirm BURN --replacement-name "new local label"
```

Burn commits the retired relationship identifiers to the rollback-anchored
local journal before replacing the active persona. For complete local erasure, run
`erase-local-state` without a confirmation to obtain the token bound to that
state path, verify the target, then repeat with the exact token.

## Private inputs and outputs

Keep private invitation, continuation, message and state files private. The
CLI installs private output in mode `0600` and accepts existing identical
bytes as an idempotent retry. Provide a relay bearer token through
`--auth-file`. Keep decrypted payloads, route capabilities and local keys
out of logs.
