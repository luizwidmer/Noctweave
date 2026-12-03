# NoctweaveCLI

`NoctweaveCLI` is the native diagnostic and headless-client surface for the
Noctweave 1.0 architecture.

```sh
swift run --package-path NoctweaveCore NoctweaveCLI help
```

## Local state

```sh
swift run --package-path NoctweaveCore NoctweaveCLI init \
  --display-name "local mask" \
  --accept-privacy-policy true \
  --accept-terms-of-use true

swift run --package-path NoctweaveCore NoctweaveCLI status
swift run --package-path NoctweaveCore NoctweaveCLI relationships-v5
swift run --package-path NoctweaveCore NoctweaveCLI relationships
```

The display name is a local persona label. It is never used as a relationship
pseudonym or transmitted automatically.

Initialization fails unless both legal acceptance flags are explicitly `true`.
The CLI records those exact onboarding gates in encrypted local state; it does
not infer acceptance from running a command or from a previous installation.

State is encrypted by default. Without `--state`, the database lives at the
platform's user Application Support location under
`NoctweaveCLI/client-state.json`, not in the current working directory.
`--plaintext true` is available only in debug builds for disposable test fixtures;
release builds reject it before touching state. `--state path`
selects another state file; its parent must be owned by the current user and
must not be group/other writable. The CLI creates a missing final state
directory with mode `0700` but does not change an existing caller-owned
directory's permissions.

Each command rejects options outside its own strict allowlist before loading
state or performing network/file side effects. Sensitive inputs are read once
through a held descriptor, must be bounded regular files, and cannot be final
component symlinks, FIFOs, or growing files. Sensitive outputs are created with
mode `0600`, flushed with their parent directory, and installed without
replacement. An exact existing artifact is accepted as an idempotent retry;
different existing bytes are never clobbered. Output paths may not overlap the
state file, its pending/lock files, or the command's input artifacts.

## Fresh Direct v5 enrollment

`pair-v5-relay` authenticates a fresh Direct v5 bootstrap through a
rendezvous-enabled TLS relay. Both peers need initialized encrypted state.
Start one command per peer and keep both processes running.

```sh
# Initiator
swift run --package-path NoctweaveCore NoctweaveCLI pair-v5-relay \
  --role initiator --relay https://relay.example --state ./initiator-state.json \
  --authority-out ./initiator.pub --peer-authority-file ./responder.pub \
  --enrollment-out ./enrollment.private --digest-out ./enrollment.sha384

# Responder
swift run --package-path NoctweaveCore NoctweaveCLI pair-v5-relay \
  --role responder --relay https://relay.example --state ./responder-state.json \
  --authority-out ./responder.pub --peer-authority-file ./initiator.pub \
  --enrollment-file ./enrollment.private --trusted-digest-file ./enrollment.sha384
```

The filenames are local to each peer. Exchange the raw authority files over
an authenticated channel. After the initiator writes the enrollment,
transfer it confidentially to the responder and send the raw SHA-384 digest
over an independent authenticated channel. Install the input files atomically.
The responder's private enrollment file must have mode 0600.

The command reports `routes-active`, the fresh IDs, and the transcript hash
after both routes are authenticated and the encrypted state is committed.
Its exchange keys are process-local, so an interrupted pairing process
requires fresh files and a new invitation.

### Direct v5 delivery and the release floor

Run the v5 delivery commands with the installed relationship ID, its exact
relay URL, and the same encrypted state used for pairing. The
`relationships-v5` command lists the IDs and transport addresses of installed
v5 relationships without contacting the relay.

| Command | Behavior |
| --- | --- |
| `send-v5 --transaction <uuid> --text-file <private-file>` | Stores the message before publication. Retry with the same UUID and content after an interruption. Use `--text-stdin true` for a private input pipe. |
| `send-v5-attachment --transaction <uuid> --file <path> --mime-type <type/subtype> [--ttl-seconds <seconds>]` | Uploads encrypted file chunks, then publishes the attachment descriptor. Retry with the same UUID, file bytes, media type, and TTL. |
| `retry-v5-attachment --transaction <uuid>` | Resumes an anchored attachment upload or descriptor publication using the saved transaction. The source file is unnecessary. |
| `cancel-v5-attachment --transaction <uuid>` | Removes an unfinished upload before a message counter has been assigned. Already uploaded relay chunks expire on their original schedule. |
| `sync-v5` | Commits a bounded receive page and reports counters. |
| `inbox-v5 --out <private-file>` | Exports committed messages to a private file for local use. |
| `fetch-v5-attachment --counter <n> --out <new-private-file>` | Downloads the selected committed v5 attachment from the relationship relay. Saves the file after verifying every chunk and the complete digest. |
| `ack-v5 --through <counter>` | Clears that prefix from the local inbox after it has been saved. |
| `maintain-v5` | Renews the live receive lease when at most six hours remain and queues its signed update. |
| `receipt-v5` | Publishes the latest signed delivery receipt after sync, or retries a receipt whose relay acknowledgement was interrupted. |
| `recover-v5-initiate --invitation-out <private-file>` | Reserves a five-minute invitation after both v5 leases expire or after local sync records a retention gap. |
| `recover-v5-accept --invitation-file <private-file>` | Verifies the peer's invitation and reserves it in the local state. |
| `recover-v5-resume [--wait <seconds>]` | Advances the recovery with the existing relay and protected state. Run it on both endpoints. |
| `recover-v5-export-invitation --invitation-out <private-file>` | Re-exports a locally authored reserved invitation, including after expiry. |
| `recover-v5-export --continuation-out <new-private-file> [--previous true]` | Exports sealed proof after the carrier expires. Use `--previous true` to export the most recent completed proof during a newer reservation. Use a fresh private output path for each export. |
| `recover-v5-import --continuation-file <private-file>` | Verifies a peer's sealed continuation and reports `advanced`, `installed`, or `replacement-required`. |
| `recover-v5-abandon --abandonment-out <private-file> [--invitation-file <private-file>]` | Retires an exact expired attempt before a local grant is staged and exports the signed proof. Supply the original peer invitation if it was never reserved locally. |
| `recover-v5-export-abandonment --abandonment-out <private-file>` | Re-exports the latest locally signed abandonment proof after restart or during a newer attempt. |
| `recover-v5-import-abandonment --abandonment-file <private-file>` | Authenticates the peer's proof and retires the exact expired reservation. |
| `replay-v5` | Publishes retained application envelopes over the replacement routes before new sends. |

Transfer the recovery invitation confidentially as a private file. If
the resume wait ends while the invitation is live, repeat the command with
the same state. If resume reports `waiting-for-continuation`, exchange
private continuation files using export and import. After an import reports
`advanced`, export the new proof for the peer. An installed endpoint can
export again to help the other endpoint finish. After both sides install,
run `replay-v5` on each endpoint.

If both signed replacement leases expired before an endpoint finished, its
import can report `replacement-required`. Export its proof for the peer to
finish the same lineage, then exchange a fresh invitation for the same v5
relationship and relay. Run `replay-v5` after the new pair installs. A peer
that renewed an already installed lease may need to wait for its effective
leases to expire before accepting an expiry-based invitation.

If resume reports `abandonment-required`, export an abandonment proof
and transfer it confidentially. The other endpoint imports the proof
before accepting a fresh recovery invitation. A peer that missed the
original invitation supplies the expired private file to `recover-v5-abandon`.
The original author can re-export that file if necessary. Keep the same
v5 relationship, relay, and protected state throughout.

If sync reports a retention gap, the receive cursor and committed inbox stay
in place. Exchange a recovery invitation with the existing v5 peer to
replace the pair of routes and replay the exact retained messages.

`send-v5-attachment` accepts a regular file from 1 byte to 8 MiB and a lowercase
media type without parameters, such as `image/png`. The relay must support
media blobs. The TTL ranges from 60 to 604,800 seconds and defaults to 86,400
seconds. It starts when the relay creates the blob. A successful send reports
the transaction UUID and one-based message counter. `send-v5` sends text.

If the upload expires before the descriptor is staged, cancel the unfinished
transaction and send again. Use `retry-v5-attachment` with the same UUID after
an interrupted upload or publication. If the relationship needs route recovery, replay
publishes the exact retained descriptor. The recipient can fetch its file
while the encrypted chunks remain on the relay.

`inbox-v5` lists attachment metadata without file bytes or keys. Use the
message's one-based counter with `fetch-v5-attachment` before acknowledging
that inbox prefix.

## Local history

Live pairing and messages require Direct v5 generation 2. The CLI enforces
the signed profile and generation when opening invitations and session state.
Use a fresh state file to replace a generation 1 preview workspace and keep
the original file if you need its local data. The optional environment setting `NOCTWEAVE_CLI_MINIMUM_DIRECT_PROFILE`
accepts only `5`. Use `relationships` to list retired v4 records and export
their locally committed history to a private file.

```sh
swift run --package-path NoctweaveCore NoctweaveCLI history \
  --relationship 00000000-0000-0000-0000-000000000000 \
  --out ./history.private.json
```

The archive excludes pending sends and requires no relay. To communicate with
a previous contact, use fresh v5 enrollment. The older experimental group
commands `groups`, `group-status`, `group-events`, and
`group-admissions` display saved records locally.

## Burn

```sh
swift run --package-path NoctweaveCore NoctweaveCLI burn-persona \
  --confirm BURN \
  --replacement-name "fresh local mask"
```

Burn removes the old persona record from local state and creates an unrelated
empty container. It records retired identifiers locally for the reuse denylist.

To intentionally erase the entire encrypted local database, including all
personas and group state, use the distinct destructive command:

```sh
swift run --package-path NoctweaveCore NoctweaveCLI erase-local-state \
  --confirm ERASE:<first-16-hex-SHA256-of-canonical-absolute-state-path>
```

Encrypted mode advances an identity-free local rollback tombstone before the
database is considered erased. Missing files are never interpreted as a fresh
state automatically. The confirmation is bound to the canonical state path so
a token copied from one database cannot authorize another. Invoke the command
without a valid token to print the exact expected value, verify the path, then
repeat it deliberately.

## Relay diagnostics

```sh
swift run --package-path NoctweaveCore NoctweaveCLI endpoint \
  --relay wss://relay.example

swift run --package-path NoctweaveCore NoctweaveCLI health \
  --relay https://relay.example

swift run --package-path NoctweaveCore NoctweaveCLI info \
  --relay https://relay.example
```

Use `--auth-file path` for an operator-supplied bearer token and `--timeout
seconds` to change the request timeout.
