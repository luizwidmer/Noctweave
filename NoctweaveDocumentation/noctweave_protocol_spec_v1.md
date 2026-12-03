# Noctweave Protocol 1.0

Status: normative 1.0 candidate; implemented core modules remain provisional.

## 1. Scope

Noctweave 1.0 defines:

- one-use post-quantum contact rendezvous;
- unlinkable pairwise relationships;
- typed encrypted direct events and controls;
- experimental one-to-one call signaling and application-layer media protection;
- opaque relay routes with ordered cursor synchronization;
- encrypted attachments and app-neutral realtime collaboration stores;
- an experimental group profile;
- explicit relay federation modules;
- experimental route-scoped wake and privacy research extensions.

A local persona is outside the protocol. There are no accounts, global inboxes,
device registries, recovery authorities, or self-sync identities.

Normative security requirements are in
[`security_requirements.md`](security_requirements.md). The identity boundary is
defined by [`noctweave_identity_philosophy.md`](noctweave_identity_philosophy.md).

## 2. Encoding rules

JSON transport objects use BOM-free UTF-8, canonical padded Base64 for `Data`,
and UTC ISO-8601 whole-second dates. Signed, hashed, and otherwise authenticated
JSON uses Noctweave Canonical JSON version 1 (`NCJ-1`): null, booleans, NFC
strings, arrays, objects whose NFC keys are ordered by UTF-8 bytes, and decimal
integers in `-(2^53-1)...2^53-1`. Output has no insignificant whitespace and
uses minimal JSON escapes without escaping `/`. Floats, exponents, negative
zero, unsafe integers, normalized-key collisions, invalid Unicode, duplicate
keys, and nesting beyond 128 containers fail before native decoding.

Security-sensitive decoded objects require the exact current field set and
canonical nested bytes. Every implementation must independently reproduce
`test_vectors/canonical_json_v1.json`; a platform's generic sorted-JSON option
is not the authenticated representation.

Every signature, KDF, MAC, and AEAD context uses a purpose-specific domain.

### 2.1 Carrier independence

The relay request/response envelope is carrier-neutral. Raw TCP, TLS, HTTP(S),
WebSocket(S), and an optional Reticulum bridge carry the same bounded exact
JSON bytes. A carrier must not rewrite authenticated fields, decrypt payloads,
invent retries, or weaken request/response correlation.

An HTTP relay carrier accepts `POST /relay` only with exactly one
`application/json` media type. A browser-originated HTTP or WebSocket carrier
request must be same-origin with the relay authority; null, duplicate,
malformed, cross-site, and loopback DNS-rebinding origins fail before relay
dispatch. Non-browser clients may omit browser origin metadata. Operations
carrying authentication or capability authority require the same confidential
transport predicate over HTTP and WebSocket; switching carriers must never
bypass that predicate.

Reticulum integration is a sidecar profile: a client-side loopback HTTP bridge
maps one request to one Reticulum Link request, and a server-side bridge maps it
to one fixed relay `POST /relay`. Oversized Link requests use Reticulum Resource
transfer. Reticulum destination identity and link encryption are transport
properties only; Noctweave ML-DSA relay identity, ML-KEM relationship setup,
AEAD payload protection, route capabilities, and replay rules remain
mandatory. Clients must pin or authentically obtain the Reticulum destination
hash and still verify the expected Noctweave relay identity.
The client-side loopback gateway is machine-only: it rejects browser `Origin`
and cross-site Fetch Metadata and accepts only JSON relay posts.

## 3. Contact pairing rendezvous

`RendezvousPurposeV2` has one value: `contactPairing`.

A public invitation contains:

- protocol version;
- opaque temporary transport capability;
- one-time token digest and separately conveyed redemption secret;
- ephemeral ML-KEM public material;
- canonical creation and expiry times;
- bounded frame limits.

The invitation must not contain a persona label or ID, relationship ID,
relationship authority, endpoint binding, prekey, route ID, relay address, or
group handle.

The responder proves the redemption secret and contributes fresh ephemeral KEM
material. Both roles derive transcript-bound directional keys. Frames are
ordered per direction, padded, AEAD-protected, and limited by count and size.
Successful redemption is recorded and cannot be replayed.

When a relay carries the rendezvous, it exposes two unlabeled ciphertext lanes.
Each lane has independent publish, read, and delete capabilities; the relay
stores only bearer digests and terminal tombstones. TLS is mandatory except for
an explicitly allowed loopback development endpoint.

The same authenticated state machine may instead use a direct carrier. A
`DirectPairingTransferV2` exchange moves `invitation`, `response`, `offer`,
`confirmation`, and `finalConfirmation` stages in order by QR or a protected
file. The relay does not store those handshake stages. Both participants still
provision one relationship-scoped opaque receive route, potentially at
different relays, before their encrypted introductions are produced.

Direct transfer does not make live session state exportable. Offerer and
responder flows remain non-serializable and an interrupted exchange restarts
with fresh one-use material. A password-protected file carrier applies
authenticated encryption to one stage; its password must be conveyed through a
different channel.

Inside the session each party sends fresh, independently generated:

- relationship pseudonym;
- ML-DSA relationship-authority public key;
- ML-KEM relationship-agreement public key;
- one authority-signed endpoint binding and endpoint-signed prekey;
- one signed opaque receive route set.

## 4. Relationship identity

Relationship material is valid only for the rendezvous transcript that created
it. A peer must verify the authority signature, endpoint key-possession proof,
prekey signature and expiry, route-set signature, route expiry, and transcript
binding before creating local relationship state.

Local clients that construct a relationship across a suspension boundary must
mint a non-serializable, process-local scope token before construction and
require the same token when inserting the result into a persona. The token is
local race protection only: it is never encoded, transmitted, signed, or used
as cryptographic authority. Persona burn or process restart invalidates it.

The endpoint binding is singular. There is no endpoint set, installation list,
authorization challenge, sibling endpoint, recovery key, or cross-relationship
certificate.

`RelationshipSafetyNumberV2` derives a human-comparable value from only the two
fresh relationship-authority signing keys. It is not reusable outside that
relationship. Consent, pending-request state, mute, receipt preferences, and
block are likewise local relationship policy and produce no global identity.

## 5. Direct profiles

Live direct messaging uses Direct v5 generation 2. Each relationship begins
with an independently authenticated invitation and fresh identifiers,
credentials, and routes. The archived Direct v4 wire profile remains documented
below for local history and conformance vectors. [Direct v5 profile](direct_v5_bootstrap_draft.md)

The archived Direct v4 profile uses ML-KEM-768, ML-DSA-65, HKDF/HMAC-SHA-256, and
AES-256-GCM. Its authenticated session context binds:

- relationship ID and conversation ID;
- sender and recipient relationship endpoint handles;
- both endpoint-binding digests;
- negotiated `nw.core` and `nw.direct` versions;
- the exact shared content-type major versions and bounded limits;
- cipher suite and payload format;
- session, event, envelope, counter, and ratchet state.

Initial delivery consumes a valid signed ML-KEM prekey and derives one root plus
independent symmetric send and receive chains. Direct-v4 has no periodic PQ root
refresh and makes no in-session post-compromise-healing claim. Replays, counter
gaps beyond policy, expired prekeys, and mismatched binding digests fail closed.

Protocol processing uses throwing PQ verification so algorithm unavailability
and local ML-DSA/ML-KEM runtime failure remain distinguishable from invalid peer
signatures. The former is retryable and cannot authorize receive-cursor
advancement; the latter is a deterministic peer-controlled failure.

Direct sessions and both chain states are persisted inside exactly one
relationship. A bounded retirement window may evict an old session, but a
validly signed envelope from that evicted session is authenticated and
quarantined rather than allowed to block ordered route synchronization. A
session reset remains reset until a fresh signed-prekey bootstrap creates a new
session.

`ProtocolCapabilityManifest` negotiation requires every implemented direct
module and a shared text content type. `ContentTypeCapabilityV2` negotiates by
type ID and major version, selecting the lower shared bounds. Unsupported
outbound content fails before a ratchet advances.

## 6. Events and controls

An application event contains:

- event and client-transaction IDs;
- conversation ID and author relationship handle;
- creation time;
- event kind;
- namespaced content type and version;
- bounded parameters and payload;
- optional encrypted relation;
- optional fallback and visible/silent disposition.

Standard families include text, attachment, reply, replacement, reaction,
retraction, delivery receipt, and read receipt. The experimental call family is
`org.noctweave.call/signal:2.0` on authenticated Direct v5 relationships.

For one author relationship handle, `clientTransactionID` is unique within the
bounded retained event log. Repeating it while retained cannot create a second
event. `eventID` identifies the immutable logical event, `envelopeID` identifies
its direct-session ciphertext projection,
packet/bundle IDs identify exact route copies, and the relay assigns the
route-local sequence.

Security controls are separately authenticated and relationship-bound. Defined
controls include session reset, resend request, route-set update, targeted
route probe, endpoint-prekey update, and optional selective continuity. Unknown
controls are retained as quarantined audit events and never executed.

## 6A. Experimental one-to-one calls

`nw.call@2` carries exact, silent signals in dedicated Call Signal frames
inside an authenticated Direct v5 relationship. Both endpoints advertise
the experimental module and signal content family. The caller generates a
fresh call-only ML-KEM-1024 key pair and the peer encapsulates to its public
key. Signals carry the call's Direct v5 relationship and role binding. The
exact NCJ-1 offer and answer enter the SHA-384 key schedule. Each direction
uses its own AES-256-GCM key for each epoch.

Media ciphertext occupies one of six fixed buckets from 512 through 16,384
bytes. A unique epoch key protects the deterministic nonce from the epoch
and sequence. Receivers start at epoch zero, accept adjacent epochs, retain a
256-sequence replay window, and reject duplicate or retired frames. Loss of
active counters requires a fresh call.

The encrypted candidates name the media adapter, which can use WebRTC,
datagrams, or WebSockets. The complete wire objects, key schedule, media
layout, and failure rules are in the [Call v2 specification](call_protocol_v2.md).

## 7. Opaque routes

A receive route is an unguessable relay-local capability with separate:

- append capability for peers;
- read capability and cursor for the receiver;
- renewal capability;
- teardown capability;
- payload-encryption key;
- revision and bounded expiry.

Peers receive only the send-side route projection: append capability plus the
outer route-wrapping key required to create fixed opaque packets. They never
receive read, renewal, or teardown authority. The direct envelope remains
independently end-to-end encrypted inside that outer packet.

Append stores bounded opaque packets under a monotonically increasing route
sequence. Sync is non-destructive and returns packets after an authenticated
cursor. The client durably saves verified events, replay receipts, and its next
local cursor before submitting relay commit. Commit then authorizes garbage
collection for that route consumer. A crash before commit resumes from the
newer local cursor while the relay retains the older prefix. Expired or
torn-down routes cannot be resurrected by stale requests.

Relay commit and any generated delivery receipt, route probe, or route-set
publication happen after the local save and are best-effort. Their failure does
not undo the locally committed page. Each receive route is an independent
availability path: a failure on one route does not stop the same synchronization
pass from attempting later routes, and the aggregate call fails only if none
succeeds.

Teardown is terminal but effect-idempotent across the final crash window. A
fresh request authenticated by the last valid teardown authority against an
already-torn-down route returns its tombstone. Create, renew, append, and sync
remain rejected.

## 7A. Relay topology and Noctweave Net

Current deployments select exactly one relay role:

- `standard` serves private Noctweave opaque-route transport and enabled
  standard modules;
- `passthrough` serves only `nw.core@2` and `nw.net-passthrough@1`;
- `host` serves only `nw.core@2` and `nw.net-host@1`.

Passthrough forwarding is one-hop, authenticated, bounded, HTTPS-only, and
restricted to operator-allow-listed public endpoints. It does not establish an
anonymity claim or a relay-selected route.

Host objects are addressed by the lowercase hexadecimal SHA-256 digest of
their exact bytes. `put` verifies that digest before persistence. `get` returns
the exact bytes and a bounded V2 ML-DSA-87 hosting receipt. The receipt
signature covers `org.noctweave.net/hosting-receipt/v2`, a NUL byte, the
ASCII object ID, and three unsigned big-endian 64-bit integers for byte
count, storage timestamp, and expiry timestamp, in that order. The raw
2,592-byte receipt public key follows. Clients verify the 4,627-byte
signature against the host receipt key advertised in a verified relay
identity. Start with a fresh host key and store, and publish objects again
to obtain V2 receipts. `release`
requires a 32-byte object-scoped capability whose domain-separated digest was
committed during `put`.

A host relay is not the publisher authority and does not finalize publication
heads. Publisher envelopes remain the authority for publication content and
continuity.

Each relay has a persistent ML-DSA-87 V2 identity. Its relay ID uses the
`nwr2` prefix and a lowercase SHA-384 digest of the public key. A signed relay
claim binds its derived relay ID, role, federation trust domain, endpoints,
SHA-384 capability digest, Noctweb suffix, optional host receipt key,
sequence, and validity window. The
suffix is mandatory for non-solo standard and host relays and optional for solo
development. Peers and clients must verify that claim before accepting a relay
endpoint or receipt.

The federation-local Noctweb namespace maps one restricted lowercase ASCII
suffix to one relay identity. Ownership survives relay and claim expiry.
Rotation requires one transition signed by both V2 relay keys.
Before recording a rotation, the receiving relay also admits the successor
identity under its current federation policy. Manual membership requires a
matching live allow-listed relay; curated membership requires the configured
signed coordinator quorum and a matching live relay. A rotation signature
alone does not grant membership in either trust domain.
Release creates an irreversible tombstone; the suffix must never be assigned
again.

Relays sign canonical namespace snapshots. A client accepts only byte-identical
snapshot payloads signed by the threshold configured for its trust domain.
Manual profiles default to all configured signers, curated profiles use their
coordinator quorum, and open profiles use an explicit signer set and threshold.
DHT and peer exchange are candidate discovery only and never grant namespace
authority.

Name bindings connect a suffix and site label to an immutable host object,
publisher ID, head ID, and revision. The Browser verifies the namespace quorum,
destination relay identity, signed name mapping, object digest and hosting
receipt, and publisher envelope before rendering.

Consensus and federation forwarding must not receive relationship keys, route
creation authority, host release capabilities, or private capsule keys.

## 8. Route sets and rollover

A route set is signed by the current relationship endpoint and includes a
revision, previous digest, active/testing/draining state, validity times, and a
bounded route list.

Clients register a new route, advertise it as `testing` through the old working
path, receive a targeted probe on the new route, then promote it while the old
route drains through a bounded overlap. Messages may be duplicated during
overlap; event and envelope replay rules make this idempotent. The drained route
is then torn down.

Only one rollover may be unfinished for a relationship. The client persists a
bounded rollover intent, exact create request, replacement local route, and each
accepted route-set transition before proceeding. Restart resumes that record;
accepted testing/probe state reconciles a crash before promotion. A terminal
failure stays explicit until discarded and is never reused as a successful
route-set event.

The reference client starts replacement when an active six-hour route has at
most thirty minutes remaining. Its serialized maintenance cycle also resumes
unfinished route intents, publishes an expiring relationship-only prekey, and
finalizes elapsed drain windows. This timer is local product orchestration, not
a wire identity or server lease-renewal mechanism. A client that wakes after
the last route expires reports recovery as required and does not derive a
stable address from another relationship or local persona.

## 9. Durable intents and delivery state

Multi-step local mutations use bounded `ProtocolIntentV2` records containing an
idempotency key, exact payload digest/bytes, dependencies, expected state, retry
classification, and explicit terminal state.

The client serializes mutations within one relationship and uses a process-wide
encrypted-state save gate for the aggregate. Each save must merge against the
latest state so independent awaited relationship operations cannot overwrite
one another.

Encrypted local state is generation-bound to independently durable host-local
authority. The pending ciphertext, trusted anchor, atomic file replacement,
and committed anchor form one recoverable transaction. A missing or replayed
file with an existing anchor, an unanchored pending file, or a stale writer is
rejected. Each replacement compares the caller's exact expected prior aggregate
with the committed aggregate under the store lock, preventing a stale client
from overwriting a newer burn or relationship mutation. Explicit whole-state
erasure advances an identity-free tombstone;
the protocol never interprets unexplained deletion as a fresh database. This
authority is local storage metadata and must not appear in any protocol object
or relay request.

`prepareSend` performs no relay I/O. Before returning local echo it atomically
persists the logical event, unique transaction binding, advanced ratchet,
direct envelope, exact route packet bundles, delivery projections, and one
intent per route. Publication and restart recovery use only those saved bytes.
For one destination route and direct session, counter N+1 cannot publish while
N remains unresolved.

Retryable intents record bounded attempts and the next eligible retry time.
Permanent failures are excluded from pending counts but retained with their
artifacts until explicit discard. Discarding an unresolved direct counter marks
later dependent artifacts terminal and resets that session so a later message
must bootstrap fresh. Route rollover and encrypted blob upload use the same
prepare, persist, publish, resume, and explicit-discard discipline.

Delivery projections distinguish local persistence, relay acceptance, peer
storage, and peer read. A relay response proves only the operation it performed.

## 10. Relay wire envelope

Every relay request contains exactly:

```text
requestID
module
version
method
body
optional authToken
```

Every response repeats the same request ID, module, version, and method and has
exactly one success body or one structured error. A response that does not match
the outstanding request is invalid.

Current bindings are:

| Module | Version | Status | Methods |
| --- | ---: | --- | --- |
| `nw.core` | 2 | provisional | `health`, `info` |
| `nw.opaque-route` | 2 | provisional | `create`, `renew`, `teardown`, `append`, `sync`, `commit` |
| `nw.rendezvous-transport` | 2 | provisional | `register`, `append`, `sync`, `delete` |
| `nw.blobs` | 1 | provisional | `upload`, `fetch` |
| `nw.realtime-route` | 1 | provisional | `create`, `append`, `subscribe`, `sync`, `unsubscribe` |
| `nw.shared-log` | 1 | provisional | `create`, `append`, `sync` |
| `nw.ephemeral-presence` | 1 | provisional | `acquire`, `renew-lease`, `release`, `list` |
| `nw.media-blobs` | 1 | provisional | `create`, `upload`, `fetch`, `release` |
| `nw.pairing-lobby` | 1 | experimental | `acquire`, `release`, `list` (advertised only when explicitly enabled) |
| `nw.ice-service` | 1 | provisional | `acquire` |
| `nw.federation` | 1 | provisional | `register`, `list`, `namespace`, `claim`, `rotate`, `release` |
| `nw.federation-forward` | 1 | provisional | `forward`, `deliver`, `get`, `resolve` |
| `nw.open-discovery` | 1 | experimental | `publish-dht`, `list-dht` (advertised only when enabled) |
| `nw.net-passthrough` | 1 | provisional | `forward` |
| `nw.net-host` | 1 | provisional | `put`, `bind`, `get`, `resolve`, `has`, `release` |
| `nw.noctweb-data` | 1 | experimental | `create`, `register`, `put`, `get`, `list`, `delete` |

Both relay implementations advertise the exact same canonical
`nw.opaque-route@2` limit registry:

| Key | Value |
| --- | ---: |
| `cursorBytes` | 68 |
| `maxPage` | 256 |
| `maxPacketBytes` | 65,536 |
| `maxPacketsPerRoute` | 1,024 |
| `maxRetentionSeconds` | 604,800 |
| `maxRoutes` | 100,000 |

Attachment upload TTL is bounded by the default and maximum policy reported in
relay info and an absolute 2,592,000-second (30-day) store ceiling. The normal
configuration may choose a lower maximum. A value accepted above six hours is
retained for that bounded duration; the store does not silently shorten it to
six hours.

The direct client profile advertises provisional `nw.core` version 2 and
`nw.direct` version 4 modules.

The OpenAPI document defines HTTP transport details. TCP and WebSocket carry
the same protocol objects.

The four app-neutral modules are standard-relay-only and require confidential
transport. Their exact request fields and current bounds are specified in
[`relay_collaboration_modules_v1.md`](relay_collaboration_modules_v1.md).
Realtime routes and shared logs bypass the relay's configured temporal-bucket
schedule; `nw.ephemeral-presence@1` is process-local and ephemeral; and
`nw.media-blobs@1` has its own retention policy. These modules do not replace
or alias the legacy `nw.blobs@1` attachment module.

`nw.pairing-lobby@1` is a separate default-off, standard-relay-only discovery
surface. It stores at most 32 opaque, process-local announcements for 30 to
120 seconds and requires both confidential transport and
`nw.realtime-route@1`. Client announcements and requests use fresh ML-DSA-65
and ML-KEM-768 material; an accepted response carries the ordinary one-use
pairing link only inside PQ-encrypted disposable routes. It creates no account
or persistent directory. Exact fields, human verification, metadata exposure,
and denial-of-service limits are specified in
[`pairing_lobby_v1.md`](pairing_lobby_v1.md).

Host-capable relays may separately advertise `nw.noctweb-data@2`. It provides
bounded origin-scoped document collections and per-origin ML-DSA visitor
accounts; it is not an SQL, global-login, or server-side execution service.
Exact operations, policies, limits, and metadata exposure are specified in
[`noctweb_data_service_v2.md`](noctweb_data_service_v2.md).

## 11. Attachments

Attachments are encrypted client-side under a random content key. Relays store
bounded ciphertext chunks and a ciphertext manifest. The event carries the
descriptor and wrapped content key inside the direct or group ciphertext.

The legacy `nw.blobs@1` upload/fetch surface remains distinct from
`nw.media-blobs@1`. The latter is a generic capability-authorized encrypted
chunk store with explicit create, upload, fetch, and release operations. See
the module specification for its 512 KiB chunk, 256-chunk, 32 MiB total, and
60-second-to-seven-day retention bounds.

Every chunk upload includes a 32-byte idempotency key. The client persists the
exact upload request and its domain-separated canonical body digest before
relay I/O. While `(attachmentId, chunkIndex)` is retained, an exact retry
returns the original result without extending expiry or rewriting local/IPFS
storage. A different key, ciphertext, or requested expiry is a non-retryable
conflict; replacement requires a fresh attachment ID.

The high-level direct attachment transaction persists the local descriptor
event, one ratchet advance, exact route ciphertext, and every encrypted chunk
upload together before its first network request. Descriptor delivery is
restricted to peer-advertised opaque routes on the same relay that stores the
chunks. An arbitrary blob relay is rejected before this transaction mutates
relationship state because the encrypted descriptor carries no public blob
location. Receive-side chunk progress is likewise journaled in encrypted local
state, one exact chunk at a time, before completed plaintext is returned to the
application.

Storage offload, including optional IPFS, changes storage placement only. It is
not an anonymity feature.

## 12. Groups

The live experimental group v3 profile uses fresh group-scoped member handles
and one active ML-DSA-87 and ML-KEM-1024 credential per member. Signed state
includes epoch, previous transcript, members, roles, permission policy, and
metadata digest. Commits add or remove members, replace a credential, update
role, policy, or metadata, or delete the group. [Group protocol](group_protocol_design.md)

Credential replacement requires authorization by the old active credential and
proof of possession by the new credential. Forked or conflicting commits are
quarantined. Application ciphertext binds group ID, profile, suite, epoch,
sender, counter, envelope ID, transcript, and visible metadata.

An epoch transition is one complete authenticated object containing the signed
commit, signed next state, and exact provider commit bytes. Every active
destination that continues into the next epoch receives a destination-specific
signed Welcome. A receiver verifies the transition against its current signed
state and processes the matching Welcome before atomically replacing signed
state, provider state, and the epoch replay journal. Exact replay is
idempotent. A different transition for an already accepted base epoch retains
bounded digest-only fork evidence and does not replace state.

A runtime that does not yet exist may be created only from a caller-pinned
`GroupJoinAnchorV2` supplied through an already encrypted group-only invitation.
The anchor binds the base state and intended member, credential, and admission
digest; a Welcome cannot authorize its own recipient. A member may author the
single signed removal of its own group-scoped handle without gaining moderator
authority. The runtime retains the previous active epoch only while the exact
departure fanout is crash-resumably delivered, forbids new application sends
during that window, and then commits terminal local removal. Accepted removal
of the local credential clears sendable work. A local deletion first
persists its exact signed tombstone outbox and clears application/epoch work in
one atomic replacement; an inbound deletion is likewise terminal. Exact
deletion replay is accepted, while conflicting deletion and post-deletion
transition/commit resurrection attempts retain bounded digest-only evidence.
The canonical group runtime aggregate is limited to 32 MiB. Group signing,
verification, key validation, and provider processing use throwing PQ paths so
local algorithm/runtime failure is not reclassified as invalid peer input.

Every active group credential may announce a signed
`SignedGroupRouteSetAnnouncementV2`. The announcement is group- and
credential-scoped and expires with its route set. Exact replay is idempotent.
The immediately following revision must be a signature-verified hash-chained
successor. When the receiver missed one or more revisions, it may accept a
strictly newer credential-signed route set as a monotonic checkpoint only when
its issue time does not precede the cached route set. Same/older revisions and
an invalid direct successor fail closed. The encrypted runtime stores one
current peer announcement per active remote credential. A caller may supply an
uncached initial route set only for a newly admitted credential over the
already authenticated invitation flow; it cannot override cached peer
authority.

The runtime persists the exact recipient/route snapshot, fixed opaque packets,
and per-route attempts before publishing application, route-announcement,
transition, Welcome, or deletion work. Each local receive route owns an
independent sequence/digest cursor, partial reassembly, processed-effect state,
and bounded quarantine. A page cursor advances locally only after its verified
effects and reassembly snapshot are durable, and relay garbage collection is
authorized only after that local commit.

`HeadlessMessagingClient` supplies durable group creation, route registration,
text send, bounded sync, maintenance, exact-operation resumption, admission
preparation, member addition, join acceptance, and deletion. Admission request,
anchor, route-announcement, transition, and Welcome artifacts must still travel
through a caller-selected authenticated and encrypted channel. They grant only
the named group credential and create no account, contact, installation, or
cross-group authority.

This profile is not RFC 9420 MLS.

## 13. Wake, federation, and experimental privacy

Experimental optional wake uses route-scoped opaque identifiers, local jitter,
encrypted staging, and normal cursor sync. It supplies no delivery or read
semantics and is not required for message availability.

Federation modes are explicit trust domains. Experimental open discovery uses
its own `nw.open-discovery` module. In a non-solo standard federation, a home
relay may forward an already encrypted opaque-route append through
`nw.federation-forward@1`. The source and destination relay identities,
federation membership, destination endpoint, bounded request lifetime, and
forwarding receipt are authenticated. The destination route capability remains
the only authority to append; forwarding creates no account or global address.

The same module may proxy signed Noctweb name resolution and immutable object
fetches to the namespace-selected host relay. The home relay's response does
not replace destination relay, host receipt, digest, or publisher-envelope
verification.

Hidden retrieval, open discovery, onion, and mixnet extensions are advertised
only when their exact policy and runtime are active. They do not alter
end-to-end relationship authentication.

## 14. Resource and error rules

Every implementation must enforce the repository constants for payload sizes,
array counts, route pages, frame counts, attachment chunks, retry attempts,
retention, expiry, and arithmetic conversion.

Opaque-route receive errors are classified as follows:

1. A cursor/sequence/digest-chain gap, retention-floor loss, or persisted-state
   corruption is route-fatal. The disputed page does not advance.
2. A deterministic peer-controlled malformed packet, invalid ciphertext or
   attribution, replay conflict, incompatible envelope, or invalid known
   control is durably quarantined by packet/stream coordinates. The page may
   advance so later independent traffic is not wedged.
3. Storage, network, local-state, or PQ algorithm/runtime failure is retryable.
   Neither the local page cursor nor relay garbage-collection authorization
   advances.

A page need not contain a complete bundle. A verified fragment may advance
only after its bounded partial-reassembly state and the next local cursor are
persisted atomically. At deterministic reassembly pressure, the oldest partial
bundle is retired with a replay tombstone and quarantine record; it is not
reported `peerStored` and has no implicit reconstruction or resend guarantee.

Freshness decisions use receiver-observed time and the specified clock-skew
bound. Peer-authored timestamps are authenticated metadata, not a sole state-
transition clock.
