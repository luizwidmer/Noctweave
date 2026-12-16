# NoctweaveCore Public API

`NoctweaveCore` is the Swift implementation of the Noctweave 1.0 protocol. It
contains protocol models, cryptographic flows, opaque-route relay primitives,
the headless client, group runtime, federation policy, and experimental route-
scoped wake and privacy research modules.

## Add the package

Use `NoctweaveCore/Package.swift` as a local Swift package or point a package
dependency at this repository's `NoctweaveCore` directory.

```swift
import NoctweaveCore
```

Production applications must use the throwing PQ generation APIs and handle
entropy, algorithm, decoding, persistence, and network failures explicitly.

## Post-quantum primitives

`MLKEMAlgorithm` offers `.mlKem768` and `.mlKem1024`. Choose the parameter
set explicitly to generate or import a key pair and to encapsulate to a raw
public key. The returned `MLKEMKeyPair` uses its parameter set for
decapsulation. Authenticate the derived session or payload to confirm that both
peers obtained the same secret.

`MLDSAAlgorithm` offers `.mlDsa65` and `.mlDsa87`. Choose the parameter set
explicitly to generate or import an `MLDSAKeyPair` or to verify a signature
against a raw public key. The returned key pair uses its parameter set for
signing. For either algorithm, `isValidPublicKey` checks the raw key length.

These primitives are available to callers building their own protocol profiles.
The `AgreementKeyPair` and `SigningKeyPair` primitives retain their
ML-KEM-768 and ML-DSA-65 encodings for archived v4 verification.

## Local application state

```swift
let state = try ClientState(displayName: "local mask")
let store = ClientStateStore(fileURL: stateURL) // encrypted by default
let client = try HeadlessMessagingClient(
    stateStore: store,
    initialState: state
)
```

`ClientState` stores local preferences and `PersonaProfileV1` containers. A
persona has no protocol key or network identity. Live authority exists only in
`PairwiseRelationshipV2` and group runtime records.

Use `try state.removePersona(inactivePersonaID)` for an explicit local deletion
of an inactive persona, then save the aggregate with the expected prior state.
It preserves every surviving persona's ID, archive marker, preferences, and
protocol state; removing the active persona is rejected. This local operation
does not burn relationships or revoke remote group memberships.

Encrypted state is generation-bound to a separate local rollback anchor. On
Apple hosts the default anchor is a non-synchronizing Keychain item scoped to
the resolved state path. Other hosts must supply a
`ClientStateRollbackAnchorStore` whose compare-and-swap is atomic, durable, and
independently protected; encrypted mode fails closed when none is available.
The anchor is local storage authority only and never enters a persona,
relationship, group, route, relay request, or wire object.

The Apple Keychain backend is an OS-protected last-value authority, not a
hardware monotonic counter. It detects rollback or deletion of the companion
state file; rollback of the whole Keychain or host is outside this guarantee.

`save` advances the pending encrypted file and anchor through a two-phase,
crash-recoverable commit. Missing or replayed state with a newer anchor is an
error, not a reset. Replacement is an exact compare-and-replace operation:

```swift
try await store.save(candidate, replacing: prior)
```

The expected prior aggregate is checked under the store lock, so a second stale
client cannot overwrite a newer burn or relationship mutation. A brand-new
store uses `replacing: nil`. After an anchored erasure, only an explicitly
fresh save with `replacing: nil` may advance beyond the tombstone; a retained
pre-erasure aggregate cannot. Intentional whole-database destruction is
explicit:

```swift
try await store.eraseAllLocalState()
```

Erasure advances an identity-free anchor tombstone, removes state, and prevents
an older file from resurrecting. A later unrelated database advances from the
next local generation. `.insecurePlaintextForTesting` and
`VolatileClientStateRollbackAnchorStore` are bounded test facilities, not
production rollback protection. Release builds reject the plaintext protection
mode on state load and save before accessing the state directory.

Relationship mutations are serialized per relationship. A process-wide
encrypted-state save gate merges each successful mutation against the latest
aggregate so awaited work on independent relationships cannot overwrite newer
state.

## Direct v5 relationships

`DirectV5Bootstrap` implements the four-message proof exchange for a fresh
relationship. The caller provides the context from a separately authenticated,
one-use invitation and exchanges frames over a confidential pairing channel.
Both roles use freshly generated ML-DSA-87 authority and endpoint keys.
`DirectV5Invitation` creates a compact, expiring commitment and derives the
context after checking the expected invitation digest and both role keys. The
caller obtains the expected digest through an independent authenticated
exchange, then checks that its own local key is the role key in the context.

Call `ClientStateStore.reserveDirectV5Bootstrap(context:role:)` before
publishing a frame. `recordDirectV5Bootstrap(_:)` records a verified result
against the matching reservation. The Swift store protects reservations and
receipts with its encrypted rollback anchor. It rejects reuse of either ID or
authority across reservations and collisions with legacy relationship and
conversation IDs across personas. A responder receipt retains the exact
confirmation bytes. Pending phase state and session roots remain in memory.

`DirectV5RelayPairing` authenticates the invitation and its expiry, reserves the
fresh IDs in `ClientStateStore`, and drives the proof through an enabled
rendezvous relay. `DirectV5RelayEnrollment.create` packages the invitation
with an independent carrier secret. Use `authenticate` with the separately
authenticated artifact digest and both authority pins, then pass its verified
invitation, inner digest, and carrier secret to the runner. Call `advance()`
until the result is
`.authenticated`. On `.waiting`, apply polling backoff. Retain the actor when
retrying a lost relay response so it reuses the exact sealed request. The
default requires TLS. `allowInsecureLoopback` permits an explicit local test
on `127.0.0.1` or `::1`.

`persistMessageSession` commits the initial directional state and bound
endpoint signer in the same transaction as the bootstrap receipt. The
responder's state activates after the relay acknowledges the exact
confirmation append.

`provisionDeliveryRoutes: true` requires `persistMessageSession: true`
and waits for both delivery routes to be authenticated and committed before
returning `.authenticated`. Apply polling backoff on
`.waitingForDeliveryRoutes`. The independent `DirectV5RelayRouteExchange`
actor drives the same exchange from an initial message session.
`ClientStateStore.installDirectV5Routing(_:)` accepts its completion only
for a matching active session and a reservation held by that live store.

`DirectV5Delivery(relationshipID:client:stateStore:allowInsecureLoopback:)`
opens one routed v5 session owned by the active local persona. To deliver an
application payload, call `enqueue(_:transactionID:)` with a stable UUID.
Then call `publishPending()` to send the stored packet bundle. On an
interrupted publish, reopen the same anchored store and retry. The runner
retains packet identity and ciphertext when refreshing expired authorization.
`maintainReceiveRoute()` extends the live local receive lease when at most
six hours remain and publishes a signed update to the peer. Call it again
after an interrupted renewal. The result is `.notDue`,
`.waitingForPeerRoute` when the update cannot be sent on the peer's current
route, or `.announced` when the relay has accepted the update packets.
Pass `allowEarlyRenewal: true` to request an extension before the six-hour
window.
`sync(maximumPackets:)` commits a receive page before acknowledging the
relay, applies authenticated peer lease updates, and returns newly committed
application payloads. Use `inbox()` to recover
committed messages after reopening, then call `acknowledgeReceived(through:)`
once the application has saved them to its history. Public message counters
are one-based.

The delivery runtime retains exact application envelopes until the
authenticated peer confirms contiguous delivery. `sync(maximumPackets:)`
commits the cumulative receipt checkpoint with the inbox and applies valid
receipts from the peer. `publishPendingReceipt()` explicitly publishes a
queued receipt and retries its exact packets after an ambiguous response.
The store bounds unconfirmed envelopes at 32, including a pending send.

Use `DirectV5Delivery.enqueueAttachment(_:mimeType:ttlSeconds:transactionID:)`
to stage and upload a file of up to 8 MiB to a relay with `nw.media-blobs@1`.
Use the same transaction ID, bytes, media type, and TTL on retry. The store
commits the encrypted chunk requests before relay I/O and assigns a counter
only after validating all storage acknowledgements. `publishPending(transactionID:)`
then publishes the queued descriptor for that transaction. `retryAttachmentUpload(transactionID:)`
resumes a staged transaction using its saved ciphertext. `cancelAttachmentUpload(transactionID:)`
discards an unfinished upload. The relay's retention policy expires any chunks
it already received.

The upload sends at most eight encrypted chunks concurrently and records
their validated acknowledgements in order in a single durable checkpoint.
An interrupted batch retries with identical encrypted payloads and
idempotency keys. The optional `onCheckpoint` overload reports the number
of acknowledged chunks. A completed upload still requires publication.
During chunk transfer, a retryable relay rate limit triggers up to six
cancellable waits per upload or download, doubling from one to 32 seconds.
A persistent limit returns the relay error. No rate limits are changed.

A committed typed attachment exposes `ReceivedMessage.attachment` metadata.
Call `DirectV5Delivery.fetchAttachment(at:)` with its one-based inbox counter
to fetch the authenticated chunks from the same relay. The method verifies the
full digest before returning bytes. It can read a still-retained blob after
the messaging route expires. Acknowledging the inbox prefix removes access
through the delivery API.

`DirectV5RouteRecoveryExchange(relationshipID:client:stateStore:allowInsecureLoopback:)`
replaces the delivery route pair for an active v5 relationship on its
existing HTTP relay. It supports expiry of both leases and a durably
recorded retention gap from `sync(maximumPackets:)` while a lease is live.
Call `makeInvitation()` on the endpoint eligible to start recovery, share the
exact bytes through a confidential channel, and call `acceptInvitation(_:)`
on the other. Both sides poll `advance()` with backoff on
`.waitingForPeer`. Reopening the exchange with the same protected store
resumes the anchored attempt during the five-minute invitation lifetime.
On `.waitingForContinuation`, call `exportContinuation()`, deliver the
sealed bytes to the other endpoint, and call `acceptContinuation(_:)` on
the bytes it returns. Repeat until `.installed` or `.replacementRequired`.
An endpoint can use `exportContinuation(previousAttempt: true)` to help
its peer finish the most recent completed pair during a newer reservation.
`.replacementRequired` records the authenticated expired pair as the
predecessor for a new attempt and disables its delivery and lease operations.
Complete the proof exchange on both sides, then use `makeInvitation()` and
`acceptInvitation(_:)` for a fresh pair at the next recovery generation.
After a usable pair installs, call
`DirectV5Delivery.replayRecoveredMessages()` to publish retained
envelopes before starting new sends.
On `.abandonmentRequired`, call `abandonExpiredAttempt()` to commit and
export a signed proof and transfer it confidentially. The peer calls
`acceptAbandonment(_:)` before taking a fresh invitation. A peer that missed
the original invitation can use `abandonExpiredAttempt(invitationWire:)` with
the exact expired bytes. The author can recover those bytes locally with
`exportReservedInvitation()`. `exportAbandonment()` re-exports the last
locally anchored proof after restart or during a newer attempt.
The browser and CLI support this exchange and delivery receipt flow.

The CLI's `pair-v5-relay` command drives either role with an initialized
encrypted state file. Start both roles and exchange their raw 2,592-byte
authority outputs through an authenticated channel. Send the initiator's
private enrollment to the responder confidentially and authenticate its
separate 48-byte digest through an independent channel. Install each artifact
at its input path atomically and give the private enrollment file mode 0600.
Keep each process running through route activation. The result reports
`routes-active`, the fresh IDs, and the transcript hash. Use the CLI's v5
send, sync, inbox, and maintenance commands for the installed relationship.
The public CLI requires Direct v5 generation 2 for live relationships and
gives v4 relationships local history access only. Generation 1 preview state
requires starting fresh with an independent state file. The optional CLI
protocol version setting accepts `5`.

`DirectV5MessageSession.start` derives two independent directional chains
from a verified bootstrap result and requires the local endpoint signer
bound to that proof. `seal` produces a signed application envelope and
candidate next state. `open` verifies the expected peer and counter and
returns the authenticated payload and candidate next state. The caller owns
the atomic state and message commit before release to the relay or application.
[Direct v5 bootstrap draft](direct_v5_bootstrap_draft.md)

## Relay endpoints

Parse explicit schemes rather than guessing transport from a URL:

```swift
let endpoint = try RelayEndpointParser.parse("wss://relay.example/relay")
let relay = RelayClient(endpoint: endpoint)
let health = try await relay.send(.health())
```

`RelayClient` verifies that every response repeats the outstanding request ID,
module, version, and method.

On Apple platforms, `RelayClient` requires TLS 1.3 for `tls://`, `https://`,
and `wss://` connections. The TLS implementation and peer determine the
negotiated key agreement group. Verify TLS 1.3 support on relay endpoints
and their terminators before upgrading clients.
[Relay operator hardening guide](relay_ops_hardening_guide.md#tls-and-post-quantum-key-agreement)

Noctweave Net uses the same client and exact envelope:

```swift
let payload = Data("canonical capsule bytes".utf8)
let objectID = NoctweaveNetHostPutRequest.objectID(for: payload)
let request = RelayRequest.getNetHostObject(
    NoctweaveNetHostObjectRequest(objectID: objectID)
)
let response = try await relay.send(request)
```

Current relay information identifies exactly one topology role:
`standard`, `passthrough`, or `host`. A passthrough role advertises
`nw.net-passthrough@1`; a host role advertises `nw.net-host@1`. Standard
Noctweave private delivery continues to use `nw.opaque-route@2`.

Standard relays also expose the provisional app-neutral modules
`nw.realtime-route@1`, `nw.shared-log@1`, `nw.ephemeral-presence@1`, and
`nw.media-blobs@1` when their advertised capabilities and confidential
transport requirements are satisfied. The corresponding `RelayRequest`
factories and typed response bodies are available in `NoctweaveCore`. Realtime
routes and shared logs are immediate rather than temporal-bucketed; presence
is process-local; and media blobs are separate from legacy `nw.blobs@1`.
Applications must keep all returned capability values secret and encrypt every
payload before relay submission. See
[`relay_collaboration_modules_v1.md`](relay_collaboration_modules_v1.md) for
the exact operation fields, bounds, and persistence rules.

The experimental `nw.pairing-lobby@1` module is independently default-off.
`PairingLobbyHostSessionV1` and `PairingLobbyRequesterSessionV1` generate fresh
session-only PQ authorities, verify short comparison badges, and exchange an
ordinary one-use pairing link over disposable encrypted realtime routes.
`RelayPairingPreflight` accepts `.pairingLobby` to require lobby, realtime,
rendezvous, and opaque-route readiness before showing the shortcut. See
[`pairing_lobby_v1.md`](pairing_lobby_v1.md).

Host-capable relays may opt into experimental `nw.noctweb-data@2`. Swift
integrations use `NoctwebData*V2` request and receipt models,
`RelayNoctwebDataStore`, and the corresponding typed `RelayRequest` factories.
The module exposes bounded document operations rather than SQL and requires
confidential transport. Record payloads must be canonical AES-256-GCM
ciphertext, returned records retain verifiable author provenance, signed reads
expire, and account requests use an explicit owner namespace. Database
creation is a separately configured, default-off relay capability; creation
and account registration also require the relay publisher/access password.
Its origin, publisher, visitor-account, policy, and metadata boundaries are specified in
[`noctweb_data_service_v2.md`](noctweb_data_service_v2.md).

Host uploads commit a client-generated release-capability digest and an
idempotency key. Fetch responses contain exact bytes and an ML-DSA-87-signed
`NoctweaveNetHostingReceiptV2`. Verify the receipt against the pinned hosting
key and check the object digest before using the bytes.

For `nw.net-host@1` name binding, call `bind` with a signed
`NoctweaveNetHostNameBindingRequestV2`. The ML-DSA-87 signature binds the
site label, object, SHA-384 publisher head, revision, previous object, exact
idempotency key, and SHA-384 digest of the destination hosting key. `resolve`
returns an independently relay-signed `NoctweaveNetHostNameResolutionV3`.
Verify the resolution, storage receipt, object digest, and signed publisher head
before using a hosted capsule.

`NoctweaveCore` provides these exact client and wire models. The operational
passthrough and host runtimes live in the public Linux/Docker
`NoctweaveRelayServer`. The embedded `NoctweaveCore.RelayServer` enables host
and site-data operations only when its application supplies explicit bounded
`RelayNoctwebHostStore` and `RelayNoctwebDataStore` instances.

Before Direct v5 pairing, verify rendezvous and opaque-route support with
`RelayPairingPreflight.check(client:requirement:)` using `.rendezvous`. The
check registers and removes temporary relay routes and rendezvous lanes.

## Retired Direct v4 history

Use `HeadlessMessagingClient.relationship(_:)` or `snapshot()` to read local
history. Retired records retain their original conversation, delivery, and
attachment metadata. Pairing, sends, synchronization, individual route
maintenance, and attachment transfers through the retired Headless APIs return
`HeadlessMessagingClientError.legacyDirectProfileRetired`. Use a fresh Direct
v5 enrollment for any new conversation, including with the same peer.

## Burn

```swift
let replacement = try await client.burnActivePersona(
    replacementDisplayName: "fresh local mask"
)
```

The old persona record is removed rather than archived. Active sessions and
packet reassembly state are cleared. Remote ciphertext may remain until opaque
route expiry. Any `LocalPersonaScopeToken` minted before burn is rejected if an
older asynchronous relationship or group construction later completes.

## Typed content

`ConversationEvent` separates the logical event from delivery. Its
`EncodedContent` uses a namespaced `ContentTypeId`, bounded parameters and
payload, optional fallback text, and visible/silent disposition.

Archived `WirePayloadV2` records contain application events or authenticated
relationship controls. Group application content types use the exact capability
intersection of the current signed group credentials.

`ProtocolCapabilityManifest` and `ContentTypeCapabilityV2` negotiate exact
module, cipher, content-type-major-version, and bound intersections. Use the
manifest from each verified endpoint binding; unsupported outbound content is
rejected before ratchet mutation.

## Experimental one-to-one calls

Advertise Call v2 after wiring media capture and playback, endpoint permissions,
and a transport. Both peers must support the experimental call capability on
their authenticated Direct v5 relationship.

```swift
let advertised = ProtocolCapabilityManifest().enablingCallV2()
guard advertised.supportsCallV2, peerManifest.supportsCallV2 else {
    throw CallProtocolV2Error.invalidTransition
}
```

The caller creates a fresh ML-KEM-1024 offer. In this example the caller
holds the Direct v5 initiator role. Either Direct v5 role can place a call.

```swift
let initiatorRole = DirectV5Bootstrap.Role.initiator
var pending = try PendingCallOfferV2.create(
    relationshipBinding: directState.callRelationshipBinding(initiatorRole: initiatorRole),
    tracks: [CallTrackOfferV2(trackID: 1, mediaKind: .audio, codecs: [.opus])],
    candidates: [transportCandidate]
)
let sentOffer = try directState.sealCallSignal(pending.offerSignal, initiatorRole: initiatorRole)
```

Persist pending offer state in the encrypted application store. Commit
`sentOffer.state` and `sentOffer.wire` together before sending the wire. The
peer opens the frame on its own Direct v5 state and returns an answer.

```swift
let openedOffer = try peerDirectState.openCallSignal(offerWire, initiatorRole: initiatorRole)
let accepted = try CallResponderHandshakeV2.answer(
    openedOffer.signal,
    tracks: [CallTrackSelectionV2(trackID: 1, codecIdentifier: "opus")],
    selectedCandidateID: chosenCandidateID
)
let sentAnswer = try openedOffer.state.sealCallSignal(accepted.answerSignal, initiatorRole: initiatorRole)
```

After the caller receives the answer, commit the returned state with inbound
replay evidence before establishing the media sender.

```swift
let openedAnswer = try sentOffer.state.openCallSignal(answerWire, initiatorRole: initiatorRole)
let initiatorRoot = try pending.accept(openedAnswer.signal)
var sender = try CallMediaSenderV2(material: initiatorRoot, role: .initiator)
```

The responder uses `accepted.keyMaterial` with `CallMediaReceiverV2` to open
frames from the initiator. The media API takes encoded codec bytes and emits
fixed-size authenticated ciphertext for WebRTC, datagram, or WebSocket
adapters. End the call and create a fresh offer after losing active counters.

The JavaScript SDK exposes matching call operations and uses the checked-in
WASM adapter's `ML-KEM-1024/ML-DSA-87` profile with WebCrypto.

See the [Call v2 protocol specification](call_protocol_v2.md) for the state
machine, key schedule, binary frame layout, and metadata limits.

## Opaque-route primitives

Low-level integrations can use:

- `OpaqueRouteClientCapabilityMaterialV2` and `OpaqueSendRouteV2`;
- route create, renew, teardown, append, sync, and commit requests;
- `OpaqueRoutePacketizerV2` and `OpaqueRoutePacketReassemblerV2`;
- `PairwiseRouteSetV2` for testing, overlap, promotion, draining, and
  revocation;
- `NoctweaveOpaqueRouteRelayStoreV2` as the in-process reference store.

The peer projection contains append capability and the outer route-wrapping key
required to form fixed opaque packets. It never contains read, renewal, or
teardown authority. Direct event ciphertext remains independently protected
inside the packet.

The canonical `nw.opaque-route@2` capability registry is exact in both relay
implementations: `cursorBytes=68`, `maxPage=256`,
`maxPacketBytes=65536`, `maxPacketsPerRoute=1024`,
`maxRetentionSeconds=604800`, and `maxRoutes=100000`. Integrations should reject
drift rather than infer different limits from relay defaults.

## Exact relay wire

`RelayRequest` and `RelayResponse` are strict modular envelopes. Current
modules are represented by `RelayModuleID`, methods by `RelayMethodID`, and the
valid tuple by `RelayOperationBinding`.

Use the typed factories rather than constructing unbound JSON:

```swift
let request = RelayRequest.info()
let response = try await RelayClient(endpoint: endpoint).send(request)
guard response.isResponse(to: request) else { throw IntegrationError() }
```

## Experimental groups

`NoctweavePQGroupExperimentalProviderV2` implements the
`nw.pq-group.experimental-3` profile behind the active Swift group runtime.
Group members use `GroupScopedMemberHandleV2` and one active group-scoped
ML-DSA-87 signing and ML-KEM-1024 agreement credential. Signed group state
defines roles, policy, epochs, commits, welcomes, deletion, credential
replacement, and fork quarantine. Use `GroupProtocolSelectionV2.currentExperimental`
for fresh groups and admissions. Pass a 48-byte invitation binding digest to
`HeadlessMessagingClient.prepareGroupAdmission`. The live runtime requires v3
from creation through admission, persistence, delivery, and reopening.

The runtime exposes `prepareApplicationEvent`, `markApplicationPublished`, and
`processApplicationEnvelope` over durable
`PendingGroupApplicationPublicationV2` records and processed-envelope replay
receipts. Epoch publication carries one complete
`GroupEpochTransitionEnvelopeV2` plus destination-specific signed welcomes.
`processPeerEpoch` validates and atomically stores the signed next state,
provider state, and replay outcome; exact replay is idempotent and a conflicting
same-base artifact produces digest-only fork evidence. `join` additionally
requires a caller-pinned `GroupJoinAnchorV2`; an unsolicited self-consistent
Welcome is insufficient.

`GroupRuntimeRecord` format 6 retains up to 256 selected accepted application
events across normal recent-history compaction. Core also stores an
`applicationVerificationReceipt` for each accepted event it retains. Each
receipt binds the exact outer event digest to the signed envelope's group,
epoch, transcript, credential, counter, and digest. A domain-separated rolling
prefix digest advances over each consumed envelope digest, Core acceptance
outcome, and accepted event digest, including a decrypted envelope whose
application payload is rejected. Same-counter signed forks or different
semantic verdicts therefore have different local frontiers. Receipt
updates, ratchet advancement, and event acceptance or rejection share one
durable write. The locally observed frontier is available through
`verificationFrontier(epoch:credential:)`; `currentVerificationFrontiers()`
includes exact zero-counter heads for new active credentials.

Archive readers accept exact v2 records and signed artifacts. Format-5 archive
records load with empty receipt, frontier, binding, and protected-event sets.
Start a fresh v3 group to resume communication with the same participants.

After an application has independently verified a checkpoint and its local
fanout has completed, it may call
`replaceProtectedApplicationEvent(previousEventID:with:verificationFrontiers:)`.
Core checks the supplied exact frontier positions against its previously
authenticated receipts or current heads, checks the event author's pre-event
head, then atomically pins the event and stores a durable local binding. The
old pin and binding remain on save failure. The new event must exist as a
non-pending application event; replacement uses the same content type.
`snapshot().protectedVerificationFrontiers(for:)` returns nil when no verified
binding exists. `removeProtectedApplicationEvent(eventID:)` removes a pin and
its binding together when the application no longer needs that event; it does
not create a policy-retirement tombstone.
For a complete replacement snapshot series,
`replaceProtectedApplicationEventSeries(retiring:with:)` verifies each new
accepted event and frontier binding, then atomically adds all successor pins
and retires previously Core-bound pins. The 256-pin limit applies to the final
set; a failed write preserves the prior set. Retired IDs remain in
`retiredProtectedApplicationEventIDs` while their events remain in Core's
retained history, so the application can distinguish intentional retirement
from an unpinned or missing checkpoint. Compaction removes obsolete retired
IDs when their events leave history. Single-event pinning rejects any event
already marked retired, so replayed ciphertext cannot re-protect it. Core
cannot establish that the signed application snapshot is complete or that
older retained messages no longer need a retired policy interval; the
application must check both before using
this API and reject late traffic that belongs to a retired interval.
Calling the pin API without `verificationFrontiers` is retention only, including
for migrated archive events: it creates no Core verification binding and must
never be used as application-policy authority.
The 4,096-event and 32 MiB record bounds still apply. These APIs authenticate
local envelope history and retain bytes; they do not assign application roles,
authorize policy transitions, or make missing history available to another
replica. Applications must compare the exact owner-signed frontier set with
Core's binding and fail closed if required proof is unavailable.

Accepted local-credential removal is terminal and clears sendable work.
`prepareDeletion`, `pendingDeletionPublication`, `markDeletionPublished`, and
`processDeletionTombstone` retain an exact signed terminal tombstone, clear
application/epoch work atomically, accept exact replay, and reject later
resurrection. Runtime records enforce a 32 MiB aggregate encoded-state bound,
and live group PQ operations use throwing error propagation.

`SignedGroupRouteSetAnnouncementV2` and `GroupPeerRouteSetCacheV2` bind current
opaque routes to one active group credential. The runtime verifies and persists
an exact replay, a valid direct hash-chained successor, or a strictly newer
credential-signed monotonic checkpoint when intermediate revisions were
missed. A checkpoint cannot move the issue time backwards, and a direct
successor cannot bypass its predecessor digest. Ordinary sends resolve routes
only from that authenticated cache. Explicit route sets are accepted solely
for a newly admitted credential that has no cached announcement yet.

`prepareApplicationTransport` and the equivalent epoch/control preparation
methods persist the exact recipient snapshot, sealed packets, and attempt state
before relay I/O. `resumeGroupTransport` retries those bytes without rebuilding
the cryptographic operation. Inbound sync stores each route's cursor, digest
chain, partial reassembly, processed effects, and quarantine before committing
the relay cursor.

Headless epoch preparation verifies the old/new recipient route union before
committing the epoch and saves that exact selection in `GroupEpochIntent`.
`maintainGroup` can therefore recreate an epoch transport operation if a crash
occurs after the intent/state save but before the outbox save; an owner-only
intent with no remote recipients is finalized. A low-level `prepareEpoch`
caller can pass `transportRouteSets` for the same recovery guarantee. An older
or direct-runtime intent without saved routes and without an outbox fails
closed during Headless maintenance; the caller must recover it with its
original authenticated route inputs. Recovered routes are captured at the
saved intent time, while actual relay attempts still enforce current route
authorization and may require operator or peer route recovery after expiry.
Once the epoch is finalized, the intent drops its redundant route-set copy;
the outbound operation retains its exact destination evidence.
Headless application preparation likewise stores its authenticated route
selection with the pending encrypted envelope before advancing the durable
sender chain. Maintenance rebuilds a missing application outbox after restart
or completes an owner-only publication. A direct-runtime pending application
without saved routes or an outbox fails closed under Headless maintenance.

Most applications should use the high-level `HeadlessMessagingClient` entry
points:

```swift
let created = try await client.createGroup(relay: relay)
let send = try await client.sendGroupText(
    groupID: created.groupID,
    text: "hello"
)
let pages = try await client.syncGroup(groupID: created.groupID)
let maintenance = try await client.maintainGroup(groupID: created.groupID)
```

The client also exposes `prepareGroupAdmission`,
`resumeGroupAdmissionRoute`, `prepareGroupMemberAddition`, join acceptance,
exact-operation resume, and deletion. The returned admission and Welcome
artifacts are deliberately transport-neutral and must cross an independently
authenticated encrypted channel selected by the caller. The API does not infer
a contact, authorize a device, or create a global invitation service.

This provider is not RFC 9420 MLS and requires independent review before a
production security claim.

## Federation and optional privacy

The package includes explicit relay-operator federation-mode policy.
Route-scoped wake/prefetch models, signed open-discovery records, hidden-
retrieval primitives, onion packets, and mixnet policy are experimental
research modules with no production anonymity claim. None changes direct
relationship authentication, and ordinary messaging clients learn destination
relays only from relationship-encrypted peer route sets.

A running standard relay in Open mode can call
`try await server.refreshOpenDiscovery(bootstrap: endpoint)` periodically
with a public HTTPS bootstrap. The native relay uses a three-minute interval.
The method returns the count of successful publish and query exchanges.
With a nil bootstrap it contacts only previously validated HTTPS candidates.
A cold, isolated relay needs a shared bootstrap or an incoming record.
The loop requires a public TLS advertisement and private endpoints disabled.
It samples up to four nodes per cycle. Discovery records supply hints only.
Changing discovery configuration resets the candidate cache on next access.

## Required verification

Before claiming conformance with the repository:

```sh
swift build --package-path NoctweaveCore
swift test --package-path NoctweaveCore
swift build --package-path NoctweaveRelayServer
swift test --package-path NoctweaveRelayServer
scripts/run-tests.sh
```

Also run the JavaScript type-check and any application-specific persistence,
transport, and UI tests. Repository success is not an external security audit.


### Terminal relay shutdown before local reset

`await RelayServer.retireAndDrain()` cancels accepted connections and waits for
registered request and maintenance tasks, including host persistence callbacks,
to finish. It permanently retires that server instance; `start` subsequently
throws. A host that purges its local database must drain its own tasks first,
await this method, then delete files and scoped secrets. Create a fresh server
instance only after cleanup succeeds. Ordinary `stop()` remains available for
non-destructive listener shutdown.

This API does not delete remote IPFS objects, other relays' data, or client state.
A host must separately maintain durable reset intent and handle file or Keychain
failures before reopening its application.
