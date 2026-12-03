# Direct v5 bootstrap draft

This draft defines the bootstrap between two fresh, relationship-scoped
authorities. It requires an authenticated, one-use invitation context supplied
by the pairing layer. The context pins the public authority for each role, two
distinct fresh IDs for the relationship and conversation, and a SHA-384 digest
of the invitation.
The pairing layer must authenticate those bindings, check the invitation's
expiry, and reserve the invitation before publishing a handshake frame.

Bootstrap frames carry relationship metadata and require a confidential pairing
channel. The channel may carry these exact bytes inside its own authenticated
encryption. The invitation and relay must preserve the existing pairwise
identity boundary. [Noctweave protocol and encoding](noctweave_protocol_spec_v1.md)

## Private invitation commitment

Encode a private invitation as exact NCJ-1 with a 1,024-byte limit. The fields
are `type` = `nw.direct-v5.invitation`, `version` = 5, `profile` = the fixed
suite below, `nonce` = 32 random bytes, `relationshipId`, `conversationId`,
`initiatorAuthorityDigest`, `responderAuthorityDigest`, `issuedAt`, and
`expiresAt`. Each authority digest is SHA-384 of the exact raw ML-DSA-87 public
key for that role. IDs are distinct fresh uppercase UUIDs. Encode byte fields
as padded Base64. Times are nonnegative Unix seconds within the NCJ-1 safe
integer range. Accept only if `issuedAt <= now < expiresAt` and the expiry is
at most 600 seconds after issuance.

Both peers must obtain the expected SHA-384 digest of the exact invitation
through an independent authenticated exchange. In addition to verifying that
digest, each peer checks both advertised public keys against the role-specific
commitments and verifies its own pinned key. An invitation digest carried with
the invitation on an unauthenticated channel supplies no peer authentication.
The commitment contains private relationship metadata and requires a
confidential channel. The verifier passes the validated IDs, ordered keys, and
invitation digest to the bootstrap. One-use reservation is checked separately.

## Messages

Encode each frame in NCJ-1. A received frame must re-encode byte for byte and
contain exactly the fields listed below. Each frame is limited to 65,536 UTF-8
bytes. Identifiers are canonical uppercase UUID text. Byte fields use canonical
padded Base64. A digest or confirmation tag contains 48 bytes, a nonce 32 bytes,
an ML-DSA-87 public key 2,592 bytes, a signature 4,627 bytes, and an
ML-KEM-1024 public key or ciphertext 1,568 bytes.

All messages have version 5. Generation 2 negotiates only
`nw.direct-v5.ml-kem-1024.ml-dsa-87.sha384.aes-256-gcm.attachments-v1`.
It requires support for receiving typed attachments. Clients reject the
generation 1 preview profile and require independent fresh pairing.

| Message | Outer fields | `body` fields |
| --- | --- | --- |
| Offer | `body`, `authoritySignature`, `endpointSignature` | `type` = `nw.direct-v5.offer`, `version`, `invitationDigest`, `relationshipId`, `conversationId`, `generation` = 2, `profiles` = array containing the one suite, `nonce`, `authorityKey`, `endpointKey` |
| Answer | `body`, `authoritySignature`, `endpointSignature` | `type` = `nw.direct-v5.answer`, `version`, `offerDigest`, `profile`, `nonce`, `authorityKey`, `endpointKey`, `prekey` |
| Finish | `body`, `endpointSignature`, `tag` | `type` = `nw.direct-v5.finish`, `version`, `transcriptHash`, `ciphertext` |
| Confirmation | `type` = `nw.direct-v5.confirm`, `version`, `transcriptHash`, `tag` | |

An authority or endpoint signs NCJ-1 of `{purpose, body}` using pure ML-DSA-87.
Construct `purpose` by appending `.authority` or `.endpoint` to `body.type`.
The peers verify both the authority's signature and endpoint possession before
proceeding. The pinned authorities, both endpoint keys, and the two nonces
must preserve role separation. Reject all reused signing keys within the
exchange, and reject an answer that repeats the offer's nonce.

The answer sets `offerDigest` to SHA-384 of the complete signed offer bytes.
The responder generates one ML-KEM-1024 prekey for this exchange and includes
its public key in the signed answer. The initiator encapsulates to that key
and computes the transcript hash `TH` as SHA-384 of the NCJ-1 encoding of
`{purpose: "nw.direct-v5.transcript", version: 5, offer, answer, ciphertext}`.
The `offer` and `answer` fields contain the complete decoded signed envelopes,
and `ciphertext` contains the Base64 representation used in the finish body.
The responder independently recomputes `TH`. The finish's signature and both
confirmation tags sit outside the transcript hash.

## Key confirmation

For each label `initiator-confirmation`, `responder-confirmation`, and
`session-root`, derive 48 bytes by HKDF-SHA-384 using the KEM shared secret as
input keying material and `TH` as the salt. The info bytes are NCJ-1 of
`{purpose: "nw.direct-v5.key", version: 5, label, transcriptHash: TH}`. The
`TH` value in any NCJ-1 object uses canonical Base64.

The initiator's tag is HMAC-SHA-384 under its confirmation key over NCJ-1 of
`{purpose: "nw.direct-v5.initiator-confirmation", version: 5, transcriptHash: TH}`.
The responder verifies the endpoint signature and tag, then returns a tag
under the responder confirmation key over NCJ-1 of
`{purpose: "nw.direct-v5.responder-confirmation", version: 5, transcriptHash: TH, initiatorTag}`.
Verify confirmation tags in constant time. Keep the confirmation keys separate
from the session root, which supplies key material for the later encrypted
session. [RFC 5869](https://www.rfc-editor.org/rfc/rfc5869) · [NIST SP 800-227](https://csrc.nist.gov/pubs/sp/800/227/final)

## Encrypted relay carrier

For the relay carrier, exchange a private NCJ-1 enrollment object of at most
2,048 bytes with the exact fields `type`, `version`, `invitation`, and
`carrierSecret`. Use type `nw.direct-v5.relay-enrollment` and version 5.
Encode the exact inner invitation and an independently generated, nonzero
32-byte carrier secret as padded Base64. Transfer the artifact confidentially.
Each peer uses independently authenticated copies of the ordered authority pins
and the SHA-384 digest of the exact outer bytes. Verify that digest before
decoding the artifact, then validate the inner invitation and its expiry.
The inner invitation digest binds the handshake transcript and carrier
derivation. The carrier secret remains with the enrolling peers. The ML-KEM
exchange derives the session root independently.

Derive each value below with HKDF-SHA-384 using the carrier secret as input
keying material, the 48-byte invitation digest as salt, and the ASCII string
`nw.direct-v5.relay/` followed by the label as info.

| Label | Bytes | Use |
| --- | ---: | --- |
| `route` | 32 | Rendezvous route capability |
| `<sender>/lane` | 32 | Lane identifier |
| `<sender>/publish`, `<sender>/read`, `<sender>/delete` | 32 each | Lane capabilities |
| `<stage>/key` | 32 | AES-256-GCM key |
| `<stage>/id` | 16 | Relay frame identifier |

Register the lanes in initiator, responder order using the authenticated
expiry. Offer and finish use the initiator lane at sequences 1 and 2.
Answer and confirmation use the responder lane at sequences 1 and 2. Sender
labels are `initiator` and `responder`. Stage labels are `offer`, `answer`,
`finish`, and `confirmation`.

For each frame, AES-GCM authenticates NCJ-1 of `{purpose, version, stage,
invitationDigest, routeCapability, laneId, frameId, sequence}` with purpose
`nw.direct-v5.relay.frame`, version 5, and padded Base64 byte fields. The
plaintext is a four-byte unsigned big-endian length, the exact bootstrap
bytes, and zero padding to 65,508 bytes. Reject zero length or lengths above
65,504 bytes. The relay stores exactly 65,536 bytes per stage, in the order
12-byte randomly generated nonce, ciphertext, and 16-byte authentication tag.
After authenticating, reject incorrect padding, stage, or canonical encoding.

Reserve the invitation before relay work. The initiator registers both lanes.
Each peer asks only for the next expected frame and retains its exact sealed
append request until it receives a response. Retry a lost response with those
same bytes. The responder commits its receipt before publishing the
confirmation. A process restart abandons in-flight exchanges and requires
fresh invitations. The relay remains an opaque transport and retires these
lanes at expiry.

## Application messages

Each role derives a separate 48-byte sending chain from the authenticated
48-byte session root. Use HKDF-SHA-384 with the transcript hash as salt.
Use NCJ-1 of `{purpose, version, profile, generation, relationshipId,
conversationId, transcriptHash, sender}` as info, with purpose
`nw.direct-v5.application.chain`. The sender is `initiator` or `responder`.
Each peer uses the other role's sending chain for receive operations.

An application message has the exact NCJ-1 fields `header`, `nonce`,
`ciphertext`, and `signature`. Its header contains `type`, `version`,
`profile`, `generation`, `relationshipId`, `conversationId`,
`transcriptHash`, `sender`, and `counter`. Set type to
`nw.direct-v5.application`. Both counters start at zero and may send or
accept values through 9,007,199,254,740,990. The next value exhausts
that chain.

Derive 80 bytes with HKDF-SHA-384 using the current chain as input key
material, the transcript hash as salt, and NCJ-1 of `{purpose, header}`
as info. Use purpose `nw.direct-v5.application.step`. The first 32
bytes form the AES-256-GCM message key and the remaining 48 form the
next chain. Generate a random 12-byte nonce. Authenticate the exact
NCJ-1 header as AES-GCM associated data. Encode ciphertext with its
trailing 16-byte tag as one padded Base64 value. Sign NCJ-1 of
`{purpose, header, nonce, ciphertext}` with the sender's authenticated
ML-DSA-87 endpoint key and purpose `nw.direct-v5.application.endpoint`.
Accept payloads from one through 16,384 bytes and envelopes at most 32,768
bytes. Use padded Base64 for every byte field.

Require matching transcript, IDs, profile, generation, and remote role.
Verify the signature before decryption and accept only the next counter.
A valid future counter reports a gap and leaves receive state intact.
Only a successful operation yields a candidate next state. Commit it with
the exact outbound bytes or the authenticated received event before publishing
or exposing delivery. Carry envelopes inside opaque relay packets so the
relay cannot observe their relationship or counter metadata.

## Application route exchange

Start from both initial message chains with counters at zero. Concatenate
the initiator's send chain and the responder's send chain in role order.
Use that 96-byte value as HKDF-SHA-384 input, the authenticated transcript hash
as salt, and ASCII `nw.direct-v5.relay-route/key` as info. Take 32 bytes as
the routing seed. Derive each 32-byte opaque receive-route ID using the seed,
the same salt, and ASCII `nw.direct-v5.application-route/<role>` as info.
Generate all opaque route credentials and payload keys independently.

The two route exchange lanes use the routing seed, the invitation digest
as HKDF salt, and the `nw.direct-v5.relay-route/` label prefix with the
existing rendezvous derivations. Each sender publishes sequence 1 with
stage `initiator-route` or `responder-route`. Use the fixed carrier bucket
and associated data with purpose `nw.direct-v5.relay-route.frame`. The
grant is NCJ-1 `{body,endpointSignature}`. The body contains exactly
`type` (`nw.direct-v5.route-grant`), `version` (5), `profile`,
`generation`, `relationshipId`, `conversationId`, `transcriptHash`,
`sender`, and `route`. Sign NCJ-1 `{purpose,body}` using the sender's
transcript-bound ML-DSA-87 endpoint key and purpose
`nw.direct-v5.route-grant.endpoint`.

Use an opaque V2 send route with only the peer's send capability and
payload key. Check the signature and canonical encoding, all session
bindings, the derived route ID for the peer's role, and the exact configured
relay. Require an active revision-zero lease with a 24-hour duration,
4,096-byte padding, one-day retention, and a 256-packet quota. The receiver
keeps its read, renewal, and teardown credentials local. Verify the relay's
created route against the exact create request and retain the exact create
and sealed append for in-process retry. Initial application counters remain
zero. Complete route installation by committing both directions together
under the rollback anchor of the active session.

### Route lifecycle and release gate

The owner can extend its live 24-hour receive lease in place when at most six
hours remain. An explicit early renewal still requires a live lease and a
strictly later expiry. The route ID, payload key, capabilities, relay,
and policy stay fixed. The v5 packet AEAD uses epoch zero throughout the
route's lifetime. The relay stamps each newly accepted record with its
current lease revision. The receiver validates that revision separately
against the committed local lease and the highest revision it has consumed.
Pending packets, receive cursors, and partial reassembly survive the change.

The owner commits an exact signed relay renewal request under the rollback
anchor before sending it. After verifying the matching relay response, it
commits the extended route and the exact encrypted control packets together,
then publishes those packets on the opposite, still-live route. After an
ambiguous response it retries the anchored request or packets. A relay that
accepted the renewal can return its retained receipt after the old lease
expires while the renewed lease remains live.

The control wire is a NUL byte, the UTF-8 string
`nw.direct-v5.route-lease`, a NUL byte, and an NCJ-1
`{body,endpointSignature}` object. The body has the grant's session and
sender fields, with `type` set to `nw.direct-v5.route-lease` and
`route` replaced by `routeID`, `previousRouteDigest`, `renewalSequence`,
and `renewedAt`. The digest is SHA-384 over the prior NCJ-1 send-route
descriptor. The endpoint signs NCJ-1 `{purpose,body}` with its
transcript-bound ML-DSA-87 key and purpose `nw.direct-v5.route-lease.endpoint`.
The peer checks the signature, prior digest, next revision, and strictly
increasing expiry. The new expiry is `renewedAt`, in whole Unix seconds,
plus 86,400. The peer commits the new descriptor and signed-body digest with
its receive progress. An exact duplicate has no effect. A conflicting
control at the current revision fails closed. Processing controls leaves
application counters and the inbox unchanged.

### Authenticated delivery receipts

Each peer retains its exact signed application envelope until the recipient
proves it committed contiguous messages through that counter. A relay append
response advances publication progress while the envelope stays retained.
The sender bounds the queue at 32 unconfirmed envelopes, including one
pending send.

The receipt wire is a NUL byte, the UTF-8 string
`nw.direct-v5.delivery-receipt`, a NUL byte, and an NCJ-1
`{body,endpointSignature}` object. The body contains the grant's session and
sender fields with `type` set to `nw.direct-v5.delivery-receipt` and
`route` replaced by `counter` and `envelopeDigest`. The counter is
zero-based and cumulative. The digest is SHA-384 over the exact application
envelope bytes at that counter. The recipient signs NCJ-1
`{purpose,body}` with its transcript-bound ML-DSA-87 key under purpose
`nw.direct-v5.delivery-receipt.endpoint`.

Commit the receive checkpoint with the inbox, ratchet, and route cursor.
Publish receipts as encrypted packets at the v5 packet epoch. Persist the
exact packet bundle before trying to append it. The sender verifies the
issuer, session, counter range, and matching envelope digest before
releasing confirmed bytes. An authentic cumulative receipt may also
confirm the matching pending send after a lost relay acknowledgement.
Receipt processing preserves the application counters and inbox. Earlier
preview transactions without an envelope digest cannot be confirmed.

### Call signals

An endpoint that negotiated [Call v2](call_protocol_v2.md) uses the
`nw.direct-v5.call-signal` header. The version, profile, generation,
direction, and counter follow the application header. The ratchet step label
is `nw.direct-v5.call-signal.step` and the signature label is
`nw.direct-v5.call-signal.endpoint`. The exact header is the AEAD input.
This frame advances the same directional counter as other Direct v5 frames.

The payload is the canonical Call v2 signal. The call-specific opening method
verifies the authenticated sender's role and the signal's call relationship
binding before returning candidate session state.

### Attachments

The typed application header uses `nw.direct-v5.attachment`. Its version,
profile, generation, direction, and counter follow the application header.
It uses `nw.direct-v5.attachment.step` for the ratchet step and
`nw.direct-v5.attachment.endpoint` for the endpoint signature. It advances
the same directional chain. The exact header is the message AEAD input.
An ordinary application message remains raw data even if its plaintext
equals a valid attachment descriptor.

The attachment plaintext is an NCJ-1 object with `type` set to
`nw.direct-v5.attachment`, `version` set to 1, `metadata`, and `secret`.
The secret is 32 fresh random bytes in padded base64. Metadata has `id`,
`mimeType`, `byteCount`, `sha384`, and `ttlSeconds`. The ID is a fresh UUID.
The media type consists of lower-case ASCII `type/subtype` tokens without
parameters and at most 128 bytes. `sha384` is the 48-byte digest of the
complete clear file in padded base64. Files contain 1 to 8,388,608 bytes.
Split the file into 65,536-byte chunks and a potentially shorter final
chunk. Use a TTL from 60 to 604,800 seconds. The default is 86,400 seconds.
The descriptor is at most 1,024 bytes. The authenticated inbox retains it
under protected state and exposes only metadata through attachment listings.

The `binding` object has the session's `relationshipId`, `conversationId`,
`transcriptHash`, and the sender's role in `sender`. Chunk indices start at
zero. For each chunk, derive a 32-byte key with HKDF-SHA384 from `secret`,
with `transcriptHash` as salt and NCJ-1
`{purpose,version,binding,metadata,chunkIndex}` as info. The purpose is
`nw.direct-v5.attachment.chunk-key` and `version` is 1. Encrypt the chunk
with AES-256-GCM and a fresh 12-byte nonce. The AAD uses the same object
with purpose `nw.direct-v5.attachment.chunk`. Store the nonce, ciphertext,
and 16-byte tag concatenated in that order.

Derive the 32-byte `nw.media-blobs@1` capability with HKDF-SHA384 using
the same input secret and salt. Its NCJ-1 info is
`{purpose,version,binding,metadata}` with purpose
`nw.direct-v5.attachment.blob-capability` and `version` 1. Use the
descriptor UUID as `blobID`. Send the relay only the blob capability,
coordinates, retention request, and ciphertext. Read from the session's
recorded relay after the recipient explicitly requests the attachment
from its committed inbox. Verify every chunk's expected length and AEAD
tag, then the complete size and SHA-384 digest before exposing bytes.
Application route lease expiry does not expire the separate blob capability.
A delivery receipt acknowledges the committed descriptor. The receiver
can download the file while its inbox entry and relay chunks are retained.

The authenticated generation 2 profile establishes peer receive support.
Before issuing any upload, anchor the exact encrypted requests and their
idempotency keys. Verify the create response and each exact upload echo.
Commit a signed descriptor and advance the message counter together only
after all chunks are acknowledged under a live blob lease. Before that
commit an unfinished upload can be discarded without consuming a counter.
After the commit, publish and replay the exact signed descriptor, including
after media expiry, so later messages keep their counters. A recipient can
see the descriptor even after the relay no longer offers the file.

### Route recovery and cutover

Expired leases gate network operations for the affected route. Committed
inbox entries remain readable. Once both delivery leases of an active v5
relationship have expired, either endpoint can issue a confidential
five-minute recovery invitation for the same relay. A client that durably
records loss of retained packets past its committed receive sequence can
issue an invitation even while the predecessor leases are live.

If the relay rejects a committed cursor with a conflict, the client can
make one separately authorized read from the retention floor with a limit
of one packet. A valid response must start at its reported floor, which
must exceed the committed sequence. Persist only the gap against the same
anchored receive route. A probe never consumes packets, advances the cursor,
or authorizes relay collection. A conflict alone supplies no recovery evidence.

The signed invitation, grant, and ready artifacts are NCJ-1
`{body,endpointSignature}` objects. Their types are
`nw.direct-v5.route-recovery-invitation`,
`nw.direct-v5.route-recovery-grant`, and
`nw.direct-v5.route-recovery-ready`. Each body contains the version, profile,
generation, relationship, conversation, transcript, sender, and payload.
The endpoint signs NCJ-1 `{purpose,body}` using the artifact type followed by
`.endpoint` as the purpose. The invitation commits to the next anchored
recovery generation, relay, role-ordered predecessor route IDs, issuance and
expiry seconds, and a fresh 32-byte bearer. A retention-loss invitation
additionally includes the signed payload field `cause` with value
`"retention-loss"`. An expiry-only invitation omits the field. For
retention loss, the invitation creator requires its anchored receive gap
and the peer must explicitly accept the endpoint-signed invitation. The
peer can accept while its own receive route is healthy. Both endpoints
freeze the predecessor pair when they reserve the invitation. Keep the
invitation confidential.

Use SHA-384 over the exact signed invitation as the invitation digest.
Derive a new route ID for each role with HKDF-SHA384, the bearer as input key
material, the invitation digest as salt, and
`nw.direct-v5.route-recovery/application-route/<role>` as info. Derive the
two independent rendezvous lanes under `nw.direct-v5.relay-recovery`. Each
role publishes its grant as sequence one and its ready proof as sequence two.
The grant carries the invitation digest, a fresh send route descriptor, and
the signed cumulative receive checkpoint or an explicit null. Reject a
checkpoint that omits or contradicts previously confirmed delivery. The
fresh 24-hour application lease starts during the invitation window.

Hash NCJ-1 `{purpose,invitationDigest,initiatorGrantDigest,responderGrantDigest}`
with SHA-384 under purpose `nw.direct-v5.route-recovery-pair`. The ready
payload carries the invitation digest and this pair digest. The store stages
the local route creation request and exact outbound carrier frames before
relay I/O. It requires acknowledgement of the local ready publication and
verification of the peer's ready for the same staged pair before installing
the fresh routes. It rejects retired route IDs and reused route credentials.
The original ratchets and inbox stay in place. The sender re-packetizes
the exact retained application envelopes in counter order on the new route,
persisting packet identity and publication progress before retry.

#### Continuing after carrier expiry

After the rendezvous expires, a peer with a staged local grant can exchange
encrypted continuation files directly with the other endpoint. This path
uses the exact previously reserved invitation and the original signed
grants. A peer that already installed the routes can export its retained
proofs for a peer still waiting to finish.

The continuation plaintext is an NCJ-1 object with `grant`, `ready`, and
`readyReceipt`. Encode wire bytes as padded base64 and absent proofs as
explicit nulls. The sender always includes its grant and includes its Ready
whenever it includes a receipt. Encrypt with AES-256-GCM and concatenate
the 12-byte nonce, ciphertext, and 16-byte tag. Derive the key with
HKDF-SHA384 from the original invitation bearer, the exact invitation
digest as salt, and UTF-8
`nw.direct-v5.route-recovery-continuation/<sender-role>` as info. The AAD
is NCJ-1 `{purpose,version,invitationDigest,sender}` with purpose
`nw.direct-v5.route-recovery-continuation` and version 5. A continuation
file is at most 32,768 bytes.

The signed receipt type is `nw.direct-v5.route-recovery-ready-receipt`.
Its payload is `{invitationDigest,pairDigest,readyDigest}`, where
`readyDigest` is SHA-384 of the exact other endpoint's Ready wire.
The signing purpose is the type followed by `.endpoint`. Each endpoint
anchors its Ready and its receipt of the peer's Ready before export. It
installs only after verifying the peer's Ready and the peer's signed receipt
for its own exact Ready. The completed record retains the original proofs
so the other endpoint can finish after a restart. The continuation performs
no rendezvous relay operations and creates no new route credentials.

Authenticate continuation grants against their original invitation window.
If both signed leases are usable, the endpoint can install them for delivery.
If one original lease has expired, wait until both original leases expire.
Once the endpoint authenticates both expired grants, durably record that
observation with the exact pair digest and continue exchanging the same
proofs. Once both Ready receipts verify, advance the lineage to that pair
and mark it as requiring replacement. This state blocks all delivery and
lease operations on the pair even after clock rollback. Keep ratchets,
counters, committed inbox entries, and the exact retained unconfirmed
envelopes. Apply the authenticated delivery checkpoint and discard old
route packets. Build new packets only after a usable successor installs.

The next invitation names the reconciled pair as its predecessors and uses
the next generation with fresh route credentials. An endpoint that had
already installed the reconciled pair retains its effective lease state and
delivery progress. If it renewed a lease, ordinary expiry-based recovery
waits for its effective leases to expire. An endpoint can explicitly export
its most recent completed proof while a successor reservation exists. A
duplicate proof for that completed pair cannot close or modify the successor.

#### Retiring an attempt before a grant is staged

An endpoint without a staged local grant when the carrier expires can
close the exact attempt with an endpoint-signed abandonment proof. The
NCJ-1 artifact type is `nw.direct-v5.route-recovery-abandonment` and the
payload is `{invitationDigest}`. The digest is SHA-384 of the exact signed
invitation. Use the same v5 endpoint signature and body binding as the
grant and Ready. The signing purpose is the artifact type followed by
`.endpoint`. The artifact is at most 8,192 bytes. Transfer it confidentially.

The issuing endpoint requires the exact expired reservation and no staged
local grant. An endpoint that never reserved the invitation can instead
supply the original expired peer-signed invitation. Verify its role,
signature, signed expiry, and current predecessor context. Local proof
issuance for an unreserved invitation requires no competing reservation
and globally unused candidate route IDs. An endpoint with a staged grant
can accept its peer's proof for the exact expired reservation when it has
no anchored grant or Ready from that peer.

Before exporting or accepting proof, atomically record the abandoned
invitation digest and both candidate route IDs in protected state.
Keep the exact local proof for export after a restart. A previously
authenticated abandonment is idempotent and cannot close a new attempt.
Each relationship can store up to 32 abandoned attempts. A full ledger
fails closed. The predecessor routes, receive gap, inbox, ratchets, and
retained ciphertext stay intact. To retry, use a fresh invitation and route
IDs against the same predecessor pair at the same lineage generation.
The relay leases of any orphaned candidate routes expire under their
existing policy and their handles stay excluded from retry.

An attempt with both grants staged uses continuation. If retained bytes or
authenticated continuity evidence are unavailable, the attempt stays frozen.

V4 relationships remain read-only history at cutover. Continuing with the
same peer requires a fresh v5 invitation and relationship.

## Activation and replay

An authenticated bootstrap result becomes usable only after the application
durably commits the transcript hash, consumed invitation, generation, and
minimum accepted profile. A resumption protocol must persist any exact
outbound frames it requires for restart retry. Conflicting transcripts, changed suites, and stale
generations fail without falling back to v4. Provider failures can be retried
only within the same attempt. Restore may resume a relationship only with
surviving independent evidence for its committed profile and generation.

V5 pairing always establishes a fresh relationship. A v4 relationship cannot
supply a v5 identifier, authorization, session, route, or queued message. Treat
retired v4 records as local history.

Swift and the host-anchored browser vault record reservations and verified
receipts in rollback-anchored encrypted state. The journal contains no session
root or pending cryptographic state. An exchange interrupted before completion
requires a new invitation. The receipt alone grants no operational session.
Each 256-entry journal rejects further reservations at capacity and has no
eviction policy.

The initial message state lives in a separate section of the encrypted
aggregate. Enrollment commits it atomically with the receipt. The initiator
activates after receiving the peer confirmation. The responder stages its
state with the digest of the exact confirmation append and activates after
an authenticated acknowledgement of that append. An interrupted responder
activation remains inactive after reopening and requires a fresh enrollment.

Capture legacy relationship and conversation UUIDs in the rollback-anchored
journal before discarding legacy records. Swift exposes
`ClientStateStore.preserveDirectV5LegacyIdentifiers`. The browser vault
exposes `preserveDirectV5LegacyIdentifiers()`. The journals retain up to 8,192
legacy identifiers and reject a new reservation if either of its IDs is in
that record.

The CLI can complete enrollment and report its proof. The Swift pairing
runner and browser vault binding can commit initial message state and
authenticated delivery routes. Their delivery APIs reopen these sessions
from the encrypted, rollback-anchored vault, retaining exact outbound
packets, receive cursors, and partial reassembly across restarts. The public
browser and CLI enforce the Direct v5 minimum for live relationships. V4
history remains available locally. Verify the minimum on every shipping
artifact and deployment surface before rollout.
[Migration plan and validation gates](pqc_migration_plan.md)
