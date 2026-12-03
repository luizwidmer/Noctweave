# Noctweave Call Protocol v2

**Experimental** · `nw.call@2` · `org.noctweave.call/signal:2.0`

## Scope

Call v2 defines transport-independent signaling and media encryption for
one-to-one audio and video. Endpoints carry canonical call signals in the
dedicated `nw.direct-v5.call-signal` frame on an authenticated Direct v5
relationship. Direct v5 authenticates each frame with the pinned ML-DSA-87
endpoint key. Each call also performs a fresh ML-KEM-1024 exchange.

The call SDK handles signaling and already encoded media. A product supplies
capture and playback, codecs, endpoint permissions, and the transport adapter.
A relay operator can advertise the separate `nw.ice-service@1` module for
discovery and short-lived TURN credentials. A service such as coturn supplies
traversal. Media frame encryption remains mandatory on that path.

## Capability negotiation

Both endpoints must advertise experimental `nw.call` version `2` and
`org.noctweave.call/signal` major version `2`. A product with working media
adapters can opt in with `enablingCallV2()` in Swift or `enableCallV2()` in
JavaScript. Call v1 capability, state, signal content, and media frames are
retired. Create a fresh call on an authenticated Direct v5 relationship.

## Setup

1. The caller computes the relationship binding using the activated Direct v5
   session. The Direct v5 initiator and responder are both eligible to initiate
   a call.
2. The caller generates a fresh call-only ML-KEM-1024 key pair. Its private
   key stays in encrypted local pending state. The offer carries the public key,
   track and codec offers, transport candidates, and maximum duration.
3. The peer opens the dedicated Direct v5 call frame, verifies the call role
   and relationship binding, then checks freshness and offered parameters.
4. The peer encapsulates to the call public key and sends the offer digest,
   ML-KEM ciphertext, and selected track, codec, and transport parameters in
   its answer.
5. Both roles derive the media root from the exact canonical offer and answer
   signals. An endpoint accepts media only after establishing the call root.

Signals contain exactly `version`, `callID`, `relationshipBinding`,
`senderRole`, `sequence`, `kind`, `createdAt`, `expiresAt`, `offer`, `answer`,
`candidate`, and `terminationReason`. The signal version is `2`. Optional
fields use explicit `null`. Signal lifetime is at most 300 seconds and
sequence values are positive NCJ-1 safe integers. The canonical signal bytes
must fit the Direct v5 application plaintext limit of 16,384 bytes.

The binding is the 48-byte SHA-384 digest of
`UTF8("org.noctweave.call.relationship/v2") || 0x00 || directTranscriptHash || 0x00 || UTF8(initiatorDirectRole)`.
The `directTranscriptHash` is the 48-byte raw authenticated Direct v5
transcript digest. The `initiatorDirectRole` is the Direct v5 role of the
caller, written as `initiator` or `responder`. All signals in the call carry
the same binding as canonical Base64. The Direct v5 header's authenticated
sender must map to the signal's claimed call role. Opening the dedicated frame
uses the same directional chain counters as application and attachment frames.
Persist the returned session state after handling each frame.

The state machine is:

```text
offer -> ringing -> answer -> connecting -> connected -> active -> ended
   \---------------- declined/canceled ----------------------/
```

`candidate` is valid while ringing, connecting, or active. Sequences are
monotonic per sender. An exact call-signal replay is idempotent. A signal
with the same sender and sequence and different canonical bytes is a fork.

## Canonical key schedule

`NCJ(x)` represents the exact NCJ-1 bytes. The offer digest is
`SHA-384(NCJ(offer))`. An ML-KEM-1024 public key or ciphertext is 1,568 bytes.
The KEM shared secret is 32 bytes. The transcript digest and root are both
48 bytes.

```text
transcript = SHA-384(
  UTF8("org.noctweave.call.transcript/v2") || 0x00 ||
  NCJ(offerSignal) || 0x00 || NCJ(answerSignal)
)

root = HKDF-SHA-384(
  IKM  = ML-KEM shared secret,
  salt = transcript,
  info = UTF8("org.noctweave.call.root/v2") || 0x00 || UTF8(callID),
  L    = 48
)
```

`callID` is the canonical uppercase UUID. Directional epoch keys are:

```text
mediaKey = HKDF-SHA-384(
  IKM  = root,
  salt = transcript,
  info = UTF8("org.noctweave.call.media-key/v2") || 0x00 ||
         UTF8(callID) || 0x00 || UTF8(senderRole) || U32BE(epoch),
  L    = 32
)
```

Initiator and responder keys are distinct. Raw ML-KEM secrets are wiped after
root derivation.

## Media frames

The protected plaintext is:

| Field | Size |
| --- | ---: |
| version | 1 byte, value 2 |
| track ID | 2-byte big-endian integer |
| media timestamp | 8-byte big-endian integer |
| flags | 1 byte |
| payload length | 2-byte big-endian integer |
| encoded payload | 1–16,000 bytes |
| random padding | selected bucket remainder |

AES-256-GCM uses `U32BE(epoch) || U64BE(sequence)` as its 12-byte nonce. A
directional epoch key must never reuse a sequence. The authenticated data binds
the call ID, transcript digest, sender role, epoch, sequence, and selected
sealed size under `org.noctweave.call.media-aad/v2`.

Use one active sender and receiver per media direction. An epoch rotation
changes the key and restarts the counter. The JavaScript sender reserves
sequences before asynchronous encryption, so a failed attempt can leave a gap.

The sealed frame's outer version is `2`. Its combined ciphertext and 16-byte tag is exactly one of 512, 1,024, 2,048,
4,096, 8,192, or 16,384 bytes. Bucketing limits size disclosure. Packet cadence, call duration, and aggregate volume remain visible to the transport.

Receivers accept epoch zero first, then only the current, immediately previous,
or immediately next epoch. Each epoch has a 256-sequence replay window, so
bounded reordering is valid while duplicates and retired epochs fail closed.

## Transport adapters

Candidate types are `webRTC`, `datagram`, and `relayWebSocket`. Their bounded
descriptor bytes stay inside relationship encryption. A transport adapter must
validate its own descriptor grammar and carry the sealed frame unchanged.

`peerAddressVisible` warns that a peer-to-peer path may reveal network
addresses to the contact. `relayMediated` means peers see the intermediary
instead. The intermediary still sees both network addresses. TLS/WSS is
required for non-loopback intermediary transport but does not replace the
application-layer frame cipher.

`relayWebSocket` is a transport vocabulary entry, not an assertion that the
configured Noctweave message relay provides media forwarding. Clients must not
select it from ordinary relay health/info alone.

### ICE discovery and coturn

When relay info contains `iceService`, a client validates the complete
`RelayICEServiceDescriptorV1` before using any URL. Credential-free `stun:` or
`stuns:` URLs may be passed directly to the WebRTC adapter. If
`credentialMode` is `turn-rest`, the client sends a fresh 16-byte nonce to
`nw.ice-service@1 acquire` over a confidential relay transport and receives a
bounded username/password pair valid for at most one hour. Credentials are
kept in memory for the call session and are not persisted with conversation
state.

The static TURN shared secret is operator-only and never appears in relay info,
client state, or a call signal. Noctweave relay passwords still apply to the
credential request when configured. See
[`coturn_call_traversal.md`](coturn_call_traversal.md) for deployment and
failure behavior.

## Crash, reset, and identity behavior

An unanswered `PendingCallOfferV2` may be resumed only from encrypted local
state. Active sender/receiver sequence state is deliberately non-serializable:
after a process crash or suspension that loses it, terminate the call and start
a fresh ML-KEM handshake. Reusing a root with reset counters risks nonce reuse.

Relationship block, persona burn, or a direct-session security reset terminates
active calls locally and destroys call roots. A replacement Direct v5 relationship requires fresh call state and a fresh
ML-KEM-1024 exchange. End each call at its negotiated maximum duration.

## Metadata and assurance limits

Direct signaling remains inside ordinary relationship-encrypted route packets.
A media intermediary can observe source addresses, timing, bucket sizes,
duration, and opaque lane/candidate identifiers. A peer-to-peer transport can
expose peer addresses. The operating system necessarily observes capture,
playback, and decrypted media at the endpoint.

Call v2 does not claim anonymity, traffic-flow confidentiality, protection from
a compromised endpoint, or post-compromise recovery during one active call.
Swift and JavaScript verify `test_vectors/call_v2.json`, including the
canonical KDF and media frame. The profile uses the ML-KEM-1024, ML-DSA-87,
SHA-384, and AES-256 algorithm choices from
[CNSA 2.0](https://www.nsa.gov/Portals/75/documents/CNSA%20Suite%20documents%2009-2026/CSI_CNSA_2.0_FAQ_.pdf#page=3).
The call protocol is experimental and awaits independent security review.
