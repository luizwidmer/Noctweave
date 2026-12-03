# Noctweave Relay Operator Hardening Guide

Updated December 3, 2026.

The relay stores capability-protected ciphertext for direct client submission
and receiver synchronization. It is not anonymous infrastructure: an operator
or network observer can still see source addresses, timing, request frequency,
selected route capabilities, ciphertext sizes, retention, and federation
topology.

## Network boundary

Recommended public layout:

```text
client -> HTTPS/WSS reverse proxy -> POST or WebSocket /relay -> relay bridge
```

- expose `443/tcp` at the reverse proxy;
- expose `80/tcp` only when ACME HTTP-01 needs it;
- firewall raw TCP `9339` and bridge `9340` from direct public access where
  possible;
- bind operator port `9090` to loopback or a private management network;
- allow outbound federation directory and coordination calls only to the
  endpoints required by the selected trust mode.

Advertise the public explicit endpoint and TLS state. Do not publish loopback,
private, link-local, or ambiguous endpoints into public federation.

### TLS and post-quantum key agreement

The bundled Caddy configuration requires TLS 1.3 and offers `X25519MLKEM768`,
`X25519` and `secp256r1`. The last two groups support clients that implement
TLS 1.3 with classical key agreement.
The native Network.framework raw TLS client and listener require TLS 1.3, as
does the Swift `RelayClient` for HTTPS/WSS on Apple platforms. Before upgrading,
verify that peers, clients and any TLS intermediaries can connect over TLS 1.3.
For a third-party reverse proxy, set the same TLS version floor on the proxy
itself and keep its plaintext upstream isolated.
[Bundled Caddy configuration](../NoctweaveRelayServer/Caddyfile.layer4)

Inventory each public TLS endpoint and any additional TLS hops. Record who
operates each endpoint, its TLS library and version, minimum TLS version,
negotiated key agreement group, certificate issuer and signature algorithm,
and the client versions tested. On supported TLS stacks, prefer a standardized
hybrid group such as `X25519MLKEM768`. Validate the deployment with
representative clients and intermediaries before making a hybrid group
mandatory. A TLS 1.3 connection can still negotiate classical key agreement.
Key agreement derives session keys, and certificates authenticate the TLS peer.
Noctweave clients independently verify the relay identity and encrypt payloads
end to end. [RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html)

Run `python3 scripts/check-pq-tls-reference.py --openssl /path/to/openssl` from
the repository root to exercise an OpenSSL 4 reference configuration on loopback.
The probe generates disposable ML-DSA-87 roots and leaf certificates, checks
trust overlap and retirement, and requires TLS 1.3 with standalone `MLKEM1024`,
`TLS_AES_256_GCM_SHA384`, and ML-DSA-87 authentication. It also checks rejection
of an untrusted issuer, an incorrect hostname, a hybrid or classical-only group,
AES-128-GCM, ML-DSA-65, and TLS 1.2. Test each actual relay endpoint, client
platform, and TLS hop before deploying a stricter policy.
[Draft CNSA TLS profile](https://datatracker.ietf.org/doc/html/draft-becker-cnsa2-tls-profile-06) · [OpenSSL group configuration](https://docs.openssl.org/4.0/man3/SSL_CONF_cmd/)

The bundled Caddy 2.11.9 image can serve an operator-supplied ML-DSA-87 leaf
and chain. The container release gate tests the image on loopback with a
disposable ML-DSA-87 chain and checks negotiation of `X25519MLKEM768` and
`X25519`, plus rejection of TLS 1.2 without SNI. Its Go runtime requires the
seed-only PKCS#8 encoding for an OpenSSL-generated ML-DSA private key. In an
operator-managed PKI, convert the key in restricted storage before providing
the certificate and key paths to Caddy.
[Container release gate](dependency_sbom_and_release_policy.md#dependency-audit-procedure)

```sh
umask 077
openssl pkey -in relay-original-key.pem -out relay-caddy-key.pem \
  -provparam ml-dsa.output_formats=seed-only
```

The bundled [strict Caddy profile](../NoctweaveRelayServer/Caddyfile.cnsa2)
requires standalone `MLKEM1024`, `TLS_AES_256_GCM_SHA384`, ML-DSA-87
`CertificateVerify`, and ML-DSA-87 signatures in every certificate the server
sends. It disables session tickets and TLS-ALPN certificate issuance. It expects
`RELAY_DOMAIN`, `RELAY_HTTP_UPSTREAM`, `RELAY_TLS_CERT_FILE`, and
`RELAY_TLS_KEY_FILE`, with a server certificate chain from a trusted ML-DSA-87
CA. Use the patched Noctweave Caddy image with this file. The container release
gate checks the exact image with both bundled configurations.
[Go 1.27 TLS and X.509 notes](https://go.dev/doc/go1.27) ·
[Source patch notes](../NoctweaveRelayServer/CaddyPatches/README.md)

On macOS 27.2.1, Apple Security rejected a disposable ML-DSA-87 chain with
its test root explicitly supplied. OpenSSL validated the same chain, and
Apple Security validated a P-384 control with an explicitly supplied root.
Native Apple clients continue to require successful system trust and hostname
validation. Verify strict TLS for each client platform.

From a representative client network, probe the public listener with OpenSSL
3.5 or later. Set the hostname and port to the advertised endpoint. For a
private CA, supply its trusted root with `-CAfile`.

```sh
relay_host=relay.example
openssl s_client -connect "${relay_host}:443" -servername "$relay_host" \
  -verify_hostname "$relay_host" -verify_return_error -tls1_3 -brief </dev/null
```

Check the negotiated group and verification result. Use
`-groups X25519MLKEM768` to test the hybrid listener. For the strict listener,
use `-groups MLKEM1024 -ciphersuites TLS_AES_256_GCM_SHA384 -sigalgs mldsa87`.
For the TLS floor check, use the original command with `-tls1_2` in place of
`-tls1_3` and confirm that the listener rejects the handshake. To inspect the
server-supplied certificates, use `-showcerts` in place of `-brief` and review
the chain against the deployment's PKI inventory. Run the relay's HTTPS/WSS
checks below using the client versions in service.

## Relay roles

Run exactly one current role per process:

- `standard`: expose only the messaging and operator surfaces actually used;
- `passthrough`: require relay authentication, an explicit public HTTPS allow
  list, strict request/response/time limits, and outbound firewall policy;
- `host`: require write authentication, persist `/data/net-host` with
  restrictive permissions, back up its signing key with its index and object
  files, and monitor object count, bytes, expiry, and disk pressure.

Passthrough requires federation mode `solo`; its `info` manifest must not
advertise opaque routes, rendezvous, blobs, federation, open discovery, or
experimental privacy modules. A dedicated `host` process advertises only its
hosting and eligible federation surfaces. A password-protected host or
host-capable standard relay may use `manual`, `curated`, or `open` federation
when its explicit suffix, public endpoint, and mode policy are configured.

A passthrough relay is not an open proxy or anonymity service. A host relay is
not a publisher, consensus participant, code executor, or plaintext processor.

## Exact protocol path

Only the exact modular relay envelope is accepted. Health and information are
`nw.core@2` requests through `/relay`; there is no GET compatibility endpoint.
Configure reverse proxies to reject oversized/slow bodies and preserve
WebSocket frame boundaries.

Preserve the bridge's request boundary: `POST /relay` requires exactly one
`application/json` media type, browser HTTP and WebSocket traffic must be
same-origin, and capability-bearing operations use the same confidential
transport gate on both transports. Do not rewrite or suppress `Origin` or
`Host` at the proxy. A trusted TLS proxy must forward the public authority as
`Host`; plaintext, null-origin, cross-site, and loopback DNS-rebinding requests
are rejected.

After deployment, verify:

1. `nw.core@2 health` through HTTPS;
2. `nw.core@2 info` advertises only enabled modules;
3. malformed/unknown fields are rejected;
4. request/response correlation survives HTTP and WebSocket proxying;
5. TLS validation and any configured pins work from a real client network.

### Optional Reticulum carrier

Run the Reticulum bridge as a separate least-privilege sidecar. Keep its relay
upstream on loopback by default; if container networking requires a service
hostname, allow that exact hostname explicitly and isolate the Docker network.
Persist its transport identity with mode `0600`, back it up separately, and
publish its destination hash through an authenticated operator channel.

The destination hash prevents another Reticulum destination from impersonating
the pinned carrier. It does not replace verification of Noctweave's signed
ML-DSA relay identity. Reticulum Link cryptography is not post-quantum. Treat it
as defense in depth below unchanged Noctweave encryption.

Reticulum requests arrive at the relay from one loopback bridge source. Retain
the bridge's per-Link and global rate limits, bounded key table, concurrency ceiling,
request/response byte limits, and timeout. Do not expose the client bridge off
loopback, enable HTTP redirects, log request bodies, or retry an uncertain
operation in the sidecar. Reduce limits and attachment use for constrained
radio paths.

The client gateway is a machine-only loopback endpoint. It rejects browser
`Origin` and cross-site Fetch Metadata and accepts only JSON relay posts. Do
not put a browser CORS proxy in front of it.

## Secrets

Use separate random values for relay access, operator access, coordinator
registration, and coordinator signing. Prefer secret files or environment
injection over shell history.

The desktop launcher passes generated Docker secrets through the child
environment and uses name-only `--env` arguments so secret values do not
appear in the Docker client command line. Preserve that property in alternate
launchers.

Never log:

- relay/admin/coordinator-registration tokens;
- opaque route IDs or capability material;
- rendezvous capabilities or frame bodies;
- encrypted packet or attachment bytes;
- request bodies containing user-supplied ciphertext.

If a bearer route capability leaks, treat only that route as compromised:
create a fresh route, move the relationship through its signed rollover, and
tear down the old route. Do not invent a user/account revocation record.

## Storage

Run as an unprivileged user and mount `/data` with restrictive permissions.
Back up `relay_store.sqlite` and `operator-config.json` as one consistency unit.
Use `--memory-only` only for disposable testing.

Validate restart behavior for:

- route revision/idempotency state;
- ordered packet sequences and committed cursors;
- route expiry/teardown tombstones;
- rendezvous expiry and replay state;
- attachment metadata and optional external blobs;
- federation directory/DHT bounds.

Recovery must never resurrect an expired or torn-down route or report an
in-memory mutation that did not reach durable SQLite.

## Bounds and retention

Keep configured message/line limits, route quota buckets, attachment TTLs,
rendezvous expiry, federation record limits, and request timeouts as small as
the product permits. Validate integer conversion and disk-pressure behavior.

For the app-neutral modules, enforce the advertised capability registry at
the edge: 512 KiB record/chunk ceilings, 256-record pages, 86,400-second
realtime-route lifetimes, 100,000 shared-log records, 16 KiB presence payloads,
5-to-120-second presence leases, and 32 MiB media blobs with 256 chunks and
60-second-to-seven-day retention. Also enforce 256 subscriptions per realtime
route and relay-wide limits of 4,096 realtime routes, shared logs, presence
leases, and media blobs. Realtime routes and shared logs are not
temporal-bucketed; do not silently apply the normal attachment bucket policy
to them. Treat their timing as an explicit metadata tradeoff.

Media creation removes expired blobs and their chunks before checking capacity.
An exact create retry for a live blob keeps its original expiry. Creating the
same blob ID after expiry starts an empty blob with a new expiry.

Keep `nw.pairing-lobby@1` disabled unless same-relay discovery is a deliberate
product feature. When enabled it requires realtime routes, exposes an
enumerable set of at most 32 opaque 12 KiB announcements, and retains each
entry only in process memory for 30 to 120 seconds. Prefer an access password
and edge rate limits on public relays. The relay still observes listing,
request, and response timing, and an authorized hostile client can consume
bounded lobby or realtime-route capacity. Do not log listings, lease secrets,
route capabilities, encrypted requests, or encrypted pairing links.

Route sync is non-destructive but not permanent: expiry and bounded quota are
the retention controls. The relay is not a history archive.

## Attachments and IPFS

Attachment plaintext and content keys must be encrypted client-side. If IPFS
offload is enabled:

- use an operator-controlled node or private cluster;
- restrict the API listener;
- verify returned size and digest;
- understand that unpinning is best effort, not cryptographic erasure;
- keep gateway/API timeouts and maximum fetch bytes bounded.

Disable `nw.blobs` when attachments are not needed.

The built-in relay stores reject new attachment chunks when their combined
index reaches 65,536 records or inline encrypted payload reaches 256 MiB.
External blob offload avoids the inline payload budget but still uses index
records. A capacity rejection leaves existing chunks intact; monitor capacity
and expired-record pruning rather than assuming the per-attachment limit is
the only bound.

`nw.media-blobs@1` is separate from `nw.blobs@1`. Enable it only when the
application needs its create/upload/fetch/release lifecycle, keep the 32-byte
blob capability confidential, and ensure every chunk is encrypted before it
reaches the relay. Its metadata and chunks are durable under SQLite-backed
operation and expire or release independently; it is not an IPFS anonymity
feature. Presence leases are the exception: they are process-local and never
enter the durable snapshot.

## Federation

Federation discovers and authenticates relay operators. Senders may append
directly to the destination endpoint from a relationship-encrypted route set,
or a standard home relay may make one authenticated
`nw.federation-forward@1` hop. The forwarded object is the unchanged opaque
append; relays do not receive relationship keys or message plaintext.

- `solo`: safest default; no federation discovery or coordination.
- `manual`: maintain explicit operator-reviewed relay descriptors and an allow
  list.
- `curated`: require matching trust domain, fresh coordinator evidence,
  configured quorum, and valid signatures where enabled.
- `open`: retain signed-record TTL, host quotas, query bounds, public endpoint
  validation, and peer-hint ceilings.

Federation requests may register or discover relays, validate endpoint
reachability, distribute signed namespace state, and carry bounded opaque
forwarding envelopes. Do not reuse client auth or route capabilities for
coordinator registration. There is no reusable federation-wide forwarding
token: each forwarded append retains its destination-scoped authorization.
Do not silently fall from curated/manual into open behavior. Treat coordinator
key replacement as a new trust-root decision.

## Operator console

Generate at least 32 random bytes for `NOCTWEAVE_ADMIN_TOKEN`. Keep the admin
listener private and protect remote access with SSH, VPN, or a separately
authenticated management proxy. Review persisted policy before restart.

The console must not expose secrets or edit listener/authentication primitives.
Close/lock the session when not in use.

## Optional privacy modules

Hidden retrieval, replicated XOR-PIR metadata, onion packets, mixnet schedules,
open DHT, and wake advertisements are experimental. Enable them only when the
deployment satisfies their assumptions. None alone establishes global
anonymity, cover traffic, independent PIR operators, or safe public discovery.

## Incident response

1. isolate the affected listener/storage role;
2. preserve bounded logs that contain no capability or ciphertext bodies;
3. rotate only the compromised operator/coordinator-registration secret or
   opaque route;
4. validate SQLite and external blob consistency;
5. re-run exact protocol and persistence tests;
6. publish changes to advertised federation trust only after verification.

There is no global Noctweave account to suspend. Abuse controls are route,
request, storage, network, and operator-policy controls.

## Release checklist

- clean Swift relay build and test suite;
- exact OpenAPI/schema drift check;
- immutable liboqs and Swift dependency pins;
- current native and CycloneDX SBOMs;
- non-root container and restrictive volume permissions;
- TLS/reverse-proxy integration test, including the configured TLS floor,
  key agreement group and certificate trust from representative clients;
- backup/restore and disk-pressure exercise;
- attachment/IPFS failure exercise if enabled;
- federation-mode-specific directory/coordination test if federation is
  enabled;
- no unsupported module advertised.
