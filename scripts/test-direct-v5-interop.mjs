import assert from "node:assert/strict";
import { createHash, createHmac } from "node:crypto";
import { readFile, rename, unlink, writeFile } from "node:fs/promises";
import { join, resolve } from "node:path";
import { createInterface } from "node:readline";
import { pathToFileURL } from "node:url";

const {
  createDirectV5AttachmentDescriptor, createOpaqueReceiveRouteV2, createOpaqueRoutePolicyV2,
  decodeDirectV5AttachmentDescriptor, deriveDirectV5AttachmentBlobCapability, DirectV5Bootstrap, DirectV5Invitation,
  encodeDirectV5AttachmentDescriptor, openDirectV5AttachmentChunk, sealDirectV5AttachmentChunk, verifyDirectV5AttachmentBytes,
  EncryptedNoctweaveStore, MemoryNoctweaveStore,
  DirectV5MessageSession, DirectV5RelayCarrier, DirectV5RelayEnrollment,
  NoctweaveOQSWasmAdapter, NoctweaveRelayClient, WebCryptoPrimitives
} = await import(pathToFileURL(resolve("src/index.js")));
const { disposeDirectV5MessageSessionState } = await import(pathToFileURL(resolve("src/crypto/direct-v5-message-session.js")));
const {
  copyDirectV5RecoveryCarrierSecret, createDirectV5RecoveryGrant, createDirectV5RecoveryInvitation,
  createDirectV5RecoveryReady, discardDirectV5RecoveryInvitation, openDirectV5RecoveryGrant,
  openDirectV5RecoveryInvitation, openDirectV5RecoveryReady, prepareDirectV5RecoveryPair
} = await import(pathToFileURL(resolve("src/crypto/direct-v5-route-recovery.js")));
const { canonicalJsonBytes, swiftISODate } = await import(pathToFileURL(resolve("src/crypto/swift-canonical.js")));
const { HostAnchoredBrowserApplicationVaultV2 } = await import(pathToFileURL(resolve("client/messaging-service.js")));
const { createBrowserDirectV5RelayPairing } = await import(pathToFileURL(resolve("client/direct-v5-enrollment.js")));
const { default: oqsFactory } = await import(pathToFileURL(resolve("wasm/dist/noctweave_oqs.js")));
const pqc = await NoctweaveOQSWasmAdapter.fromFactoryForProfile(oqsFactory, "ML-KEM-1024/ML-DSA-87");
const bootstrap = new DirectV5Bootstrap({ pqc });
const authority = pqc.generateSigningKeypair();
const endpoint = pqc.generateSigningKeypair();
const crypto = new WebCryptoPrimitives();
const encode = (bytes) => Buffer.from(bytes).toString("base64");
const decode = (base64) => new Uint8Array(Buffer.from(base64, "base64"));
const lines = createInterface({ input: process.stdin, crlfDelay: Infinity });
const deadline = setTimeout(() => {
  process.stderr.write("Direct v5 interoperability peer timed out\n");
  process.exit(1);
}, 30_000);

let state;
let context;
let authenticatedBootstrap;
let attachmentFixture;
let recoveryFixture;
let relayPairing;
let vault;
let delivery;
let dropNextDeliveryReceipt;
let historicalRecoveryRelay = false;
const passphrase = "Direct v5 cross-runtime test vault passphrase";

class LostRelayAcknowledgement extends Error {
  constructor(stage) {
    super("Test dropped a successful relay acknowledgement");
    this.stage = stage;
  }
}

async function readFixtureFile(path) {
  try {
    return JSON.parse(await readFile(path, "utf8"));
  } catch (error) {
    if (error?.code === "ENOENT") return null;
    throw error;
  }
}

async function replaceFixtureFile(path, value) {
  const staging = path + ".next";
  await writeFile(staging, JSON.stringify(value), { mode: 0o600 });
  await rename(staging, path);
}

// An atomic fixture host lets a second Node process open the actual encrypted
// vault and anchor with none of the first process's in-memory session objects.
function browserVault(directory) {
  const path = join(directory, "browser-v5.test-vault.json");
  let stagedRecord;
  function tag(anchor) {
    return createHmac("sha256", "Direct v5 interoperability fixture anchor").update(JSON.stringify(anchor)).digest("base64");
  }
  const host = {
    encryptedStateStoreBackend: {
      get: async () => (await readFixtureFile(path))?.state ?? null,
      set: async (_key, record) => { stagedRecord = record; },
      delete: async () => { throw new Error("Unexpected fixture vault deletion"); }
    },
    async load({ relationshipID, loadEncryptedState }) {
      const anchor = (await readFixtureFile(path))?.anchor ?? null;
      if (anchor !== null) {
        const { authenticationTag, ...body } = anchor;
        assert.equal(body.relationshipID, relationshipID);
        assert.equal(authenticationTag, tag(body));
      }
      return { anchor, state: await loadEncryptedState() };
    },
    async commit({ relationshipID, expectedAnchor, nextGeneration, nextStateDigest, persistEncryptedState }) {
      const current = await readFixtureFile(path);
      assert.deepEqual(expectedAnchor, current?.anchor ?? null);
      assert.equal(nextGeneration, (current?.anchor.generation ?? 0) + 1);
      const body = { version: 2, relationshipID, generation: nextGeneration, stateDigest: nextStateDigest };
      await persistEncryptedState();
      assert.ok(stagedRecord);
      const anchor = { ...body, authenticationTag: tag(body) };
      await replaceFixtureFile(path, { anchor, state: stagedRecord });
      stagedRecord = undefined;
      return anchor;
    }
  };
  return new HostAnchoredBrowserApplicationVaultV2({ crypto, stateAnchorStoreFactory: async () => host });
}

async function browserMessagingFixture(relationshipId) {
  const record = await vault.loadSlot();
  const key = `browser-direct-v5-messaging-state-v1:${record.vaultScopeID}`;
  const backend = new MemoryNoctweaveStore([[key, record.directV5MessagingState]]);
  const encrypted = new EncryptedNoctweaveStore(backend, { key: await vault.innerStore.encryptionKey() });
  const state = JSON.parse(await encrypted.get(key));
  const entry = state.sessions.find(({ snapshot }) => snapshot.relationshipId === relationshipId);
  assert.ok(entry, "Fixture relationship was not found");
  return { record, key, backend, encrypted, state, entry };
}

async function ageBrowserDeliveryRoutes({ relationshipId, days = 2, now }) {
  const { record, key, backend, encrypted, state, entry } = await browserMessagingFixture(relationshipId);
  const { localReceiveRoute, peerSendRoute } = entry.routes;
  const local = localReceiveRoute.route;
  const ageMilliseconds = days * 86_400_000;
  const latestExpiry = Math.max(Date.parse(local.lease.expiresAt), Date.parse(peerSendRoute.expiresAt));
  const shift = now === undefined ? ageMilliseconds : Math.max(0, latestExpiry - (now * 1_000 - ageMilliseconds));
  const age = (value) => swiftISODate(new Date(Date.parse(value) - shift));
  local.createdAt = age(local.createdAt);
  for (const field of ["issuedAt", "lastRenewedAt", "expiresAt"]) local.lease[field] = age(local.lease[field]);
  for (const field of ["validFrom", "expiresAt", "testedAt"]) peerSendRoute[field] = age(peerSendRoute[field]);
  await encrypted.set(key, JSON.stringify(state));
  await vault.commitSlot({ ...record, directV5MessagingState: await backend.get(key) });
}

async function withFixtureClock(now, action) {
  if (now === undefined) return action();
  assert.ok(Number.isSafeInteger(now) && now > 0, "Fixture time must be a Unix second");
  const realDate = globalThis.Date;
  const milliseconds = now * 1_000;
  globalThis.Date = new Proxy(realDate, {
    apply: () => new realDate(milliseconds).toString(),
    construct: (target, args, newTarget) => Reflect.construct(target, args.length ? args : [milliseconds], newTarget),
    get: (target, property, receiver) => property === "now" ? () => milliseconds : Reflect.get(target, property, receiver)
  });
  try {
    return await action();
  } finally {
    globalThis.Date = realDate;
  }
}

async function respondToHistoricalRecoveryRelay({ requestID, module, version, method, body }) {
  let response = {};
  if (module !== "nw.rendezvous-transport" || method !== "register") {
    assert.equal(module, "nw.opaque-route");
    assert.equal(method, "create");
    response = { route: await createOpaqueReceiveRouteV2({
      crypto, request: body.request, presentedRenewCapability: body.renewCapability,
      receivedAt: swiftISODate(), confidentialTransport: true
    }) };
  }
  return Response.json({ requestID, module, version, method, status: "success", body: response, error: null });
}

function relayWithFaults({ relayURL, vaultDirectory, role }) {
  let unacknowledged;
  let routeCarrier;
  const registered = new Set();
  const lost = new Set();

  async function fetchWithFaults(url, options) {
    const request = JSON.parse(options.body);
    if (historicalRecoveryRelay) return respondToHistoricalRecoveryRelay(request);
    const body = JSON.stringify(request.body);
    const mediaUpload = request.module === "nw.media-blobs" && request.method === "upload";
    if (mediaUpload || (request.module === "nw.opaque-route" && ["append", "renew"].includes(request.method))) {
      const stage = mediaUpload ? "media-upload" : request.method === "append" ? "message-append" : "route-renew";
      const retryPath = join(vaultDirectory, `browser-v5.test-${stage}.json`);
      const digest = createHash("sha256").update(body).digest("base64");
      const previous = await readFixtureFile(retryPath);
      if (previous) {
        assert.equal(digest, previous.digest, `Reopened delivery changed the accepted ${stage} request`);
        const response = await fetch(url, options);
        if (response.ok && (await response.clone().json()).status === "success") await unlink(retryPath);
        return response;
      }
      if (dropNextDeliveryReceipt === stage) {
        dropNextDeliveryReceipt = undefined;
        const response = await fetch(url, options);
        const envelope = await response.json();
        assert.equal(envelope.status, "success", "Cannot drop the " + stage + " response for " + (envelope.error?.code ?? "unknown"));
        await replaceFixtureFile(retryPath, { digest });
        throw new LostRelayAcknowledgement(stage);
      }
    }
    if (request.module === "nw.rendezvous-transport" && request.method === "register") {
      const handle = request.body.routeCapability.rawValue;
      registered.add(handle);
      if (registered.size === (role === "initiator" ? 2 : 1)) routeCarrier = handle;
    }
    let phase;
    if (request.module === "nw.rendezvous-transport" && request.method === "append") {
      phase = request.body.routeCapability.rawValue === routeCarrier ? "route-append" : "bootstrap-append";
    } else if (request.module === "nw.opaque-route" && request.method === "create") {
      phase = "route-create";
    }
    if (phase === undefined) return fetch(url, options);
    if (unacknowledged !== undefined) {
      if (unacknowledged.phase !== phase || unacknowledged.body !== body) {
        throw new Error("Ambiguous relay retry changed the request");
      }
      unacknowledged = undefined;
      return fetch(url, options);
    }
    const response = await fetch(url, options);
    if (lost.has(phase)) return response;
    if (!response.ok || (await response.json()).status !== "success") {
      throw new Error("The relay operation failed before the retry injection");
    }
    lost.add(phase);
    unacknowledged = { phase, body };
    throw new LostRelayAcknowledgement(phase);
  }
  return new NoctweaveRelayClient(relayURL, { crypto, fetch: fetchWithFaults });
}

function encodeResult(result) {
  const root = result.sessionRoot;
  try {
    return {
      transcriptHash: encode(result.transcriptHash),
      rootHash: createHash("sha384").update(root).digest("base64")
    };
  } finally {
    root.fill(0);
  }
}

function recoveryRoute(invitation, role, now) {
  const validFrom = swiftISODate(new Date(now * 1_000));
  return {
    routeID: invitation.routeIDs[role], relay: invitation.relay,
    sendCapability: { rawValue: encode(crypto.randomBytes(32)) },
    payloadKey: { rawValue: encode(crypto.randomBytes(32)) },
    policy: createOpaqueRoutePolicyV2({ paddingBucket: 4096, retentionBucket: 86_400, quotaBucket: 256 }),
    routeRevision: 0, priority: 100, state: "active", testedAt: validFrom, validFrom,
    expiresAt: swiftISODate(new Date((now + 86_400) * 1_000)), drainAfter: null, revokedAt: null
  };
}

async function exchangeAttachmentEnvelopes({ frame, rawFrame, followingFrame }) {
  const { relationshipId, conversationId, transcriptHash, role } = authenticatedBootstrap;
  const peer = role === "initiator" ? "responder" : "initiator";
  const binding = { relationshipId, conversationId, transcriptHash: encode(transcriptHash), sender: peer };
  const session = await DirectV5MessageSession.start({ result: authenticatedBootstrap, localEndpoint: endpoint, pqc });
  authenticatedBootstrap = undefined;
  const states = [session];
  try {
    const raw = await session.openTyped(decode(rawFrame));
    states.push(raw.state);
    assert.equal(raw.kind, "application");
    const typedWire = decode(frame);
    const tampered = JSON.parse(Buffer.from(typedWire).toString("utf8"));
    tampered.header.type = "nw.direct-v5.application";
    await assert.rejects(() => raw.state.openTyped(canonicalJsonBytes(tampered)), { code: "invalidSignature" });
    await assert.rejects(() => raw.state.open(typedWire), { code: "payloadTypeMismatch" });
    const typed = await raw.state.openTyped(typedWire);
    states.push(typed.state);
    assert.equal(typed.kind, "attachment");
    try {
      assert.ok(Buffer.from(raw.plaintext).equals(Buffer.from(typed.plaintext)));
      const following = await typed.state.open(decode(followingFrame));
      states.push(following.state);
      assert.deepEqual(following.plaintext, Uint8Array.of(0xa5));
      const descriptor = decodeDirectV5AttachmentDescriptor(typed.plaintext);
      assert.ok(Buffer.from(encodeDirectV5AttachmentDescriptor(descriptor)).equals(Buffer.from(typed.plaintext)));
      const changedDescriptor = JSON.parse(Buffer.from(typed.plaintext).toString("utf8"));
      changedDescriptor.metadata.mimeType = "Application/Octet-Stream";
      assert.throws(() => decodeDirectV5AttachmentDescriptor(canonicalJsonBytes(changedDescriptor)));
      changedDescriptor.metadata.mimeType = descriptor.metadata.mimeType;
      changedDescriptor.metadata.sha384 = Buffer.from(descriptor.metadata.sha384, "base64").toString("hex");
      assert.throws(() => decodeDirectV5AttachmentDescriptor(canonicalJsonBytes(changedDescriptor)));

      const bytes = Uint8Array.from({ length: 65_537 }, (_value, index) => index % 251);
      await verifyDirectV5AttachmentBytes({ crypto, descriptor, bytes });
      const outgoing = await createDirectV5AttachmentDescriptor({ crypto, bytes, mimeType: "application/octet-stream", ttlSeconds: 120 });
      const outgoingBinding = { ...binding, sender: role };
      const outgoingWire = encodeDirectV5AttachmentDescriptor(outgoing);
      try {
        const rawReply = await following.state.seal(outgoingWire);
        states.push(rawReply.state);
        const reply = await rawReply.state.sealAttachment(outgoingWire);
        states.push(reply.state);
        const followingReply = await reply.state.seal(Uint8Array.of(0x5a));
        states.push(followingReply.state);
        attachmentFixture = { bytes, incoming: { descriptor, binding }, outgoing: { descriptor: outgoing, binding: outgoingBinding } };
        return {
          rawFrame: encode(rawReply.wire),
          frame: encode(reply.wire),
          followingFrame: encode(followingReply.wire),
          openedBlobCapability: encode(await deriveDirectV5AttachmentBlobCapability({ crypto, descriptor, binding })),
          sealedBlobCapability: encode(await deriveDirectV5AttachmentBlobCapability({ crypto, descriptor: outgoing, binding: outgoingBinding }))
        };
      } finally {
        outgoingWire.fill(0);
      }
    } finally {
      raw.plaintext.fill(0);
      typed.plaintext.fill(0);
    }
  } finally {
    for (const state of states) disposeDirectV5MessageSessionState(state);
  }
}

async function respond(request) {
  switch (request.operation) {
    case "keys":
      return { authorityKey: encode(authority.publicKey) };
    case "createInvitation": {
      const initiatorAuthorityKey = authority.publicKey;
      const responderAuthorityKey = decode(request.peerAuthorityKey);
      const now = request.now;
      const { bytes, digest } = await DirectV5Invitation.create({
        initiatorAuthorityKey, responderAuthorityKey, issuedAt: now, expiresAt: now + 60
      });
      context = await DirectV5Invitation.authenticate({
        bytes, expectedDigest: digest, initiatorAuthorityKey, responderAuthorityKey, now
      });
      return { invitation: encode(bytes), invitationDigest: encode(digest) };
    }
    case "authenticateInvitation":
      context = await DirectV5Invitation.authenticate({
        bytes: decode(request.invitation), expectedDigest: decode(request.invitationDigest),
        initiatorAuthorityKey: decode(request.peerAuthorityKey), responderAuthorityKey: authority.publicKey,
        now: request.now
      });
      return { invitationDigest: encode(context.invitationDigest) };
    case "createRelayEnrollment": {
      const { bytes, digest } = await DirectV5RelayEnrollment.create({
        initiatorAuthorityKey: authority.publicKey, responderAuthorityKey: decode(request.peerAuthorityKey),
        issuedAt: request.now, expiresAt: request.now + 60
      });
      try {
        return { enrollment: encode(bytes), enrollmentDigest: encode(digest) };
      } finally {
        bytes.fill(0);
      }
    }
    case "configureRelay": {
      const peerKey = decode(request.peerAuthorityKey);
      const ownKey = authority.publicKey;
      const localInitiates = request.role === "initiator";
      const initiatorAuthorityKey = localInitiates ? ownKey : peerKey;
      const responderAuthorityKey = localInitiates ? peerKey : ownKey;
      const enrollmentBytes = decode(request.enrollment);
      try {
        vault = browserVault(request.vaultDirectory);
        await vault.initialize({ passphrase, persona: { displayName: "Interop", relationships: [], pendingPairings: [] } });
        relayPairing = await createBrowserDirectV5RelayPairing({
          vault, pqc, relay: relayWithFaults(request), role: request.role, authority, initiatorAuthorityKey,
          responderAuthorityKey, enrollment: enrollmentBytes, expectedDigest: decode(request.enrollmentDigest),
          allowInsecureLoopback: true
        });
        return { status: "configured" };
      } finally {
        enrollmentBytes.fill(0);
      }
    }
    case "advanceRelay": {
      try {
        const progress = await relayPairing.advance();
        if (progress.type === "authenticated") {
          assert.equal(Object.hasOwn(progress.result, "sessionRoot"), false);
          return { status: progress.type, transcriptHash: encode(progress.result.transcriptHash) };
        }
        return { status: progress.type };
      } catch (error) {
        if (error instanceof LostRelayAcknowledgement) return { status: "retry", stage: error.stage };
        throw error;
      }
    }
    case "openDelivery": {
      vault ??= browserVault(request.vaultDirectory);
      await vault.unlock({ passphrase });
      delivery = await vault.openDirectV5Messaging({
        relationshipId: request.relationshipId, pqc, relay: relayWithFaults(request), allowInsecureLoopback: true
      });
      return { status: "opened" };
    }
    case "ageDeliveryRoutes":
      await ageBrowserDeliveryRoutes(request);
      return { status: "aged" };
    case "historicAcceptAndStageRecovery": {
      assert.ok(Number.isSafeInteger(request.now) && request.now < Math.floor(Date.now() / 1_000));
      const wire = decode(request.frame);
      historicalRecoveryRelay = true;
      try {
        return await withFixtureClock(request.now, async () => {
          await delivery.acceptRecoveryInvitation(wire);
          assert.equal((await delivery.advanceRouteRecovery()).status, "advanced");
          assert.equal((await delivery.advanceRouteRecovery()).status, "advanced");
          return { status: "staged" };
        });
      } finally {
        historicalRecoveryRelay = false;
        wire.fill(0);
      }
    }
    case "acceptRouteRecovery": {
      const wire = decode(request.frame);
      try {
        await delivery.acceptRecoveryInvitation(wire);
        return { status: "reserved" };
      } finally {
        wire.fill(0);
      }
    }
    case "advanceRouteRecovery":
      try {
        return { status: (await delivery.advanceRouteRecovery()).status };
      } catch (error) {
        if (error instanceof LostRelayAcknowledgement) return { status: "retry", stage: error.stage };
        throw error;
      }
    case "replayRecoveredMessages":
      return { status: (await delivery.replayRecoveredMessages()).status };
    case "exportRecoveryContinuation": {
      const wire = await withFixtureClock(request.now, () =>
        delivery.exportRecoveryContinuation({ previousAttempt: request.previousAttempt ?? false }));
      try {
        return { frame: encode(wire) };
      } finally {
        wire.fill(0);
      }
    }
    case "acceptRecoveryContinuation": {
      const wire = decode(request.frame);
      try {
        const { status } = await withFixtureClock(request.now, () => delivery.acceptRecoveryContinuation(wire));
        return { status };
      } finally {
        wire.fill(0);
      }
    }
    case "recoveryState": {
      const { entry } = await browserMessagingFixture(request.relationshipId);
      return {
        status: "inspected",
        generation: entry.installedRouteRecovery?.generation ?? 0,
        replacementRequired: entry.installedRouteRecovery?.replacementRequired === true,
        routeReplay: entry.delivery?.routeReplay !== undefined,
        pendingPacketCount: entry.delivery?.pending?.bundle?.packets.length ?? 0
      };
    }
    case "abandonExpiredRecovery":
    case "exportRecoveryAbandonment": {
      const invitation = request.frame === undefined ? undefined : decode(request.frame);
      let wire;
      try {
        wire = request.operation === "abandonExpiredRecovery"
          ? await delivery.abandonExpiredRecovery(invitation) : await delivery.exportRecoveryAbandonment();
        return { frame: encode(wire) };
      } finally {
        invitation?.fill(0);
        wire?.fill(0);
      }
    }
    case "acceptRecoveryAbandonment": {
      const wire = decode(request.frame);
      try {
        return { status: (await delivery.acceptRecoveryAbandonment(wire)).status };
      } finally {
        wire.fill(0);
      }
    }
    case "prepareMessage": {
      await delivery.prepareSend({ messageId: request.messageId, payload: decode(request.plaintext) });
      return { status: "prepared" };
    }
    case "prepareAttachment":
    case "retryAttachment": {
      const bytes = request.plaintext === undefined ? undefined : decode(request.plaintext);
      if (request.dropAcknowledgement) dropNextDeliveryReceipt = "media-upload";
      try {
        if (request.operation === "retryAttachment") {
          await delivery.retryAttachmentUpload({ messageId: request.messageId });
        } else {
          await delivery.enqueueAttachment({ messageId: request.messageId, bytes, mimeType: "application/octet-stream" });
        }
        return { status: "prepared" };
      } catch (error) {
        if (error instanceof LostRelayAcknowledgement) return { status: "retry", stage: error.stage };
        throw error;
      } finally {
        bytes?.fill(0);
        dropNextDeliveryReceipt = undefined;
      }
    }
    case "fetchAttachment": {
      const { bytes } = await delivery.fetchAttachment({ counter: request.acknowledgeThrough });
      try { return { frame: encode(bytes) }; }
      finally { bytes.fill(0); }
    }
    case "publishMessage":
    case "renewRoute": {
      const renewal = request.operation === "renewRoute";
      if (request.dropAcknowledgement) dropNextDeliveryReceipt = renewal ? "route-renew" : "message-append";
      try {
        const result = renewal
          ? await delivery.maintainReceiveRoute({ allowEarlyRenewal: request.allowEarlyRenewal ?? false })
          : await delivery.resumeSend();
        return { status: result.status };
      } catch (error) {
        if (error instanceof LostRelayAcknowledgement) return { status: "retry", stage: error.stage };
        throw error;
      } finally {
        dropNextDeliveryReceipt = undefined;
      }
    }
    case "publishReceipt": {
      if (request.dropAcknowledgement) dropNextDeliveryReceipt = "message-append";
      try {
        return { status: await delivery.publishPendingReceipt() ? "published" : "idle" };
      } catch (error) {
        if (error instanceof LostRelayAcknowledgement) return { status: "retry", stage: error.stage };
        throw error;
      } finally {
        dropNextDeliveryReceipt = undefined;
      }
    }
    case "receiptState": {
      const { peerReceivedThrough, sendCounter, receiveCounter } = await delivery.snapshot();
      return { peerReceivedThrough, sendCounter, receiveCounter };
    }
    case "routeExpiries": {
      const [relationship] = await vault.listDirectV5Relationships();
      assert.ok(relationship);
      return {
        receiveExpiry: Date.parse(relationship.receiveExpiresAt) / 1_000,
        sendExpiry: Date.parse(relationship.sendExpiresAt) / 1_000
      };
    }
    case "receiveMessage": {
      const { received, hasMore } = await delivery.syncReceive({ limit: request.limit });
      return { received: received.map(({ counter, payload, attachment }) => ({
        counter, plaintext: payload === undefined ? "" : encode(payload), attachment
      })), hasMore };
    }
    case "inbox": {
      const { inbox } = await delivery.snapshot();
      return { received: inbox.map(({ counter, payload }) => ({ counter, plaintext: encode(payload) })) };
    }
    case "acknowledgeInbox":
      return { acknowledgedThrough: await delivery.acknowledgeReceived(request.acknowledgeThrough) };
    case "offer": {
      const pending = await bootstrap.createOffer({ context, authority, endpoint });
      state = pending.state;
      return { frame: encode(pending.offer) };
    }
    case "answer": {
      const pending = await bootstrap.answerOffer({
        context, offer: decode(request.frame), authority, endpoint
      });
      state = pending.state;
      return { frame: encode(pending.answer) };
    }
    case "finish": {
      const pending = await bootstrap.finishOffer({ state, answer: decode(request.frame) });
      state = pending.state;
      return { frame: encode(pending.finish) };
    }
    case "confirm": {
      const finished = await bootstrap.confirmFinish({ state, finish: decode(request.frame) });
      state = undefined;
      authenticatedBootstrap = finished.result;
      return { frame: encode(finished.confirmation), ...encodeResult(finished.result) };
    }
    case "accept": {
      const result = await bootstrap.acceptConfirmation({ state, confirmation: decode(request.frame) });
      state = undefined;
      authenticatedBootstrap = result;
      return encodeResult(result);
    }
    case "exchangeAttachmentEnvelopes":
      return exchangeAttachmentEnvelopes(request);
    case "exchangeAttachmentChunk": {
      const { chunkIndex, frame } = request;
      const { bytes, incoming, outgoing } = attachmentFixture;
      const start = chunkIndex * 65_536;
      const plaintext = bytes.subarray(start, start + 65_536);
      const wire = decode(frame);
      const opened = await openDirectV5AttachmentChunk({ crypto, ...incoming, chunkIndex, wire });
      try {
        assert.deepEqual(opened, plaintext);
        await assert.rejects(() => openDirectV5AttachmentChunk({
          crypto, ...incoming, binding: { ...incoming.binding, sender: outgoing.binding.sender }, chunkIndex, wire
        }));
        return { frame: encode(await sealDirectV5AttachmentChunk({ crypto, ...outgoing, chunkIndex, plaintext })) };
      } finally {
        opened.fill(0);
      }
    }
    case "recoveryInvitation": {
      const role = authenticatedBootstrap.role;
      const session = await DirectV5MessageSession.start({ result: authenticatedBootstrap, localEndpoint: endpoint, pqc });
      authenticatedBootstrap = undefined;
      let invitation;
      let wire;
      if (request.frame === undefined) {
        ({ invitation, wire } = await createDirectV5RecoveryInvitation({
          session, binding: request.recoveryContext, issuedAt: request.now, expiresAt: request.now + 120, now: request.now
        }));
      } else {
        invitation = await openDirectV5RecoveryInvitation({
          wire: decode(request.frame), session, binding: request.recoveryContext, now: request.now
        });
      }
      const secret = copyDirectV5RecoveryCarrierSecret(invitation);
      try {
        const carrier = await DirectV5RelayCarrier.create({
          mode: "recovery", role, secret, invitationDigest: decode(invitation.invitationDigest),
          expiresAt: invitation.expiresAt, now: request.now
        });
        recoveryFixture = { role, session, invitation, carrier };
        return {
          frame: wire && encode(wire), invitationDigest: invitation.invitationDigest, recoveryRouteIDs: invitation.routeIDs
        };
      } finally {
        secret.fill(0);
        wire?.fill(0);
      }
    }
    case "recoveryGrant": {
      const { role, session, invitation, carrier } = recoveryFixture;
      const peerRole = role === "initiator" ? "responder" : "initiator";
      const peerWire = await carrier.open(request.recoveryFrame, `${peerRole}-recovery-grant`);
      const peerGrant = await openDirectV5RecoveryGrant({ wire: peerWire, session, invitation, now: request.now });
      const { wire, grant } = await createDirectV5RecoveryGrant({
        session, invitation, route: recoveryRoute(invitation, role, request.now), checkpoint: null, now: request.now
      });
      const initiatorGrant = role === "initiator" ? grant : peerGrant;
      const responderGrant = role === "responder" ? grant : peerGrant;
      const pair = await prepareDirectV5RecoveryPair({ session, invitation, initiatorGrant, responderGrant, now: request.now });
      recoveryFixture.pair = pair;
      const { frame } = await carrier.seal(wire, `${role}-recovery-grant`);
      return { recoveryFrame: frame, recoveryPairDigest: pair.pairDigest };
    }
    case "recoveryReady": {
      const { role, session, invitation, carrier, pair } = recoveryFixture;
      const peerRole = role === "initiator" ? "responder" : "initiator";
      const wire = await carrier.open(request.recoveryFrame, `${peerRole}-recovery-ready`);
      const input = { wire, session, invitation, pair, now: request.now };
      const accepted = openDirectV5RecoveryReady(input);
      assert.equal(accepted.pairDigest, pair.pairDigest);
      assert.equal(accepted.sender, peerRole);
      assert.throws(() => openDirectV5RecoveryReady({ ...input, author: "local" }), /signature or session binding/);
      const { wire: reply } = createDirectV5RecoveryReady({ session, invitation, pair, now: request.now });
      const { frame } = await carrier.seal(reply, `${role}-recovery-ready`);
      return { recoveryFrame: frame };
    }
    default:
      throw new Error("Invalid interoperability test operation");
  }
}

try {
  for await (const line of lines) {
    process.stdout.write(`${JSON.stringify(await respond(JSON.parse(line)))}\n`);
  }
} catch (error) {
  process.stderr.write(`${error.name}: ${error.message}\n`);
  if (error.cause instanceof Error) process.stderr.write(`Cause ${error.cause.name}: ${error.cause.message}\n`);
  process.exitCode = 1;
} finally {
  clearTimeout(deadline);
  lines.close();
  vault?.lock();
  if (recoveryFixture) {
    recoveryFixture.carrier.discard();
    discardDirectV5RecoveryInvitation(recoveryFixture.invitation);
    disposeDirectV5MessageSessionState(recoveryFixture.session);
  }
  authority.secretKey.fill(0);
  endpoint.secretKey.fill(0);
}
