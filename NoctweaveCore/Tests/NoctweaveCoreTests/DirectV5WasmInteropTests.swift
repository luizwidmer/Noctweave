#if os(macOS)
import CryptoKit
import Darwin
import Foundation
@testable import NoctweaveCore
import XCTest

final class DirectV5WasmInteropTests: XCTestCase {
    private let now: UInt64 = 1_800_000_000

    func testSwiftOfferAndWasmAnswerReachTheSameRoot() throws {
        let peer = try makePeer()
        let (localResult, endpoint) = try bootstrapSwiftInitiator(with: peer)
        try assertRecoveryArtifacts(localResult, endpoint: endpoint, peer: peer)
        try peer.finish()
    }

    private func bootstrapSwiftInitiator(
        with peer: NodePeer
    ) throws -> (DirectV5Bootstrap.AuthenticatedResult, MLDSAKeyPair) {
        let authority = try MLDSAAlgorithm.mlDsa87.generateKeyPair()
        let endpoint = try MLDSAAlgorithm.mlDsa87.generateKeyPair()
        let remoteAuthority = try XCTUnwrap(peer.exchange(.init(operation: "keys")).authorityKey)
        let invitation = try DirectV5Invitation.create(
            initiatorAuthorityKey: authority.publicKeyData, responderAuthorityKey: remoteAuthority,
            issuedAt: now, expiresAt: now + 60
        )
        let context = try DirectV5Invitation.authenticate(
            invitation.bytes, expectedDigest: invitation.digest,
            initiatorAuthorityKey: authority.publicKeyData, responderAuthorityKey: remoteAuthority, now: now
        )
        let remoteInvitation = try peer.exchange(.init(
            operation: "authenticateInvitation", invitation: invitation.bytes, invitationDigest: invitation.digest,
            peerAuthorityKey: authority.publicKeyData, now: now
        ))
        XCTAssertEqual(context.invitationDigest, try XCTUnwrap(remoteInvitation.invitationDigest))

        let (offer, awaitingAnswer) = try DirectV5Bootstrap.createOffer(
            context: context, authority: authority, endpoint: endpoint
        )
        let answer = try XCTUnwrap(peer.exchange(.init(operation: "answer", frame: offer)).frame)
        let (finish, awaitingConfirmation) = try awaitingAnswer.finishOffer(answer)
        let remoteResult = try peer.exchange(.init(operation: "confirm", frame: finish))
        let localResult = try awaitingConfirmation.acceptConfirmation(XCTUnwrap(remoteResult.frame))
        try assertSharedTranscriptAndRoot(localResult, remote: remoteResult)
        return (localResult, endpoint)
    }

    func testWasmOfferAndSwiftAnswerReachTheSameRoot() throws {
        let peer = try makePeer()
        let authority = try MLDSAAlgorithm.mlDsa87.generateKeyPair()
        let endpoint = try MLDSAAlgorithm.mlDsa87.generateKeyPair()
        let remoteAuthority = try XCTUnwrap(peer.exchange(.init(operation: "keys")).authorityKey)
        let invitation = try peer.exchange(.init(
            operation: "createInvitation", peerAuthorityKey: authority.publicKeyData, now: now
        ))
        let context = try DirectV5Invitation.authenticate(
            XCTUnwrap(invitation.invitation), expectedDigest: XCTUnwrap(invitation.invitationDigest),
            initiatorAuthorityKey: remoteAuthority, responderAuthorityKey: authority.publicKeyData, now: now
        )

        let offer = try XCTUnwrap(peer.exchange(.init(operation: "offer")).frame)
        let (answer, awaitingFinish) = try DirectV5Bootstrap.answerOffer(
            offer, context: context, authority: authority, endpoint: endpoint
        )
        let finish = try XCTUnwrap(peer.exchange(.init(operation: "finish", frame: answer)).frame)
        let (confirmation, localResult) = try awaitingFinish.confirmFinish(finish)
        let remoteResult = try peer.exchange(.init(operation: "accept", frame: confirmation))
        try assertSharedTranscriptAndRoot(localResult, remote: remoteResult)
        try assertRecoveryArtifacts(localResult, endpoint: endpoint, peer: peer)
        try peer.finish()
    }

    func testSwiftAndWasmInteroperateWithTypedDirectV5Attachments() throws {
        let peer = try makePeer()
        let (bootstrap, endpoint) = try bootstrapSwiftInitiator(with: peer)
        let session = try DirectV5MessageSession.start(bootstrap, localEndpoint: endpoint)
        let initiator = DirectV5Attachment.Binding(
            relationshipId: bootstrap.context.relationshipId, conversationId: bootstrap.context.conversationId,
            transcriptHash: bootstrap.transcriptHash, sender: .initiator
        )
        let responder = DirectV5Attachment.Binding(
            relationshipId: initiator.relationshipId, conversationId: initiator.conversationId,
            transcriptHash: initiator.transcriptHash, sender: .responder
        )
        let bytes = Data((0...DirectV5Attachment.chunkSize).map { UInt8($0 % 251) })
        let descriptor = try DirectV5Attachment.prepare(bytes, mimeType: "application/octet-stream", ttlSeconds: 120)
        let descriptorWire = try descriptor.canonicalWire()
        let raw = try session.seal(descriptorWire)
        let typed = try raw.state.sealAttachment(descriptor)
        XCTAssertEqual(typed.state.sendCounter, 2)
        let following = try typed.state.seal(Data([0xa5]))

        let reply = try peer.exchange(.init(
            operation: "exchangeAttachmentEnvelopes", frame: typed.wire, rawFrame: raw.wire, followingFrame: following.wire
        ))
        XCTAssertTrue(try descriptor.blobCapability(binding: initiator) == XCTUnwrap(reply.openedBlobCapability))
        let rawReply = try following.state.openTyped(XCTUnwrap(reply.rawFrame))
        guard case .application(let rawDescriptorBytes) = rawReply.payload else {
            return XCTFail("Plaintext must remain raw even when identical to a valid descriptor")
        }
        let typedReplyWire = try XCTUnwrap(reply.frame)
        XCTAssertThrowsError(try rawReply.state.open(typedReplyWire)) {
            XCTAssertEqual($0 as? DirectV5MessageSession.Failure, .invalidFrame)
        }
        let switched = String(decoding: typedReplyWire, as: UTF8.self).replacingOccurrences(
            of: "\"type\":\"nw.direct-v5.attachment\"", with: "\"type\":\"nw.direct-v5.application\""
        )
        XCTAssertThrowsError(try rawReply.state.openTyped(Data(switched.utf8))) {
            XCTAssertEqual($0 as? DirectV5MessageSession.Failure, .invalidEndpointSignature)
        }
        let typedReply = try rawReply.state.openTyped(typedReplyWire)
        guard case .attachment(let remoteDescriptor) = typedReply.payload else {
            return XCTFail("Typed counter must produce an attachment descriptor")
        }
        XCTAssertEqual(typedReply.state.receiveCounter, 2)
        guard case .replay(1) = try typedReply.state.openTypedInbound(typedReplyWire) else {
            return XCTFail("An authenticated typed replay must identify its consumed counter")
        }
        let followingReply = try typedReply.state.open(XCTUnwrap(reply.followingFrame))
        XCTAssertEqual(followingReply.plaintext, Data([0x5a]))
        XCTAssertEqual(followingReply.state.receiveCounter, 3)
        XCTAssertTrue(try remoteDescriptor.canonicalWire() == rawDescriptorBytes)
        XCTAssertTrue(try remoteDescriptor.blobCapability(binding: responder) == XCTUnwrap(reply.sealedBlobCapability))
        XCTAssertEqual(remoteDescriptor.metadata.mimeType, "application/octet-stream")
        XCTAssertEqual(remoteDescriptor.metadata.chunkCount, 2)
        XCTAssertEqual(remoteDescriptor.metadata.ttlSeconds, 120)

        let upperCaseMediaType = String(decoding: rawDescriptorBytes, as: UTF8.self)
            .replacingOccurrences(of: "application/octet-stream", with: "Application/Octet-Stream")
        XCTAssertThrowsError(try DirectV5Attachment.openDescriptor(Data(upperCaseMediaType.utf8)))
        let digest = remoteDescriptor.metadata.sha384
        let hexDigest = digest.map { String(format: "%02x", $0) }.joined()
        let noncanonicalDigest = String(decoding: rawDescriptorBytes, as: UTF8.self)
            .replacingOccurrences(of: digest.base64EncodedString(), with: hexDigest)
        XCTAssertThrowsError(try DirectV5Attachment.openDescriptor(Data(noncanonicalDigest.utf8)))

        var assembled = Data()
        for index in 0..<descriptor.metadata.chunkCount {
            let start = index * DirectV5Attachment.chunkSize
            let end = min(start + DirectV5Attachment.chunkSize, bytes.count)
            let plaintext = bytes.subdata(in: start..<end)
            let chunk = try descriptor.sealChunk(plaintext, index: index, binding: initiator)
            let replyChunk = try XCTUnwrap(peer.exchange(.init(operation: "exchangeAttachmentChunk", frame: chunk, chunkIndex: index)).frame)
            XCTAssertThrowsError(try remoteDescriptor.openChunk(replyChunk, index: index, binding: initiator)) {
                XCTAssertEqual($0 as? DirectV5Attachment.Failure, .authenticationFailed)
            }
            let opened = try remoteDescriptor.openChunk(replyChunk, index: index, binding: responder)
            XCTAssertEqual(opened, plaintext)
            assembled.append(opened)
        }
        try remoteDescriptor.verifyComplete(assembled)
        try peer.finish()
    }

    private func assertRecoveryArtifacts(
        _ bootstrap: DirectV5Bootstrap.AuthenticatedResult, endpoint: MLDSAKeyPair, peer: NodePeer
    ) throws {
        let session = try DirectV5MessageSession.start(bootstrap, localEndpoint: endpoint)
        let recoveryContext = DirectV5RouteRecovery.Context(
            recoveryGeneration: 1, relay: .init(host: "relay.example", port: 443, useTLS: true, transport: .http),
            initiatorPreviousRouteID: .generate(), responderPreviousRouteID: .generate()
        )
        let now = UInt64(Date().timeIntervalSince1970)
        let isInitiator = session.role == .initiator
        let remoteRole: DirectV5Bootstrap.Role = isInitiator ? .responder : .initiator
        let authoredInvitation = try isInitiator ? DirectV5RouteRecovery.createInvitation(
            session: session, context: recoveryContext, issuedAt: now, expiresAt: now + 120
        ) : nil
        let remoteInvitation = try peer.exchange(.init(
            operation: "recoveryInvitation", now: now, frame: authoredInvitation?.wire, recoveryContext: recoveryContext
        ))
        let invitation: DirectV5RouteRecovery.Invitation
        if let authoredInvitation {
            invitation = authoredInvitation
        } else {
            invitation = try DirectV5RouteRecovery.openInvitation(
                XCTUnwrap(remoteInvitation.frame), session: session, expected: recoveryContext,
                expectedSender: .initiator, now: now
            )
        }
        XCTAssertEqual(invitation.digest, try XCTUnwrap(remoteInvitation.invitationDigest))
        let routeIDs = try XCTUnwrap(remoteInvitation.recoveryRouteIDs)
        XCTAssertEqual(invitation.routeID(for: .initiator), try XCTUnwrap(routeIDs["initiator"]))
        XCTAssertEqual(invitation.routeID(for: .responder), try XCTUnwrap(routeIDs["responder"]))

        let carrier = try invitation.carrier(for: session.role)
        let issuedAt = Date(timeIntervalSince1970: TimeInterval(now))
        let route = try OpaqueSendRouteV2(
            routeID: invitation.routeID(for: session.role), relay: recoveryContext.relay,
            sendCapability: .generate(), payloadKey: .generate(), routeRevision: 0,
            policy: DirectV5RelayRouteExchange.policy, validFrom: issuedAt,
            expiresAt: issuedAt.addingTimeInterval(DirectV5RelayRouteExchange.leaseDuration), state: .active, testedAt: issuedAt
        )
        let grant = try DirectV5RouteRecovery.createGrant(
            session: session, invitation: invitation, route: route, checkpoint: nil, at: issuedAt
        )
        let grantResponse = try peer.exchange(.init(
            operation: "recoveryGrant", now: now, recoveryFrame: carrier.seal(
                grant.wire, recoveryStage: isInitiator ? .initiatorRecoveryGrant : .responderRecoveryGrant
            ).frame
        ))
        let peerGrant = try DirectV5RouteRecovery.openGrant(
            carrier.open(
                XCTUnwrap(grantResponse.recoveryFrame),
                recoveryStage: isInitiator ? .responderRecoveryGrant : .initiatorRecoveryGrant
            ), session: session, invitation: invitation, expectedSender: remoteRole, at: issuedAt
        )
        XCTAssertEqual(peerGrant.route.routeID, invitation.routeID(for: remoteRole))
        let pair = try DirectV5RouteRecovery.preparePair(
            invitation: invitation, initiator: isInitiator ? grant : peerGrant, responder: isInitiator ? peerGrant : grant
        )
        XCTAssertEqual(pair.digest, try XCTUnwrap(grantResponse.recoveryPairDigest))
        let digestInput = try NoctweaveCanonicalJSON.encode([
            "purpose": "nw.direct-v5.route-recovery-pair",
            "invitationDigest": invitation.digest.base64EncodedString(),
            "initiatorGrantDigest": pair.grant(for: .initiator).digest.base64EncodedString(),
            "responderGrantDigest": pair.grant(for: .responder).digest.base64EncodedString(),
        ])
        XCTAssertEqual(pair.digest, Data(SHA384.hash(data: digestInput)))

        let ready = try DirectV5RouteRecovery.createReady(session: session, pair: pair)
        let readyResponse = try peer.exchange(.init(
            operation: "recoveryReady", now: now, recoveryFrame: carrier.seal(
                ready.wire, recoveryStage: isInitiator ? .initiatorRecoveryReady : .responderRecoveryReady
            ).frame
        ))
        let openedReady = try carrier.open(
            XCTUnwrap(readyResponse.recoveryFrame),
            recoveryStage: isInitiator ? .responderRecoveryReady : .initiatorRecoveryReady
        )
        let peerReady = try DirectV5RouteRecovery.openReady(openedReady, session: session, pair: pair, expectedSender: remoteRole)
        XCTAssertEqual(peerReady.pairDigest, pair.digest)
        XCTAssertThrowsError(try DirectV5RouteRecovery.openReady(
            openedReady, session: session, pair: pair, expectedSender: session.role
        ))
    }

    func testSwiftInitiatorAndWasmResponderPairAndDeliverOverRelay() async throws {
        try await assertRelayPairing(swiftRole: .initiator)
    }

    func testWasmInitiatorAndSwiftResponderPairAndDeliverOverRelay() async throws {
        try await assertRelayPairing(swiftRole: .responder)
    }

    func testSwiftAndWasmReplaceExpiredRoutesAndReplayBothDirections() async throws {
        try await assertRelayPairing(swiftRole: .responder, recovery: .liveCarrier)
    }

    func testSwiftAndWasmContinueAfterRecoveryCarrierExpires() async throws {
        try await assertRelayPairing(swiftRole: .responder, recovery: .expiredCarrier)
    }

    func testSwiftAndWasmReconcileAfterBothStagedRecoveryLeasesExpire() async throws {
        try await assertRelayPairing(swiftRole: .responder, recovery: .expiredReplacementPair)
    }

    func testSwiftReconcilesExpiredRecoveryPairWasmAlreadyInstalled() async throws {
        try await assertRelayPairing(swiftRole: .responder, recovery: .alreadyInstalledExpiredPair)
    }

    func testSwiftAndWasmRecoverAfterLiveRouteLosesRetainedPackets() async throws {
        try await assertRelayPairing(swiftRole: .responder, recovery: .retentionLoss)
    }

    func testSwiftAndWasmRetryAfterSwiftAbandonsExpiredRecovery() async throws {
        try await assertRelayPairing(swiftRole: .responder, recovery: .swiftAbandonsExpiredCarrier)
    }

    func testSwiftAndWasmRetryAfterWasmAbandonsExpiredRecovery() async throws {
        try await assertRelayPairing(swiftRole: .responder, recovery: .wasmAbandonsExpiredCarrier)
    }

    func testSwiftAndWasmRetryAfterWasmMissedExpiredRecoveryInvitation() async throws {
        try await assertRelayPairing(swiftRole: .responder, recovery: .wasmMissedExpiredCarrier)
    }

    func testSwiftAndWasmSendAttachmentsOverRelay() async throws {
        try await assertRelayPairing(swiftRole: .initiator, verifyAttachments: true)
    }

    private enum RecoveryCase {
        case liveCarrier, expiredCarrier, retentionLoss, expiredReplacementPair, alreadyInstalledExpiredPair
        case swiftAbandonsExpiredCarrier, wasmAbandonsExpiredCarrier, wasmMissedExpiredCarrier
    }

    private func assertRelayPairing(
        swiftRole: DirectV5Bootstrap.Role, recovery: RecoveryCase? = nil, verifyAttachments: Bool = false
    ) async throws {
        let peer = try makePeer()
        let relay = try await makeRelay()
        defer { relay.server?.stop() }
        let port = relay.port
        let client = RelayClient(endpoint: RelayEndpoint(host: "127.0.0.1", port: port, transport: .http))

        let authority = try MLDSAAlgorithm.mlDsa87.generateKeyPair()
        let endpoint = try MLDSAAlgorithm.mlDsa87.generateKeyPair()
        let remoteAuthority = try XCTUnwrap(peer.exchange(.init(operation: "keys")).authorityKey)
        let initiatorKey = swiftRole == .initiator ? authority.publicKeyData : remoteAuthority
        let responderKey = swiftRole == .responder ? authority.publicKeyData : remoteAuthority
        let now = UInt64(Date().timeIntervalSince1970)
        let enrollment: (bytes: Data, digest: Data)
        if swiftRole == .initiator {
            enrollment = try DirectV5RelayEnrollment.create(
                initiatorAuthorityKey: initiatorKey, responderAuthorityKey: responderKey,
                issuedAt: now, expiresAt: now + 60
            )
        } else {
            let response = try peer.exchange(.init(
                operation: "createRelayEnrollment", peerAuthorityKey: authority.publicKeyData, now: now
            ))
            enrollment = (try XCTUnwrap(response.enrollment), try XCTUnwrap(response.enrollmentDigest))
        }
        let verified = try DirectV5RelayEnrollment.authenticate(
            enrollment.bytes, expectedDigest: enrollment.digest,
            initiatorAuthorityKey: initiatorKey, responderAuthorityKey: responderKey,
            now: now
        )

        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: directory) }
        let stateURL = directory.appendingPathComponent("state.json")
        let stateKey = SymmetricKey(size: .bits256)
        let anchor = VolatileClientStateRollbackAnchorStore()
        func openStore() -> ClientStateStore {
            ClientStateStore(fileURL: stateURL, encryptionKey: stateKey, rollbackAnchorStore: anchor)
        }
        let store = openStore()
        try await store.save(ClientState(displayName: "Pairing test"), replacing: nil)
        let pairing = try DirectV5RelayPairing(
            invitation: verified.invitation, expectedDigest: verified.invitationDigest,
            initiatorAuthorityKey: initiatorKey, responderAuthorityKey: responderKey,
            carrierSecret: verified.carrierSecret, role: swiftRole, authority: authority,
            endpoint: endpoint, client: client, stateStore: store,
            allowInsecureLoopback: true, persistMessageSession: true, provisionDeliveryRoutes: true
        )
        let remote = try peer.exchange(.init(
            operation: "configureRelay", enrollment: enrollment.bytes, enrollmentDigest: enrollment.digest,
            peerAuthorityKey: authority.publicKeyData, now: now,
            relayURL: "http://127.0.0.1:\(port)", role: swiftRole == .initiator ? .responder : .initiator,
            vaultDirectory: directory.path
        ))
        XCTAssertEqual(remote.status, "configured")

        var swiftResult: DirectV5Bootstrap.AuthenticatedResult?
        var wasmResult: Response?
        var retryStages = [String]()
        for _ in 0..<30 {
            if swiftResult == nil, case .authenticated(let result) = try await pairing.advance() {
                swiftResult = result
            }
            if wasmResult == nil {
                let response = try peer.exchange(.init(operation: "advanceRelay"))
                if response.status == "authenticated" { wasmResult = response }
                if response.status == "retry" { retryStages.append(try XCTUnwrap(response.stage)) }
            }
            if swiftResult != nil, wasmResult != nil { break }
        }
        XCTAssertEqual(retryStages, ["bootstrap-append", "route-create", "route-append"])
        let result = try XCTUnwrap(swiftResult)
        XCTAssertEqual(result.transcriptHash, try XCTUnwrap(wasmResult?.transcriptHash))
        let saved = try await store.load()
        XCTAssertEqual(saved?.directV5BootstrapJournal.entries.first?.reservation.invitationDigest, verified.invitationDigest)
        XCTAssertEqual(saved?.directV5BootstrapJournal.entries.first?.receipt?.transcriptHash, result.transcriptHash)
        XCTAssertEqual(saved?.directV5MessagingState.sessions.first?.status, .active)
        let installed = try XCTUnwrap(saved?.activeDirectV5Relationships.first)
        XCTAssertEqual(installed.relationshipID, result.context.relationshipId)
        XCTAssertEqual(installed.conversationID, result.context.conversationId)
        XCTAssertEqual(installed.relay, client.endpoint)
        let routing = try XCTUnwrap(saved?.directV5MessagingState.sessions.first?.routing)
        XCTAssertEqual(routing.localReceiveRoute.relay, client.endpoint)
        XCTAssertEqual(routing.peerSendRoute.relay, client.endpoint)
        XCTAssertNotEqual(routing.localReceiveRoute.route.routeID, routing.peerSendRoute.routeID)
        let browserOpen = Request(
            operation: "openDelivery", relayURL: "http://127.0.0.1:\(port)", vaultDirectory: directory.path,
            relationshipId: result.context.relationshipId
        )
        func openDelivery() throws -> DirectV5Delivery {
            try DirectV5Delivery(
                relationshipID: result.context.relationshipId, client: client,
                stateStore: openStore(), allowInsecureLoopback: true
            )
        }
        if let recovery {
            try await assertMixedRecovery(
                browser: peer, browserOpen: browserOpen, client: client, openStore: openStore, openDelivery: openDelivery,
                recoveryCase: recovery
            )
            return
        }
        if verifyAttachments {
            try await assertMixedAttachments(browser: peer, browserOpen: browserOpen, swift: openDelivery())
            return
        }
        try await assertDurableDelivery(peer: peer, browserOpen: browserOpen, openSwiftDelivery: openDelivery) {
            let state = try await openStore().load()
            return try XCTUnwrap(state?.directV5MessagingState.sessions.first)
        }
    }

    private func assertMixedAttachments(browser: NodePeer, browserOpen: Request, swift: DirectV5Delivery) async throws {
        XCTAssertEqual(try browser.exchange(browserOpen).status, "opened")
        let mimeType = "application/octet-stream"
        let outgoing = Data(repeating: 0xe4, count: DirectV5Attachment.chunkSize) + Data([0x07])
        let pending = try await swift.enqueueAttachment(outgoing, mimeType: mimeType, transactionID: UUID())
        XCTAssertEqual(pending.counter, 1)
        let published = try await swift.publishPending()
        XCTAssertEqual(published?.isPublished, true)
        let inbound = try XCTUnwrap(browser.exchange(.init(operation: "receiveMessage")).received?.first)
        XCTAssertEqual(inbound.attachment?.sha384, Data(SHA384.hash(data: outgoing)))
        XCTAssertEqual(inbound.attachment?.chunkCount, 2)
        XCTAssertTrue(inbound.plaintext.isEmpty)
        let fetched = try browser.exchange(.init(operation: "fetchAttachment", acknowledgeThrough: inbound.counter))
        XCTAssertEqual(fetched.frame, outgoing)

        let incoming = Data(repeating: 0x53, count: 13_049)
        let transactionID = UUID()
        let lost = try browser.exchange(.init(
            operation: "prepareAttachment", plaintext: incoming, messageId: transactionID, dropAcknowledgement: true
        ))
        XCTAssertEqual(lost.status, "retry")
        XCTAssertEqual(lost.stage, "media-upload")
        try browser.finish()
        let reopened = try makePeer()
        XCTAssertEqual(try reopened.exchange(browserOpen).status, "opened")
        XCTAssertEqual(try reopened.exchange(.init(operation: "retryAttachment", messageId: transactionID)).status, "prepared")
        XCTAssertEqual(try reopened.exchange(.init(operation: "publishMessage")).status, "relayAccepted")
        let received = try await swift.sync()
        XCTAssertEqual(received.count, 1)
        let event = try XCTUnwrap(received.first)
        XCTAssertEqual(event.attachment?.sha384, Data(SHA384.hash(data: incoming)))
        XCTAssertTrue(event.plaintext.isEmpty)
        let downloaded = try await swift.fetchAttachment(at: event.counter)
        XCTAssertEqual(downloaded, incoming)
        try reopened.finish()
    }

    private func assertMixedRecovery(
        browser: NodePeer, browserOpen: Request, client: RelayClient,
        openStore: () -> ClientStateStore, openDelivery: () throws -> DirectV5Delivery, recoveryCase: RecoveryCase
    ) async throws {
        let relationshipID = try XCTUnwrap(browserOpen.relationshipId)
        func recovery() throws -> DirectV5RouteRecoveryExchange {
            try DirectV5RouteRecoveryExchange(
                relationshipID: relationshipID, client: client, stateStore: openStore(), allowInsecureLoopback: true
            )
        }
        XCTAssertEqual(try browser.exchange(browserOpen).status, "opened")
        if recoveryCase == .retentionLoss {
            try await assertLiveRetentionRecovery(
                browser: browser, browserOpen: browserOpen, client: client, openStore: openStore,
                openDelivery: openDelivery, openRecovery: recovery
            )
            return
        }
        let swift = try openDelivery()
        let alreadyReceived = Data("Received before expiry".utf8)
        _ = try await swift.enqueue(alreadyReceived, transactionID: UUID())
        _ = try await swift.publishPending()
        XCTAssertEqual(
            try browser.exchange(.init(operation: "receiveMessage")).received,
            [Received(counter: 1, plaintext: alreadyReceived)]
        )
        let swiftQueued = Data(repeating: 0xA5, count: DirectV5MessageSession.maximumPlaintextBytes)
        let browserQueued = Data(repeating: 0xEB, count: DirectV5MessageSession.maximumPlaintextBytes)
        _ = try await swift.enqueue(swiftQueued, transactionID: UUID())
        XCTAssertEqual(try browser.exchange(.init(operation: "prepareMessage", plaintext: browserQueued, messageId: UUID())).status, "prepared")

        let historicalIssue: UInt64? = switch recoveryCase {
        case .expiredReplacementPair, .alreadyInstalledExpiredPair: UInt64(Date().timeIntervalSince1970) - 172_800
        default: nil
        }
        try await openStore().updateDirectV5Delivery(relationshipID: relationshipID, endpoint: client.endpoint, requires: .neither) {
            entry, routing, now in
            let expiry = historicalIssue.map { Date(timeIntervalSince1970: Double($0)) } ?? now
            entry.routing = try DirectV5RelayPairingTests.expiredRouting(routing, at: expiry)
        }
        XCTAssertEqual(try browser.exchange(.init(operation: "ageDeliveryRoutes", now: historicalIssue, relationshipId: relationshipID)).status,
                       "aged")
        let reopenedBrowser = try makePeer()
        switch recoveryCase {
        case .liveCarrier:
            let invitation = try await recovery().makeInvitation()
            try await finishMixedRelayRecovery(
                invitation, browser: browser, reopenedBrowser: reopenedBrowser, browserOpen: browserOpen, openRecovery: recovery
            )
        case .expiredCarrier:
            try await finishMixedContinuation(
                browser: browser, reopenedBrowser: reopenedBrowser, browserOpen: browserOpen, client: client,
                store: openStore(), openRecovery: recovery
            )
        case .expiredReplacementPair, .alreadyInstalledExpiredPair:
            try await reconcileExpiredReplacementPair(
                browser: browser, reopenedBrowser: reopenedBrowser, browserOpen: browserOpen, client: client, openStore: openStore,
                openDelivery: openDelivery, openRecovery: recovery, issue: XCTUnwrap(historicalIssue),
                browserAlreadyInstalled: recoveryCase == .alreadyInstalledExpiredPair
            )
        case .swiftAbandonsExpiredCarrier, .wasmAbandonsExpiredCarrier, .wasmMissedExpiredCarrier:
            try await finishMixedAbandonment(
                browser: browser, reopenedBrowser: reopenedBrowser, browserOpen: browserOpen, client: client, store: openStore(),
                openRecovery: recovery, swiftAbandons: recoveryCase == .swiftAbandonsExpiredCarrier,
                browserReserved: recoveryCase != .wasmMissedExpiredCarrier
            )
        case .retentionLoss:
            XCTFail("Live retention recovery uses its own relay setup")
        }
        try await openDelivery().replayRecoveredMessages()
        XCTAssertEqual(try reopenedBrowser.exchange(.init(operation: "replayRecoveredMessages")).status, "complete")
        let received = try await openDelivery().sync()
        XCTAssertEqual(received.map(\.counter), [1])
        XCTAssertEqual(received.map(\.plaintext), [browserQueued])
        XCTAssertEqual(
            try reopenedBrowser.exchange(.init(operation: "receiveMessage")).received,
            [Received(counter: 2, plaintext: swiftQueued)]
        )
        XCTAssertEqual(try reopenedBrowser.exchange(.init(operation: "receiptState")).receiveCounter, 2)
        let anchored = try await openStore().directV5DeliveryEntry(relationshipID: relationshipID, endpoint: client.endpoint)
        XCTAssertEqual(anchored.snapshot.sendCounter, 2)
        XCTAssertEqual(anchored.delivery?.receipts.confirmedThrough, 0)
        try reopenedBrowser.finish()
    }

    private func finishMixedRelayRecovery(
        _ invitation: Data, browser: NodePeer, reopenedBrowser: NodePeer, browserOpen: Request,
        openRecovery: () throws -> DirectV5RouteRecoveryExchange
    ) async throws {
        XCTAssertEqual(try browser.exchange(.init(operation: "acceptRouteRecovery", frame: invitation)).status, "reserved")
        XCTAssertEqual(try browser.exchange(.init(operation: "advanceRouteRecovery")).status, "advanced")
        try browser.finish()
        XCTAssertEqual(try reopenedBrowser.exchange(browserOpen).status, "opened")
        var nativeInstalled = false
        var browserInstalled = false
        for _ in 0..<12 {
            if !nativeInstalled { nativeInstalled = try await openRecovery().advance() == .installed }
            if !browserInstalled {
                browserInstalled = try reopenedBrowser.exchange(.init(operation: "advanceRouteRecovery")).status == "recovered"
            }
            if nativeInstalled && browserInstalled { break }
        }
        XCTAssertTrue(nativeInstalled)
        XCTAssertTrue(browserInstalled)
    }

    private func assertLiveRetentionRecovery(
        browser: NodePeer, browserOpen: Request, client: RelayClient, openStore: () -> ClientStateStore,
        openDelivery: () throws -> DirectV5Delivery, openRecovery: () throws -> DirectV5RouteRecoveryExchange
    ) async throws {
        let relationshipID = try XCTUnwrap(browserOpen.relationshipId)
        let swift = try openDelivery()
        do {
            _ = try await openRecovery().makeInvitation()
            XCTFail("A live route with no observed retention loss cannot originate recovery")
        } catch DirectV5RouteRecovery.Failure.invalidContext {}

        func publishBrowser(_ plaintext: Data) throws {
            XCTAssertEqual(try browser.exchange(.init(operation: "prepareMessage", plaintext: plaintext, messageId: UUID())).status, "prepared")
            XCTAssertEqual(try browser.exchange(.init(operation: "publishMessage")).status, "relayAccepted")
        }

        let first = Data("Committed before the retention gap".utf8)
        try publishBrowser(first)
        let firstSync = try await swift.sync()
        XCTAssertEqual(firstSync.map(\.plaintext), [first])
        let receiptPublished = try await swift.publishPendingReceipt()
        XCTAssertTrue(receiptPublished)
        XCTAssertEqual(try browser.exchange(.init(operation: "receiveMessage")).received, [])
        XCTAssertEqual(try browser.exchange(.init(operation: "receiptState")).peerReceivedThrough, 1)

        let missing = Data("Retained by the sender after relay collection".utf8)
        try publishBrowser(missing)
        let pending = Data("Queued in the unaffected direction".utf8)
        _ = try await swift.enqueue(pending, transactionID: UUID())
        let before = try await openStore().directV5DeliveryEntry(relationshipID: relationshipID, endpoint: client.endpoint)
        let old = try XCTUnwrap(before.routing)
        let local = old.localReceiveRoute
        let cursor = try XCTUnwrap(local.committedCursor)
        let capabilities = local.clientCapabilities

        // Advance the real relay's retention floor with an authorized
        // collection in the fixture while keeping the client's cursor old.
        let read = try capabilities.makeSyncRequest(after: cursor, limit: 32)
        let page = try await client.send(.syncOpaqueRouteV2(.init(request: read, readCredential: capabilities.readCredential)))
        guard case .opaqueRouteSync(let batch)? = page.successBody else { return XCTFail("Expected live relay page") }
        XCTAssertGreaterThan(batch.nextSequence, local.committedSequence)
        let commit = try capabilities.makeCommitRequest(cursor: batch.nextCursor)
        let collection = try await client.send(.commitOpaqueRouteV2(.init(request: commit, readCredential: capabilities.readCredential)))
        XCTAssertEqual(collection.status, .success)

        do {
            _ = try await swift.sync()
            XCTFail("The old cursor must freeze at the observed retention gap")
        } catch DirectV5Delivery.Failure.routeGap {}
        let frozen = try await openStore().directV5DeliveryEntry(relationshipID: relationshipID, endpoint: client.endpoint)
        let route = try XCTUnwrap(frozen.routing?.localReceiveRoute)
        XCTAssertEqual(route.committedCursor, cursor)
        XCTAssertEqual(route.gapState?.reason, .retentionExpired)
        XCTAssertEqual(route.gapState?.retentionFloorSequence, batch.nextSequence)
        XCTAssertEqual(frozen.snapshot.receiveCounter, 1)
        XCTAssertTrue(route.route.lease.isActive(at: Date()))
        XCTAssertTrue(old.peerSendRoute.isUsable(at: Date()))

        let invitation = try await openRecovery().makeInvitation()
        let restarted = try await openRecovery().makeInvitation()
        XCTAssertEqual(invitation, restarted)
        let reopenedBrowser = try makePeer()
        try await finishMixedRelayRecovery(
            invitation, browser: browser, reopenedBrowser: reopenedBrowser, browserOpen: browserOpen, openRecovery: openRecovery
        )
        let replacement = try await openStore().directV5DeliveryEntry(relationshipID: relationshipID, endpoint: client.endpoint)
        XCTAssertNotEqual(replacement.routing?.routeIDs, old.routeIDs)
        XCTAssertEqual(replacement.snapshot.sendCounter, frozen.snapshot.sendCounter)
        XCTAssertEqual(replacement.snapshot.receiveCounter, frozen.snapshot.receiveCounter)

        try await openDelivery().replayRecoveredMessages()
        XCTAssertEqual(try reopenedBrowser.exchange(.init(operation: "replayRecoveredMessages")).status, "complete")
        let replay = try await openDelivery().sync()
        XCTAssertEqual(replay.map(\.counter), [2])
        XCTAssertEqual(replay.map(\.plaintext), [missing])
        XCTAssertEqual(try reopenedBrowser.exchange(.init(operation: "receiveMessage")).received, [Received(counter: 1, plaintext: pending)])
        let inbox = try await openDelivery().inbox()
        XCTAssertEqual(inbox.map(\.plaintext), [first, missing])
        try reopenedBrowser.finish()
    }

    private func reserveShortRecovery(
        browser: NodePeer, browserOpen: Request, client: RelayClient, store: ClientStateStore, shareWithBrowser: Bool = true
    ) async throws -> DirectV5RouteRecovery.Invitation {
        let relationshipID = try XCTUnwrap(browserOpen.relationshipId)
        let material = try await store.directV5RouteRecoveryMaterial(relationshipID: relationshipID, endpoint: client.endpoint)
        let issuedAt = UInt64(Date().timeIntervalSince1970)
        let expiresAt = issuedAt + 7
        let invitation = try DirectV5RouteRecovery.createInvitation(
            session: material.session, context: material.context, issuedAt: issuedAt, expiresAt: expiresAt, allowInsecureLoopback: true
        )
        _ = try await store.reserveDirectV5RouteRecovery(invitation, relationshipID: relationshipID)
        if shareWithBrowser {
            XCTAssertEqual(try browser.exchange(.init(operation: "acceptRouteRecovery", frame: invitation.wire)).status, "reserved")
        }
        return invitation
    }

    private func waitForRecoveryExpiry(_ invitation: DirectV5RouteRecovery.Invitation) async throws {
        let wait = max(0, Date(timeIntervalSince1970: Double(invitation.expiresAt)).timeIntervalSinceNow) + 0.05
        try await Task.sleep(for: .seconds(wait))
    }

    private func finishMixedAbandonment(
        browser: NodePeer, reopenedBrowser: NodePeer, browserOpen: Request, client: RelayClient, store: ClientStateStore,
        openRecovery: () throws -> DirectV5RouteRecoveryExchange, swiftAbandons: Bool, browserReserved: Bool
    ) async throws {
        let relationshipID = try XCTUnwrap(browserOpen.relationshipId)
        let old = try await reserveShortRecovery(
            browser: browser, browserOpen: browserOpen, client: client, store: store, shareWithBrowser: browserReserved
        )
        if swiftAbandons {
            XCTAssertEqual(try browser.exchange(.init(operation: "advanceRouteRecovery")).status, "advanced")
            let interruptedCreate = try browser.exchange(.init(operation: "advanceRouteRecovery"))
            XCTAssertEqual(interruptedCreate.status, "retry")
            XCTAssertEqual(interruptedCreate.stage, "route-create")
            XCTAssertEqual(try browser.exchange(.init(operation: "advanceRouteRecovery")).status, "advanced")
            let interruptedGrant = try browser.exchange(.init(operation: "advanceRouteRecovery"))
            XCTAssertEqual(interruptedGrant.status, "retry")
            XCTAssertEqual(interruptedGrant.stage, "route-append")
            XCTAssertEqual(try browser.exchange(.init(operation: "advanceRouteRecovery")).status, "advanced")
        } else {
            for _ in 0..<3 {
                let progress = try await openRecovery().advance()
                XCTAssertEqual(progress, .advanced)
            }
        }
        try await waitForRecoveryExpiry(old)
        let swiftProgress = try await openRecovery().advance()
        XCTAssertEqual(swiftProgress, swiftAbandons ? .abandonmentRequired : .waitingForContinuation)
        let browserProgress = try browser.exchange(.init(operation: "advanceRouteRecovery"))
        let expectedBrowserProgress = swiftAbandons ? "continuationRequired" : (browserReserved ? "abandonmentRequired" : "idle")
        XCTAssertEqual(browserProgress.status, expectedBrowserProgress)

        let proof: Data
        if swiftAbandons {
            proof = try await openRecovery().abandonExpiredAttempt()
            do {
                try await openRecovery().acceptAbandonment(proof)
                XCTFail("The same endpoint's proof must not authenticate as its peer")
            } catch DirectV5RouteRecoveryExchange.Failure.invalidAbandonment {}
            XCTAssertEqual(try browser.exchange(.init(operation: "acceptRecoveryAbandonment", frame: proof)).status, "abandoned")
        } else {
            var original: Data?
            if !browserReserved {
                original = try await openRecovery().exportReservedInvitation()
                XCTAssertEqual(original, old.wire)
            }
            proof = try XCTUnwrap(browser.exchange(.init(operation: "abandonExpiredRecovery", frame: original)).frame)
            try await openRecovery().acceptAbandonment(proof)
        }

        let fresh = try await openRecovery().makeInvitation()
        XCTAssertNotEqual(fresh, old.wire)
        if swiftAbandons {
            let exported = try await openRecovery().exportAbandonment()
            XCTAssertEqual(exported, proof)
            XCTAssertEqual(try browser.exchange(.init(operation: "acceptRecoveryAbandonment", frame: proof)).status, "alreadyAbandoned")
        } else {
            try await openRecovery().acceptAbandonment(proof)
            XCTAssertEqual(try XCTUnwrap(browser.exchange(.init(operation: "exportRecoveryAbandonment")).frame), proof)
        }
        let reserved = try await store.directV5RouteRecoveryReservation(relationshipID: relationshipID)
        XCTAssertEqual(reserved?.invitationWire, fresh)
        XCTAssertEqual(reserved?.context.recoveryGeneration, old.context.recoveryGeneration)
        XCTAssertTrue(Set(reserved?.freshRouteIDs ?? []).isDisjoint(with: [
            old.routeID(for: .initiator), old.routeID(for: .responder)
        ]))
        try await finishMixedRelayRecovery(
            fresh, browser: browser, reopenedBrowser: reopenedBrowser, browserOpen: browserOpen, openRecovery: openRecovery
        )
        if !swiftAbandons {
            XCTAssertEqual(try XCTUnwrap(reopenedBrowser.exchange(.init(operation: "exportRecoveryAbandonment")).frame), proof)
        }
    }

    private func finishMixedContinuation(
        browser: NodePeer, reopenedBrowser: NodePeer, browserOpen: Request, client: RelayClient,
        store: ClientStateStore, openRecovery: () throws -> DirectV5RouteRecoveryExchange
    ) async throws {
        let invitation = try await reserveShortRecovery(browser: browser, browserOpen: browserOpen, client: client, store: store)
        let registration = try await openRecovery().advance()
        XCTAssertEqual(registration, .advanced)
        XCTAssertEqual(try browser.exchange(.init(operation: "advanceRouteRecovery")).status, "advanced")
        let localGrant = try await openRecovery().advance()
        XCTAssertEqual(localGrant, .advanced)
        let browserCreate = try browser.exchange(.init(operation: "advanceRouteRecovery"))
        XCTAssertEqual(browserCreate.status, "retry")
        XCTAssertEqual(browserCreate.stage, "route-create")
        XCTAssertEqual(try browser.exchange(.init(operation: "advanceRouteRecovery")).status, "advanced")
        try browser.finish()

        try await waitForRecoveryExpiry(invitation)
        let expired = try await openRecovery().advance()
        XCTAssertEqual(expired, .waitingForContinuation)
        XCTAssertEqual(try reopenedBrowser.exchange(browserOpen).status, "opened")
        XCTAssertEqual(try reopenedBrowser.exchange(.init(operation: "advanceRouteRecovery")).status, "continuationRequired")

        let swiftGrant = try await openRecovery().exportContinuation()
        do {
            _ = try await openRecovery().acceptContinuation(swiftGrant)
            XCTFail("A locally sealed capsule must be rejected as a peer capsule")
        } catch DirectV5RouteRecoveryExchange.Failure.invalidContinuation {}
        XCTAssertEqual(try reopenedBrowser.exchange(.init(operation: "acceptRecoveryContinuation", frame: swiftGrant)).status,
                       "continuationRequired")
        let browserReady = try XCTUnwrap(reopenedBrowser.exchange(.init(operation: "exportRecoveryContinuation")).frame)
        let awaitPeerReceipt = try await openRecovery().acceptContinuation(browserReady)
        XCTAssertEqual(awaitPeerReceipt, .advanced)

        let swiftReceipt = try await openRecovery().exportContinuation()
        XCTAssertEqual(try reopenedBrowser.exchange(.init(operation: "acceptRecoveryContinuation", frame: swiftReceipt)).status,
                       "recovered")
        let installedPeerProof = try XCTUnwrap(reopenedBrowser.exchange(.init(operation: "exportRecoveryContinuation")).frame)
        let installed = try await openRecovery().acceptContinuation(installedPeerProof)
        XCTAssertEqual(installed, .installed)
    }

    private func reconcileExpiredReplacementPair(
        browser: NodePeer, reopenedBrowser: NodePeer, browserOpen: Request, client: RelayClient,
        openStore: () -> ClientStateStore, openDelivery: () throws -> DirectV5Delivery,
        openRecovery: () throws -> DirectV5RouteRecoveryExchange, issue: UInt64, browserAlreadyInstalled: Bool
    ) async throws {
        let relationshipID = try XCTUnwrap(browserOpen.relationshipId)
        let invitation = try await stageHistoricalRecovery(store: openStore(), client: client, relationshipID: relationshipID, issue: issue)
        XCTAssertEqual(try browser.exchange(.init(operation: "historicAcceptAndStageRecovery", now: issue, frame: invitation.wire)).status,
                       "staged")
        let before = try await openStore().directV5DeliveryEntry(relationshipID: relationshipID, endpoint: client.endpoint, requires: .neither)
        let exactPending = try XCTUnwrap(before.delivery?.receipts.unconfirmed.last)
        let swiftGrant = try await openRecovery().exportContinuation()
        let whenLive = browserAlreadyInstalled ? invitation.expiresAt : nil
        XCTAssertEqual(try browser.exchange(.init(operation: "acceptRecoveryContinuation", now: whenLive, frame: swiftGrant)).status,
                       "continuationRequired")
        let browserReady = try XCTUnwrap(browser.exchange(.init(operation: "exportRecoveryContinuation", now: whenLive)).frame)
        let awaitingReceipt = try await openRecovery().acceptContinuation(browserReady)
        XCTAssertEqual(awaitingReceipt, .advanced)
        let swiftReceipt = try await openRecovery().exportContinuation()
        let browserProgress = browserAlreadyInstalled ? "recovered" : "replacementRequired"
        XCTAssertEqual(try browser.exchange(.init(operation: "acceptRecoveryContinuation", now: whenLive, frame: swiftReceipt)).status,
                       browserProgress)
        let browserProof = try XCTUnwrap(browser.exchange(.init(operation: "exportRecoveryContinuation")).frame)
        let synchronized = try await openRecovery().acceptContinuation(browserProof)
        XCTAssertEqual(synchronized, .replacementRequired)

        let frozen = try await openStore().directV5DeliveryEntry(relationshipID: relationshipID, endpoint: client.endpoint, requires: .neither)
        XCTAssertTrue(frozen.replacementRequired)
        XCTAssertEqual(frozen.snapshot, before.snapshot)
        XCTAssertEqual(frozen.delivery?.inbox, before.delivery?.inbox)
        XCTAssertEqual(frozen.delivery?.receipts.unconfirmed, [exactPending])
        XCTAssertEqual(frozen.delivery?.pending?.transaction, before.delivery?.pending?.transaction)
        XCTAssertNil(frozen.delivery?.pending?.packets)
        XCTAssertNil(frozen.delivery?.routeReplay)
        XCTAssertNil(frozen.recovery)
        let past = Date(timeIntervalSince1970: Double(invitation.expiresAt))
        let store = openStore()
        for requirement in [ClientStateStore.DirectV5LiveRouteRequirement.send, .receive] {
            do {
                _ = try await store.directV5DeliveryEntry(
                    relationshipID: relationshipID, endpoint: client.endpoint, requires: requirement, at: past
                )
                XCTFail("Lineage-only routes must stay unusable even before their recorded expiry")
            } catch DirectV5Delivery.Failure.routeExpired {}
        }
        do {
            _ = try await openDelivery().maintainReceiveRoute(allowEarlyRenewal: true)
            XCTFail("Lineage-only routes must never renew")
        } catch DirectV5Delivery.Failure.routeExpired {}
        let browserState = try browser.exchange(.init(operation: "recoveryState", relationshipId: relationshipID))
        XCTAssertEqual(browserState.replacementRequired, !browserAlreadyInstalled)
        if !browserAlreadyInstalled {
            XCTAssertEqual(browserState.pendingPacketCount, 0)
            XCTAssertEqual(browserState.routeReplay, false)
        }

        let fresh = try await openRecovery().makeInvitation()
        let generation = try await openStore().directV5RouteRecoveryReservation(relationshipID: relationshipID)
        XCTAssertEqual(generation?.context.recoveryGeneration, invitation.context.recoveryGeneration + 1)
        XCTAssertEqual(generation?.context.initiatorPreviousRouteID, invitation.routeID(for: .initiator))
        XCTAssertEqual(generation?.context.responderPreviousRouteID, invitation.routeID(for: .responder))
        XCTAssertTrue(Set(generation?.freshRouteIDs ?? []).isDisjoint(with: frozen.usedRouteIDs))
        XCTAssertEqual(try browser.exchange(.init(operation: "acceptRouteRecovery", frame: fresh)).status, "reserved")

        // Both runtimes have a newer reservation. Proof retry must bind to the completed lineage.
        let previousSwift = try await openRecovery().exportContinuation(previousAttempt: true)
        let retry = try await openRecovery().acceptContinuation(try XCTUnwrap(browser.exchange(
            .init(operation: "exportRecoveryContinuation", previousAttempt: true)
        ).frame))
        XCTAssertEqual(retry, .replacementRequired)
        XCTAssertEqual(try browser.exchange(.init(operation: "acceptRecoveryContinuation", frame: previousSwift)).status, browserProgress)
        let unchanged = try await openStore().directV5RouteRecoveryReservation(relationshipID: relationshipID)
        XCTAssertEqual(unchanged, generation)

        try await finishMixedRelayRecovery(
            fresh, browser: browser, reopenedBrowser: reopenedBrowser, browserOpen: browserOpen, openRecovery: openRecovery
        )
        let active = try await openStore().directV5DeliveryEntry(relationshipID: relationshipID, endpoint: client.endpoint)
        XCTAssertFalse(active.replacementRequired)
        XCTAssertEqual(active.delivery?.receipts.unconfirmed, [exactPending])
        XCTAssertEqual(active.delivery?.pending?.packets?.destinationRouteID, active.routing?.peerSendRoute.routeID)
    }

    private func stageHistoricalRecovery(
        store: ClientStateStore, client: RelayClient, relationshipID: UUID, issue: UInt64
    ) async throws -> DirectV5RouteRecovery.Invitation {
        let at = Date(timeIntervalSince1970: Double(issue))
        let material = try await store.directV5RouteRecoveryMaterial(relationshipID: relationshipID, endpoint: client.endpoint, at: at)
        let invitation = try DirectV5RouteRecovery.createInvitation(
            session: material.session, context: material.context, issuedAt: issue, expiresAt: issue + 60, allowInsecureLoopback: true
        )
        let reserved = try await store.reserveDirectV5RouteRecovery(invitation, relationshipID: relationshipID, at: at)
        let carrier = try invitation.carrier(for: material.session.role, at: at)
        try await store.recordDirectV5RecoveryRegistration(carrier.registrationRequest, invitation: invitation, relationshipID: relationshipID, at: at)
        let provisioning = try await store.prepareDirectV5RecoveryProvisioning(invitation: invitation, relationshipID: relationshipID, at: at)
        let route = try OpaqueReceiveRouteV2.creating(
            from: provisioning.request.request, presentedRenewCapability: provisioning.request.renewCapability,
            existing: nil, confidentialTransport: true, receivedAt: at
        )
        let local = try DirectV5RelayRouteExchange.acceptCreatedRoute(route, prepared: provisioning, relay: client.endpoint)
        let grant = try DirectV5RouteRecovery.createGrant(
            session: material.session, invitation: invitation, route: local.peerSendRoute(), checkpoint: reserved.localCheckpoint, at: at
        )
        let stage: DirectV5RelayCarrier.RecoveryStage = material.session.role == .initiator ? .initiatorRecoveryGrant : .responderRecoveryGrant
        let append = try carrier.seal(grant.wire, recoveryStage: stage)
        try await store.stageDirectV5RecoveryRoute(local, grant: grant, append: append, invitation: invitation, relationshipID: relationshipID, at: at)
        return invitation
    }

    private func assertDurableDelivery(
        peer: NodePeer, browserOpen: Request, openSwiftDelivery: () throws -> DirectV5Delivery,
        loadEntry: () async throws -> DirectV5MessagingActivationState.Entry
    ) async throws {
        let outgoing = Data(repeating: 0x54, count: 16_384)
        let pending = try await openSwiftDelivery().enqueue(outgoing, transactionID: UUID())
        XCTAssertEqual(pending.counter, 1)
        XCTAssertFalse(pending.isPublished)
        let swiftReceiver = try openSwiftDelivery()
        let published = try await swiftReceiver.publishPending()
        XCTAssertEqual(published?.transactionID, pending.transactionID)
        XCTAssertEqual(published?.isPublished, true)

        XCTAssertEqual(try peer.exchange(browserOpen).status, "opened")
        let partialBrowser = try peer.exchange(.init(operation: "receiveMessage", limit: 1))
        XCTAssertEqual(partialBrowser.hasMore, true)
        XCTAssertEqual(partialBrowser.received, [])
        let incoming = Data(repeating: 0xA7, count: 16_384)
        let pendingBrowserID = UUID()
        XCTAssertEqual(try peer.exchange(.init(operation: "prepareMessage", plaintext: incoming,
                                              messageId: pendingBrowserID)).status, "prepared")
        let lost = try peer.exchange(.init(operation: "publishMessage", dropAcknowledgement: true))
        XCTAssertEqual(lost.status, "retry")
        XCTAssertEqual(lost.stage, "message-append")
        try peer.finish()

        let partialSwift = try await swiftReceiver.sync(maximumPackets: 1)
        XCTAssertTrue(partialSwift.isEmpty)
        let initialEntry = try await loadEntry()
        let initialRoutes = try XCTUnwrap(initialEntry.routing)
        let began = max(initialRoutes.localReceiveRoute.route.lease.issuedAt, initialRoutes.peerSendRoute.validFrom)
        let wait = began.addingTimeInterval(1).timeIntervalSinceNow
        if wait > 0 { try await Task.sleep(for: .seconds(wait)) }
        let renewedSwift = try await openSwiftDelivery().maintainReceiveRoute(allowEarlyRenewal: true)
        XCTAssertEqual(renewedSwift, .announced)

        let browserRenewal = try makePeer()
        XCTAssertEqual(try browserRenewal.exchange(browserOpen).status, "opened")
        let lostRenewal = try browserRenewal.exchange(.init(
            operation: "renewRoute", dropAcknowledgement: true, allowEarlyRenewal: true
        ))
        XCTAssertEqual(lostRenewal.status, "retry")
        XCTAssertEqual(lostRenewal.stage, "route-renew")
        try browserRenewal.finish()

        let reopenedBrowser = try makePeer()
        XCTAssertEqual(try reopenedBrowser.exchange(browserOpen).status, "opened")
        // The accepted prefix has revision zero. The unsent tail is stamped with
        // the new lease serial while retaining its original encrypted packet epoch.
        XCTAssertEqual(try reopenedBrowser.exchange(.init(operation: "publishMessage")).status, "relayAccepted")
        XCTAssertEqual(try reopenedBrowser.exchange(.init(operation: "renewRoute")).status, "renewed")
        let browserFirst = Received(counter: 1, plaintext: outgoing)
        XCTAssertEqual(try reopenedBrowser.exchange(.init(operation: "receiveMessage")).received, [browserFirst])
        XCTAssertEqual(try reopenedBrowser.exchange(.init(operation: "receiveMessage")).received, [])
        XCTAssertEqual(try reopenedBrowser.exchange(.init(operation: "inbox")).received, [browserFirst])
        XCTAssertEqual(try reopenedBrowser.exchange(.init(operation: "acknowledgeInbox", acknowledgeThrough: 1))
            .acknowledgedThrough, 1)
        XCTAssertEqual(try reopenedBrowser.exchange(browserOpen).status, "opened")
        XCTAssertEqual(try reopenedBrowser.exchange(.init(operation: "inbox")).received, [])

        let reopenedSwift = try openSwiftDelivery()
        let received = try await reopenedSwift.sync(maximumPackets: 16)
        XCTAssertEqual(received.map(\.counter), [1])
        XCTAssertEqual(received.map(\.plaintext), [incoming])
        let duplicate = try await reopenedSwift.sync(maximumPackets: 16)
        XCTAssertTrue(duplicate.isEmpty)
        let updatedEntry = try await loadEntry()
        let updatedRoutes = try XCTUnwrap(updatedEntry.routing)
        XCTAssertEqual(updatedRoutes.localReceiveRoute.route.lease.renewalSequence, 1)
        XCTAssertEqual(updatedRoutes.peerSendRoute.routeRevision, 1)
        XCTAssertEqual(updatedRoutes.routeIDs, initialRoutes.routeIDs)
        let browserExpiries = try reopenedBrowser.exchange(.init(operation: "routeExpiries"))
        XCTAssertEqual(browserExpiries.receiveExpiry, UInt64(updatedRoutes.peerSendRoute.expiresAt.timeIntervalSince1970))
        XCTAssertEqual(browserExpiries.sendExpiry, UInt64(updatedRoutes.localReceiveRoute.route.lease.expiresAt.timeIntervalSince1970))
        let saved = try await openSwiftDelivery().inbox()
        XCTAssertEqual(saved.map(\.plaintext), [incoming])
        try await reopenedSwift.acknowledgeReceived(through: 1)
        let acknowledged = try await openSwiftDelivery().inbox()
        XCTAssertTrue(acknowledged.isEmpty)

        let next = Data("Swift v5 after reopen".utf8)
        let nextPending = try await reopenedSwift.enqueue(next, transactionID: UUID())
        XCTAssertEqual(nextPending.counter, 2)
        _ = try await reopenedSwift.publishPending()
        XCTAssertEqual(try reopenedBrowser.exchange(.init(operation: "receiveMessage")).received,
                       [Received(counter: 2, plaintext: next)])
        let reply = Data("Browser v5 after lease renewal".utf8)
        XCTAssertEqual(try reopenedBrowser.exchange(.init(operation: "prepareMessage", plaintext: reply, messageId: UUID())).status,
                       "prepared")
        XCTAssertEqual(try reopenedBrowser.exchange(.init(operation: "publishMessage")).status, "relayAccepted")
        let nextSwift = try await reopenedSwift.sync()
        XCTAssertEqual(nextSwift.map(\.counter), [2])
        XCTAssertEqual(nextSwift.map(\.plaintext), [reply])

        let beforeReceipt = try await loadEntry()
        XCTAssertEqual(beforeReceipt.delivery?.receipts.unconfirmed.map(\.counter), [0, 1])
        XCTAssertEqual(try reopenedBrowser.exchange(.init(operation: "receiptState")).peerReceivedThrough, 0)
        let lostReceipt = try reopenedBrowser.exchange(.init(operation: "publishReceipt", dropAcknowledgement: true))
        XCTAssertEqual(lostReceipt.status, "retry")
        XCTAssertEqual(lostReceipt.stage, "message-append")
        try reopenedBrowser.finish()

        let partialReceipt = try await reopenedSwift.sync(maximumPackets: 1)
        XCTAssertTrue(partialReceipt.isEmpty)
        let browserResumedReceipt = try makePeer()
        XCTAssertEqual(try browserResumedReceipt.exchange(browserOpen).status, "opened")
        XCTAssertEqual(try browserResumedReceipt.exchange(.init(operation: "publishReceipt")).status, "published")
        XCTAssertEqual(try browserResumedReceipt.exchange(.init(operation: "publishReceipt")).status, "idle")
        let openedReceipt = try await reopenedSwift.sync()
        XCTAssertTrue(openedReceipt.isEmpty)
        let confirmed = try await loadEntry()
        XCTAssertEqual(confirmed.delivery?.receipts.confirmedThrough, 1)
        XCTAssertEqual(confirmed.delivery?.receipts.unconfirmed.count, 0)
        XCTAssertEqual(confirmed.snapshot.sendCounter, 2)
        XCTAssertEqual(confirmed.snapshot.receiveCounter, 2)

        let sentReceipt = try await reopenedSwift.publishPendingReceipt()
        XCTAssertTrue(sentReceipt)
        XCTAssertEqual(try browserResumedReceipt.exchange(.init(operation: "receiveMessage")).received, [])
        let browserConfirmed = try browserResumedReceipt.exchange(.init(operation: "receiptState"))
        XCTAssertEqual(browserConfirmed.peerReceivedThrough, 2)
        XCTAssertEqual(browserConfirmed.sendCounter, 2)
        XCTAssertEqual(browserConfirmed.receiveCounter, 2)
        try browserResumedReceipt.finish()
    }

    private func makeRelay() async throws -> (server: RelayServer?, port: UInt16) {
        if let external = ProcessInfo.processInfo.environment["NOCTWEAVE_PQC_INTEROP_RELAY_PORT"] {
            let port = try XCTUnwrap(UInt16(external))
            XCTAssertGreaterThan(port, 0)
            return (nil, port)
        }
        let server = RelayServer(
            store: RelayStore(),
            configuration: RelayConfiguration(transport: .http, rendezvousTransportEnabled: true)
        )
        let started = expectation(description: "loopback rendezvous relay started")
        var boundPort: UInt16?
        server.onEvent = { event in
            if case .started(let port) = event {
                boundPort = port
                started.fulfill()
            }
        }
        do {
            try server.start(host: "127.0.0.1", port: 0)
            await fulfillment(of: [started], timeout: 5)
            return (server, try XCTUnwrap(boundPort))
        } catch {
            server.stop()
            throw error
        }
    }

    private func assertSharedTranscriptAndRoot(
        _ local: DirectV5Bootstrap.AuthenticatedResult,
        remote: Response
    ) throws {
        let rootHash = local.sessionRoot.withUnsafeBytes { bytes in
            var hash = SHA384()
            hash.update(bufferPointer: bytes)
            return Data(hash.finalize())
        }
        XCTAssertEqual(local.transcriptHash, try XCTUnwrap(remote.transcriptHash))
        XCTAssertEqual(rootHash, try XCTUnwrap(remote.rootHash))
    }

    private func makePeer() throws -> NodePeer {
        guard let jsDirectory = ProcessInfo.processInfo.environment["NOCTWEAVE_PQC_INTEROP_JS_DIR"] else {
            throw XCTSkip("Set NOCTWEAVE_PQC_INTEROP_JS_DIR to run with a NoctweaveJS checkout.")
        }
        let helper = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent().deletingLastPathComponent()
            .deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("scripts/test-direct-v5-interop.mjs")
        return try NodePeer(helper: helper, jsDirectory: jsDirectory)
    }

    private struct Request: Encodable {
        let operation: String
        var invitation: Data? = nil
        var invitationDigest: Data? = nil
        var enrollment: Data? = nil
        var enrollmentDigest: Data? = nil
        var peerAuthorityKey: Data? = nil
        var now: UInt64? = nil
        var frame: Data? = nil
        var rawFrame: Data? = nil
        var followingFrame: Data? = nil
        var chunkIndex: Int? = nil
        var plaintext: Data? = nil
        var relayURL: String? = nil
        var role: DirectV5Bootstrap.Role? = nil
        var vaultDirectory: String? = nil
        var relationshipId: UUID? = nil
        var messageId: UUID? = nil
        var limit: Int? = nil
        var dropAcknowledgement: Bool? = nil
        var allowEarlyRenewal: Bool? = nil
        var acknowledgeThrough: UInt64? = nil
        var recoveryContext: DirectV5RouteRecovery.Context? = nil
        var recoveryFrame: RendezvousRelayCiphertextFrameV2? = nil
        var previousAttempt: Bool? = nil
    }

    private struct Response: Decodable {
        let frame: Data?
        let rawFrame: Data?
        let followingFrame: Data?
        let openedBlobCapability: Data?
        let sealedBlobCapability: Data?
        let authorityKey: Data?
        let invitation: Data?
        let invitationDigest: Data?
        let enrollment: Data?
        let enrollmentDigest: Data?
        let transcriptHash: Data?
        let rootHash: Data?
        let status: String?
        let stage: String?
        let received: [Received]?
        let hasMore: Bool?
        let acknowledgedThrough: UInt64?
        let receiveExpiry: UInt64?
        let sendExpiry: UInt64?
        let peerReceivedThrough: UInt64?
        let sendCounter: UInt64?
        let receiveCounter: UInt64?
        let recoveryRouteIDs: [String: OpaqueReceiveRouteIDV2]?
        let recoveryFrame: RendezvousRelayCiphertextFrameV2?
        let recoveryPairDigest: Data?
        let replacementRequired: Bool?
        let pendingPacketCount: Int?
        let routeReplay: Bool?
    }

    private struct Received: Decodable, Equatable {
        let counter: UInt64
        let plaintext: Data
        var attachment: DirectV5Attachment.Metadata? = nil
    }

    private final class NodePeer {
        private static let maximumLineBytes = 96 * 1024
        private let process = Process()
        private let input = Pipe()
        private let output = Pipe()
        private let finished = DispatchSemaphore(value: 0)
        private var unread = Data()

        init(helper: URL, jsDirectory: String) throws {
            process.executableURL = URL(fileURLWithPath: "/usr/bin/env")
            process.arguments = ["node", helper.path]
            process.currentDirectoryURL = URL(fileURLWithPath: jsDirectory, isDirectory: true)
            process.standardInput = input
            process.standardOutput = output
            process.terminationHandler = { [finished] _ in finished.signal() }
            guard fcntl(input.fileHandleForWriting.fileDescriptor, F_SETNOSIGPIPE, 1) == 0 else {
                throw PeerError.pipeConfigurationFailed
            }
            try process.run()
        }

        deinit {
            try? input.fileHandleForWriting.close()
            if process.isRunning { process.terminate() }
        }

        func exchange(_ request: Request) throws -> Response {
            var line = try JSONEncoder().encode(request)
            line.append(0x0A)
            try input.fileHandleForWriting.write(contentsOf: line)
            while unread.firstIndex(of: 0x0A) == nil {
                let chunk = output.fileHandleForReading.availableData
                guard !chunk.isEmpty else {
                    throw PeerError.incompleteResponse
                }
                unread.append(chunk)
                guard unread.count <= Self.maximumLineBytes else { throw PeerError.responseTooLarge }
            }
            let newline = try XCTUnwrap(unread.firstIndex(of: 0x0A))
            let response = try JSONDecoder().decode(Response.self, from: unread[..<newline])
            unread.removeSubrange(...newline)
            return response
        }

        func finish() throws {
            try input.fileHandleForWriting.close()
            guard finished.wait(timeout: .now() + 10) == .success else {
                throw PeerError.exitTimedOut
            }
            guard process.terminationReason == .exit, process.terminationStatus == 0 else {
                throw PeerError.nodeFailed(process.terminationStatus)
            }
        }
    }

    private enum PeerError: Error {
        case pipeConfigurationFailed
        case incompleteResponse
        case responseTooLarge
        case exitTimedOut
        case nodeFailed(Int32)
    }
}
#endif
