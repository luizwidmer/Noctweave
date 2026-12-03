import CryptoKit
import Foundation
import XCTest
@testable import NoctweaveCore

final class DirectV5MessageSessionTests: XCTestCase {
    private typealias Bootstrap = DirectV5Bootstrap
    private typealias Session = DirectV5MessageSession

    func testBidirectionalMessagesAdvanceIndependentCandidateChains() throws {
        let pair = try Pair()
        let message = Data("from initiator".utf8)
        let sent = try pair.initiator.seal(message)
        XCTAssertTrue(NoctweaveCanonicalJSON.isCanonical(sent.wire))
        XCTAssertEqual(pair.initiator.sendCounter, 0)
        XCTAssertEqual(sent.state.sendCounter, 1)
        XCTAssertEqual(sent.state.receiveCounter, 0)
        let received = try pair.responder.open(sent.wire)
        XCTAssertEqual(received.plaintext, message)
        XCTAssertEqual(pair.responder.receiveCounter, 0)
        XCTAssertEqual(received.state.receiveCounter, 1)
        XCTAssertEqual(received.state.sendCounter, 0)

        let header = try XCTUnwrap(record(sent.wire)["header"] as? [String: Any])
        XCTAssertEqual(header["type"] as? String, "nw.direct-v5.application")
        XCTAssertEqual(header["version"] as? Int, 5)
        XCTAssertEqual(header["profile"] as? String, Bootstrap.profile)
        XCTAssertEqual(header["generation"] as? Int, 2)
        XCTAssertEqual(header["relationshipId"] as? String, pair.proof.context.relationshipId.uuidString)
        XCTAssertEqual(header["conversationId"] as? String, pair.proof.context.conversationId.uuidString)
        XCTAssertEqual(header["transcriptHash"] as? String, pair.proof.transcriptHash.base64EncodedString())
        XCTAssertEqual(header["sender"] as? String, "initiator")
        XCTAssertEqual(header["counter"] as? Int, 0)

        let reply = Data(repeating: 0xA5, count: Session.maximumPlaintextBytes)
        let sentReply = try received.state.seal(reply)
        XCTAssertLessThanOrEqual(sentReply.wire.count, Session.maximumWireBytes)
        let receivedReply = try sent.state.open(sentReply.wire)
        XCTAssertEqual(receivedReply.plaintext, reply)
        XCTAssertEqual(receivedReply.state.sendCounter, 1)
        XCTAssertEqual(receivedReply.state.receiveCounter, 1)
        XCTAssertTrue(Mirror(reflecting: receivedReply.state).children.isEmpty)
        XCTAssertEqual(String(reflecting: receivedReply.state), "DirectV5MessageSession.State(<redacted>)")
    }

    func testGapAndReplayFailWithoutAdvancingReceiveState() throws {
        let pair = try Pair()
        let first = try pair.initiator.seal(Data([1]))
        let second = try first.state.seal(Data([2]))
        XCTAssertThrowsError(try pair.responder.open(second.wire)) {
            XCTAssertEqual($0 as? Session.Failure, .counterGap)
        }
        let receivedFirst = try pair.responder.open(first.wire)
        XCTAssertEqual(receivedFirst.plaintext, Data([1]))
        XCTAssertThrowsError(try receivedFirst.state.open(first.wire)) {
            XCTAssertEqual($0 as? Session.Failure, .counterReplay)
        }
        let receivedSecond = try receivedFirst.state.open(second.wire)
        XCTAssertEqual(receivedSecond.plaintext, Data([2]))
        XCTAssertEqual(receivedSecond.state.receiveCounter, 2)
    }

    func testCallV2BindsSignalsToTheAuthenticatedRelationshipAndSendingRole() throws {
        let pair = try Pair()
        let foreignPair = try Pair()
        let role: Bootstrap.Role = .responder
        let binding = pair.responder.callRelationshipBinding(initiatorRole: role)
        XCTAssertEqual(binding, pair.initiator.callRelationshipBinding(initiatorRole: role))
        XCTAssertNotEqual(binding, pair.responder.callRelationshipBinding(initiatorRole: .initiator))

        let candidate = CallTransportCandidateV2(
            candidateID: UUID(),
            kind: .relayWebSocket,
            privacy: .relayMediated,
            priority: 100,
            descriptor: Data("wss://relay.example/call".utf8)
        )
        var pending = try PendingCallOfferV2.create(
            relationshipBinding: binding,
            tracks: [CallTrackOfferV2(trackID: 1, mediaKind: .audio, codecs: [.opus])],
            candidates: [candidate]
        )
        XCTAssertThrowsError(try pair.initiator.sealCallSignal(pending.offerSignal, initiatorRole: role)) {
            XCTAssertEqual($0 as? CallProtocolV2Error, .relationshipBindingMismatch)
        }
        let sentOffer = try pair.responder.sealCallSignal(pending.offerSignal, initiatorRole: role)
        XCTAssertThrowsError(try pair.initiator.open(sentOffer.wire))
        XCTAssertThrowsError(try pair.initiator.openTyped(sentOffer.wire))
        XCTAssertThrowsError(try foreignPair.initiator.openCallSignal(sentOffer.wire, initiatorRole: role))
        XCTAssertThrowsError(try pair.initiator.openCallSignal(sentOffer.wire, initiatorRole: .initiator)) {
            XCTAssertEqual($0 as? CallProtocolV2Error, .relationshipBindingMismatch)
        }
        let openedOffer = try pair.initiator.openCallSignal(sentOffer.wire, initiatorRole: role)
        XCTAssertEqual(openedOffer.signal, pending.offerSignal)
        XCTAssertEqual(openedOffer.state.receiveCounter, 1)
        XCTAssertThrowsError(try openedOffer.state.openCallSignal(sentOffer.wire, initiatorRole: role)) {
            XCTAssertEqual($0 as? Session.Failure, .counterReplay)
        }

        let accepted = try CallResponderHandshakeV2.answer(
            openedOffer.signal,
            tracks: [CallTrackSelectionV2(trackID: 1, codecIdentifier: "opus")],
            selectedCandidateID: candidate.candidateID
        )
        let sentAnswer = try openedOffer.state.sealCallSignal(accepted.answerSignal, initiatorRole: role)
        let openedAnswer = try sentOffer.state.openCallSignal(sentAnswer.wire, initiatorRole: role)
        XCTAssertEqual(try pending.accept(openedAnswer.signal), accepted.keyMaterial)
    }

    func testRejectsWrongEndpointRoleAndSessionBindings() throws {
        let pair = try Pair()
        for signer in [pair.responderEndpoint, try MLDSAAlgorithm.mlDsa65.generateKeyPair()] {
            XCTAssertThrowsError(try Session.start(pair.proof, localEndpoint: signer)) {
                XCTAssertEqual($0 as? Session.Failure, .invalidEndpoint)
            }
        }

        let wire = try pair.initiator.seal(Data([0x01])).wire
        XCTAssertThrowsError(try pair.initiator.open(wire)) {
            XCTAssertEqual($0 as? Session.Failure, .invalidFrame)
        }
        let otherPair = try Pair()
        XCTAssertThrowsError(try otherPair.responder.open(wire)) {
            XCTAssertEqual($0 as? Session.Failure, .invalidFrame)
        }

        let envelope = try record(wire)
        let header = try XCTUnwrap(envelope["header"] as? [String: Any])
        let changes: [(String, Any)] = [
            ("profile", "nw.direct-v4"),
            ("generation", 1),
            ("relationshipId", "a59ec0e9-29ed-47fa-8327-410bbc0691ce"),
            ("conversationId", UUID().uuidString),
            ("transcriptHash", Data(repeating: 0xFF, count: 48).base64EncodedString()),
            ("counter", NSNumber(value: Session.maximumCounter + 1))
        ]
        for (name, value) in changes {
            var changedHeader = header
            changedHeader[name] = value
            var changed = envelope
            changed["header"] = changedHeader
            XCTAssertThrowsError(try pair.responder.open(canonical(changed))) {
                XCTAssertEqual($0 as? Session.Failure, .invalidFrame)
            }
        }
    }

    func testRejectsRetiredPreviewSnapshotWithoutRewritingIt() throws {
        let pair = try Pair()
        let snapshot = try pair.initiator.activationSnapshot(for: pair.proof)
        var fields = try record(NoctweaveCoder.encode(snapshot))
        fields["generation"] = 1
        fields["profile"] = "nw.direct-v5.ml-kem-1024.ml-dsa-87.sha384.aes-256-gcm"
        let retired = try canonical(fields)
        XCTAssertThrowsError(try NoctweaveCoder.decode(DirectV5MessagingActivationState.Snapshot.self, from: retired))
        XCTAssertEqual(try record(retired)["generation"] as? Int, 1)
    }

    func testRouteLeaseControlRejectsAuthenticatedForkWithIdenticalExpiry() throws {
        let pair = try Pair()
        let fixture = try RouteLeaseFixture()
        let current = try fixture.localRoute(host: "relay.example")
        let alternate = try fixture.localRoute(host: "other-relay.example")
        let wire = try DirectV5RouteLeaseControl.seal(session: pair.initiator, current: current, renewed: fixture.renewed)
        let fork = try DirectV5RouteLeaseControl.seal(session: pair.initiator, current: alternate, renewed: fixture.renewed)

        let installed = try DirectV5RouteLeaseControl.accept(
            wire, session: pair.responder, peerRoute: current.peerSendRoute(), lastControlDigest: nil
        )
        let alternateInstalled = try DirectV5RouteLeaseControl.accept(
            fork, session: pair.responder, peerRoute: alternate.peerSendRoute(), lastControlDigest: nil
        )
        XCTAssertEqual(installed.route.routeRevision, 1)
        XCTAssertEqual(alternateInstalled.route.routeRevision, installed.route.routeRevision)
        XCTAssertEqual(alternateInstalled.route.expiresAt, installed.route.expiresAt)
        XCTAssertNotEqual(alternateInstalled.digest, installed.digest)

        let duplicate = try DirectV5RouteLeaseControl.accept(
            wire, session: pair.responder, peerRoute: installed.route, lastControlDigest: installed.digest
        )
        XCTAssertEqual(duplicate.route, installed.route)
        XCTAssertEqual(duplicate.digest, installed.digest)
        XCTAssertThrowsError(try DirectV5RouteLeaseControl.accept(
            fork, session: pair.responder, peerRoute: installed.route, lastControlDigest: installed.digest
        )) {
            XCTAssertEqual($0 as? DirectV5RouteLeaseControl.Failure, .invalidTransition)
        }
    }

    func testRouteLeaseControlRequiresPeerAndPriorRouteBinding() throws {
        let pair = try Pair()
        let otherPair = try Pair()
        let fixture = try RouteLeaseFixture()
        let current = try fixture.localRoute(host: "relay.example")
        let wire = try DirectV5RouteLeaseControl.seal(session: pair.initiator, current: current, renewed: fixture.renewed)
        let peerRoute = try current.peerSendRoute()

        for session in [pair.initiator, otherPair.responder] {
            XCTAssertThrowsError(try DirectV5RouteLeaseControl.accept(
                wire, session: session, peerRoute: peerRoute, lastControlDigest: nil
            )) {
                XCTAssertEqual($0 as? DirectV5RouteLeaseControl.Failure, .invalidControl)
            }
        }
        let alternate = try fixture.localRoute(host: "other-relay.example")
        XCTAssertThrowsError(try DirectV5RouteLeaseControl.accept(
            wire, session: pair.responder, peerRoute: alternate.peerSendRoute(), lastControlDigest: nil
        )) {
            XCTAssertEqual($0 as? DirectV5RouteLeaseControl.Failure, .invalidTransition)
        }
    }

    func testDeliveryReceiptAuthenticatesTheReceivingEndpointAndExactEnvelopeDigest() throws {
        let pair = try Pair()
        let application = try pair.initiator.seal(Data([0x7A]))
        let received = try pair.responder.open(application.wire)
        let checkpoint = DirectV5DeliveryReceipt.Checkpoint(
            counter: 0, envelopeDigest: Data(SHA384.hash(data: application.wire))
        )
        XCTAssertThrowsError(try DirectV5DeliveryReceipt.seal(checkpoint, session: pair.responder)) {
            XCTAssertEqual($0 as? DirectV5Delivery.Failure, .invalidDeliveryReceipt)
        }
        let wire = try DirectV5DeliveryReceipt.seal(checkpoint, session: received.state)
        XCTAssertTrue(DirectV5DeliveryReceipt.recognizes(wire))
        XCTAssertEqual(try DirectV5DeliveryReceipt.open(wire, session: application.state), checkpoint)

        let unrelated = try Pair()
        for session in [received.state, unrelated.initiator] {
            XCTAssertThrowsError(try DirectV5DeliveryReceipt.open(wire, session: session)) {
                XCTAssertEqual($0 as? DirectV5Delivery.Failure, .invalidDeliveryReceipt)
            }
        }
        XCTAssertThrowsError(try DirectV5DeliveryReceipt.open(wire + Data([0x0A]), session: application.state)) {
            XCTAssertEqual($0 as? DirectV5Delivery.Failure, .invalidDeliveryReceipt)
        }
        XCTAssertEqual(received.state.sendCounter, 0)
        XCTAssertEqual(application.state.receiveCounter, 0)
    }

    func testRecoveredRouteReplaysExactUnconfirmedEnvelopesInCounterOrder() throws {
        let pair = try Pair()
        let relayHost = "relay.example"
        let previousPeer = try RouteLeaseFixture().localRoute(host: relayHost).peerSendRoute()
        let freshPeer = try RouteLeaseFixture().localRoute(host: relayHost)
        let routing = try DirectV5MessagingActivationState.Routing(
            localReceiveRoute: RouteLeaseFixture().localRoute(host: relayHost), peerSendRoute: freshPeer.peerSendRoute()
        )
        let now = Date(timeIntervalSince1970: 300_700)
        var snapshot = try pair.initiator.activationSnapshot(for: pair.proof)
        let incoming = try pair.responder.seal(Data([7])).wire
        let received = try pair.initiator.open(incoming)
        var session = received.state
        var delivery = DirectV5DeliveryState()
        let inboundDigest = Data(SHA384.hash(data: incoming))
        delivery.inbox = [.init(counter: 0, wireDigest: inboundDigest, plaintext: received.plaintext)]
        delivery.receipts.latestInbound = .init(counter: 0, envelopeDigest: inboundDigest)
        delivery.receipts.publishedThrough = 0
        for counter: UInt64 in 0..<3 {
            let plaintext = Data([UInt8(counter)])
            let sealed = try session.seal(plaintext)
            session = sealed.state
            let saved = DirectV5DeliveryState.RetainedEnvelope(counter: counter, wire: sealed.wire)
            delivery.receipts.unconfirmed.append(saved)
            let transaction = DirectV5DeliveryState.Sent(
                transactionID: UUID(), counter: counter, plaintextDigest: Data(SHA384.hash(data: plaintext)),
                envelopeDigest: Data(SHA384.hash(data: saved.wire))
            )
            if counter < 2 {
                delivery.sent.append(transaction)
            } else {
                delivery.pending = .init(transaction: transaction, packets: try DirectV5DeliveryState.packetize(
                    saved, transaction: transaction, snapshot: snapshot, route: previousPeer, authorizedAt: now
                ))
            }
        }
        session.copyDeliveryProgress(into: &snapshot)
        let confirmedDigest = try XCTUnwrap(delivery.sent.first?.envelopeDigest)
        let lastDigest = try XCTUnwrap(delivery.pending?.transaction.envelopeDigest)
        let originalCounterTwo = try XCTUnwrap(delivery.pending?.packets)
        let expectedEnvelopes = delivery.receipts.unconfirmed.dropFirst().map(\.wire)

        try delivery.installRecoveredRoute(
            routing, peerCheckpoint: .init(counter: 0, envelopeDigest: confirmedDigest), snapshot: snapshot, authorizedAt: now
        )
        XCTAssertEqual(delivery.receipts.confirmedThrough, 0)
        XCTAssertEqual(delivery.receipts.latestInbound?.envelopeDigest, inboundDigest)
        XCTAssertNil(delivery.receipts.publishedThrough)
        XCTAssertEqual(delivery.inbox.map(\.plaintext), [received.plaintext])
        XCTAssertEqual(delivery.pending?.packets?.destinationRouteID, routing.peerSendRoute.routeID)
        XCTAssertNotEqual(delivery.pending?.packets?.bundleID, originalCounterTwo.bundleID)

        let attempted = try delivery.stageNextReplayPacket(snapshot: snapshot, route: routing.peerSendRoute, authorizedAt: now)
        let first = try XCTUnwrap(attempted)
        XCTAssertEqual(first.counter, 1)
        XCTAssertTrue(delivery.isStructurallyValid(snapshot: snapshot, routing: routing))
        delivery = try NoctweaveCoder.decode(DirectV5DeliveryState.self, from: NoctweaveCoder.encode(delivery))
        let retry = try delivery.stageNextReplayPacket(snapshot: snapshot, route: routing.peerSendRoute, authorizedAt: now)
        XCTAssertEqual(retry?.packet, first.packet)

        var peerReceiptRaced = delivery
        try peerReceiptRaced.acceptPeerReceipt(.init(counter: 2, envelopeDigest: lastDigest))
        XCTAssertNil(peerReceiptRaced.routeReplay)
        XCTAssertNil(peerReceiptRaced.pending)
        XCTAssertTrue(peerReceiptRaced.receipts.unconfirmed.isEmpty)
        try peerReceiptRaced.acknowledgeReplayPacket(first, for: routing.peerSendRoute)
        XCTAssertThrowsError(try peerReceiptRaced.applyingRecoveryCheckpoint(nil)) {
            XCTAssertEqual($0 as? DirectV5Delivery.Failure, .invalidDeliveryReceipt)
        }
        XCTAssertThrowsError(try peerReceiptRaced.applyingRecoveryCheckpoint(.init(counter: 0, envelopeDigest: confirmedDigest))) {
            XCTAssertEqual($0 as? DirectV5Delivery.Failure, .invalidDeliveryReceipt)
        }
        XCTAssertNoThrow(try peerReceiptRaced.applyingRecoveryCheckpoint(.init(counter: 2, envelopeDigest: lastDigest)))

        var reassembler = OpaqueRoutePacketReassemblerV2.empty
        var envelopes: [Data] = []
        var completedCounters: [UInt64] = []
        while let attempt = try delivery.stageNextReplayPacket(snapshot: snapshot, route: routing.peerSendRoute, authorizedAt: now) {
            let result = try reassembler.consume(
                attempt.packet, payloadKey: freshPeer.payloadKey, routeRevision: DirectV5DeliveryState.packetEpoch
            )
            if case .complete(let bundle) = result {
                envelopes.append(bundle.payload)
                completedCounters.append(attempt.counter)
            }
            try delivery.acknowledgeReplayPacket(attempt, for: routing.peerSendRoute)
        }
        XCTAssertEqual(envelopes, expectedEnvelopes)
        XCTAssertEqual(completedCounters, [1, 2])
        XCTAssertEqual(delivery.receipts.unconfirmed.map(\.wire), expectedEnvelopes)
        XCTAssertNil(delivery.pending)
        XCTAssertEqual(delivery.sent.map(\.counter), [0, 1, 2])
        XCTAssertTrue(delivery.isStructurallyValid(snapshot: snapshot, routing: routing))
    }

    func testRecoveredRouteCannotInventMissingPreviewEnvelopesOrDigests() throws {
        let pair = try Pair()
        let relayHost = "relay.example"
        let routing = try DirectV5MessagingActivationState.Routing(
            localReceiveRoute: RouteLeaseFixture().localRoute(host: relayHost),
            peerSendRoute: RouteLeaseFixture().localRoute(host: relayHost).peerSendRoute()
        )
        var snapshot = try pair.initiator.activationSnapshot(for: pair.proof)
        try pair.initiator.seal(Data([1])).state.copyDeliveryProgress(into: &snapshot)
        var old = DirectV5DeliveryState()
        old.sent = [.init(transactionID: UUID(), counter: 0, plaintextDigest: Data(count: 48))]
        let original = old
        XCTAssertTrue(old.isStructurallyValid(snapshot: snapshot, routing: routing))
        let checkpoint = DirectV5DeliveryReceipt.Checkpoint(counter: 0, envelopeDigest: Data(count: 48))
        for advertised in [nil, checkpoint] {
            XCTAssertThrowsError(try old.installRecoveredRoute(
                routing, peerCheckpoint: advertised, snapshot: snapshot, authorizedAt: Date(timeIntervalSince1970: 300_700)
            )) {
                XCTAssertEqual($0 as? DirectV5Delivery.Failure, .missingRecoveryEnvelope)
            }
            XCTAssertEqual(old, original)
        }
    }

    func testChecksEndpointSignatureBeforeOpeningAndRejectsInvalidGCM() throws {
        let pair = try Pair()
        let payload = Data([0x78])
        let original = try pair.initiator.seal(payload).wire
        var changed = try record(original)
        let ciphertext = try XCTUnwrap(changed["ciphertext"] as? String)
        var changedCiphertext = try XCTUnwrap(Data(base64Encoded: ciphertext))
        changedCiphertext[0] ^= 1
        changed["ciphertext"] = changedCiphertext.base64EncodedString()
        XCTAssertThrowsError(try pair.responder.open(canonical(changed))) {
            XCTAssertEqual($0 as? Session.Failure, .invalidEndpointSignature)
        }

        let signingBytes = try canonical([
            "purpose": "nw.direct-v5.application.endpoint",
            "header": try XCTUnwrap(changed["header"]),
            "nonce": try XCTUnwrap(changed["nonce"]),
            "ciphertext": changedCiphertext.base64EncodedString()
        ])
        changed["signature"] = try pair.initiatorEndpoint.sign(signingBytes).base64EncodedString()
        XCTAssertThrowsError(try pair.responder.open(canonical(changed))) {
            XCTAssertEqual($0 as? Session.Failure, .decryptionFailed)
        }
        XCTAssertEqual(try pair.responder.open(original).plaintext, payload)
    }

    func testRejectsOversizedAndNoncanonicalFrames() throws {
        let pair = try Pair()
        for payload in [Data(), Data(count: Session.maximumPlaintextBytes + 1)] {
            XCTAssertThrowsError(try pair.initiator.seal(payload)) {
                XCTAssertEqual($0 as? Session.Failure, .invalidPayload)
            }
        }

        let wire = try pair.initiator.seal(Data([0x01])).wire
        var extraField = try record(wire)
        extraField["unexpected"] = true
        var unpadded = try record(wire)
        let signature = try XCTUnwrap(unpadded["signature"] as? String)
        unpadded["signature"] = String(signature.dropLast())
        let malformed = [
            wire + Data([0x0A]), Data([0xEF, 0xBB, 0xBF]) + wire,
            Data("{\"header\":{},".utf8) + wire.dropFirst(),
            Data(count: Session.maximumWireBytes + 1), try canonical(extraField), try canonical(unpadded)
        ]
        for bytes in malformed {
            XCTAssertThrowsError(try pair.responder.open(bytes)) {
                XCTAssertEqual($0 as? Session.Failure, .invalidFrame)
            }
        }
    }

    func testRouteExchangeUsesInitialChainsAndAuthenticatesBothRoutes() async throws {
        let pair = try Pair()
        let relay = RelayServer(
            store: RelayStore(),
            opaqueRouteStore: OpaqueRouteRelayStoreV2(),
            configuration: RelayConfiguration(transport: .http, rendezvousTransportEnabled: true)
        )
        defer { relay.stop() }
        let started = expectation(description: "route exchange relay started")
        var boundPort: UInt16?
        relay.onEvent = { event in
            if case .started(let port) = event {
                boundPort = port
                started.fulfill()
            }
        }
        try relay.start(host: "127.0.0.1", port: 0)
        await fulfillment(of: [started], timeout: 5)
        let client = RelayClient(endpoint: RelayEndpoint(host: "127.0.0.1", port: try XCTUnwrap(boundPort), transport: .http))
        let expiresAt = UInt64(Date().timeIntervalSince1970) + 60

        XCTAssertThrowsError(try DirectV5RelayRouteExchange(session: pair.initiator, expiresAt: expiresAt, client: client)) {
            XCTAssertEqual($0 as? DirectV5RelayRouteExchange.Failure, .insecureRelay)
        }
        let advancedSession = try pair.initiator.seal(Data([1])).state
        XCTAssertThrowsError(try DirectV5RelayRouteExchange(
            session: advancedSession, expiresAt: expiresAt, client: client, allowInsecureLoopback: true
        )) {
            XCTAssertEqual($0 as? DirectV5RelayRouteExchange.Failure, .invalidSession)
        }

        let initiator = try DirectV5RelayRouteExchange(
            session: pair.initiator, expiresAt: expiresAt, client: client, allowInsecureLoopback: true
        )
        let responder = try DirectV5RelayRouteExchange(
            session: pair.responder, expiresAt: expiresAt, client: client, allowInsecureLoopback: true
        )
        for _ in 0..<3 {
            guard case .advanced = try await initiator.advance() else { return XCTFail("Expected outbound progress") }
        }
        guard case .waiting = try await initiator.advance() else { return XCTFail("Expected to wait for the peer grant") }
        for _ in 0..<3 {
            guard case .advanced = try await responder.advance() else { return XCTFail("Expected outbound progress") }
        }
        guard case .authenticated(let initiatorResult) = try await initiator.advance(),
              case .authenticated(let responderResult) = try await responder.advance() else {
            return XCTFail("Expected both routes to authenticate")
        }

        XCTAssertEqual(initiatorResult.invitationDigest, pair.proof.context.invitationDigest)
        XCTAssertEqual(initiatorResult.transcriptHash, responderResult.transcriptHash)
        XCTAssertEqual(initiatorResult.peerSendRoute.routeID, responderResult.localReceiveRoute.route.routeID)
        XCTAssertEqual(responderResult.peerSendRoute.routeID, initiatorResult.localReceiveRoute.route.routeID)
        XCTAssertNotEqual(initiatorResult.peerSendRoute.routeID, responderResult.peerSendRoute.routeID)
        XCTAssertEqual(initiatorResult.peerSendRoute.sendCapability, responderResult.localReceiveRoute.clientCapabilities.sendCapability)
        XCTAssertEqual(responderResult.peerSendRoute.payloadKey, initiatorResult.localReceiveRoute.payloadKey)
        XCTAssertEqual(initiatorResult.peerSendRoute.routeRevision, 0)
        XCTAssertEqual(initiatorResult.peerSendRoute.state, .active)
        XCTAssertTrue(Mirror(reflecting: initiatorResult).children.isEmpty)
        XCTAssertEqual(pair.initiator.sendCounter, 0)
        XCTAssertEqual(pair.responder.receiveCounter, 0)
    }

    private func record(_ bytes: Data) throws -> [String: Any] {
        try XCTUnwrap(JSONSerialization.jsonObject(with: bytes) as? [String: Any])
    }

    private func canonical(_ value: [String: Any]) throws -> Data {
        try NoctweaveCanonicalJSON.canonicalize(JSONSerialization.data(withJSONObject: value))
    }

    private struct RouteLeaseFixture {
        let capabilities: OpaqueRouteClientCapabilityMaterialV2
        let payloadKey = OpaqueRoutePayloadKeyV2.generate()
        let route: OpaqueReceiveRouteV2
        let renewed: OpaqueReceiveRouteV2

        init() throws {
            capabilities = try OpaqueRouteClientCapabilityMaterialV2()
            let issuedAt = Date(timeIntervalSince1970: 300_000)
            let lease = try OpaqueRouteLeaseV2(
                issuedAt: issuedAt, expiresAt: issuedAt.addingTimeInterval(DirectV5RouteLeaseControl.duration),
                policy: OpaqueRoutePolicyV2(paddingBucket: .bytes4096, retentionBucket: .oneHour, quotaBucket: .packets64)
            )
            let create = try capabilities.makeCreateRequest(lease: lease, idempotencyKey: .generate())
            route = try OpaqueReceiveRouteV2.creating(
                from: create, presentedRenewCapability: capabilities.renewCapability, existing: nil,
                confidentialTransport: true, receivedAt: issuedAt
            )
            let renewedAt = issuedAt.addingTimeInterval(600)
            let renewal = try capabilities.makeRenewRequest(
                current: route, newExpiry: renewedAt.addingTimeInterval(DirectV5RouteLeaseControl.duration),
                authorizedAt: renewedAt, idempotencyKey: .generate()
            )
            renewed = try route.applyingRenewal(
                renewal, presentedCapability: capabilities.renewCapability, confidentialTransport: true, receivedAt: renewedAt
            )
        }

        func localRoute(host: String) throws -> LocalOpaqueReceiveRouteV2 {
            try LocalOpaqueReceiveRouteV2(
                relay: RelayEndpoint(host: host, port: 443, useTLS: true, transport: .http),
                route: route, clientCapabilities: capabilities, payloadKey: payloadKey
            )
        }
    }

    private struct Pair {
        let initiatorEndpoint: MLDSAKeyPair
        let responderEndpoint: MLDSAKeyPair
        let proof: Bootstrap.AuthenticatedResult
        let initiator: Session.State
        let responder: Session.State

        init() throws {
            let initiatorAuthority = try MLDSAAlgorithm.mlDsa87.generateKeyPair()
            let responderAuthority = try MLDSAAlgorithm.mlDsa87.generateKeyPair()
            initiatorEndpoint = try MLDSAAlgorithm.mlDsa87.generateKeyPair()
            responderEndpoint = try MLDSAAlgorithm.mlDsa87.generateKeyPair()
            let context = try Bootstrap.Context(
                invitationDigest: Data(repeating: 0x3F, count: 48),
                relationshipId: UUID(),
                conversationId: UUID(),
                initiatorAuthorityKey: initiatorAuthority.publicKeyData,
                responderAuthorityKey: responderAuthority.publicKeyData
            )
            let offer = try Bootstrap.createOffer(context: context, authority: initiatorAuthority, endpoint: initiatorEndpoint)
            let answer = try Bootstrap.answerOffer(
                offer.offer, context: context, authority: responderAuthority, endpoint: responderEndpoint
            )
            let finish = try offer.state.finishOffer(answer.answer)
            let confirmation = try answer.state.confirmFinish(finish.finish)
            proof = try finish.state.acceptConfirmation(confirmation.confirmation)
            initiator = try Session.start(proof, localEndpoint: initiatorEndpoint)
            responder = try Session.start(confirmation.result, localEndpoint: responderEndpoint)
        }
    }
}
