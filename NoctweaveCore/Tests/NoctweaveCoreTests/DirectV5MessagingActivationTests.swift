import CryptoKit
import Foundation
import XCTest
@testable import NoctweaveCore

final class DirectV5MessagingActivationTests: XCTestCase {
    private typealias ActivationError = DirectV5MessagingActivationError

    func testInitiatorStagesReceiptAndActiveChainsInOneAnchoredWrite() async throws {
        let fixture = StoreFixture()
        defer { fixture.cleanup() }
        let store = fixture.store()
        let handshake = try Handshake()
        let initial = try ClientState(displayName: "Direct v5")
        let initialJSON = try record(NoctweaveCoder.encode(initial, sortedKeys: true))
        XCTAssertNil(initialJSON["directV5MessagingState"])
        try await store.save(initial, replacing: nil)
        _ = try await store.reserveDirectV5Bootstrap(context: handshake.initiator.context, role: .initiator)
        let before = try XCTUnwrap(fixture.anchor.load()?.current?.generation)
        let oldCiphertext = try Data(contentsOf: fixture.fileURL)

        let receipt = try await store.stageDirectV5MessagingSession(
            handshake.initiator, session: handshake.initiatorState, confirmationAppend: nil
        )
        XCTAssertEqual(try fixture.anchor.load()?.current?.generation, before + 1)
        let reopened = fixture.store()
        let loaded = try await reopened.load()
        let saved = try XCTUnwrap(loaded)
        XCTAssertTrue(saved.activeDirectV5Relationships.isEmpty)
        let session = try XCTUnwrap(saved.directV5MessagingState.sessions.first)
        XCTAssertEqual(session.status, .active)
        XCTAssertNil(session.confirmationAppendDigest)
        XCTAssertEqual(session.invitationDigest, handshake.initiator.context.invitationDigest)
        XCTAssertEqual(saved.directV5BootstrapJournal.entries.first?.receipt, receipt)
        XCTAssertEqual(session.snapshot.transcriptHash, receipt.transcriptHash)
        XCTAssertEqual(session.snapshot.sendCounter, 0)
        XCTAssertEqual(session.snapshot.receiveCounter, 0)
        XCTAssertEqual(session.snapshot.sendChain.count, 48)
        XCTAssertEqual(session.snapshot.receiveChain.count, 48)
        XCTAssertEqual(session.snapshot.localEndpointSecretKey.count, 4896)
        XCTAssertTrue(Mirror(reflecting: session.snapshot).children.isEmpty)

        var changed = saved
        changed.directV5MessagingState = DirectV5MessagingActivationState()
        do {
            try await store.save(changed, replacing: saved)
            XCTFail("Expected the generic writer to reject removal of an activation")
        } catch {
            XCTAssertEqual(error as? ActivationError, .unauthorizedMutation)
        }

        var missingReceipt = try record(NoctweaveCoder.encode(saved, sortedKeys: true))
        missingReceipt.removeValue(forKey: "directV5BootstrapJournal")
        let orphaned = try JSONSerialization.data(withJSONObject: missingReceipt)
        XCTAssertThrowsError(try NoctweaveCoder.decode(ClientState.self, from: orphaned))

        try oldCiphertext.write(to: fixture.fileURL, options: .atomic)
        do {
            _ = try await reopened.load()
            XCTFail("Expected the independent anchor to reject state before activation")
        } catch {
            XCTAssertEqual(error as? ClientStateStoreError, .rollbackDetected)
        }
    }

    func testRelationshipListContainsOnlyOwnedInstalledMetadata() async throws {
        let fixture = StoreFixture()
        defer { fixture.cleanup() }
        let store = fixture.store()
        let handshake = try Handshake()
        let endpoint = try await installInitialRoutes(store: store, handshake: handshake)
        let loaded = try await fixture.store().load()
        let saved = try XCTUnwrap(loaded)
        XCTAssertEqual(saved.activeDirectV5Relationships, [DirectV5RelationshipSummary(
            relationshipID: handshake.initiator.context.relationshipId,
            conversationID: handshake.initiator.context.conversationId,
            relay: endpoint
        )])
        let summary = try XCTUnwrap(saved.activeDirectV5Relationships.first)
        let json = try record(NoctweaveCoder.encode(summary, sortedKeys: true))
        XCTAssertEqual(Set(json.keys), ["relationshipID", "conversationID", "relay"])
        let relay = try XCTUnwrap(json["relay"] as? [String: Any])
        XCTAssertEqual(Set(relay.keys), ["host", "port", "transport", "useTLS",
                                        "tlsCertificateFingerprintSHA256", "directorySigningPublicKey"])
        XCTAssertTrue(relay["tlsCertificateFingerprintSHA256"] is NSNull)
        XCTAssertTrue(relay["directorySigningPublicKey"] is NSNull)

        var switched = saved
        _ = try switched.addPersona(displayName: "Separate local owner")
        try await store.save(switched, replacing: saved)
        let active = try await fixture.store().load()
        XCTAssertEqual(active?.activeDirectV5Relationships, [])
    }

    func testResponderRequiresExactAppendAndLiveReservationToActivate() async throws {
        let fixture = StoreFixture()
        defer { fixture.cleanup() }
        let store = fixture.store()
        let handshake = try Handshake()
        try await store.save(try ClientState(displayName: "Responder"), replacing: nil)
        _ = try await store.reserveDirectV5Bootstrap(context: handshake.responder.context, role: .responder)
        let confirmation = try handshake.confirmationAppend()
        let resealed = try handshake.confirmationAppend()
        let reopened = fixture.store()

        do {
            _ = try await reopened.stageDirectV5MessagingSession(
                handshake.responder, session: handshake.responderState, confirmationAppend: confirmation
            )
            XCTFail("Expected a reopened store to lack the live reservation")
        } catch {
            XCTAssertEqual(error as? ActivationError, .liveReservationRequired)
        }
        let receipt = try await store.stageDirectV5MessagingSession(
            handshake.responder, session: handshake.responderState, confirmationAppend: confirmation
        )
        XCTAssertEqual(receipt.outboundConfirmation, handshake.responder.outboundConfirmation)
        let staged = try await reopened.load()
        XCTAssertEqual(staged?.directV5MessagingState.sessions.first?.status, .awaitingConfirmationPublication)
        let stagedGeneration = try fixture.anchor.load()?.current?.generation
        _ = try await store.stageDirectV5MessagingSession(
            handshake.responder, session: handshake.responderState, confirmationAppend: confirmation
        )
        XCTAssertEqual(try fixture.anchor.load()?.current?.generation, stagedGeneration)

        do {
            try await store.activateDirectV5MessagingSession(handshake.responder, acceptedAppend: resealed)
            XCTFail("Expected a separately sealed confirmation to differ from the staged append")
        } catch {
            XCTAssertEqual(error as? ActivationError, .conflictingActivation)
        }
        do {
            try await reopened.activateDirectV5MessagingSession(handshake.responder, acceptedAppend: confirmation)
            XCTFail("Expected a reopened store to lack publication authority")
        } catch {
            XCTAssertEqual(error as? ActivationError, .liveReservationRequired)
        }
        let inactive = try await reopened.load()
        XCTAssertEqual(inactive?.directV5MessagingState.sessions.first?.status, .awaitingConfirmationPublication)
        XCTAssertEqual(try fixture.anchor.load()?.current?.generation, stagedGeneration)

        try await store.activateDirectV5MessagingSession(handshake.responder, acceptedAppend: confirmation)
        let activeGeneration = try fixture.anchor.load()?.current?.generation
        try await store.activateDirectV5MessagingSession(handshake.responder, acceptedAppend: confirmation)
        XCTAssertEqual(try fixture.anchor.load()?.current?.generation, activeGeneration)
        let active = try await reopened.load()
        XCTAssertEqual(active?.directV5MessagingState.sessions.first?.status, .active)
    }

    func testStageRejectsDifferentProofOrAdvancedChainsAndSuspensionRevokesPendingAuthority() async throws {
        let fixture = StoreFixture()
        defer { fixture.cleanup() }
        let store = fixture.store()
        let handshake = try Handshake()
        let another = try Handshake()
        let confirmation = try handshake.confirmationAppend()
        let advanced = try handshake.responderState.seal(Data([1])).state
        try await store.save(try ClientState(displayName: "Bound session"), replacing: nil)
        _ = try await store.reserveDirectV5Bootstrap(context: handshake.responder.context, role: .responder)

        for session in [another.responderState, advanced] {
            do {
                _ = try await store.stageDirectV5MessagingSession(handshake.responder, session: session, confirmationAppend: confirmation)
                XCTFail("Expected activation to require the initial chains of this proof")
            } catch {
                XCTAssertEqual(error as? ActivationError, .invalidSnapshot)
            }
        }
        let reserved = try await store.load()
        XCTAssertNil(reserved?.directV5BootstrapJournal.entries.first?.receipt)
        XCTAssertTrue(try XCTUnwrap(reserved).directV5MessagingState.isEmpty)
        _ = try await store.stageDirectV5MessagingSession(
            handshake.responder, session: handshake.responderState, confirmationAppend: confirmation
        )
        _ = try await store.suspendForLocalTransition()
        do {
            try await store.activateDirectV5MessagingSession(handshake.responder, acceptedAppend: confirmation)
            XCTFail("Expected a suspended store to lose publication authority")
        } catch {
            XCTAssertEqual(error as? ActivationError, .liveReservationRequired)
        }
        let reopened = try await fixture.store().load()
        XCTAssertEqual(reopened?.directV5MessagingState.sessions.first?.status, .awaitingConfirmationPublication)
    }

    func testRetentionGapRequiresPageAtTheReportedFloor() async throws {
        let fixture = StoreFixture()
        defer { fixture.cleanup() }
        let store = fixture.store()
        let handshake = try Handshake()
        let endpoint = try await installInitialRoutes(store: store, handshake: handshake)
        let relationshipID = handshake.initiator.context.relationshipId
        let initial = try await store.directV5DeliveryEntry(relationshipID: relationshipID, endpoint: endpoint, requires: .neither)
        let route = try XCTUnwrap(initial.routing?.localReceiveRoute)
        let cursor = OpaqueRouteCursorV2(rawValue: Data(repeating: 1, count: NoctweaveOpaqueRouteRelayStoreV2.cursorBytes))
        let digest = Data(repeating: 2, count: NoctweaveOpaqueRoutesV2.digestBytes)
        func emptyPage(start: UInt64, floor: UInt64) -> OpaqueRouteSyncResponseV2 {
            .init(packets: [], startsAfterSequence: start, startsAfterRecordDigest: digest,
                  nextSequence: start, nextRecordDigest: digest, highWatermarkSequence: start,
                  retentionFloorSequence: floor, nextCursor: cursor, highWatermark: cursor, retentionFloor: cursor, hasMore: false)
        }

        let incoherent = emptyPage(start: 2, floor: 1)
        XCTAssertTrue(incoherent.isStructurallyValid)
        do {
            _ = try await store.commitDirectV5ReceivePage(incoherent, after: route, relationshipID: relationshipID, endpoint: endpoint)
            XCTFail("A page starting after its retention floor cannot freeze the route")
        } catch DirectV5Delivery.Failure.invalidRelayResponse {}
        let unchanged = try await store.directV5DeliveryEntry(relationshipID: relationshipID, endpoint: endpoint, requires: .neither)
        XCTAssertEqual(unchanged, initial)

        do {
            _ = try await store.commitDirectV5ReceivePage(emptyPage(start: 1, floor: 1), after: route,
                                                        relationshipID: relationshipID, endpoint: endpoint)
            XCTFail("A coherent retention gap must be reported before accepting more packets")
        } catch DirectV5Delivery.Failure.routeGap {}
        let frozen = try await fixture.store().directV5DeliveryEntry(relationshipID: relationshipID, endpoint: endpoint, requires: .neither)
        XCTAssertEqual(frozen.recoveryEligibility(at: Date()), .retentionLoss)
        XCTAssertEqual(frozen.routing?.localReceiveRoute.committedCursor, route.committedCursor)
        XCTAssertEqual(frozen.snapshot.receiveCounter, initial.snapshot.receiveCounter)
    }

    func testAbandonmentAnchorsProofAndRouteIDsBeforeFreshAttempt() async throws {
        let fixture = StoreFixture()
        defer { fixture.cleanup() }
        let store = fixture.store()
        let handshake = try Handshake()
        let endpoint = try await installInitialRoutes(store: store, handshake: handshake)
        let relationshipID = handshake.initiator.context.relationshipId
        _ = try await store.enqueueDirectV5Delivery(Data("retained outbound".utf8), transactionID: UUID(),
                                                    relationshipID: relationshipID, endpoint: endpoint)
        let issue = UInt64(Date().timeIntervalSince1970)
        let at = Date(timeIntervalSince1970: TimeInterval(issue))
        try await store.updateDirectV5Delivery(relationshipID: relationshipID, endpoint: endpoint, requires: .neither) { entry, routing, _ in
            entry.routing = try DirectV5RelayPairingTests.expiredRouting(routing, at: at)
        }
        let predecessor = try await store.directV5DeliveryEntry(relationshipID: relationshipID, endpoint: endpoint, requires: .neither)
        let material = try await store.directV5RouteRecoveryMaterial(relationshipID: relationshipID, endpoint: endpoint, at: at)
        let invitation = try DirectV5RouteRecovery.createInvitation(
            session: material.session, context: material.context, issuedAt: issue, expiresAt: issue + 60, allowInsecureLoopback: true
        )
        let reserved = try await store.reserveDirectV5RouteRecovery(invitation, relationshipID: relationshipID, at: at)
        let carrier = try invitation.carrier(for: .initiator)
        try await store.recordDirectV5RecoveryRegistration(
            carrier.registrationRequest, invitation: invitation, relationshipID: relationshipID, at: at
        )
        let provision = try await store.prepareDirectV5RecoveryProvisioning(invitation: invitation, relationshipID: relationshipID, at: at)
        let localRoute = try createdRecoveryRoute(provision, endpoint: endpoint, at: at)
        let oldGrant = try DirectV5RouteRecovery.createGrant(
            session: material.session, invitation: invitation, route: localRoute.peerSendRoute(), checkpoint: nil, at: at
        )
        let oldAppend = try carrier.seal(oldGrant.wire, recoveryStage: .initiatorRecoveryGrant)
        do {
            _ = try await store.abandonExpiredDirectV5RouteRecovery(relationshipID: relationshipID, endpoint: endpoint, at: at)
            XCTFail("A live reservation cannot be abandoned")
        } catch DirectV5RouteRecoveryExchange.Failure.abandonmentUnavailable {}

        let expired = Date(timeIntervalSince1970: TimeInterval(issue + 60))
        let proof = try await store.abandonExpiredDirectV5RouteRecovery(
            relationshipID: relationshipID, endpoint: endpoint, invitationWire: invitation.wire, at: expired
        )
        let opened = try DirectV5RouteRecovery.openAbandonment(proof, session: handshake.responderState, expectedSender: .initiator)
        XCTAssertEqual(opened.invitationDigest, invitation.digest)
        let reopened = fixture.store()
        let abandoned = try await reopened.directV5DeliveryEntry(relationshipID: relationshipID, endpoint: endpoint, requires: .neither)
        XCTAssertEqual(abandoned.routing, predecessor.routing)
        XCTAssertEqual(abandoned.snapshot, predecessor.snapshot)
        XCTAssertEqual(abandoned.delivery, predecessor.delivery)
        XCTAssertNil(abandoned.recovery)
        XCTAssertTrue(abandoned.hasAbandonedRecoveryPendingRetry)
        XCTAssertEqual(abandoned.abandonedRecoveries.first?.freshRouteIDs, reserved.freshRouteIDs)
        XCTAssertTrue(Set(reserved.freshRouteIDs).isSubset(of: Set(abandoned.usedRouteIDs)))
        let repeated = try await reopened.abandonExpiredDirectV5RouteRecovery(relationshipID: relationshipID, endpoint: endpoint, at: expired)
        XCTAssertEqual(repeated, proof)

        do {
            _ = try await reopened.reserveDirectV5RouteRecovery(invitation, relationshipID: relationshipID, at: at)
            XCTFail("A clock rollback cannot reopen an abandoned invitation")
        } catch DirectV5RouteRecovery.Failure.invalidContext {}

        let fresh = try DirectV5RouteRecovery.createInvitation(
            session: material.session, context: material.context, issuedAt: issue + 60, expiresAt: issue + 120,
            allowInsecureLoopback: true
        )
        let freshReservation = try await reopened.reserveDirectV5RouteRecovery(fresh, relationshipID: relationshipID, at: expired)
        XCTAssertEqual(freshReservation.context, reserved.context)
        XCTAssertTrue(Set(freshReservation.freshRouteIDs).isDisjoint(with: reserved.freshRouteIDs))
        let exported = try await fixture.store().exportDirectV5RouteRecoveryAbandonment(relationshipID: relationshipID, endpoint: endpoint)
        XCTAssertEqual(exported, proof)
        do {
            _ = try await reopened.abandonExpiredDirectV5RouteRecovery(
                relationshipID: relationshipID, endpoint: endpoint, invitationWire: invitation.wire, at: expired
            )
            XCTFail("An old invitation file cannot abandon the fresh reservation")
        } catch DirectV5RouteRecovery.Failure.invalidAbandonment {}

        let crossed = try DirectV5RouteRecovery.createAbandonment(session: handshake.responderState, invitationDigest: invitation.digest)
        try await reopened.acceptDirectV5RouteRecoveryAbandonment(crossed.wire, relationshipID: relationshipID, endpoint: endpoint, at: expired)
        do {
            try await reopened.stageDirectV5RecoveryRoute(
                localRoute, grant: oldGrant, append: oldAppend, invitation: invitation, relationshipID: relationshipID, at: at
            )
            XCTFail("A late route creation result cannot stage a grant in the replacement reservation")
        } catch DirectV5RouteRecovery.Failure.invalidInvitation {}
        let unchanged = try await reopened.directV5RouteRecoveryReservation(relationshipID: relationshipID)
        XCTAssertEqual(unchanged, freshReservation)
    }

    func testPeerInvitationThatWasNeverReservedCanBeAbandonedAfterExpiry() async throws {
        let fixture = StoreFixture()
        defer { fixture.cleanup() }
        let store = fixture.store()
        let handshake = try Handshake()
        let endpoint = try await installInitialRoutes(store: store, handshake: handshake)
        let relationshipID = handshake.initiator.context.relationshipId
        let now = Date()
        let issue = UInt64(now.timeIntervalSince1970) - 60
        let material = try await store.directV5RouteRecoveryMaterial(relationshipID: relationshipID, endpoint: endpoint, at: now)
        let invitation = try DirectV5RouteRecovery.createInvitation(
            session: handshake.responderState, context: material.context, issuedAt: issue, expiresAt: issue + 60,
            allowInsecureLoopback: true
        )
        let before = try await store.directV5DeliveryEntry(relationshipID: relationshipID, endpoint: endpoint, requires: .neither)
        XCTAssertNil(before.recovery)
        XCTAssertTrue(before.routing?.peerSendRoute.isUsable(at: now) == true)
        let proof = try await store.abandonExpiredDirectV5RouteRecovery(
            relationshipID: relationshipID, endpoint: endpoint, invitationWire: invitation.wire, allowInsecureLoopback: true, at: now
        )
        let verified = try DirectV5RouteRecovery.openAbandonment(proof, session: handshake.responderState, expectedSender: .initiator)
        XCTAssertEqual(verified.invitationDigest, invitation.digest)
        let reopened = fixture.store()
        let exact = try await reopened.abandonExpiredDirectV5RouteRecovery(
            relationshipID: relationshipID, endpoint: endpoint, invitationWire: invitation.wire, allowInsecureLoopback: true, at: now
        )
        XCTAssertEqual(exact, proof)
        let after = try await reopened.directV5DeliveryEntry(relationshipID: relationshipID, endpoint: endpoint, requires: .neither)
        XCTAssertNil(after.recovery)
        XCTAssertEqual(after.routing, before.routing)
        XCTAssertEqual(after.snapshot, before.snapshot)
        XCTAssertEqual(after.abandonedRecoveries.count, 1)
        XCTAssertEqual(after.abandonedRecoveries.first?.invitationDigest, invitation.digest)
    }

    func testPeerAbandonmentClearsOnlyTheExpiredReservationEvenWithLocalGrant() async throws {
        let fixture = StoreFixture()
        defer { fixture.cleanup() }
        let store = fixture.store()
        let handshake = try Handshake()
        let endpoint = try await installInitialRoutes(store: store, handshake: handshake)
        let relationshipID = handshake.initiator.context.relationshipId
        let issue = UInt64(Date().timeIntervalSince1970)
        let at = Date(timeIntervalSince1970: TimeInterval(issue))
        try await store.updateDirectV5Delivery(relationshipID: relationshipID, endpoint: endpoint, requires: .neither) { entry, routing, _ in
            entry.routing = try DirectV5RelayPairingTests.expiredRouting(routing, at: at)
        }
        let material = try await store.directV5RouteRecoveryMaterial(relationshipID: relationshipID, endpoint: endpoint, at: at)
        let invitation = try DirectV5RouteRecovery.createInvitation(
            session: handshake.responderState, context: material.context, issuedAt: issue, expiresAt: issue + 60,
            allowInsecureLoopback: true
        )
        _ = try await store.reserveDirectV5RouteRecovery(invitation, relationshipID: relationshipID, at: at)
        let carrier = try invitation.carrier(for: .initiator)
        try await store.recordDirectV5RecoveryRegistration(
            carrier.registrationRequest, invitation: invitation, relationshipID: relationshipID, at: at
        )
        let provision = try await store.prepareDirectV5RecoveryProvisioning(invitation: invitation, relationshipID: relationshipID, at: at)
        let local = try createdRecoveryRoute(provision, endpoint: endpoint, at: at)
        let grant = try DirectV5RouteRecovery.createGrant(
            session: material.session, invitation: invitation, route: local.peerSendRoute(), checkpoint: nil, at: at
        )
        let append = try carrier.seal(grant.wire, recoveryStage: .initiatorRecoveryGrant)
        try await store.stageDirectV5RecoveryRoute(
            local, grant: grant, append: append, invitation: invitation, relationshipID: relationshipID, at: at
        )
        let proof = try DirectV5RouteRecovery.createAbandonment(session: handshake.responderState, invitationDigest: invitation.digest)
        do {
            try await store.acceptDirectV5RouteRecoveryAbandonment(proof.wire, relationshipID: relationshipID, endpoint: endpoint, at: at)
            XCTFail("Peer proof cannot clear a live reservation")
        } catch DirectV5RouteRecovery.Failure.invalidAbandonment {}

        let expired = Date(timeIntervalSince1970: TimeInterval(issue + 60))
        do {
            _ = try await store.abandonExpiredDirectV5RouteRecovery(relationshipID: relationshipID, endpoint: endpoint, at: expired)
            XCTFail("A locally staged grant rules out issuing proof")
        } catch DirectV5RouteRecoveryExchange.Failure.abandonmentUnavailable {}

        let reopened = fixture.store()
        let ownRole = try DirectV5RouteRecovery.createAbandonment(session: material.session, invitationDigest: invitation.digest)
        do {
            try await reopened.acceptDirectV5RouteRecoveryAbandonment(ownRole.wire, relationshipID: relationshipID, endpoint: endpoint, at: expired)
            XCTFail("Cannot import a certificate signed by the local role")
        } catch DirectV5RouteRecovery.Failure.invalidAbandonment {}
        let before = try await reopened.directV5DeliveryEntry(relationshipID: relationshipID, endpoint: endpoint, requires: .neither)
        XCTAssertEqual(before.recovery?.localGrant?.wire, grant.wire)
        try await reopened.acceptDirectV5RouteRecoveryAbandonment(proof.wire, relationshipID: relationshipID, endpoint: endpoint, at: expired)
        try await reopened.acceptDirectV5RouteRecoveryAbandonment(proof.wire, relationshipID: relationshipID, endpoint: endpoint, at: expired)
        let after = try await reopened.directV5DeliveryEntry(relationshipID: relationshipID, endpoint: endpoint, requires: .neither)
        XCTAssertNil(after.recovery)
        XCTAssertEqual(after.abandonedRecoveries.count, 1)
        XCTAssertNil(after.abandonedRecoveries.first?.localProof)
        XCTAssertEqual(after.snapshot, before.snapshot)
        XCTAssertEqual(after.routing, before.routing)
        do {
            _ = try await reopened.abandonExpiredDirectV5RouteRecovery(
                relationshipID: relationshipID, endpoint: endpoint, invitationWire: invitation.wire,
                allowInsecureLoopback: true, at: expired
            )
            XCTFail("A peer-cleared attempt might have had a local grant and cannot issue another certificate")
        } catch DirectV5RouteRecoveryExchange.Failure.abandonmentUnavailable {}
    }

    func testReplacementReadinessRequiresCredentialsDisjointFromPriorRoutes() async throws {
        let fixture = StoreFixture()
        defer { fixture.cleanup() }
        let store = fixture.store()
        let handshake = try Handshake()
        let endpoint = try await installInitialRoutes(store: store, handshake: handshake)
        let relationshipID = handshake.initiator.context.relationshipId
        let now = Date(timeIntervalSince1970: floor(Date().timeIntervalSince1970))
        try await store.updateDirectV5Delivery(relationshipID: relationshipID, endpoint: endpoint, requires: .neither) { entry, routing, _ in
            entry.routing = try DirectV5RelayPairingTests.expiredRouting(routing, at: now)
        }

        func reserve(at date: Date) async throws -> DirectV5RouteRecovery.Invitation {
            let material = try await store.directV5RouteRecoveryMaterial(relationshipID: relationshipID, endpoint: endpoint, at: date)
            let issue = UInt64(date.timeIntervalSince1970)
            let invitation = try DirectV5RouteRecovery.createInvitation(
                session: material.session, context: material.context, issuedAt: issue, expiresAt: issue + 60, allowInsecureLoopback: true
            )
            _ = try await store.reserveDirectV5RouteRecovery(invitation, relationshipID: relationshipID, at: date)
            return invitation
        }

        func publishLocalGrant(_ invitation: DirectV5RouteRecovery.Invitation, at date: Date) async throws -> DirectV5RouteRecovery.Grant {
            let carrier = try invitation.carrier(for: .initiator)
            try await store.recordDirectV5RecoveryRegistration(
                carrier.registrationRequest, invitation: invitation, relationshipID: relationshipID, at: date
            )
            let provision = try await store.prepareDirectV5RecoveryProvisioning(invitation: invitation, relationshipID: relationshipID, at: date)
            let route = try createdRecoveryRoute(provision, endpoint: endpoint, at: date)
            let grant = try DirectV5RouteRecovery.createGrant(
                session: handshake.initiatorState, invitation: invitation, route: route.peerSendRoute(), checkpoint: nil, at: date
            )
            let append = try carrier.seal(grant.wire, recoveryStage: .initiatorRecoveryGrant)
            try await store.stageDirectV5RecoveryRoute(route, grant: grant, append: append, invitation: invitation, relationshipID: relationshipID, at: date)
            try await store.recordDirectV5RecoveryGrantPublication(append, invitation: invitation, relationshipID: relationshipID, at: date)
            return grant
        }

        func stageReadiness(
            _ invitation: DirectV5RouteRecovery.Invitation, local: DirectV5RouteRecovery.Grant, at date: Date,
            payloadKey: OpaqueRoutePayloadKeyV2 = .generate()
        ) async throws -> (DirectV5RouteRecovery.Pair, AppendRendezvousTransportV2Request) {
            let prepared = try DirectV5RelayRouteExchange.prepareRoute(routeID: invitation.routeID(for: .responder), issuedAt: date)
            let freshRoute = try createdRecoveryRoute(prepared, endpoint: endpoint, at: date).peerSendRoute()
            let peerRoute = try OpaqueSendRouteV2(
                routeID: freshRoute.routeID, relay: freshRoute.relay, sendCapability: freshRoute.sendCapability, payloadKey: payloadKey,
                routeRevision: 0, policy: freshRoute.policy, validFrom: freshRoute.validFrom, expiresAt: freshRoute.expiresAt,
                state: .active, testedAt: freshRoute.testedAt
            )
            let peer = try DirectV5RouteRecovery.createGrant(
                session: handshake.responderState, invitation: invitation, route: peerRoute, checkpoint: nil, at: date
            )
            let pair = try DirectV5RouteRecovery.preparePair(invitation: invitation, initiator: local, responder: peer)
            let ready = try DirectV5RouteRecovery.createReady(session: handshake.initiatorState, pair: pair)
            let append = try invitation.carrier(for: .initiator).seal(ready.wire, recoveryStage: .initiatorRecoveryReady)
            try await store.stageDirectV5RecoveryReadiness(pair: pair, localReady: ready, append: append, invitation: invitation,
                                                         relationshipID: relationshipID, at: date)
            return (pair, append)
        }

        let original = try await store.directV5DeliveryEntry(relationshipID: relationshipID, endpoint: endpoint, requires: .neither)
        let originalRoute = try XCTUnwrap(original.routing?.peerSendRoute)
        let abandoned = try await reserve(at: now)
        let retryDate = now.addingTimeInterval(60)
        _ = try await store.abandonExpiredDirectV5RouteRecovery(relationshipID: relationshipID, endpoint: endpoint, at: retryDate)
        let retry = try await reserve(at: retryDate)
        let local = try await publishLocalGrant(retry, at: retryDate)
        let beforeRetryReadiness = try await store.directV5RouteRecoveryReservation(relationshipID: relationshipID)
        for rawValue in [originalRoute.sendCapability.rawValue, abandoned.routeID(for: .initiator).rawValue] {
            do {
                _ = try await stageReadiness(retry, local: local, at: retryDate, payloadKey: .init(rawValue: rawValue))
                XCTFail("Expected reused credential bytes to leave readiness unanchored")
            } catch DirectV5RouteRecovery.Failure.invalidGrant {}
            let afterRejectedReadiness = try await store.directV5RouteRecoveryReservation(relationshipID: relationshipID)
            XCTAssertEqual(afterRejectedReadiness, beforeRetryReadiness)
        }

        let (pair, append) = try await stageReadiness(retry, local: local, at: retryDate)
        try await store.recordDirectV5RecoveryReadyPublication(append, invitation: retry, relationshipID: relationshipID, at: retryDate)
        let peerReady = try DirectV5RouteRecovery.createReady(session: handshake.responderState, pair: pair)
        let installed = try await store.installDirectV5RecoveredRouting(peerReady: peerReady, pair: pair, invitation: retry,
                                                                       relationshipID: relationshipID, at: retryDate)
        XCTAssertTrue(installed)

        let followingDate = retryDate.addingTimeInterval(1)
        try await store.updateDirectV5Delivery(relationshipID: relationshipID, endpoint: endpoint, requires: .neither) { entry, routing, _ in
            entry.routing = try DirectV5RelayPairingTests.expiredRouting(routing, at: followingDate)
        }
        let following = try await reserve(at: followingDate)
        let followingLocal = try await publishLocalGrant(following, at: followingDate)
        let beforeFollowingReadiness = try await store.directV5RouteRecoveryReservation(relationshipID: relationshipID)
        do {
            _ = try await stageReadiness(following, local: followingLocal, at: followingDate,
                                         payloadKey: .init(rawValue: originalRoute.routeID.rawValue))
            XCTFail("Expected a retired route ID to leave readiness unanchored")
        } catch DirectV5RouteRecovery.Failure.invalidGrant {}
        let afterFollowingReadiness = try await store.directV5RouteRecoveryReservation(relationshipID: relationshipID)
        XCTAssertEqual(afterFollowingReadiness, beforeFollowingReadiness)
    }

    func testExpiredRecoveryContinuesFromExactAnchoredReadinessAfterRestart() async throws {
        try await assertRecoveryContinuesFromExactAnchoredReadiness(rewindAfterLeaseExpiry: false)
    }

    func testContinuationCannotReactivateARecordedExpiredPairAfterClockRewind() async throws {
        try await assertRecoveryContinuesFromExactAnchoredReadiness(rewindAfterLeaseExpiry: true)
    }

    private func assertRecoveryContinuesFromExactAnchoredReadiness(rewindAfterLeaseExpiry: Bool) async throws {
        let fixture = StoreFixture()
        defer { fixture.cleanup() }
        let store = fixture.store()
        let handshake = try Handshake()
        let endpoint = try await installInitialRoutes(store: store, handshake: handshake)
        let relationshipID = handshake.initiator.context.relationshipId
        let live = try await store.directV5RouteRecoveryMaterial(relationshipID: relationshipID, endpoint: endpoint)
        XCTAssertEqual(live.eligibility, .peerInvitationOnly)

        let issue = UInt64(Date().timeIntervalSince1970)
        let at = Date(timeIntervalSince1970: TimeInterval(issue))
        try await store.updateDirectV5Delivery(relationshipID: relationshipID, endpoint: endpoint, requires: .neither) { entry, routing, _ in
            entry.routing = try DirectV5RelayPairingTests.expiredRouting(routing, at: at)
        }
        let predecessor = try await store.directV5DeliveryEntry(relationshipID: relationshipID, endpoint: endpoint, requires: .neither)
        let material = try await store.directV5RouteRecoveryMaterial(relationshipID: relationshipID, endpoint: endpoint, at: at)
        let otherRelay = RelayEndpoint(host: "relay.example", port: 443, useTLS: true, transport: .http)
        do {
            _ = try await store.directV5RouteRecoveryMaterial(relationshipID: relationshipID, endpoint: otherRelay, at: at)
            XCTFail("Expected recovery material to require the committed relay")
        } catch DirectV5RouteRecovery.Failure.invalidContext {}
        let offRelayContext = DirectV5RouteRecovery.Context(
            recoveryGeneration: material.context.recoveryGeneration, relay: otherRelay,
            initiatorPreviousRouteID: material.context.initiatorPreviousRouteID,
            responderPreviousRouteID: material.context.responderPreviousRouteID
        )
        let offRelayInvitation = try DirectV5RouteRecovery.createInvitation(
            session: handshake.responderState, context: offRelayContext, issuedAt: issue, expiresAt: issue + 300
        )
        do {
            _ = try await store.reserveDirectV5RouteRecovery(offRelayInvitation, relationshipID: relationshipID, at: at)
            XCTFail("Expected a peer-signed invitation for another HTTPS relay to leave recovery unreserved")
        } catch DirectV5RouteRecovery.Failure.invalidContext {}
        let unreserved = try await store.directV5RouteRecoveryReservation(relationshipID: relationshipID)
        XCTAssertNil(unreserved)

        let current = try await store.load()
        var previewState = try XCTUnwrap(current)
        var previewEntry = predecessor
        previewEntry.recovery = .init(invitation: offRelayInvitation, localCheckpoint: nil)
        previewState.directV5MessagingState.replaceDeliveryEntry(previewEntry, at: 0)
        let decoded = try NoctweaveCoder.decode(ClientState.self, from: NoctweaveCoder.encode(previewState))
        let decodedEntry = try XCTUnwrap(decoded.directV5MessagingState.sessions.first)
        XCTAssertEqual(decodedEntry, previewEntry)
        XCTAssertThrowsError(try decodedEntry.recoveryContext(relay: otherRelay)) {
            XCTAssertEqual($0 as? DirectV5RouteRecovery.Failure, .invalidContext)
        }

        func invitation() throws -> DirectV5RouteRecovery.Invitation {
            try DirectV5RouteRecovery.createInvitation(
                session: material.session, context: material.context, issuedAt: issue, expiresAt: issue + 300,
                allowInsecureLoopback: true
            )
        }
        let selected = try invitation()
        let alternative = try invitation()
        _ = try await store.reserveDirectV5RouteRecovery(selected, relationshipID: relationshipID, at: at)
        let reopened = fixture.store()
        let savedReservation = try await reopened.directV5RouteRecoveryReservation(relationshipID: relationshipID)
        XCTAssertEqual(savedReservation?.invitationWire, selected.wire)
        do {
            _ = try await reopened.reserveDirectV5RouteRecovery(alternative, relationshipID: relationshipID, at: at)
            XCTFail("Expected a second signed invitation to conflict with the anchored recovery")
        } catch DirectV5Delivery.Failure.recoveryInProgress {}

        let carrier = try selected.carrier(for: .initiator)
        try await reopened.recordDirectV5RecoveryRegistration(carrier.registrationRequest, invitation: selected, relationshipID: relationshipID, at: at)
        let provision = try await reopened.prepareDirectV5RecoveryProvisioning(invitation: selected, relationshipID: relationshipID, at: at)
        let provisioningRetry = try await fixture.store().prepareDirectV5RecoveryProvisioning(
            invitation: selected, relationshipID: relationshipID, at: at
        )
        XCTAssertEqual(provisioningRetry, provision)
        let local = try createdRecoveryRoute(provision, endpoint: endpoint, at: at)
        let localGrant = try DirectV5RouteRecovery.createGrant(
            session: material.session, invitation: selected, route: local.peerSendRoute(), checkpoint: nil, at: at
        )
        let grantAppend = try carrier.seal(localGrant.wire, recoveryStage: .initiatorRecoveryGrant)
        try await reopened.stageDirectV5RecoveryRoute(
            local, grant: localGrant, append: grantAppend, invitation: selected, relationshipID: relationshipID, at: at
        )
        let expired = Date(timeIntervalSince1970: TimeInterval(issue + 300))
        let grantOnly = try await fixture.store().directV5RecoveryContinuationMaterial(
            relationshipID: relationshipID, endpoint: endpoint, at: expired
        )
        XCTAssertEqual(grantOnly.localGrantWire, localGrant.wire)
        XCTAssertNil(grantOnly.localReadyWire)
        try await reopened.recordDirectV5RecoveryGrantPublication(grantAppend, invitation: selected, relationshipID: relationshipID, at: at)

        let peer = try createdRecoveryRoute(
            DirectV5RelayRouteExchange.prepareRoute(routeID: selected.routeID(for: .responder), issuedAt: at), endpoint: endpoint, at: at
        )
        let peerGrant = try DirectV5RouteRecovery.createGrant(
            session: handshake.responderState, invitation: selected, route: peer.peerSendRoute(), checkpoint: nil, at: at
        )
        let pair = try DirectV5RouteRecovery.preparePair(invitation: selected, initiator: localGrant, responder: peerGrant)
        let localReady = try DirectV5RouteRecovery.createReady(session: material.session, pair: pair)
        let readinessAppend = try carrier.seal(localReady.wire, recoveryStage: .initiatorRecoveryReady)
        try await reopened.stageDirectV5RecoveryReadiness(
            pair: pair, localReady: localReady, append: readinessAppend, invitation: selected, relationshipID: relationshipID, at: at
        )
        let peerReady = try DirectV5RouteRecovery.createReady(session: handshake.responderState, pair: pair)
        let installed = try await reopened.installDirectV5RecoveredRouting(
            peerReady: peerReady, pair: pair, invitation: selected, relationshipID: relationshipID, at: at
        )
        XCTAssertFalse(installed)
        let persisted = try await fixture.store().directV5DeliveryEntry(relationshipID: relationshipID, endpoint: endpoint, requires: .neither)
        XCTAssertEqual(persisted.routing, predecessor.routing)
        XCTAssertEqual(persisted.snapshot, predecessor.snapshot)
        XCTAssertEqual(persisted.recovery?.readiness?.append, readinessAppend)
        XCTAssertEqual(persisted.recovery?.readiness?.peerReadyWire, peerReady.wire)
        XCTAssertNil(persisted.completedRecovery)

        let contradicted = try DirectV5RouteRecovery.createAbandonment(session: handshake.responderState, invitationDigest: selected.digest)
        do {
            try await fixture.store().acceptDirectV5RouteRecoveryAbandonment(
                contradicted.wire, relationshipID: relationshipID, endpoint: endpoint, at: expired
            )
            XCTFail("A peer signature cannot contradict the peer grant already anchored in readiness")
        } catch DirectV5RouteRecovery.Failure.invalidAbandonment {}

        do {
            try await fixture.store().recordDirectV5RecoveryReadyPublication(
                readinessAppend, invitation: selected, relationshipID: relationshipID, at: expired
            )
            XCTFail("Expected expired readiness to retain its unresolved prior route binding")
        } catch DirectV5RouteRecovery.Failure.invalidInvitation {}
        let unresolved = try await fixture.store().directV5RouteRecoveryReservation(relationshipID: relationshipID)
        XCTAssertEqual(unresolved, persisted.recovery)

        let continuation = try await fixture.store().directV5RecoveryContinuationMaterial(
            relationshipID: relationshipID, endpoint: endpoint, at: expired
        )
        XCTAssertEqual(continuation.expiresAt, issue + 300)
        let anchored = try DirectV5RouteRecovery.openAnchoredInvitation(
            continuation.invitationWire, session: continuation.session, expected: continuation.context,
            expectedSender: continuation.invitationSender, expectedDigest: continuation.invitationDigest,
            expiresAt: continuation.expiresAt, at: expired, allowInsecureLoopback: true
        )
        let localReceipt = try DirectV5RouteRecovery.createReadyReceipt(session: material.session, peerReady: peerReady)
        let peerReceipt = try DirectV5RouteRecovery.createReadyReceipt(session: handshake.responderState, peerReady: localReady)
        let observationTime = rewindAfterLeaseExpiry ? pair.initiator.route.expiresAt : expired
        let prepared = try await fixture.store().stageDirectV5RecoveryContinuation(
            pair: pair, localReady: localReady, peerReady: nil, localReceipt: localReceipt, peerReceipt: nil,
            invitation: anchored.invitation, relationshipID: relationshipID, at: observationTime
        )
        XCTAssertEqual(prepared, .advanced)
        let staged = try await fixture.store().directV5RecoveryContinuationMaterial(
            relationshipID: relationshipID, endpoint: endpoint, at: expired
        )
        XCTAssertEqual(staged.localReadyReceiptWire, localReceipt.wire)
        XCTAssertEqual(staged.localReadyWire, localReady.wire)
        XCTAssertEqual(staged.peerReadyWire, peerReady.wire)
        XCTAssertFalse(staged.isInstalled)

        let forkedPeerRoute = try createdRecoveryRoute(
            DirectV5RelayRouteExchange.prepareRoute(routeID: selected.routeID(for: .responder), issuedAt: at), endpoint: endpoint, at: at
        )
        let forkedGrant = try DirectV5RouteRecovery.createGrant(
            session: handshake.responderState, invitation: selected, route: forkedPeerRoute.peerSendRoute(), checkpoint: nil, at: at
        )
        let forkedPair = try DirectV5RouteRecovery.preparePair(invitation: selected, initiator: localGrant, responder: forkedGrant)
        let forkedLocalReady = try DirectV5RouteRecovery.createReady(session: material.session, pair: forkedPair)
        let forkedReceipt = try DirectV5RouteRecovery.createReadyReceipt(session: handshake.responderState, peerReady: forkedLocalReady)
        do {
            _ = try await fixture.store().stageDirectV5RecoveryContinuation(
                pair: pair, localReady: localReady, peerReady: nil, localReceipt: nil, peerReceipt: forkedReceipt,
                invitation: anchored.invitation, relationshipID: relationshipID, at: expired
            )
            XCTFail("Expected receipt of an alternative route pair to leave installation pending")
        } catch DirectV5RouteRecovery.Failure.invalidReady {}

        let completed = try await fixture.store().stageDirectV5RecoveryContinuation(
            pair: pair, localReady: localReady, peerReady: nil, localReceipt: nil, peerReceipt: peerReceipt,
            invitation: anchored.invitation, relationshipID: relationshipID, at: expired
        )
        XCTAssertEqual(completed, rewindAfterLeaseExpiry ? .replacementRequired : .installed)
        let installedEntry = try await fixture.store().directV5DeliveryEntry(relationshipID: relationshipID, endpoint: endpoint, requires: .neither)
        XCTAssertEqual(installedEntry.snapshot, predecessor.snapshot)
        XCTAssertEqual(installedEntry.replacementRequired, rewindAfterLeaseExpiry)
        XCTAssertNil(installedEntry.recovery)
        XCTAssertEqual(installedEntry.routing?.localReceiveRoute, local)
        XCTAssertEqual(installedEntry.routing?.peerSendRoute, peerGrant.route)
        XCTAssertEqual(installedEntry.completedRecovery?.continuationProof?.peerReadyReceiptWire, peerReceipt.wire)
        let installedMaterial = try await fixture.store().directV5RecoveryContinuationMaterial(
            relationshipID: relationshipID, endpoint: endpoint, at: expired
        )
        XCTAssertTrue(installedMaterial.isInstalled)
        XCTAssertEqual(installedMaterial.localGrantWire, localGrant.wire)
        XCTAssertEqual(installedMaterial.localReadyWire, localReady.wire)
        XCTAssertEqual(installedMaterial.localReadyReceiptWire, localReceipt.wire)
    }

    private func createdRecoveryRoute(
        _ prepared: DirectV5RelayRouteExchange.PreparedRoute, endpoint: RelayEndpoint, at now: Date
    ) throws -> LocalOpaqueReceiveRouteV2 {
        let route = try OpaqueReceiveRouteV2.creating(
            from: prepared.request.request, presentedRenewCapability: prepared.request.renewCapability, existing: nil,
            confidentialTransport: true, receivedAt: now
        )
        return try DirectV5RelayRouteExchange.acceptCreatedRoute(route, prepared: prepared, relay: endpoint)
    }

    private func installInitialRoutes(store: ClientStateStore, handshake: Handshake) async throws -> RelayEndpoint {
        let relay = RelayServer(
            store: RelayStore(), opaqueRouteStore: OpaqueRouteRelayStoreV2(),
            configuration: RelayConfiguration(transport: .http, rendezvousTransportEnabled: true)
        )
        defer { relay.stop() }
        let started = expectation(description: "initial route relay started")
        var port: UInt16?
        relay.onEvent = { event in
            if case .started(let startedPort) = event {
                port = startedPort
                started.fulfill()
            }
        }
        try relay.start(host: "127.0.0.1", port: 0)
        await fulfillment(of: [started], timeout: 5)
        let endpoint = RelayEndpoint(host: "127.0.0.1", port: try XCTUnwrap(port), transport: .http)
        let client = RelayClient(endpoint: endpoint)
        let expires = UInt64(Date().timeIntervalSince1970) + 60
        let initiator = try DirectV5RelayRouteExchange(
            session: handshake.initiatorState, expiresAt: expires, client: client, allowInsecureLoopback: true
        )
        let responder = try DirectV5RelayRouteExchange(
            session: handshake.responderState, expiresAt: expires, client: client, allowInsecureLoopback: true
        )
        try await store.save(try ClientState(displayName: "Bound session"), replacing: nil)
        _ = try await store.reserveDirectV5Bootstrap(context: handshake.initiator.context, role: .initiator)
        _ = try await store.stageDirectV5MessagingSession(handshake.initiator, session: handshake.initiatorState, confirmationAppend: nil)
        for _ in 0..<10 {
            _ = try await responder.advance()
            if case .authenticated(let routes) = try await initiator.advance() {
                try await store.installDirectV5Routing(routes)
                return endpoint
            }
        }
        throw DirectV5Delivery.Failure.sessionUnavailable
    }

    private func record(_ bytes: Data) throws -> [String: Any] {
        try XCTUnwrap(JSONSerialization.jsonObject(with: bytes) as? [String: Any])
    }

    private struct Handshake {
        let initiator: DirectV5Bootstrap.AuthenticatedResult
        let responder: DirectV5Bootstrap.AuthenticatedResult
        let initiatorState: DirectV5MessageSession.State
        let responderState: DirectV5MessageSession.State
        let carrier: DirectV5RelayCarrier

        init() throws {
            let initiatorAuthority = try MLDSAAlgorithm.mlDsa87.generateKeyPair()
            let responderAuthority = try MLDSAAlgorithm.mlDsa87.generateKeyPair()
            let initiatorEndpoint = try MLDSAAlgorithm.mlDsa87.generateKeyPair()
            let responderEndpoint = try MLDSAAlgorithm.mlDsa87.generateKeyPair()
            let now = UInt64(Date().timeIntervalSince1970)
            let invitation = try DirectV5Invitation.create(
                initiatorAuthorityKey: initiatorAuthority.publicKeyData, responderAuthorityKey: responderAuthority.publicKeyData,
                issuedAt: now, expiresAt: now + 120
            )
            let context = try DirectV5Invitation.authenticate(
                invitation.bytes, expectedDigest: invitation.digest,
                initiatorAuthorityKey: initiatorAuthority.publicKeyData, responderAuthorityKey: responderAuthority.publicKeyData,
                now: now
            )
            let offer = try DirectV5Bootstrap.createOffer(context: context, authority: initiatorAuthority, endpoint: initiatorEndpoint)
            let answer = try DirectV5Bootstrap.answerOffer(
                offer.offer, context: context, authority: responderAuthority, endpoint: responderEndpoint
            )
            let finish = try offer.state.finishOffer(answer.answer)
            let confirmation = try answer.state.confirmFinish(finish.finish)
            responder = confirmation.result
            initiator = try finish.state.acceptConfirmation(confirmation.confirmation)
            initiatorState = try DirectV5MessageSession.start(initiator, localEndpoint: initiatorEndpoint)
            responderState = try DirectV5MessageSession.start(responder, localEndpoint: responderEndpoint)
            carrier = try DirectV5RelayCarrier(
                invitationDigest: context.invitationDigest,
                expiresAt: now + 120,
                secret: SymmetricKey(size: .bits256).dataRepresentation,
                role: .responder
            )
        }

        func confirmationAppend() throws -> AppendRendezvousTransportV2Request {
            try carrier.seal(XCTUnwrap(responder.outboundConfirmation), stage: .confirmation)
        }
    }

    private struct StoreFixture {
        let anchor = VolatileClientStateRollbackAnchorStore()
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)

        var fileURL: URL { directory.appendingPathComponent("state.json") }

        func store() -> ClientStateStore {
            ClientStateStore(fileURL: fileURL, encryptionKey: SymmetricKey(data: Data(repeating: 0x61, count: 32)),
                             rollbackAnchorStore: anchor)
        }

        func cleanup() { try? FileManager.default.removeItem(at: directory) }
    }
}
