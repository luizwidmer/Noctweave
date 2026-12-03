import CryptoKit
import Foundation
import XCTest
@testable import NoctweaveCore

final class DirectV5BootstrapJournalTests: XCTestCase {
    func testVerifiedReceiptSurvivesReopenAndRetriesWithExactConfirmation() async throws {
        let fixture = StoreFixture()
        defer { fixture.cleanup() }
        let store = fixture.store()
        let initial = try ClientState(displayName: "Journal")
        try await store.save(initial, replacing: nil)
        let parties = try BootstrapParties()
        let exchange = try parties.authenticate()

        do {
            _ = try await store.recordDirectV5Bootstrap(exchange.responder)
            XCTFail("Expected an anchored reservation")
        } catch {
            XCTAssertEqual(error as? DirectV5BootstrapJournalError, .reservationMissing)
        }
        let reservation = try await store.reserveDirectV5Bootstrap(context: parties.context, role: .responder)
        XCTAssertEqual(reservation.invitationDigest, parties.context.invitationDigest)
        XCTAssertEqual(reservation.relationshipID, parties.context.relationshipId)
        XCTAssertEqual(reservation.conversationID, parties.context.conversationId)
        XCTAssertEqual(reservation.role, .responder)

        do {
            _ = try await store.recordDirectV5Bootstrap(exchange.initiator)
            XCTFail("Expected local role mismatch")
        } catch {
            XCTAssertEqual(error as? DirectV5BootstrapJournalError, .reservationConflict)
        }
        let replacementParties = try BootstrapParties(
            invitationDigest: parties.context.invitationDigest,
            relationshipID: parties.context.relationshipId,
            conversationID: parties.context.conversationId
        )
        let replacement = try replacementParties.authenticate()
        do {
            _ = try await store.recordDirectV5Bootstrap(replacement.responder)
            XCTFail("Expected an authenticated proof under different authority pins to be rejected")
        } catch {
            XCTAssertEqual(error as? DirectV5BootstrapJournalError, .reservationConflict)
        }
        let receipt = try await store.recordDirectV5Bootstrap(exchange.responder)
        XCTAssertEqual(receipt.outboundConfirmation, exchange.confirmation)
        XCTAssertEqual(receipt.transcriptHash, exchange.responder.transcriptHash)
        XCTAssertEqual(receipt.profile, DirectV5Bootstrap.profile)
        XCTAssertEqual(receipt.generation, DirectV5Bootstrap.generation)

        let reopened = fixture.store()
        let generation = try fixture.anchor.load()?.current?.generation
        let repeated = try await reopened.recordDirectV5Bootstrap(exchange.responder)
        XCTAssertEqual(repeated, receipt)
        XCTAssertEqual(try fixture.anchor.load()?.current?.generation, generation)
        let loaded = try await reopened.load()
        let entry = try XCTUnwrap(loaded?.directV5BootstrapJournal.entries.first)
        XCTAssertEqual(entry.reservation, reservation)
        XCTAssertEqual(entry.receipt, receipt)
        let encoded = try NoctweaveCoder.encode(receipt, sortedKeys: true)
        let json = try XCTUnwrap(JSONSerialization.jsonObject(with: encoded) as? [String: Any])
        XCTAssertEqual(Set(json.keys), ["transcriptHash", "generation", "profile", "outboundConfirmation"])

        let otherExchange = try parties.authenticate()
        do {
            _ = try await reopened.recordDirectV5Bootstrap(otherExchange.responder)
            XCTFail("Expected a different authenticated transcript to be rejected")
        } catch {
            XCTAssertEqual(error as? DirectV5BootstrapJournalError, .conflictingReceipt)
        }
    }

    func testLegacyEncodingIsUnchangedAndGenericWritesCannotRestoreOldAuthority() async throws {
        let source = StoreFixture()
        let target = StoreFixture()
        defer {
            source.cleanup()
            target.cleanup()
        }
        let store = source.store()
        let legacy = try ClientState(displayName: "Legacy")
        let encoded = try NoctweaveCoder.encode(legacy, sortedKeys: true)
        let fields = try XCTUnwrap(JSONSerialization.jsonObject(with: encoded) as? [String: Any])
        XCTAssertNil(fields["directV5BootstrapJournal"])
        let decoded = try NoctweaveCoder.decode(ClientState.self, from: encoded)
        XCTAssertEqual(try NoctweaveCoder.encode(decoded, sortedKeys: true), encoded)

        try await store.save(decoded, replacing: nil)
        let olderCiphertext = try Data(contentsOf: source.fileURL)
        let context = try reservationContext(0)
        _ = try await store.reserveDirectV5Bootstrap(context: context, role: .initiator)
        let loaded = try await store.load()
        let current = try XCTUnwrap(loaded)
        let imported = try NoctweaveCoder.decode(
            ClientState.self,
            from: NoctweaveCoder.encode(current, sortedKeys: true)
        )

        do {
            try await store.save(decoded, replacing: current)
            XCTFail("Expected a re-committed old snapshot to preserve the journal")
        } catch {
            XCTAssertEqual(error as? DirectV5BootstrapJournalError, .unauthorizedMutation)
        }
        let empty = target.store()
        do {
            try await empty.save(imported, replacing: imported)
            XCTFail("Expected a fresh store to reject imported journal authority")
        } catch {
            XCTAssertEqual(error as? DirectV5BootstrapJournalError, .unauthorizedMutation)
        }
        let uninitialized = try await empty.load()
        XCTAssertNil(uninitialized)
        try await store.save(current, replacing: imported)

        try olderCiphertext.write(to: source.fileURL, options: .atomic)
        do {
            _ = try await source.store().load()
            XCTFail("Expected the independent anchor to reject an older ciphertext")
        } catch {
            XCTAssertEqual(error as? ClientStateStoreError, .rollbackDetected)
        }
    }

    func testConcurrentStoresReserveOnlyOnce() async throws {
        let fixture = StoreFixture()
        defer { fixture.cleanup() }
        let first = fixture.store()
        let second = fixture.store()
        try await first.save(try ClientState(displayName: "Shared"), replacing: nil)
        let context = try reservationContext(0)
        let successes = try await withThrowingTaskGroup(of: Bool.self) { group in
            for store in [first, second] {
                group.addTask {
                    do {
                        _ = try await store.reserveDirectV5Bootstrap(context: context, role: .initiator)
                        return true
                    } catch DirectV5BootstrapJournalError.alreadyReserved {
                        return false
                    } catch ClientStateStoreError.concurrentUpdate {
                        return false
                    }
                }
            }
            var count = 0
            for try await success in group where success { count += 1 }
            return count
        }
        XCTAssertEqual(successes, 1)
        let loaded = try await fixture.store().load()
        XCTAssertEqual(loaded?.directV5BootstrapJournal.entries.count, 1)
        do {
            _ = try await fixture.store().reserveDirectV5Bootstrap(context: context, role: .initiator)
            XCTFail("Expected a persisted reservation to stay terminal across reopen")
        } catch {
            XCTAssertEqual(error as? DirectV5BootstrapJournalError, .alreadyReserved)
        }
    }

    func testCapacityAndAuthorityReuseNeverEvictReservations() throws {
        var journal = DirectV5BootstrapJournal()
        let first = try reservationContext(0)
        for index in 0..<DirectV5BootstrapJournal.maximumEntries {
            _ = try journal.reserve(context: reservationContext(index), role: .initiator)
        }
        let snapshot = journal
        XCTAssertThrowsError(try journal.reserve(context: first, role: .responder)) {
            XCTAssertEqual($0 as? DirectV5BootstrapJournalError, .reservationConflict)
        }
        XCTAssertThrowsError(try journal.reserve(
            context: reservationContext(DirectV5BootstrapJournal.maximumEntries),
            role: .initiator
        )) {
            XCTAssertEqual($0 as? DirectV5BootstrapJournalError, .capacityExceeded)
        }
        let reusedAuthority = try DirectV5Bootstrap.Context(
            invitationDigest: Data(repeating: 0xcc, count: 48),
            relationshipId: UUID(),
            conversationId: UUID(),
            initiatorAuthorityKey: first.responderAuthorityKey,
            responderAuthorityKey: Data(repeating: 0xdd, count: 2_592)
        )
        XCTAssertThrowsError(try journal.reserve(context: reusedAuthority, role: .initiator)) {
            XCTAssertEqual($0 as? DirectV5BootstrapJournalError, .reservationConflict)
        }
        XCTAssertEqual(journal, snapshot)
    }

    func testLegacyPairwiseIdentifiersRemainUnavailableAcrossPersonas() async throws {
        let fixture = StoreFixture()
        defer { fixture.cleanup() }
        let store = fixture.store()
        let legacyRelationship = try makeLegacyRelationship()
        var initial = try ClientState(displayName: "Legacy")
        try initial.updateActivePersona { try $0.upsert(relationship: legacyRelationship) }
        _ = try initial.addPersona(displayName: "Fresh persona")
        try await store.save(initial, replacing: nil)
        let legacyConversationID = try XCTUnwrap(UUID(uuidString: legacyRelationship.conversationID))
        for context in [
            try reservationContext(0, relationshipID: legacyRelationship.id),
            try reservationContext(1, conversationID: legacyConversationID)
        ] {
            do {
                _ = try await store.reserveDirectV5Bootstrap(context: context, role: .initiator)
                XCTFail("Expected an existing legacy identifier to be rejected")
            } catch {
                XCTAssertEqual(error as? DirectV5BootstrapJournalError, .legacyIdentifierConflict)
            }
        }
        let loaded = try await store.load()
        XCTAssertEqual(loaded?.directV5BootstrapJournal.entries.count, 0)
        XCTAssertEqual(loaded?.personas.first?.relationships.first, legacyRelationship)

        let fresh = try reservationContext(2)
        _ = try await store.reserveDirectV5Bootstrap(context: fresh, role: .initiator)
        let reserved = try await store.load()
        XCTAssertEqual(reserved?.directV5BootstrapJournal.entries.count, 1)
        XCTAssertEqual(reserved?.directV5BootstrapJournal.legacyIdentifiers,
                       [legacyRelationship.id, legacyConversationID])
        do {
            try await store.preserveDirectV5LegacyIdentifiers(additionalIdentifiers: [fresh.relationshipId])
            XCTFail("Expected legacy capture to reject an established v5 identifier")
        } catch {
            XCTAssertEqual(error as? DirectV5BootstrapJournalError, .legacyIdentifierConflict)
        }
        let unchanged = try await store.load()
        XCTAssertEqual(unchanged?.directV5BootstrapJournal, reserved?.directV5BootstrapJournal)
    }

    func testCapturedLegacyIdentifiersSurviveRemovalReopenAndRejectOlderState() async throws {
        let fixture = StoreFixture()
        defer { fixture.cleanup() }
        let store = fixture.store()
        let relationship = try makeLegacyRelationship()
        let conversationID = try XCTUnwrap(UUID(uuidString: relationship.conversationID))
        let pendingRelationshipID = UUID()
        let expectedIDs: Set<UUID> = [relationship.id, conversationID, pendingRelationshipID]
        var initial = try ClientState(displayName: "Legacy pairing")
        try initial.updateActivePersona { try $0.upsert(relationship: relationship) }
        try await store.save(initial, replacing: nil)
        let oldCiphertext = try Data(contentsOf: fixture.fileURL)

        try await store.preserveDirectV5LegacyIdentifiers(additionalIdentifiers: [pendingRelationshipID])
        let loaded = try await store.load()
        let captured = try XCTUnwrap(loaded)
        XCTAssertTrue(captured.directV5BootstrapJournal.entries.isEmpty)
        XCTAssertEqual(captured.directV5BootstrapJournal.legacyIdentifiers, expectedIDs)
        let generation = try fixture.anchor.load()?.current?.generation
        try await store.preserveDirectV5LegacyIdentifiers(additionalIdentifiers: [pendingRelationshipID])
        XCTAssertEqual(try fixture.anchor.load()?.current?.generation, generation)

        do {
            try await store.save(initial, replacing: captured)
            XCTFail("Expected the generic writer to preserve the legacy identifier tombstones")
        } catch {
            XCTAssertEqual(error as? DirectV5BootstrapJournalError, .unauthorizedMutation)
        }

        var edited = captured
        try edited.updateActivePersona { $0.relationships.removeAll() }
        try await store.save(edited, replacing: captured)
        let reopened = fixture.store()
        let reopenedState = try await reopened.load()
        XCTAssertTrue(try XCTUnwrap(reopenedState).legacyPairwiseIdentifiers.isEmpty)
        XCTAssertEqual(reopenedState?.directV5BootstrapJournal.legacyIdentifiers, expectedIDs)
        for (index, id) in expectedIDs.enumerated() {
            do {
                _ = try await reopened.reserveDirectV5Bootstrap(
                    context: reservationContext(index, conversationID: id), role: .initiator
                )
                XCTFail("Expected each retired identifier to remain unavailable")
            } catch {
                XCTAssertEqual(error as? DirectV5BootstrapJournalError, .legacyIdentifierConflict)
            }
        }

        try oldCiphertext.write(to: fixture.fileURL, options: .atomic)
        do {
            _ = try await reopened.load()
            XCTFail("Expected the rollback anchor to reject the pre-capture snapshot")
        } catch {
            XCTAssertEqual(error as? ClientStateStoreError, .rollbackDetected)
        }
    }

    func testLegacyIdentifierEncodingIsOptionalCanonicalAndBounded() throws {
        let oldJournal = Data("{\"entries\":[]}".utf8)
        var journal = try NoctweaveCoder.decode(DirectV5BootstrapJournal.self, from: oldJournal)
        XCTAssertEqual(try NoctweaveCoder.encode(journal, sortedKeys: true), oldJournal)
        let first = try XCTUnwrap(UUID(uuidString: "A0000000-0000-0000-0000-000000000001"))
        let second = try XCTUnwrap(UUID(uuidString: "B0000000-0000-0000-0000-000000000002"))
        try journal.preserveLegacyIdentifiers([second, first])
        let encoded = try NoctweaveCoder.encode(journal, sortedKeys: true)
        let object = try XCTUnwrap(JSONSerialization.jsonObject(with: encoded) as? [String: Any])
        XCTAssertEqual(object["legacyIdentifiers"] as? [String], [first.uuidString, second.uuidString])
        XCTAssertEqual(try NoctweaveCoder.decode(DirectV5BootstrapJournal.self, from: encoded), journal)

        let invalid: [[String]] = [
            [], [first.uuidString, first.uuidString], [second.uuidString, first.uuidString], [first.uuidString.lowercased()],
            Array(repeating: first.uuidString, count: DirectV5BootstrapJournal.maximumLegacyIdentifiers + 1)
        ]
        for identifiers in invalid {
            let bytes = try JSONSerialization.data(withJSONObject: ["entries": [], "legacyIdentifiers": identifiers])
            XCTAssertThrowsError(try NoctweaveCoder.decode(DirectV5BootstrapJournal.self, from: bytes))
        }
    }

    private func reservationContext(
        _ index: Int,
        relationshipID: UUID = UUID(),
        conversationID: UUID = UUID()
    ) throws -> DirectV5Bootstrap.Context {
        let seed = Data([UInt8(truncatingIfNeeded: index >> 8), UInt8(truncatingIfNeeded: index)])
        return try DirectV5Bootstrap.Context(
            invitationDigest: seed + Data(repeating: 0, count: 46),
            relationshipId: relationshipID,
            conversationId: conversationID,
            initiatorAuthorityKey: seed + Data(repeating: 1, count: 2_590),
            responderAuthorityKey: seed + Data(repeating: 2, count: 2_590)
        )
    }

    private func makeLegacyRelationship() throws -> PairwiseRelationshipV2 {
        let date = Date(timeIntervalSince1970: 1_700_000_000)
        func participant(_ host: String) throws -> PreparedContactParticipantV2 {
            let pending = try PendingContactParticipantV2.prepare(
                relationshipPseudonym: host,
                relay: RelayEndpoint(host: host, port: 443, useTLS: true, transport: .websocket),
                createdAt: date
            )
            let route = try OpaqueReceiveRouteV2.creating(
                from: pending.routeCreateRequest,
                presentedRenewCapability: pending.clientCapabilities.renewCapability,
                existing: nil,
                confidentialTransport: true,
                receivedAt: date
            )
            return try pending.activate(createdRoute: route)
        }
        let offer = try ContactPairingHandshakeV2.makeOffer(createdAt: date, expiresAt: date.addingTimeInterval(300))
        var pending = offer.pending
        var ledger = RendezvousRedemptionLedgerV2()
        return try ContactPairingHandshakeV2.establish(
            pendingOffer: &pending,
            invitation: offer.invitation,
            offerer: participant("offerer.offline.invalid"),
            responder: participant("responder.offline.invalid"),
            ledger: &ledger,
            at: date.addingTimeInterval(1)
        ).offererRelationship
    }

    private struct StoreFixture {
        let anchor = VolatileClientStateRollbackAnchorStore()
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)

        var fileURL: URL { directory.appendingPathComponent("state.json") }

        func store() -> ClientStateStore {
            ClientStateStore(
                fileURL: fileURL,
                encryptionKey: SymmetricKey(data: Data(repeating: 0x61, count: 32)),
                rollbackAnchorStore: anchor
            )
        }

        func cleanup() { try? FileManager.default.removeItem(at: directory) }
    }

    private struct BootstrapParties {
        let initiatorAuthority: MLDSAKeyPair
        let initiatorEndpoint: MLDSAKeyPair
        let responderAuthority: MLDSAKeyPair
        let responderEndpoint: MLDSAKeyPair
        let context: DirectV5Bootstrap.Context

        init(
            invitationDigest: Data = Data(repeating: 0x88, count: 48),
            relationshipID: UUID = UUID(),
            conversationID: UUID = UUID()
        ) throws {
            initiatorAuthority = try MLDSAAlgorithm.mlDsa87.generateKeyPair()
            initiatorEndpoint = try MLDSAAlgorithm.mlDsa87.generateKeyPair()
            responderAuthority = try MLDSAAlgorithm.mlDsa87.generateKeyPair()
            responderEndpoint = try MLDSAAlgorithm.mlDsa87.generateKeyPair()
            context = try DirectV5Bootstrap.Context(
                invitationDigest: invitationDigest,
                relationshipId: relationshipID,
                conversationId: conversationID,
                initiatorAuthorityKey: initiatorAuthority.publicKeyData,
                responderAuthorityKey: responderAuthority.publicKeyData
            )
        }

        func authenticate() throws -> (
            initiator: DirectV5Bootstrap.AuthenticatedResult,
            responder: DirectV5Bootstrap.AuthenticatedResult,
            confirmation: Data
        ) {
            let offer = try DirectV5Bootstrap.createOffer(
                context: context, authority: initiatorAuthority, endpoint: initiatorEndpoint
            )
            let answer = try DirectV5Bootstrap.answerOffer(
                offer.offer, context: context, authority: responderAuthority, endpoint: responderEndpoint
            )
            let finish = try offer.state.finishOffer(answer.answer)
            let reply = try answer.state.confirmFinish(finish.finish)
            let result = try finish.state.acceptConfirmation(reply.confirmation)
            return (result, reply.result, reply.confirmation)
        }
    }
}
