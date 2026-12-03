#if DEBUG && (os(macOS) || os(Linux))
import Foundation
import XCTest
@testable import NoctweaveCore

final class NoctweaveCLIRetirementTests: XCTestCase {
    func testDefaultCLIReadsLegacyHistoryWithoutResumingRestoredWork() async throws {
        let executable = try cliExecutable()
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(
            at: directory, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700]
        )
        defer { try? FileManager.default.removeItem(at: directory) }
        let stateURL = directory.appendingPathComponent("client-state.json")
        let invitationURL = directory.appendingPathComponent("invitation.share")
        let historyURL = directory.appendingPathComponent("history.json")
        let state = try await restoredState(at: stateURL, invitationURL: invitationURL)
        let originalState = try Data(contentsOf: stateURL)
        let originalInvitation = try Data(contentsOf: invitationURL)
        let sharedOptions = ["--state", stateURL.path, "--plaintext", "true"]
        let relationship = ["--relationship", state.relationshipID.uuidString]

        for retired in [
            ["pair-accept", "--invitation-file", invitationURL.path],
            ["retry-deliveries"] + relationship,
            ["maintain", "--all", "true"],
            ["sync"] + relationship,
        ] {
            let result = try invoke(executable, retired + sharedOptions)
            XCTAssertNotEqual(result.status, 0)
            XCTAssertTrue(result.output.contains("is unavailable with Direct v5 enforced."))
        }

        let archived = try invoke(executable, ["history", "--out", historyURL.path] + relationship + sharedOptions)
        XCTAssertEqual(archived.status, 0, archived.output)
        XCTAssertFalse(archived.output.contains("confirmed v4 message"))
        let history = try JSONDecoder().decode(History.self, from: Data(contentsOf: historyURL))
        XCTAssertEqual(history.relationshipID, state.relationshipID)
        XCTAssertEqual(history.events.map(\.id), [state.confirmedEventID])
        XCTAssertEqual(history.events.map(\.text), ["confirmed v4 message"])
        XCTAssertEqual(
            try FileManager.default.attributesOfItem(atPath: historyURL.path)[.posixPermissions] as? NSNumber,
            NSNumber(value: 0o600)
        )
        XCTAssertEqual(try Data(contentsOf: stateURL), originalState)
        XCTAssertEqual(try Data(contentsOf: invitationURL), originalInvitation)
    }

    func testPublicHeadlessClientsKeepLegacyStateReadOnly() async throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(
            at: directory, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700]
        )
        defer { try? FileManager.default.removeItem(at: directory) }
        let stateURL = directory.appendingPathComponent("client-state.json")
        let fixture = try await restoredState(
            at: stateURL,
            invitationURL: directory.appendingPathComponent("invitation.share")
        )
        let originalBytes = try Data(contentsOf: stateURL)
        let store = ClientStateStore(fileURL: stateURL, protection: .insecurePlaintextForTesting)
        let loaded = try await store.load()
        let state = try XCTUnwrap(loaded)
        let opened = try await HeadlessMessagingClient.open(stateStore: store, displayName: "Unused")
        let initialized = try HeadlessMessagingClient(stateStore: store, initialState: state)
        let relay = RelayEndpoint(
            host: "unused.offline.invalid", port: 443, useTLS: true, transport: .websocket
        )
        for client in [opened, initialized] {
            let relationship = try await client.relationship(fixture.relationshipID)
            XCTAssertFalse(relationship.pendingDeliveries.isEmpty)
            XCTAssertTrue(relationship.events.contains { $0.id == fixture.confirmedEventID })

            await assertLegacyDirectRetired {
                try await client.prepareSend(body: .text("Disabled"), relationshipID: relationship.id)
            }
            await assertLegacyDirectRetired {
                try await client.sync(relationshipID: relationship.id)
            }
            await assertLegacyDirectRetired {
                try await client.retryPendingDeliveries(relationshipID: relationship.id)
            }
            await assertLegacyDirectRetired {
                try await client.maintainRelationship(relationshipID: relationship.id)
            }
            await assertLegacyDirectRetired {
                try await client.prepareContactParticipant(relay: relay)
            }
            await assertLegacyDirectRetired {
                try await client.makeContactPairingInvitation(expiresAt: Date().addingTimeInterval(300))
            }

            let maintenance = try await client.maintainAllRelationships()
            XCTAssertTrue(maintenance.isEmpty)
            let snapshot = await client.snapshot()
            XCTAssertEqual(snapshot, state)
        }
        XCTAssertEqual(try Data(contentsOf: stateURL), originalBytes)
    }

    private func assertLegacyDirectRetired<T>(
        file: StaticString = #filePath,
        line: UInt = #line,
        _ operation: () async throws -> T
    ) async {
        do {
            _ = try await operation()
            XCTFail("Expected retired Direct profile rejection", file: file, line: line)
        } catch {
            XCTAssertEqual(
                error as? HeadlessMessagingClientError,
                .legacyDirectProfileRetired,
                file: file,
                line: line
            )
        }
    }

    private func restoredState(at stateURL: URL, invitationURL: URL) async throws -> (
        relationshipID: UUID, confirmedEventID: UUID
    ) {
        let date = Date(timeIntervalSince1970: floor(Date().timeIntervalSince1970))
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
        let established = try ContactPairingHandshakeV2.makeOffer(createdAt: date, expiresAt: date.addingTimeInterval(300))
        var pending = established.pending
        var ledger = RendezvousRedemptionLedgerV2()
        var legacy = try ContactPairingHandshakeV2.establish(
            pendingOffer: &pending,
            invitation: established.invitation,
            offerer: participant("offerer.offline.invalid"),
            responder: participant("responder.offline.invalid"),
            ledger: &ledger,
            at: date.addingTimeInterval(1)
        ).offererRelationship
        legacy.localPolicy.consent = .accepted
        let accepted = try WirePayloadV2.projectingMessageBody(
            .text("confirmed v4 message"), eventId: UUID(), clientTransactionId: UUID(),
            conversationId: legacy.conversationID, authorEndpointHandle: legacy.localEndpointHandle,
            createdAt: date.addingTimeInterval(2)
        )
        let confirmed = try XCTUnwrap(accepted.application)
        XCTAssertTrue(try legacy.appendEvent(confirmed))
        XCTAssertTrue(try legacy.recordDeliveryState(DeliveryStateRecord(
            eventId: confirmed.id, destinationEndpoint: legacy.peerIdentity.sendRoutes.ownerEndpointHandle,
            state: .relayAccepted, updatedAt: confirmed.createdAt
        )))

        let store = ClientStateStore(fileURL: stateURL, protection: .insecurePlaintextForTesting)
        var state = try ClientState(displayName: "Retired fixture")
        try state.updateActivePersona { try $0.upsert(relationship: legacy) }
        try await store.save(state, replacing: nil)
        let client = try HeadlessMessagingClient(legacyDirectFixtureStateStore: store, initialState: state)
        let prepared = try await client.prepareSend(
            body: .text("queued v4 message"), relationshipID: legacy.id,
            sentAt: date.addingTimeInterval(3)
        )
        XCTAssertFalse(prepared.deliveryIDs.isEmpty)

        let unfinished = try ContactPairingHandshakeV2.makeOffer(createdAt: date, expiresAt: date.addingTimeInterval(300))
        try Data(unfinished.invitation.encoded().utf8).write(to: invitationURL, options: .withoutOverwriting)
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: invitationURL.path)
        return (legacy.id, confirmed.id)
    }

    private func cliExecutable() throws -> URL {
        let bundle = Bundle(for: Self.self).bundleURL
        let executableDirectory = URL(fileURLWithPath: CommandLine.arguments[0]).deletingLastPathComponent()
        let candidates = [bundle, bundle.deletingLastPathComponent(), executableDirectory].map {
            $0.appendingPathComponent("NoctweaveCLI")
        }
        return try XCTUnwrap(candidates.first {
            FileManager.default.isExecutableFile(atPath: $0.path)
        }, "The SwiftPM build must include the NoctweaveCLI executable.")
    }

    private func invoke(_ executable: URL, _ arguments: [String]) throws -> (status: Int32, output: String) {
        let process = Process()
        let output = Pipe()
        var environment = ProcessInfo.processInfo.environment
        environment.removeValue(forKey: "NOCTWEAVE_CLI_MINIMUM_DIRECT_PROFILE")
        process.environment = environment
        process.executableURL = executable
        process.arguments = arguments
        process.standardInput = FileHandle.nullDevice
        process.standardOutput = output
        process.standardError = output
        try process.run()
        let data = output.fileHandleForReading.readDataToEndOfFile()
        process.waitUntilExit()
        return (process.terminationStatus, String(decoding: data, as: UTF8.self))
    }

    private struct History: Decodable {
        struct Event: Decodable {
            let id: UUID
            let text: String
        }

        let relationshipID: UUID
        let events: [Event]
    }
}
#endif
