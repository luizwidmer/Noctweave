import CryptoKit
import Foundation
import XCTest
@testable import NoctweaveCore

final class DirectV5RelayPairingTests: XCTestCase {
    func testPairingCommitsBothProofsOverAnActualRelay() async throws {
        let relay = RelayServer(
            store: RelayStore(),
            configuration: RelayConfiguration(transport: .http, rendezvousTransportEnabled: true)
        )
        let client = try await start(relay)
        defer { relay.stop() }

        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: directory) }
        let initiatorStore = try await makeStore(directory: directory.appendingPathComponent("initiator"))
        let responderStore = try await makeStore(directory: directory.appendingPathComponent("responder"))
        let initiatorAuthority = try MLDSAAlgorithm.mlDsa87.generateKeyPair()
        let responderAuthority = try MLDSAAlgorithm.mlDsa87.generateKeyPair()
        let now = UInt64(Date().timeIntervalSince1970)
        let invitation = try DirectV5Invitation.create(
            initiatorAuthorityKey: initiatorAuthority.publicKeyData, responderAuthorityKey: responderAuthority.publicKeyData,
            issuedAt: now, expiresAt: now + 60
        )
        let carrierSecret = SymmetricKey(size: .bits256).dataRepresentation

        func pairing(role: DirectV5Bootstrap.Role, store: ClientStateStore) throws -> DirectV5RelayPairing {
            try DirectV5RelayPairing(
                invitation: invitation.bytes, expectedDigest: invitation.digest,
                initiatorAuthorityKey: initiatorAuthority.publicKeyData, responderAuthorityKey: responderAuthority.publicKeyData,
                carrierSecret: carrierSecret, role: role,
                authority: role == .initiator ? initiatorAuthority : responderAuthority,
                endpoint: MLDSAAlgorithm.mlDsa87.generateKeyPair(), client: client,
                stateStore: store, allowInsecureLoopback: true
            )
        }

        let initiator = try pairing(role: .initiator, store: initiatorStore)
        let responder = try pairing(role: .responder, store: responderStore)
        _ = try await responder.advance()
        guard case .waiting(.offer) = try await responder.advance() else {
            return XCTFail("Responder should wait for the initiator's relay registration")
        }

        _ = try await initiator.advance()
        let preflightState = try await initiatorStore.load()
        XCTAssertEqual(preflightState?.directV5BootstrapJournal.entries.first?.reservation.invitationDigest, invitation.digest)
        _ = try await initiator.advance()
        let relayProbe = try DirectV5RelayCarrier(
            invitationDigest: invitation.digest, expiresAt: now + 60, secret: carrierSecret, role: .responder
        )
        let beforeRegistration = try await client.send(.syncRendezvousTransportV2(relayProbe.syncRequest(stage: .offer)))
        XCTAssertEqual(beforeRegistration.error?.code, .notFound)

        var initiatorResult: DirectV5Bootstrap.AuthenticatedResult?
        var responderResult: DirectV5Bootstrap.AuthenticatedResult?
        for _ in 0..<16 {
            if case .authenticated(let result) = try await initiator.advance() { initiatorResult = result }
            if case .authenticated(let result) = try await responder.advance() { responderResult = result }
            if initiatorResult != nil, responderResult != nil { break }
        }

        let initiatorProof = try XCTUnwrap(initiatorResult)
        let responderProof = try XCTUnwrap(responderResult)
        XCTAssertEqual(initiatorProof.sessionRoot, responderProof.sessionRoot)
        XCTAssertEqual(initiatorProof.transcriptHash, responderProof.transcriptHash)

        let initiatorState = try await initiatorStore.load()
        let responderState = try await responderStore.load()
        let initiatorEntry = try XCTUnwrap(initiatorState?.directV5BootstrapJournal.entries.first)
        let responderEntry = try XCTUnwrap(responderState?.directV5BootstrapJournal.entries.first)
        XCTAssertEqual(initiatorEntry.receipt?.transcriptHash, initiatorProof.transcriptHash)
        XCTAssertEqual(responderEntry.receipt?.transcriptHash, responderProof.transcriptHash)
        XCTAssertEqual(responderEntry.receipt?.outboundConfirmation, responderProof.outboundConfirmation)

        let replay = try pairing(role: .initiator, store: initiatorStore)
        do {
            _ = try await replay.advance()
            XCTFail("A persisted invitation reservation must prevent a second live attempt")
        } catch DirectV5BootstrapJournalError.alreadyReserved {
            // The new actor never publishes a frame for the reservation.
        }
    }

    func testDurableDeliveryResumesExactPacketsAndPartialReceiveAfterReopen() async throws {
        let relay = RelayServer(
            store: RelayStore(),
            configuration: RelayConfiguration(transport: .http, rendezvousTransportEnabled: true)
        )
        let client = try await start(relay)
        defer { relay.stop() }
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: directory) }
        let senderAnchor = VolatileClientStateRollbackAnchorStore()
        let recipientAnchor = VolatileClientStateRollbackAnchorStore()
        let senderKey = SymmetricKey(size: .bits256)
        let recipientKey = SymmetricKey(size: .bits256)
        func senderStore() -> ClientStateStore {
            ClientStateStore(
                fileURL: directory.appendingPathComponent("sender/state.json"), encryptionKey: senderKey,
                rollbackAnchorStore: senderAnchor
            )
        }
        func recipientStore() -> ClientStateStore {
            ClientStateStore(
                fileURL: directory.appendingPathComponent("recipient/state.json"), encryptionKey: recipientKey,
                rollbackAnchorStore: recipientAnchor
            )
        }
        let initialSender = senderStore()
        let initialRecipient = recipientStore()
        try await initialSender.save(ClientState(displayName: "Sender"), replacing: nil)
        try await initialRecipient.save(ClientState(displayName: "Recipient"), replacing: nil)

        let senderAuthority = try MLDSAAlgorithm.mlDsa87.generateKeyPair()
        let recipientAuthority = try MLDSAAlgorithm.mlDsa87.generateKeyPair()
        let now = UInt64(Date().timeIntervalSince1970)
        let invitation = try DirectV5Invitation.create(
            initiatorAuthorityKey: senderAuthority.publicKeyData, responderAuthorityKey: recipientAuthority.publicKeyData,
            issuedAt: now, expiresAt: now + 120
        )
        let carrierSecret = SymmetricKey(size: .bits256).dataRepresentation
        func pair(role: DirectV5Bootstrap.Role, store: ClientStateStore) throws -> DirectV5RelayPairing {
            try DirectV5RelayPairing(
                invitation: invitation.bytes, expectedDigest: invitation.digest,
                initiatorAuthorityKey: senderAuthority.publicKeyData, responderAuthorityKey: recipientAuthority.publicKeyData,
                carrierSecret: carrierSecret, role: role, authority: role == .initiator ? senderAuthority : recipientAuthority,
                endpoint: MLDSAAlgorithm.mlDsa87.generateKeyPair(), client: client, stateStore: store,
                allowInsecureLoopback: true, persistMessageSession: true, provisionDeliveryRoutes: true
            )
        }
        let initiator = try pair(role: .initiator, store: initialSender)
        let responder = try pair(role: .responder, store: initialRecipient)
        var initiatorProof: DirectV5Bootstrap.AuthenticatedResult?
        var responderProof: DirectV5Bootstrap.AuthenticatedResult?
        for _ in 0..<24 {
            if case .authenticated(let proof) = try await initiator.advance() { initiatorProof = proof }
            if case .authenticated(let proof) = try await responder.advance() { responderProof = proof }
            if initiatorProof != nil, responderProof != nil { break }
        }
        let relationshipID = try XCTUnwrap(initiatorProof).context.relationshipId
        XCTAssertEqual(try XCTUnwrap(responderProof).context.relationshipId, relationshipID)
        func delivery(store: ClientStateStore) throws -> DirectV5Delivery {
            try DirectV5Delivery(relationshipID: relationshipID, client: client, stateStore: store, allowInsecureLoopback: true)
        }

        let sender = try delivery(store: initialSender)
        let recipient = try delivery(store: initialRecipient)
        let transactionID = UUID()
        let plaintext = Data(repeating: 0xA5, count: DirectV5MessageSession.maximumPlaintextBytes)
        let queued = try await sender.enqueue(plaintext, transactionID: transactionID)
        XCTAssertEqual(queued.counter, 1)
        XCTAssertFalse(queued.isPublished)
        let duplicate = try await sender.enqueue(plaintext, transactionID: transactionID)
        XCTAssertEqual(duplicate, queued)
        do {
            _ = try await sender.enqueue(Data([0x41]), transactionID: transactionID)
            XCTFail("A retained transaction must be bound to its original bytes")
        } catch DirectV5Delivery.Failure.conflictingTransaction {}
        do {
            _ = try await sender.enqueue(Data([0x42]), transactionID: UUID())
            XCTFail("A later transaction must wait for the pending counter")
        } catch DirectV5Delivery.Failure.sendPending {}

        let staged = try await initialSender.load()
        let stagedEntry = try XCTUnwrap(staged?.directV5MessagingState.sessions.first)
        let pending = try XCTUnwrap(stagedEntry.delivery?.pending)
        let firstEnvelope = try XCTUnwrap(stagedEntry.delivery?.receipts.unconfirmed.first)
        let packets = try XCTUnwrap(pending.packets)
        XCTAssertGreaterThan(packets.packets.count, 1)
        let first = try XCTUnwrap(packets.packets.first)
        let sendCapability = try XCTUnwrap(stagedEntry.routing).peerSendRoute.sendCapability
        _ = try await client.send(.appendOpaqueRouteV2(AppendOpaqueRouteRelayRequestV2(packet: first, sendCapability: sendCapability)))
        let partial = try await recipient.sync(maximumPackets: 1)
        XCTAssertTrue(partial.isEmpty)

        let reopenedSender = try delivery(store: senderStore())
        let published = try await reopenedSender.publishPending()
        XCTAssertEqual(published?.transactionID, transactionID)
        XCTAssertEqual(published?.counter, 1)
        XCTAssertEqual(published?.isPublished, true)
        let repeatedAfterPublish = try await reopenedSender.enqueue(plaintext, transactionID: transactionID)
        XCTAssertEqual(repeatedAfterPublish, published)
        let firstPublished = try await senderStore().directV5DeliveryEntry(relationshipID: relationshipID, endpoint: client.endpoint)
        XCTAssertEqual(firstPublished.delivery?.receipts.unconfirmed, [firstEnvelope])
        XCTAssertNil(firstPublished.delivery?.receipts.confirmedThrough)

        let reopenedRecipientStore = recipientStore()
        let reopenedRecipient = try delivery(store: reopenedRecipientStore)
        let received = try await reopenedRecipient.sync()
        XCTAssertEqual(received.map(\.counter), [1])
        XCTAssertEqual(received.map(\.plaintext), [plaintext])
        let retained = try await (delivery(store: recipientStore())).inbox()
        XCTAssertEqual(retained, received)
        let replayed = try await reopenedRecipient.sync()
        XCTAssertTrue(replayed.isEmpty)
        try await reopenedRecipient.acknowledgeReceived(through: 1)
        let drained = try await reopenedRecipient.inbox()
        XCTAssertTrue(drained.isEmpty)

        let second = try await reopenedSender.enqueue(Data([0x7A]), transactionID: UUID())
        let senderBeforeReceipt = try await senderStore().directV5DeliveryEntry(
            relationshipID: relationshipID, endpoint: client.endpoint
        )
        let secondPending = try XCTUnwrap(senderBeforeReceipt.delivery?.pending)
        let secondEnvelope = try XCTUnwrap(senderBeforeReceipt.delivery?.receipts.unconfirmed.last)
        XCTAssertEqual(senderBeforeReceipt.delivery?.receipts.unconfirmed, [firstEnvelope, secondEnvelope])
        for packet in try XCTUnwrap(secondPending.packets).packets {
            _ = try await client.send(.appendOpaqueRouteV2(AppendOpaqueRouteRelayRequestV2(
                packet: packet, sendCapability: sendCapability
            )))
        }
        let secondReceived = try await reopenedRecipient.sync()
        XCTAssertEqual(secondReceived.map(\.counter), [second.counter])

        var outboundState = try XCTUnwrap(senderBeforeReceipt.delivery)
        XCTAssertThrowsError(try outboundState.acceptPeerReceipt(.init(counter: 1, envelopeDigest: Data(count: 48)))) {
            XCTAssertEqual($0 as? DirectV5Delivery.Failure, .invalidDeliveryReceipt)
        }
        XCTAssertEqual(outboundState.receipts.unconfirmed, [firstEnvelope, secondEnvelope])

        let attemptedPacket = try await reopenedRecipientStore.nextDirectV5ReceiptPacket(
            relationshipID: relationshipID, endpoint: client.endpoint
        )
        let firstReceiptPacket = try XCTUnwrap(attemptedPacket)
        XCTAssertEqual(firstReceiptPacket.counter, 1)
        _ = try await client.send(.appendOpaqueRouteV2(AppendOpaqueRouteRelayRequestV2(
            packet: firstReceiptPacket.packet, sendCapability: firstReceiptPacket.sendCapability
        )))
        let receiptRetryStore = recipientStore()
        let resumedReceipt = try await receiptRetryStore.nextDirectV5ReceiptPacket(
            relationshipID: relationshipID, endpoint: client.endpoint
        )
        XCTAssertEqual(resumedReceipt?.packet, firstReceiptPacket.packet)

        let receiptPublisher = try delivery(store: receiptRetryStore)
        let publishedReceipt = try await receiptPublisher.publishPendingReceipt()
        XCTAssertTrue(publishedReceipt)
        let alreadyPublishedReceipt = try await receiptPublisher.publishPendingReceipt()
        XCTAssertFalse(alreadyPublishedReceipt)

        let receiptMessages = try await reopenedSender.sync()
        XCTAssertTrue(receiptMessages.isEmpty)
        let confirmed = try await senderStore().directV5DeliveryEntry(relationshipID: relationshipID, endpoint: client.endpoint)
        XCTAssertEqual(confirmed.snapshot.sendCounter, senderBeforeReceipt.snapshot.sendCounter)
        XCTAssertEqual(confirmed.snapshot.receiveCounter, senderBeforeReceipt.snapshot.receiveCounter)
        XCTAssertNil(confirmed.delivery?.pending)
        XCTAssertEqual(confirmed.delivery?.sent.map(\.transactionID), [transactionID, second.transactionID])
        XCTAssertEqual(confirmed.delivery?.receipts.confirmedThrough, 1)
        XCTAssertEqual(confirmed.delivery?.receipts.unconfirmed, [])
        let confirmedDelivery = try XCTUnwrap(confirmed.delivery)
        var receiptOrder = confirmedDelivery
        let firstDigest = try XCTUnwrap(confirmedDelivery.sent.first?.envelopeDigest)
        try receiptOrder.acceptPeerReceipt(.init(counter: 0, envelopeDigest: firstDigest))
        XCTAssertThrowsError(try receiptOrder.acceptPeerReceipt(.init(counter: 2, envelopeDigest: firstDigest))) {
            XCTAssertEqual($0 as? DirectV5Delivery.Failure, .invalidDeliveryReceipt)
        }
        XCTAssertEqual(receiptOrder, confirmedDelivery)

        try await verifyExpiredRouteRecovery(
            relationshipID: relationshipID, client: client, senderStore: senderStore, recipientStore: recipientStore
        )
        try await verifyAttachmentDownload(
            relationshipID: relationshipID, client: client, senderStore: senderStore, recipient: try delivery(store: recipientStore())
        )

        let headless = try await HeadlessMessagingClient.open(stateStore: reopenedRecipientStore, displayName: "Unused")
        _ = try await headless.burnActivePersona(replacementDisplayName: "Replacement")
        let afterBurn = try await reopenedRecipientStore.load()
        XCTAssertEqual(afterBurn?.directV5BootstrapJournal.entries.count, 1)
        XCTAssertTrue(afterBurn?.directV5MessagingState.isEmpty == true)
        do {
            _ = try await reopenedRecipient.inbox()
            XCTFail("Burned-session methods must not be usable")
        } catch DirectV5Delivery.Failure.sessionUnavailable {}
    }

    private func verifyAttachmentDownload(
        relationshipID: UUID, client: RelayClient, senderStore: () -> ClientStateStore, recipient: DirectV5Delivery
    ) async throws {
        let sender = senderStore()
        let bytes = Data(repeating: 0xB7, count: DirectV5Attachment.chunkSize) + Data([0xA5])
        let mimeType = "application/octet-stream"
        let ttl = DirectV5Attachment.defaultTTLSeconds
        let transactionID = UUID()
        guard case .upload(let canceled) = try await sender.stageDirectV5AttachmentUpload(
            bytes, mimeType: mimeType, ttlSeconds: ttl, transactionID: transactionID,
            relationshipID: relationshipID, endpoint: client.endpoint
        ) else { return XCTFail("Expected a staged upload") }
        try await sender.cancelDirectV5AttachmentUpload(
            transactionID: transactionID, relationshipID: relationshipID, endpoint: client.endpoint
        )
        guard case .upload(let attempt) = try await sender.stageDirectV5AttachmentUpload(
            bytes, mimeType: mimeType, ttlSeconds: ttl, transactionID: transactionID,
            relationshipID: relationshipID, endpoint: client.endpoint
        ) else { return XCTFail("Expected an independent replacement") }
        XCTAssertNotEqual(canceled.blobID, attempt.blobID)
        do {
            _ = try await sender.nextDirectV5AttachmentUploadStep(canceled, relationshipID: relationshipID, endpoint: client.endpoint)
            XCTFail("The canceled operation must not adopt the replacement")
        } catch DirectV5Delivery.Failure.staleOperation {}
        guard case .request(let create) = try await sender.nextDirectV5AttachmentUploadStep(
            attempt, relationshipID: relationshipID, endpoint: client.endpoint
        ), case .mediaBlobCreated(let created) = try await client.send(create).successBody else {
            return XCTFail("Expected a capability-protected blob")
        }
        try await sender.recordDirectV5AttachmentUploadReceipt(
            .created(created), attempt: attempt, relationshipID: relationshipID, endpoint: client.endpoint
        )
        guard case .request(let upload) = try await sender.nextDirectV5AttachmentUploadStep(
            attempt, relationshipID: relationshipID, endpoint: client.endpoint
        ), case .mediaBlobChunk = try await client.send(upload).successBody else {
            return XCTFail("Expected accepted first chunk before its receipt is lost")
        }
        let reopened = senderStore()
        let staged = try await reopened.directV5DeliveryEntry(relationshipID: relationshipID, endpoint: client.endpoint)
        XCTAssertNil(staged.delivery?.pending)
        XCTAssertEqual(staged.delivery?.attachmentUpload?.uploadedChunks, 0)
        guard case .request(let retried) = try await reopened.nextDirectV5AttachmentUploadStep(
            attempt, relationshipID: relationshipID, endpoint: client.endpoint
        ) else { return XCTFail("Expected the lost upload receipt to be retried") }
        XCTAssertEqual(retried.body, upload.body)
        let delivery = try DirectV5Delivery(relationshipID: relationshipID, client: client, stateStore: reopened, allowInsecureLoopback: true)
        let outbound = try await delivery.retryAttachmentUpload(transactionID: transactionID)
        XCTAssertEqual(outbound.counter, staged.snapshot.sendCounter + 1)
        XCTAssertFalse(outbound.isPublished)
        let retry = try await delivery.enqueueAttachment(bytes, mimeType: mimeType, transactionID: transactionID)
        XCTAssertEqual(retry, outbound)
        do {
            _ = try await reopened.nextDirectV5AttachmentUploadStep(canceled, relationshipID: relationshipID, endpoint: client.endpoint)
            XCTFail("The canceled operation must not adopt the finalized replacement")
        } catch DirectV5Delivery.Failure.staleOperation {}
        let published = try await delivery.publishPending(transactionID: transactionID)
        XCTAssertEqual(published?.isPublished, true)
        let other = try await delivery.enqueue(Data([0xc0]), transactionID: UUID())
        let repeated = try await delivery.publishPending(transactionID: transactionID)
        XCTAssertEqual(repeated, published)
        let beforeSync = try await reopened.directV5DeliveryEntry(relationshipID: relationshipID, endpoint: client.endpoint)
        XCTAssertEqual(beforeSync.delivery?.pending?.transaction.transactionID, other.transactionID)
        let committed = try await recipient.sync()
        let event = try XCTUnwrap(committed.first)
        XCTAssertEqual(committed.count, 1)
        XCTAssertEqual(event.attachment?.sha384, Data(SHA384.hash(data: bytes)))
        XCTAssertEqual(event.attachment?.mimeType, mimeType)
        XCTAssertEqual(event.attachment?.chunkCount, 2)
        XCTAssertTrue(event.plaintext.isEmpty)
        let stored = try await recipient.inbox()
        XCTAssertEqual(stored.last, event)
        let downloaded = try await recipient.fetchAttachment(at: event.counter)
        XCTAssertEqual(downloaded, bytes)
        try await recipient.acknowledgeReceived(through: event.counter)
        do {
            _ = try await recipient.fetchAttachment(at: event.counter)
            XCTFail("An acknowledged attachment has no remaining authorization in the inbox")
        } catch DirectV5Delivery.Failure.attachmentUnavailable {}
    }

    private func verifyExpiredRouteRecovery(
        relationshipID: UUID, client: RelayClient, senderStore: () -> ClientStateStore, recipientStore: () -> ClientStateStore
    ) async throws {
        func recovery(_ store: ClientStateStore) throws -> DirectV5RouteRecoveryExchange {
            try DirectV5RouteRecoveryExchange(
                relationshipID: relationshipID, client: client, stateStore: store, allowInsecureLoopback: true
            )
        }
        func delivery(_ store: ClientStateStore) throws -> DirectV5Delivery {
            try DirectV5Delivery(relationshipID: relationshipID, client: client, stateStore: store, allowInsecureLoopback: true)
        }
        do {
            _ = try await recovery(senderStore()).makeInvitation()
            XCTFail("Recovery must require expired predecessor leases")
        } catch DirectV5RouteRecovery.Failure.invalidContext {}

        let undelivered = Data(repeating: 0x6D, count: DirectV5MessageSession.maximumPlaintextBytes)
        let pending = try await delivery(senderStore()).enqueue(undelivered, transactionID: UUID())
        XCTAssertEqual(pending.counter, 3)
        let before = try await senderStore().directV5DeliveryEntry(relationshipID: relationshipID, endpoint: client.endpoint)
        let retained = try XCTUnwrap(before.delivery?.receipts.unconfirmed.first)
        let oldIDs = try XCTUnwrap(before.routing?.routeIDs)
        for store in [senderStore(), recipientStore()] {
            // Age the client leases and keep the real relay for replacement traffic.
            try await store.updateDirectV5Delivery(relationshipID: relationshipID, endpoint: client.endpoint, requires: .neither) {
                entry, routing, now in
                entry.routing = try Self.expiredRouting(routing, at: now)
            }
        }

        let invitation = try await recovery(senderStore()).makeInvitation()
        let reopenedInvitation = try await recovery(senderStore()).makeInvitation()
        XCTAssertEqual(reopenedInvitation, invitation)
        try await recovery(recipientStore()).acceptInvitation(invitation)
        var senderInstalled = false
        var recipientInstalled = false
        for _ in 0..<12 {
            if !senderInstalled {
                senderInstalled = try await recovery(senderStore()).advance() == .installed
            }
            if !recipientInstalled {
                recipientInstalled = try await recovery(recipientStore()).advance() == .installed
            }
            if senderInstalled && recipientInstalled { break }
        }
        XCTAssertTrue(senderInstalled)
        XCTAssertTrue(recipientInstalled)
        let recovered = try await senderStore().directV5DeliveryEntry(relationshipID: relationshipID, endpoint: client.endpoint)
        XCTAssertEqual(recovered.snapshot, before.snapshot)
        XCTAssertEqual(recovered.delivery?.receipts.unconfirmed, [retained])
        XCTAssertEqual(recovered.completedRecovery?.retiredRouteIDs, oldIDs)
        XCTAssertTrue(Set(oldIDs).isDisjoint(with: try XCTUnwrap(recovered.routing?.routeIDs)))
        do {
            _ = try await delivery(senderStore()).enqueue(Data([0x71]), transactionID: UUID())
            XCTFail("New application sends must wait for replay")
        } catch DirectV5Delivery.Failure.recoveryInProgress {}

        try await delivery(senderStore()).replayRecoveredMessages()
        let replayed = try await delivery(recipientStore()).sync()
        XCTAssertEqual(replayed.map(\.counter), [3])
        XCTAssertEqual(replayed.map(\.plaintext), [undelivered])
        let duplicate = try await delivery(recipientStore()).sync()
        XCTAssertTrue(duplicate.isEmpty)
        _ = try await delivery(recipientStore()).publishPendingReceipt()
        _ = try await delivery(senderStore()).sync()
        let after = try await senderStore().directV5DeliveryEntry(relationshipID: relationshipID, endpoint: client.endpoint)
        XCTAssertEqual(after.snapshot, before.snapshot)
        XCTAssertEqual(after.delivery?.receipts.confirmedThrough, 2)
        XCTAssertTrue(after.delivery?.receipts.unconfirmed.isEmpty == true)
        let fresh = try await delivery(senderStore()).enqueue(Data([0x71]), transactionID: UUID())
        XCTAssertEqual(fresh.counter, 4)
        _ = try await delivery(senderStore()).publishPending()
        let delivered = try await delivery(recipientStore()).sync()
        XCTAssertEqual(delivered.map(\.counter), [4])
        XCTAssertEqual(delivered.map(\.plaintext), [Data([0x71])])
    }

    static func expiredRouting(
        _ routing: DirectV5MessagingActivationState.Routing, at now: Date
    ) throws -> DirectV5MessagingActivationState.Routing {
        let local = routing.localReceiveRoute
        let peer = routing.peerSendRoute
        let expiresAt = Date(timeIntervalSince1970: floor(now.timeIntervalSince1970) - 1)
        let issuedAt = expiresAt.addingTimeInterval(-DirectV5RelayRouteExchange.leaseDuration)
        let lease = try OpaqueRouteLeaseV2(issuedAt: issuedAt, expiresAt: expiresAt, policy: local.route.lease.policy)
        let request = try local.clientCapabilities.makeCreateRequest(lease: lease, idempotencyKey: local.route.creationIdempotencyKey)
        let route = try OpaqueReceiveRouteV2.creating(
            from: request, presentedRenewCapability: local.clientCapabilities.renewCapability,
            existing: nil, confidentialTransport: true, receivedAt: issuedAt
        )
        return .init(
            localReceiveRoute: try LocalOpaqueReceiveRouteV2(
                relay: local.relay, route: route, clientCapabilities: local.clientCapabilities, payloadKey: local.payloadKey,
                committedCursor: local.committedCursor, committedSequence: local.committedSequence,
                committedRecordDigest: local.committedRecordDigest, gapState: local.gapState, reassembler: local.reassembler
            ),
            peerSendRoute: try OpaqueSendRouteV2(
                routeID: peer.routeID, relay: peer.relay, sendCapability: peer.sendCapability, payloadKey: peer.payloadKey,
                routeRevision: 0, policy: peer.policy, validFrom: issuedAt, expiresAt: expiresAt, state: .active, testedAt: issuedAt
            )
        )
    }

    private func makeStore(directory: URL) async throws -> ClientStateStore {
        let store = ClientStateStore(
            fileURL: directory.appendingPathComponent("state.json"), encryptionKey: SymmetricKey(size: .bits256),
            rollbackAnchorStore: VolatileClientStateRollbackAnchorStore()
        )
        try await store.save(ClientState(displayName: "Pairing test"), replacing: nil)
        return store
    }

    private func start(_ relay: RelayServer) async throws -> RelayClient {
        let started = expectation(description: "loopback rendezvous relay started")
        var boundPort: UInt16?
        relay.onEvent = { event in
            if case .started(let port) = event {
                boundPort = port
                started.fulfill()
            }
        }
        try relay.start(host: "127.0.0.1", port: 0)
        await fulfillment(of: [started], timeout: 5)
        return RelayClient(endpoint: RelayEndpoint(host: "127.0.0.1", port: try XCTUnwrap(boundPort), transport: .http))
    }
}
