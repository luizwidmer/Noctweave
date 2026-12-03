import CryptoKit
import Foundation

/// Local delivery state protected by the same rollback anchor as the session.
struct DirectV5DeliveryState: Codable, Equatable, @unchecked Sendable, CustomReflectable {
    static let maximumSentTransactions = 4_096
    static let maximumInboxMessages = 32
    static let maximumUnconfirmedEnvelopes = 32
    static let digestBytes = 48
    // A v5 route retains its encryption epoch while renewing the same ID, key, and policy.
    static let packetEpoch: UInt64 = 0

    struct Sent: Codable, Equatable, Sendable {
        let transactionID: UUID
        let counter: UInt64
        let plaintextDigest: Data
        let envelopeDigest: Data?
        let attachmentID: UUID?
        let attachmentExpiresAt: Date?

        init(
            transactionID: UUID, counter: UInt64, plaintextDigest: Data, envelopeDigest: Data? = nil,
            attachmentID: UUID? = nil, attachmentExpiresAt: Date? = nil
        ) {
            self.transactionID = transactionID
            self.counter = counter
            self.plaintextDigest = plaintextDigest
            self.envelopeDigest = envelopeDigest
            self.attachmentID = attachmentID
            self.attachmentExpiresAt = attachmentExpiresAt
        }

        var isStructurallyValid: Bool {
            counter <= DirectV5MessageSession.maximumCounter && plaintextDigest.count == digestBytes
                && (envelopeDigest.map { $0.count == digestBytes } ?? true)
                && (attachmentID == nil) == (attachmentExpiresAt == nil)
                && (attachmentID == nil || envelopeDigest != nil)
        }
    }

    struct Pending: Codable, Equatable, @unchecked Sendable {
        let transaction: Sent
        var packets: PendingOpaqueRouteDeliveryV2?
    }

    struct Inbound: Codable, Equatable, Sendable {
        enum Kind: String, Codable, Sendable { case attachment }

        let counter: UInt64
        let wireDigest: Data
        let plaintext: Data
        var kind: Kind? = nil

        var isStructurallyValid: Bool {
            counter <= DirectV5MessageSession.maximumCounter && wireDigest.count == digestBytes
                && !plaintext.isEmpty && plaintext.count <= DirectV5MessageSession.maximumPlaintextBytes
                && (kind != .attachment || attachment != nil)
        }

        var attachment: DirectV5Attachment.Descriptor? {
            guard kind == .attachment else { return nil }
            return try? DirectV5Attachment.openDescriptor(plaintext)
        }
    }

    struct RetainedEnvelope: Codable, Equatable, Sendable {
        let counter: UInt64
        let wire: Data

        func matches(_ transaction: Sent) -> Bool {
            counter == transaction.counter && !wire.isEmpty && wire.count <= DirectV5MessageSession.maximumWireBytes
                && Data(SHA384.hash(data: wire)) == transaction.envelopeDigest
        }
    }

    struct ReceiptPublication: Codable, Equatable {
        static let maximumPackets = 4

        let counter: UInt64
        var packets: [OpaqueRoutePacketV2]
        var nextPacket = 0

        func isStructurallyValid(for route: OpaqueSendRouteV2) -> Bool {
            (1...Self.maximumPackets).contains(packets.count) && packets.indices.contains(nextPacket)
                && Set(packets.map(\.packetID)).count == packets.count
                && packets.allSatisfy {
                    $0.isStructurallyValid && $0.routeID == route.routeID && $0.paddingBucket == route.policy.paddingBucket
                }
        }
    }

    struct Receipts: Codable, Equatable {
        var unconfirmed: [RetainedEnvelope] = []
        var confirmedThrough: UInt64?
        var latestInbound: DirectV5DeliveryReceipt.Checkpoint?
        var publishedThrough: UInt64?
        var publication: ReceiptPublication?
    }

    struct ReplayPublication: Codable, Equatable {
        var packets: PendingOpaqueRouteDeliveryV2
        var nextPacket = 0
    }

    struct RouteReplay: Codable, Equatable {
        var nextCounter: UInt64
        var publication: ReplayPublication?
    }

    var pending: Pending?
    var attachmentUpload: DirectV5AttachmentUpload?
    var sent: [Sent] = []
    var inbox: [Inbound] = []
    var receipts = Receipts()
    private(set) var routeReplay: RouteReplay?
    private(set) var lastReceivedLeaseRevision: UInt64 = 0

    private enum CodingKeys: String, CodingKey, CaseIterable {
        case pending, attachmentUpload, sent, inbox, receipts, routeReplay, lastReceivedLeaseRevision
    }

    private var stagedCount: UInt64 { UInt64(sent.count + (pending == nil ? 0 : 1)) }
    private var firstUnconfirmedCounter: UInt64 { receipts.confirmedThrough.map { $0 + 1 } ?? 0 }

    func preparedAttachment(transactionID: UUID, digest: Data, expectedBlobID: UUID? = nil) throws -> DirectV5Delivery.Outbound? {
        let published = sent.first(where: { $0.transactionID == transactionID })
        let unpublished = pending?.transaction.transactionID == transactionID ? pending?.transaction : nil
        guard let transaction = published ?? unpublished else { return nil }
        guard let attachmentID = transaction.attachmentID, transaction.plaintextDigest == digest else {
            throw DirectV5Delivery.Failure.conflictingTransaction
        }
        if let expectedBlobID, attachmentID != expectedBlobID { throw DirectV5Delivery.Failure.staleOperation }
        return .init(transaction, isPublished: published != nil)
    }

    init() {}

    init(from decoder: Decoder) throws {
        let values = try strictClientStateContainer(
            decoder, keyedBy: CodingKeys.self, description: "Direct v5 delivery state",
            optionalKeys: [.attachmentUpload, .receipts, .routeReplay, .lastReceivedLeaseRevision]
        )
        pending = try values.decodeIfPresent(Pending.self, forKey: .pending)
        attachmentUpload = try values.decodeIfPresent(DirectV5AttachmentUpload.self, forKey: .attachmentUpload)
        sent = try values.decode([Sent].self, forKey: .sent)
        inbox = try values.decode([Inbound].self, forKey: .inbox)
        if values.contains(.receipts) {
            receipts = try values.decode(Receipts.self, forKey: .receipts)
        }
        if values.contains(.routeReplay) {
            routeReplay = try values.decode(RouteReplay.self, forKey: .routeReplay)
        }
        if values.contains(.lastReceivedLeaseRevision) {
            lastReceivedLeaseRevision = try values.decode(UInt64.self, forKey: .lastReceivedLeaseRevision)
        }
    }

    func encode(to encoder: Encoder) throws {
        var values = encoder.container(keyedBy: CodingKeys.self)
        try values.encode(pending, forKey: .pending)
        try values.encodeIfPresent(attachmentUpload, forKey: .attachmentUpload)
        try values.encode(sent, forKey: .sent)
        try values.encode(inbox, forKey: .inbox)
        if receipts != Receipts() {
            try values.encode(receipts, forKey: .receipts)
        }
        try values.encodeIfPresent(routeReplay, forKey: .routeReplay)
        if lastReceivedLeaseRevision > 0 {
            try values.encode(lastReceivedLeaseRevision, forKey: .lastReceivedLeaseRevision)
        }
    }

    mutating func acceptPeerReceipt(_ checkpoint: DirectV5DeliveryReceipt.Checkpoint, requireExactDigest: Bool = false) throws {
        let publishedCount = UInt64(sent.count)
        guard let transaction = transaction(at: checkpoint.counter) else {
            throw DirectV5Delivery.Failure.invalidDeliveryReceipt
        }
        // Older v5 states may have relay acknowledgements without an envelope digest.
        guard let digest = transaction.envelopeDigest else {
            if requireExactDigest { throw DirectV5Delivery.Failure.missingRecoveryEnvelope }
            return
        }
        guard digest == checkpoint.envelopeDigest else { throw DirectV5Delivery.Failure.invalidDeliveryReceipt }
        if let confirmed = receipts.confirmedThrough, checkpoint.counter <= confirmed { return }
        if checkpoint.counter == publishedCount {
            sent.append(transaction)
            pending = nil
        }
        receipts.confirmedThrough = checkpoint.counter
        receipts.unconfirmed.removeAll { $0.counter <= checkpoint.counter }
        if let replay = routeReplay, replay.nextCounter <= checkpoint.counter {
            advanceReplay(to: checkpoint.counter + 1)
        }
    }

    mutating func installRecoveredRoute(
        _ routing: DirectV5MessagingActivationState.Routing,
        peerCheckpoint: DirectV5DeliveryReceipt.Checkpoint?, snapshot: DirectV5MessagingActivationState.Snapshot,
        authorizedAt: Date, replacementRequired: Bool = false
    ) throws {
        var recovered = try applyingRecoveryCheckpoint(peerCheckpoint)

        if let pending = recovered.pending {
            let envelope = try recovered.retainedEnvelope(for: pending.transaction)
            let packets = replacementRequired ? nil : try Self.packetize(
                envelope, transaction: pending.transaction, snapshot: snapshot, route: routing.peerSendRoute, authorizedAt: authorizedAt
            )
            recovered.pending = Pending(transaction: pending.transaction, packets: packets)
        }
        recovered.lastReceivedLeaseRevision = 0
        recovered.receipts.publishedThrough = nil
        recovered.receipts.publication = nil
        recovered.routeReplay = nil
        if !replacementRequired { recovered.advanceReplay(to: recovered.firstUnconfirmedCounter) }
        self = recovered
    }

    func applyingRecoveryCheckpoint(_ peerCheckpoint: DirectV5DeliveryReceipt.Checkpoint?) throws -> Self {
        if let confirmed = receipts.confirmedThrough {
            guard let peerCheckpoint, peerCheckpoint.counter >= confirmed else {
                throw DirectV5Delivery.Failure.invalidDeliveryReceipt
            }
        }
        var recovered = self
        if let peerCheckpoint { try recovered.acceptPeerReceipt(peerCheckpoint, requireExactDigest: true) }
        guard recovered.hasReplayHistory else { throw DirectV5Delivery.Failure.missingRecoveryEnvelope }
        return recovered
    }

    mutating func stageNextReplayPacket(
        snapshot: DirectV5MessagingActivationState.Snapshot, route: OpaqueSendRouteV2, authorizedAt: Date
    ) throws -> DirectV5Delivery.ReplayPacket? {
        guard var replay = routeReplay else { return nil }
        guard let transaction = transaction(at: replay.nextCounter) else { throw DirectV5Delivery.Failure.staleOperation }
        var publication: ReplayPublication
        if let staged = replay.publication {
            publication = staged
        } else if let pending, pending.transaction == transaction, let packets = pending.packets {
            publication = .init(packets: packets)
        } else {
            let envelope = try retainedEnvelope(for: transaction)
            publication = .init(packets: try Self.packetize(
                envelope, transaction: transaction, snapshot: snapshot, route: route, authorizedAt: authorizedAt
            ))
        }
        publication.packets = try publication.packets.refreshingExpiredAuthorizations(
            sendCapability: route.sendCapability, at: authorizedAt
        )
        replay.publication = publication
        routeReplay = replay
        return .init(
            counter: replay.nextCounter, index: publication.nextPacket,
            packet: publication.packets.packets[publication.nextPacket], sendCapability: route.sendCapability
        )
    }

    mutating func acknowledgeReplayPacket(_ accepted: DirectV5Delivery.ReplayPacket, for route: OpaqueSendRouteV2) throws {
        guard accepted.packet.routeID == route.routeID else { throw DirectV5Delivery.Failure.staleOperation }
        guard var replay = routeReplay else { return }
        guard accepted.counter >= replay.nextCounter else { return }
        guard accepted.counter == replay.nextCounter, var publication = replay.publication,
              publication.packets.packets.indices.contains(accepted.index), accepted.index <= publication.nextPacket,
              publication.packets.packets[accepted.index].packetID == accepted.packet.packetID,
              publication.packets.packets[accepted.index].sealedFrame == accepted.packet.sealedFrame else {
            throw DirectV5Delivery.Failure.staleOperation
        }
        guard accepted.index == publication.nextPacket else { return }
        publication.nextPacket += 1
        if publication.nextPacket < publication.packets.packets.count {
            replay.publication = publication
            routeReplay = replay
            return
        }
        if let pending, pending.transaction.counter == replay.nextCounter {
            sent.append(pending.transaction)
            self.pending = nil
        }
        advanceReplay(to: replay.nextCounter + 1)
    }

    private mutating func advanceReplay(to counter: UInt64) {
        routeReplay = counter < stagedCount ? RouteReplay(nextCounter: counter, publication: nil) : nil
    }

    private func transaction(at counter: UInt64) -> Sent? {
        if counter < UInt64(sent.count) { return sent[Int(counter)] }
        if let pending, counter == pending.transaction.counter { return pending.transaction }
        return nil
    }

    private func retainedEnvelope(for transaction: Sent) throws -> RetainedEnvelope {
        guard let envelope = receipts.unconfirmed.first(where: { $0.counter == transaction.counter }),
              envelope.matches(transaction) else { throw DirectV5Delivery.Failure.missingRecoveryEnvelope }
        return envelope
    }

    private var hasReplayHistory: Bool {
        let first = firstUnconfirmedCounter
        return first <= stagedCount && UInt64(receipts.unconfirmed.count) == stagedCount - first
            && receipts.unconfirmed.enumerated().allSatisfy { offset, envelope in
                transaction(at: first + UInt64(offset)).map(envelope.matches) == true
            }
    }

    static func packetize(
        _ envelope: RetainedEnvelope, transaction: Sent, snapshot: DirectV5MessagingActivationState.Snapshot,
        route: OpaqueSendRouteV2, authorizedAt: Date
    ) throws -> PendingOpaqueRouteDeliveryV2 {
        let bundle = try OpaqueRouteSealedBundleV2.seal(
            envelope.wire, to: route, routeRevision: packetEpoch, authorizedAt: authorizedAt
        )
        return try PendingOpaqueRouteDeliveryV2(
            id: transaction.transactionID, intentID: transaction.transactionID, logicalEventID: transaction.transactionID,
            relationshipID: snapshot.relationshipId, directSessionID: snapshot.transcriptHash.base64EncodedString(),
            messageCounter: transaction.counter, destinationRelay: route.relay,
            payloadDigest: Data(SHA256.hash(data: envelope.wire)), sealedBundle: bundle, queuedAt: authorizedAt
        )
    }

    mutating func consume(
        _ record: OpaqueRouteReceivedPacketV2, from route: inout LocalOpaqueReceiveRouteV2
    ) throws -> OpaqueRoutePacketReassemblyResultV2 {
        try Self.validateRelayRecord(record, for: route, previousLeaseRevision: lastReceivedLeaseRevision)
        let payloadKey = route.payloadKey
        let result = try route.updateReassembler {
            try $0.consume(record.packet, payloadKey: payloadKey, routeRevision: Self.packetEpoch)
        }
        lastReceivedLeaseRevision = record.routeRevision
        return result
    }

    func validatedGap(
        in batch: OpaqueRouteSyncResponseV2, relativeTo route: LocalOpaqueReceiveRouteV2, detectedAt: Date
    ) throws -> OpaqueRouteGapStateV2? {
        guard let gap = batch.gap(relativeTo: route, detectedAt: detectedAt) else { return nil }
        if gap.reason == .retentionExpired {
            guard batch.isStructurallyValid, batch.startsAfterSequence == batch.retentionFloorSequence else {
                throw DirectV5Delivery.Failure.invalidRelayResponse
            }
        }
        var previousLeaseRevision = lastReceivedLeaseRevision
        for record in batch.packets {
            try Self.validateRelayRecord(record, for: route, previousLeaseRevision: previousLeaseRevision)
            previousLeaseRevision = record.routeRevision
        }
        return gap
    }

    private static func validateRelayRecord(
        _ record: OpaqueRouteReceivedPacketV2, for route: LocalOpaqueReceiveRouteV2, previousLeaseRevision: UInt64
    ) throws {
        guard record.packet.routeID == route.route.routeID,
              record.routeRevision >= previousLeaseRevision,
              record.routeRevision <= route.route.lease.renewalSequence,
              record.packet.paddingBucket == route.route.lease.policy.paddingBucket else {
            throw DirectV5Delivery.Failure.invalidRelayResponse
        }
    }

    func isStructurallyValid(
        snapshot: DirectV5MessagingActivationState.Snapshot,
        routing: DirectV5MessagingActivationState.Routing, replacementRequired: Bool = false
    ) -> Bool {
        let sentCount = stagedCount
        guard lastReceivedLeaseRevision <= routing.localReceiveRoute.route.lease.renewalSequence,
              lastReceivedLeaseRevision == 0 || routing.localReceiveRoute.committedSequence > 0,
              sentCount <= UInt64(Self.maximumSentTransactions), snapshot.sendCounter == sentCount,
              sent.enumerated().allSatisfy({ $0.element.isStructurallyValid && $0.element.counter == UInt64($0.offset) }),
              Set(sent.map(\.transactionID)).count == sent.count,
              inbox.count <= Self.maximumInboxMessages,
              UInt64(inbox.count) <= snapshot.receiveCounter,
              !replacementRequired || (routeReplay == nil && lastReceivedLeaseRevision == 0
                  && receipts.publication == nil && receipts.publishedThrough == nil && hasReplayHistory),
              receiptsAreStructurallyValid(receiveCounter: snapshot.receiveCounter, peerRoute: routing.peerSendRoute),
              replayIsStructurallyValid(snapshot: snapshot, peerRoute: routing.peerSendRoute) else {
            return false
        }
        let firstInboxCounter = snapshot.receiveCounter - UInt64(inbox.count)
        guard inbox.enumerated().allSatisfy({
            $0.element.isStructurallyValid && $0.element.counter == firstInboxCounter + UInt64($0.offset)
        }) else { return false }
        if let upload = attachmentUpload {
            guard pending == nil, upload.isStructurallyValid,
                  !sent.contains(where: { $0.transactionID == upload.transactionID }),
                  (try? upload.validates(binding: snapshot.attachmentBinding(sender: snapshot.role))) == true else { return false }
        }
        if let pending {
            let transaction = pending.transaction
            let packetsMatch = if replacementRequired {
                pending.packets == nil && transaction.envelopeDigest != nil
            } else if let packets = pending.packets {
                Self.matches(packets, transaction: transaction, snapshot: snapshot, peerRoute: routing.peerSendRoute)
            } else { false }
            return transaction.isStructurallyValid && transaction.counter == UInt64(sent.count)
                && !sent.contains { $0.transactionID == transaction.transactionID }
                && packetsMatch
        }
        return true
    }

    private func replayIsStructurallyValid(
        snapshot: DirectV5MessagingActivationState.Snapshot, peerRoute: OpaqueSendRouteV2
    ) -> Bool {
        guard let replay = routeReplay else { return true }
        guard hasReplayHistory, replay.nextCounter >= firstUnconfirmedCounter, replay.nextCounter < stagedCount,
              let transaction = transaction(at: replay.nextCounter) else { return false }
        guard let publication = replay.publication else { return true }
        guard let envelope = receipts.unconfirmed.first(where: { $0.counter == replay.nextCounter }) else { return false }
        return publication.packets.packets.indices.contains(publication.nextPacket)
            && publication.packets.payloadDigest == Data(SHA256.hash(data: envelope.wire))
            && Self.matches(publication.packets, transaction: transaction, snapshot: snapshot, peerRoute: peerRoute)
    }

    private static func matches(
        _ packets: PendingOpaqueRouteDeliveryV2, transaction: Sent, snapshot: DirectV5MessagingActivationState.Snapshot,
        peerRoute: OpaqueSendRouteV2
    ) -> Bool {
        packets.isStructurallyValid && packets.id == transaction.transactionID
            && packets.logicalEventID == transaction.transactionID && packets.messageCounter == transaction.counter
            && packets.relationshipID == snapshot.relationshipId
            && packets.directSessionID == snapshot.transcriptHash.base64EncodedString()
            && packets.destinationRouteID == peerRoute.routeID && packets.destinationRelay == peerRoute.relay
            && packets.packets.allSatisfy { $0.paddingBucket == peerRoute.policy.paddingBucket }
    }

    private func receiptsAreStructurallyValid(receiveCounter: UInt64, peerRoute: OpaqueSendRouteV2) -> Bool {
        guard receipts.unconfirmed.count <= Self.maximumUnconfirmedEnvelopes else { return false }
        let confirmedCount: Int
        if let confirmed = receipts.confirmedThrough {
            guard confirmed < UInt64(sent.count), sent[Int(confirmed)].envelopeDigest != nil else { return false }
            confirmedCount = Int(confirmed) + 1
        } else {
            confirmedCount = 0
        }
        var retainedTransactions = sent.dropFirst(confirmedCount).filter { $0.envelopeDigest != nil }
        if let transaction = pending?.transaction, transaction.envelopeDigest != nil {
            retainedTransactions.append(transaction)
        }
        guard retainedTransactions.count == receipts.unconfirmed.count,
              zip(receipts.unconfirmed, retainedTransactions).allSatisfy({ $0.0.matches($0.1) }) else { return false }

        guard let latest = receipts.latestInbound else {
            return receipts.publishedThrough == nil && receipts.publication == nil
        }
        guard latest.isStructurallyValid, latest.counter + 1 == receiveCounter,
              inbox.last.map({ $0.wireDigest == latest.envelopeDigest }) ?? true,
              receipts.publishedThrough.map({ $0 <= latest.counter }) ?? true else { return false }
        if let publication = receipts.publication {
            return publication.counter <= latest.counter
                && (receipts.publishedThrough.map { $0 < publication.counter } ?? true)
                && publication.isStructurallyValid(for: peerRoute)
        }
        return true
    }

    var customMirror: Mirror { Mirror(self, children: [:], displayStyle: .struct) }
}
