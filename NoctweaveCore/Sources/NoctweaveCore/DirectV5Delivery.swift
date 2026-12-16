import Foundation

/// Delivers application bytes for an owned Direct v5 session with installed routes.
/// The anchored store remains authoritative across retries and process restarts.
public actor DirectV5Delivery {
    public static let maximumSyncPackets: UInt16 = 32

    public enum Failure: Error, Equatable {
        case insecureRelay
        case sessionUnavailable
        case relayMismatch
        case routeExpired
        case routeGap
        case conflictingTransaction
        case conflictingReplay
        case sendPending
        case capacityExceeded
        case invalidPageLimit
        case invalidCounter
        case invalidDeliveryReceipt
        case recoveryInProgress
        case missingRecoveryEnvelope
        case staleOperation
        case relayOperationInProgress
        case invalidRelayResponse
        case attachmentUnavailable
        case attachmentUploadExpired
        case relayRejected(code: RelayErrorCode?, retryable: Bool)
    }

    public struct Outbound: Equatable, Sendable {
        public let transactionID: UUID
        /// One-based count of messages staged for this direction.
        public let counter: UInt64
        public let isPublished: Bool

        init(_ sent: DirectV5DeliveryState.Sent, isPublished: Bool) {
            transactionID = sent.transactionID
            counter = sent.counter + 1
            self.isPublished = isPublished
        }
    }

    public struct ReceivedMessage: Equatable, Sendable, CustomDebugStringConvertible, CustomReflectable {
        /// One-based count of messages received in this direction.
        public let counter: UInt64
        public let plaintext: Data
        public let attachment: DirectV5Attachment.Metadata?

        init(_ item: DirectV5DeliveryState.Inbound) {
            counter = item.counter + 1
            plaintext = item.kind == nil ? item.plaintext : Data()
            attachment = item.attachment?.metadata
        }

        public var debugDescription: String { "DirectV5Delivery.ReceivedMessage(<redacted>)" }
        public var customMirror: Mirror { Mirror(self, children: [:], displayStyle: .struct) }
    }

    public enum ReceiveLeaseProgress: Equatable, Sendable {
        case notDue
        case waitingForPeerRoute
        case announced
    }

    struct ReceiptPacket: @unchecked Sendable {
        let counter: UInt64
        let index: Int
        let packet: OpaqueRoutePacketV2
        let sendCapability: RouteSendCapabilityV2
    }

    struct ReplayPacket: @unchecked Sendable {
        let counter: UInt64
        let index: Int
        let packet: OpaqueRoutePacketV2
        let sendCapability: RouteSendCapabilityV2
    }

    enum AttachmentUploadStep: @unchecked Sendable {
        case request(RelayRequest)
        case chunks([MediaBlobUploadRequestV1])
        case prepared(Outbound)
    }

    struct AttachmentUploadAttempt: Sendable {
        let transactionID: UUID
        let digest: Data
        let blobID: UUID
    }

    enum AttachmentUploadStart: Sendable {
        case prepared(Outbound)
        case upload(AttachmentUploadAttempt)
    }

    enum AttachmentUploadReceipt: @unchecked Sendable {
        case created(MediaBlobCreatedV1)
        case uploaded(MediaBlobChunkV1)
        case batch([MediaBlobChunkV1])
    }

    public let relationshipID: UUID
    private let client: RelayClient
    private let stateStore: ClientStateStore
    private var performingRelayWork = false

    public init(
        relationshipID: UUID, client: RelayClient, stateStore: ClientStateStore, allowInsecureLoopback: Bool = false
    ) throws {
        guard try client.endpoint.isStructurallyValidRelationshipRouteEndpointV2Throwing,
              client.endpoint.useTLS
                || (allowInsecureLoopback && ["127.0.0.1", "::1"].contains(client.endpoint.host)) else {
            throw Failure.insecureRelay
        }
        self.relationshipID = relationshipID
        self.client = client
        self.stateStore = stateStore
    }

    /// Queues one message without contacting the relay. Repeating the transaction
    /// ID and identical plaintext returns the durable receipt for that message.
    public func enqueue(_ plaintext: Data, transactionID: UUID) async throws -> Outbound {
        try await stateStore.enqueueDirectV5Delivery(
            plaintext, transactionID: transactionID, relationshipID: relationshipID, endpoint: client.endpoint
        )
    }

    /// Uploads encrypted chunks and queues the signed descriptor after the relay acknowledges every chunk.
    /// Retry with the same transaction ID, bytes, media type, and TTL to resume an interrupted upload.
    public func enqueueAttachment(
        _ bytes: Data, mimeType: String, ttlSeconds: Int = DirectV5Attachment.defaultTTLSeconds, transactionID: UUID
    ) async throws -> Outbound {
        try await enqueueAttachment(bytes, mimeType: mimeType, ttlSeconds: ttlSeconds,
                                    transactionID: transactionID, onCheckpoint: nil)
    }

    /// Reports the contiguous number of chunks durably acknowledged, not message delivery.
    public func enqueueAttachment(
        _ bytes: Data, mimeType: String, ttlSeconds: Int = DirectV5Attachment.defaultTTLSeconds,
        transactionID: UUID, onCheckpoint: (@Sendable (Int) async -> Void)?
    ) async throws -> Outbound {
        guard !performingRelayWork else { throw Failure.relayOperationInProgress }
        performingRelayWork = true
        defer { performingRelayWork = false }

        let start = try await stateStore.stageDirectV5AttachmentUpload(
            bytes, mimeType: mimeType, ttlSeconds: ttlSeconds, transactionID: transactionID,
            relationshipID: relationshipID, endpoint: client.endpoint
        )
        return try await finishAttachmentUpload(start, onCheckpoint: onCheckpoint)
    }

    /// Resumes an anchored attachment transaction using its stored encrypted chunks.
    public func retryAttachmentUpload(transactionID: UUID) async throws -> Outbound {
        guard !performingRelayWork else { throw Failure.relayOperationInProgress }
        performingRelayWork = true
        defer { performingRelayWork = false }
        let start = try await stateStore.resumeDirectV5AttachmentUpload(
            transactionID: transactionID, relationshipID: relationshipID, endpoint: client.endpoint
        )
        return try await finishAttachmentUpload(start)
    }

    private func finishAttachmentUpload(
        _ start: AttachmentUploadStart, onCheckpoint: (@Sendable (Int) async -> Void)? = nil
    ) async throws -> Outbound {
        let attempt: AttachmentUploadAttempt
        switch start {
        case .prepared(let outbound): return outbound
        case .upload(let staged): attempt = staged
        }
        var retries = 0
        do {
            while true {
                try Task.checkCancellation()
                let step = try await stateStore.nextDirectV5AttachmentUploadStep(
                    attempt, relationshipID: relationshipID, endpoint: client.endpoint,
                    limit: DirectV5AttachmentUpload.checkpointChunks
                )
                let receipt: AttachmentUploadReceipt
                do {
                    switch step {
                    case .prepared(let outbound):
                        return outbound
                    case .chunks(let requests):
                        // All requests are already encrypted and anchored. Retrying
                        // a partial batch reuses the same idempotency keys.
                        let chunks = try await withThrowingTaskGroup(of: MediaBlobChunkV1.self) { group in
                            for request in requests {
                                group.addTask {
                                    guard case .mediaBlobChunk(let chunk) = try await self.send(.uploadMediaBlobV1(request)),
                                          chunk.blobID == request.blobID, chunk.chunkIndex == request.chunkIndex,
                                          chunk.payload == request.payload else { throw Failure.invalidRelayResponse }
                                    return chunk
                                }
                            }
                            var results: [MediaBlobChunkV1] = []
                            for try await chunk in group { results.append(chunk) }
                            return results.sorted { $0.chunkIndex < $1.chunkIndex }
                        }
                        receipt = .batch(chunks)
                    case .request(let request):
                        switch try await send(request) {
                        case .mediaBlobCreated(let created): receipt = .created(created)
                        case .mediaBlobChunk(let uploaded): receipt = .uploaded(uploaded)
                        default: throw Failure.invalidRelayResponse
                        }
                    }
                } catch Failure.relayRejected(code: .rateLimited, retryable: true) {
                    try await pauseForMediaLimit(&retries)
                    continue
                }
                try Task.checkCancellation()
                try await stateStore.recordDirectV5AttachmentUploadReceipt(
                    receipt, attempt: attempt, relationshipID: relationshipID, endpoint: client.endpoint
                )
                switch receipt {
                case .created: break
                case .uploaded(let chunk): await onCheckpoint?(chunk.chunkIndex + 1)
                case .batch(let chunks):
                    if let last = chunks.last { await onCheckpoint?(last.chunkIndex + 1) }
                }
            }
        } catch DirectV5AttachmentUpload.Failure.expired {
            throw Failure.attachmentUploadExpired
        }
    }

    /// Discards an unfinished upload before it has an application counter. Relay chunks expire on their original TTL.
    public func cancelAttachmentUpload(transactionID: UUID) async throws {
        guard !performingRelayWork else { throw Failure.relayOperationInProgress }
        try await stateStore.cancelDirectV5AttachmentUpload(
            transactionID: transactionID, relationshipID: relationshipID, endpoint: client.endpoint
        )
    }

    /// Publishes the pending message using its stored packet IDs and ciphertext.
    /// A failed or interrupted attempt leaves the transaction available for retry.
    public func publishPending() async throws -> Outbound? {
        try await publishPending(expectedTransactionID: nil)
    }

    /// Publishes only the named transaction or returns its existing publication receipt.
    public func publishPending(transactionID: UUID) async throws -> Outbound? {
        try await publishPending(expectedTransactionID: transactionID)
    }

    private func publishPending(expectedTransactionID: UUID?) async throws -> Outbound? {
        guard !performingRelayWork else { throw Failure.relayOperationInProgress }
        performingRelayWork = true
        defer { performingRelayWork = false }

        let prepared = try await stateStore.prepareDirectV5Publication(
            relationshipID: relationshipID, endpoint: client.endpoint, expectedTransactionID: expectedTransactionID
        )
        if let expectedTransactionID,
           let published = prepared.delivery?.sent.first(where: { $0.transactionID == expectedTransactionID }) {
            return Outbound(published, isPublished: true)
        }
        guard let pending = prepared.delivery?.pending else { return nil }
        guard let packets = pending.packets else { throw Failure.staleOperation }
        let transaction = pending.transaction
        for original in packets.packets {
            let current = try await activeEntry()
            guard current.delivery?.routeReplay == nil else { throw Failure.recoveryInProgress }
            if current.delivery?.sent.contains(transaction) == true {
                return Outbound(transaction, isPublished: true)
            }
            guard let currentPending = current.delivery?.pending, currentPending.transaction == transaction,
                  let route = current.routing?.peerSendRoute,
                  let packet = currentPending.packets?.packets.first(where: { $0.packetID == original.packetID }),
                  packet.sealedFrame == original.sealedFrame else {
                throw Failure.staleOperation
            }
            let body = try await send(.appendOpaqueRouteV2(AppendOpaqueRouteRelayRequestV2(
                packet: packet, sendCapability: route.sendCapability
            )))
            guard case .opaqueRouteAppend(let receipt) = body, receipt.packetID == packet.packetID else {
                throw Failure.invalidRelayResponse
            }
        }
        return try await stateStore.completeDirectV5Publication(
            transaction, relationshipID: relationshipID, endpoint: client.endpoint
        )
    }

    /// Publishes saved application envelopes on verified replacement routes in counter order.
    /// Retry after an interruption to resume the anchored packets without advancing the message chain.
    public func replayRecoveredMessages() async throws {
        guard !performingRelayWork else { throw Failure.relayOperationInProgress }
        performingRelayWork = true
        defer { performingRelayWork = false }

        while let staged = try await stateStore.nextDirectV5ReplayPacket(
            relationshipID: relationshipID, endpoint: client.endpoint
        ) {
            let body = try await send(.appendOpaqueRouteV2(AppendOpaqueRouteRelayRequestV2(
                packet: staged.packet, sendCapability: staged.sendCapability
            )))
            guard case .opaqueRouteAppend(let receipt) = body, receipt.packetID == staged.packet.packetID else {
                throw Failure.invalidRelayResponse
            }
            try await stateStore.acknowledgeDirectV5ReplayPacket(staged, relationshipID: relationshipID, endpoint: client.endpoint)
        }
    }

    /// Processes one relay page and returns only messages first committed by this call.
    /// `inbox()` also exposes committed messages after a process restart.
    public func sync(maximumPackets: UInt16 = DirectV5Delivery.maximumSyncPackets) async throws -> [ReceivedMessage] {
        guard (1...Self.maximumSyncPackets).contains(maximumPackets) else { throw Failure.invalidPageLimit }
        guard !performingRelayWork else { throw Failure.relayOperationInProgress }
        performingRelayWork = true
        defer { performingRelayWork = false }

        let entry = try await activeEntry(requires: .receive)
        guard let route = entry.routing?.localReceiveRoute else { throw Failure.sessionUnavailable }
        guard route.gapState == nil else { throw Failure.routeGap }
        let batch: OpaqueRouteSyncResponseV2
        do {
            batch = try await requestReceivePage(route, after: route.committedCursor, limit: maximumPackets)
        } catch Failure.relayRejected(code: .conflict, retryable: let retryable) where route.committedCursor != nil {
            // The relay uses conflict for several cursor failures. An authenticated
            // probe can establish retention loss without accepting a different cursor.
            let conflict = Failure.relayRejected(code: .conflict, retryable: retryable)
            guard try await activeEntry(requires: .receive).routing?.localReceiveRoute == route else {
                throw Failure.staleOperation
            }
            let probe: OpaqueRouteSyncResponseV2
            do {
                probe = try await requestReceivePage(route, after: nil, limit: 1)
            } catch {
                try Task.checkCancellation()
                throw conflict
            }
            if try await stateStore.recordDirectV5RetentionLoss(
                probe, after: route, relationshipID: relationshipID, endpoint: client.endpoint
            ) {
                throw Failure.routeGap
            }
            throw conflict
        }
        let messages = try await stateStore.commitDirectV5ReceivePage(
            batch, after: route, relationshipID: relationshipID, endpoint: client.endpoint
        )
        if let committedRoute = try await activeEntry(requires: .receive).routing?.localReceiveRoute,
           let cursor = committedRoute.committedCursor {
            // The store already owns the effects. A later sync can retry relay GC.
            try? await authorizeRelayGarbageCollection(cursor, route: committedRoute)
        }
        _ = try await activeEntry(requires: .receive)
        return messages
    }

    /// Publishes one cumulative receipt for committed inbound envelopes. The
    /// receipt uses its own packet bundle and does not advance application chains.
    /// Repeating after an interrupted append resumes the stored packet bytes.
    @discardableResult
    public func publishPendingReceipt() async throws -> Bool {
        guard !performingRelayWork else { throw Failure.relayOperationInProgress }
        performingRelayWork = true
        defer { performingRelayWork = false }

        while let pending = try await stateStore.nextDirectV5ReceiptPacket(
            relationshipID: relationshipID, endpoint: client.endpoint
        ) {
            let body = try await send(.appendOpaqueRouteV2(AppendOpaqueRouteRelayRequestV2(
                packet: pending.packet, sendCapability: pending.sendCapability
            )))
            guard case .opaqueRouteAppend(let receipt) = body, receipt.packetID == pending.packet.packetID else {
                throw Failure.invalidRelayResponse
            }
            if try await stateStore.acknowledgeDirectV5ReceiptPacket(
                pending, relationshipID: relationshipID, endpoint: client.endpoint
            ) { return true }
        }
        return false
    }

    /// Reads committed messages even after the relay lease expires.
    public func inbox() async throws -> [ReceivedMessage] {
        let entry = try await stateStore.directV5DeliveryEntry(
            relationshipID: relationshipID, endpoint: client.endpoint, requires: .neither
        )
        return entry.delivery?.inbox.map(ReceivedMessage.init) ?? []
    }

    // A large upload and download behind the same NAT can share one quota.
    // Bound waiting across the entire transfer, even when a peer keeps throttling.
    private func pauseForMediaLimit(_ retries: inout Int) async throws {
        guard retries < 6 else { throw Failure.relayRejected(code: .rateLimited, retryable: true) }
        let delay = 1 << retries
        retries += 1
        try await Task.sleep(for: .seconds(delay))
    }

    /// Downloads a committed attachment and returns bytes only after verifying the complete content.
    public func fetchAttachment(at counter: UInt64) async throws -> Data {
        guard counter > 0 else { throw Failure.invalidCounter }
        guard !performingRelayWork else { throw Failure.relayOperationInProgress }
        performingRelayWork = true
        defer { performingRelayWork = false }

        let entry = try await activeEntry(requires: .neither)
        guard let item = entry.delivery?.inbox.first(where: { $0.counter == counter - 1 }),
              let descriptor = item.attachment else { throw Failure.attachmentUnavailable }
        let snapshot = entry.snapshot
        let binding = snapshot.attachmentBinding(sender: snapshot.role == .initiator ? .responder : .initiator)
        var capability = try descriptor.blobCapability(binding: binding)
        defer { capability.secureWipe() }
        var bytes = Data()
        bytes.reserveCapacity(descriptor.metadata.byteCount)
        var verified = false
        defer { if !verified { bytes.secureWipe() } }
        var retries = 0
        for index in 0..<descriptor.metadata.chunkCount {
            let request = MediaBlobFetchRequestV1(blobID: descriptor.metadata.id, blobCapability: capability, chunkIndex: index)
            let body: RelaySuccessBody
            while true {
                try Task.checkCancellation()
                try await requireCommittedAttachment(item)
                do {
                    body = try await send(.fetchMediaBlobV1(request))
                    break
                } catch Failure.relayRejected(code: .rateLimited, retryable: true) {
                    try await pauseForMediaLimit(&retries)
                }
            }
            guard case .mediaBlobChunk(let response) = body, response.blobID == request.blobID,
                  response.chunkIndex == index else { throw Failure.invalidRelayResponse }
            var chunk = try descriptor.openChunk(response.payload, index: index, binding: binding)
            defer { chunk.secureWipe() }
            bytes.append(chunk)
        }
        try descriptor.verifyComplete(bytes)
        try await requireCommittedAttachment(item)
        try Task.checkCancellation()
        verified = true
        return bytes
    }

    private func requireCommittedAttachment(_ item: DirectV5DeliveryState.Inbound) async throws {
        let entry = try await activeEntry(requires: .neither)
        guard entry.delivery?.inbox.contains(item) == true else { throw Failure.attachmentUnavailable }
    }

    /// Removes saved local payloads through a previously received one-based count.
    public func acknowledgeReceived(through counter: UInt64) async throws {
        guard counter > 0 else { throw Failure.invalidCounter }
        try await stateStore.acknowledgeDirectV5Inbox(
            through: counter - 1, relationshipID: relationshipID, endpoint: client.endpoint
        )
    }

    /// Renews the same receive route within six hours of expiry and queues the
    /// signed lease update for the peer. Retry this operation after an ambiguous
    /// response. Early renewal still requires a live lease and a later expiry.
    public func maintainReceiveRoute(allowEarlyRenewal: Bool = false) async throws -> ReceiveLeaseProgress {
        guard !performingRelayWork else { throw Failure.relayOperationInProgress }
        performingRelayWork = true
        defer { performingRelayWork = false }

        if let attempt = try await stateStore.stageDirectV5ReceiveRenewal(
            relationshipID: relationshipID, endpoint: client.endpoint, allowEarlyRenewal: allowEarlyRenewal
        ) {
            let body = try await send(.renewOpaqueRouteV2(attempt.submission))
            guard case .opaqueRoute(let route) = body else { throw Failure.invalidRelayResponse }
            try await stateStore.acceptDirectV5ReceiveRenewal(
                route, for: attempt.submission.request, relationshipID: relationshipID, endpoint: client.endpoint
            )
        }

        var announced = false
        while true {
            switch try await stateStore.nextDirectV5LeaseAnnouncement(relationshipID: relationshipID, endpoint: client.endpoint) {
            case .idle:
                return announced ? .announced : .notDue
            case .waitingForPeerRoute:
                return .waitingForPeerRoute
            case .packet(let attempt):
                let body = try await send(.appendOpaqueRouteV2(AppendOpaqueRouteRelayRequestV2(
                    packet: attempt.packet, sendCapability: attempt.sendCapability
                )))
                guard case .opaqueRouteAppend(let receipt) = body, receipt.packetID == attempt.packet.packetID else {
                    throw Failure.invalidRelayResponse
                }
                try await stateStore.acknowledgeDirectV5LeaseAnnouncement(
                    attempt, relationshipID: relationshipID, endpoint: client.endpoint
                )
                announced = true
            }
        }
    }

    private func activeEntry(
        requires: ClientStateStore.DirectV5LiveRouteRequirement = .send
    ) async throws -> DirectV5MessagingActivationState.Entry {
        try await stateStore.directV5DeliveryEntry(relationshipID: relationshipID, endpoint: client.endpoint, requires: requires)
    }

    private func requestReceivePage(
        _ route: LocalOpaqueReceiveRouteV2, after cursor: OpaqueRouteCursorV2?, limit: UInt16
    ) async throws -> OpaqueRouteSyncResponseV2 {
        let request = try route.clientCapabilities.makeSyncRequest(after: cursor, limit: limit)
        let body = try await send(.syncOpaqueRouteV2(SyncOpaqueRouteRelayRequestV2(
            request: request, readCredential: route.clientCapabilities.readCredential
        )))
        guard case .opaqueRouteSync(let batch) = body, batch.packets.count <= Int(limit) else {
            throw Failure.invalidRelayResponse
        }
        return batch
    }

    private func authorizeRelayGarbageCollection(_ cursor: OpaqueRouteCursorV2, route: LocalOpaqueReceiveRouteV2) async throws {
        let commit = try route.clientCapabilities.makeCommitRequest(cursor: cursor)
        let body = try await send(.commitOpaqueRouteV2(CommitOpaqueRouteRelayRequestV2(
            request: commit, readCredential: route.clientCapabilities.readCredential
        )))
        guard case .opaqueRouteCommit(let response) = body, response.committedCursor == cursor else {
            throw Failure.invalidRelayResponse
        }
    }

    private func send(_ request: RelayRequest) async throws -> RelaySuccessBody {
        try Task.checkCancellation()
        let response = try await client.send(request)
        guard response.status == .success else {
            throw Failure.relayRejected(code: response.error?.code, retryable: response.error?.retryable == true)
        }
        guard let body = response.successBody else { throw Failure.invalidRelayResponse }
        return body
    }
}
