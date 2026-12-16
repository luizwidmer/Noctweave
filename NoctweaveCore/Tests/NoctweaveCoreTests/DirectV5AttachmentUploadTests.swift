import Foundation
import XCTest
@testable import NoctweaveCore

final class DirectV5AttachmentUploadTests: XCTestCase {
    private typealias Upload = DirectV5AttachmentUpload
    private let now = Date(timeIntervalSince1970: 1_850_000_000)
    private let mimeType = "application/octet-stream"
    private let ttl = 120

    func testRestoredUploadReusesExactRelayRequestsAndRecordsSequentialProof() throws {
        let binding = makeBinding()
        let transactionID = UUID()
        let file = Data(repeating: 0xC3, count: DirectV5Attachment.chunkSize) + Data([0xF1])
        var upload = try Upload(transactionID: transactionID, bytes: file, mimeType: mimeType, ttlSeconds: ttl, binding: binding)
        XCTAssertEqual(upload.transactionID, transactionID)
        XCTAssertTrue(upload.isStructurallyValid)
        XCTAssertTrue(upload.matches(bytes: file, mimeType: mimeType, ttlSeconds: ttl))
        XCTAssertFalse(upload.isReady(at: now))
        XCTAssertThrowsError(try upload.nextUploadRequest(binding: binding, at: now)) {
            XCTAssertEqual($0 as? Upload.Failure, .missingCreateReceipt)
        }

        var relay = RealtimeRelayRuntimeV1()
        let create = try upload.createRequest(binding: binding)
        let creation = try relay.createMediaBlob(create, now: now)
        upload = try restore(upload)
        XCTAssertEqual(try upload.createRequest(binding: binding), create)
        try upload.acceptCreate(relay.createMediaBlob(create, now: now + 1), binding: binding, at: now + 1)
        XCTAssertEqual(upload.expiresAt, creation.expiresAt)
        try upload.acceptCreate(creation, binding: binding, at: now + 2)

        let first = try XCTUnwrap(upload.nextUploadRequest(binding: binding, at: now + 2))
        XCTAssertEqual(first.chunkIndex, 0)
        XCTAssertEqual(first.idempotencyKey.count, 32)
        XCTAssertEqual(first.payload.count, DirectV5Attachment.chunkSize + 28)
        let firstReceipt = try relay.uploadMediaBlob(first, now: now + 2)
        upload = try restore(upload)
        XCTAssertEqual(try upload.nextUploadRequest(binding: binding, at: now + 3), first)
        let repeatedReceipt = try relay.uploadMediaBlob(first, now: now + 3)
        XCTAssertEqual(repeatedReceipt, firstReceipt)
        try upload.acceptUpload(repeatedReceipt, at: now + 3)
        try upload.acceptUpload(firstReceipt, at: now + 4)
        XCTAssertEqual(upload.uploadedChunks, 1)
        XCTAssertFalse(upload.isReady(at: now + 4))

        upload = try restore(upload)
        let second = try XCTUnwrap(upload.nextUploadRequest(binding: binding, at: now + 4))
        XCTAssertEqual(second.chunkIndex, 1)
        XCTAssertEqual(second.payload.count, 29)
        XCTAssertNotEqual(second.idempotencyKey, first.idempotencyKey)
        try upload.acceptUpload(relay.uploadMediaBlob(second, now: now + 4), at: now + 4)
        XCTAssertEqual(try restore(upload), upload)
        XCTAssertEqual(upload.uploadedChunks, 2)
        XCTAssertNil(try upload.nextUploadRequest(binding: binding, at: now + 5))
        XCTAssertTrue(upload.isReady(at: now + 5))
        XCTAssertFalse(upload.isReady(at: creation.expiresAt))
        XCTAssertThrowsError(try upload.nextUploadRequest(binding: binding, at: creation.expiresAt)) {
            XCTAssertEqual($0 as? Upload.Failure, .expired)
        }

        let firstClear = try upload.descriptor.openChunk(first.payload, index: 0, binding: binding)
        let secondClear = try upload.descriptor.openChunk(second.payload, index: 1, binding: binding)
        XCTAssertEqual(firstClear + secondClear, file)
    }

    func testPartialBatchReplaysExactEncryptedChunksBeforeAdvancing() throws {
        let binding = makeBinding()
        let limit = Upload.checkpointChunks
        let bytes = Data(repeating: 17, count: DirectV5Attachment.chunkSize * limit + 1)
        var upload = try Upload(transactionID: UUID(), bytes: bytes, mimeType: mimeType, ttlSeconds: ttl, binding: binding)
        var relay = RealtimeRelayRuntimeV1()
        try upload.acceptCreate(relay.createMediaBlob(upload.createRequest(binding: binding), now: now),
                                binding: binding, at: now)
        XCTAssertThrowsError(try upload.nextUploadRequests(binding: binding, at: now, limit: limit + 1))
        let batch = try upload.nextUploadRequests(binding: binding, at: now, limit: limit)
        XCTAssertEqual(batch.map(\.chunkIndex), Array(0..<limit))
        for request in batch.suffix(3).reversed() { _ = try relay.uploadMediaBlob(request, now: now) }
        upload = try restore(upload)
        let retry = try upload.nextUploadRequests(binding: binding, at: now + 1, limit: limit)
        XCTAssertEqual(batch, retry)
        for request in retry {
            try upload.acceptUpload(relay.uploadMediaBlob(request, now: now + 1), at: now + 1)
        }
        let last = try restore(upload).nextUploadRequests(binding: binding, at: now + 2, limit: limit)
        XCTAssertEqual(last.map(\.chunkIndex), [limit])
        XCTAssertFalse(upload.isReady(at: now + 2))
    }

    func testRejectsMismatchedRelayEvidenceAndInvalidRestoredProgress() throws {
        let binding = makeBinding()
        let file = Data(repeating: 0xA1, count: DirectV5Attachment.chunkSize + 1)
        var upload = try Upload(transactionID: UUID(), bytes: file, mimeType: mimeType, ttlSeconds: ttl, binding: binding)
        XCTAssertTrue(try upload.validates(binding: binding))
        let wrongBinding = DirectV5Attachment.Binding(
            relationshipId: binding.relationshipId, conversationId: binding.conversationId,
            transcriptHash: binding.transcriptHash, sender: .responder
        )
        XCTAssertFalse(try upload.validates(binding: wrongBinding))
        XCTAssertThrowsError(try upload.createRequest(binding: wrongBinding)) {
            XCTAssertEqual($0 as? Upload.Failure, .invalidBinding)
        }
        XCTAssertFalse(upload.matches(bytes: file.dropLast(), mimeType: mimeType, ttlSeconds: ttl))
        XCTAssertFalse(upload.matches(bytes: file, mimeType: "image/png", ttlSeconds: ttl))
        XCTAssertFalse(upload.matches(bytes: file, mimeType: mimeType, ttlSeconds: ttl + 1))
        XCTAssertFalse(upload.matches(bytes: Data(repeating: 0xA2, count: file.count), mimeType: mimeType, ttlSeconds: ttl))

        let create = try upload.createRequest(binding: binding)
        let expiry = now + Double(ttl)
        let invalidReceipts: [MediaBlobCreatedV1] = [
            .init(blobID: UUID(), blobCapability: create.blobCapability, chunkCount: create.chunkCount, expiresAt: expiry),
            .init(blobID: create.blobID, blobCapability: Data(repeating: 0, count: 32), chunkCount: create.chunkCount, expiresAt: expiry),
            .init(blobID: create.blobID, blobCapability: create.blobCapability, chunkCount: 1, expiresAt: expiry),
            .init(blobID: create.blobID, blobCapability: create.blobCapability, chunkCount: create.chunkCount, expiresAt: expiry + 1)
        ]
        for receipt in invalidReceipts {
            XCTAssertThrowsError(try upload.acceptCreate(receipt, binding: binding, at: now)) {
                XCTAssertEqual($0 as? Upload.Failure, .invalidCreateReceipt)
            }
        }
        XCTAssertNil(upload.expiresAt)
        let receipt = MediaBlobCreatedV1(
            blobID: create.blobID, blobCapability: create.blobCapability, chunkCount: create.chunkCount, expiresAt: expiry
        )
        XCTAssertThrowsError(try upload.acceptCreate(receipt, binding: binding, at: expiry)) {
            XCTAssertEqual($0 as? Upload.Failure, .expired)
        }
        try upload.acceptCreate(receipt, binding: binding, at: now)
        let conflict = MediaBlobCreatedV1(
            blobID: create.blobID, blobCapability: create.blobCapability, chunkCount: create.chunkCount, expiresAt: expiry - 1
        )
        XCTAssertThrowsError(try upload.acceptCreate(conflict, binding: binding, at: now)) {
            XCTAssertEqual($0 as? Upload.Failure, .conflictingCreateReceipt)
        }

        let first = try XCTUnwrap(upload.nextUploadRequest(binding: binding, at: now))
        let invalidChunks: [MediaBlobChunkV1] = [
            .init(blobID: create.blobID, chunkIndex: 1, payload: first.payload),
            .init(blobID: UUID(), chunkIndex: 0, payload: first.payload),
            .init(blobID: create.blobID, chunkIndex: 0, payload: Data(first.payload.dropLast()))
        ]
        for chunk in invalidChunks {
            XCTAssertThrowsError(try upload.acceptUpload(chunk, at: now)) {
                XCTAssertEqual($0 as? Upload.Failure, .invalidUploadReceipt)
            }
        }
        XCTAssertEqual(upload.uploadedChunks, 0)
        XCTAssertEqual(upload.expiresAt, expiry)

        let bytes = try NoctweaveCoder.encode(upload)
        var fields = try XCTUnwrap(JSONSerialization.jsonObject(with: bytes) as? [String: Any])
        fields.removeValue(forKey: "expiresAt")
        fields["uploadedChunks"] = 1
        XCTAssertThrowsError(try NoctweaveCoder.decode(Upload.self, from: JSONSerialization.data(withJSONObject: fields))) {
            XCTAssertEqual($0 as? Upload.Failure, .invalidState)
        }
    }

    private func makeBinding() -> DirectV5Attachment.Binding {
        DirectV5Attachment.Binding(
            relationshipId: UUID(), conversationId: UUID(),
            transcriptHash: Data(repeating: 0x65, count: 48), sender: .initiator
        )
    }

    private func restore(_ upload: Upload) throws -> Upload {
        try NoctweaveCoder.decode(Upload.self, from: NoctweaveCoder.encode(upload))
    }
}
