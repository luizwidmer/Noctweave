import CryptoKit
import Foundation

/// Anchored upload intent. Its exact encrypted requests can be retried after a restart.
struct DirectV5AttachmentUpload: Codable, Equatable, Sendable,
    CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable {
    private static let sealedChunkOverhead = 12 + 16
    private static let idempotencyKeyBytes = 32
    // Keep persisted expiry within the relay response timestamp range.
    private static let latestRelayTimestamp: TimeInterval = 4_102_444_800

    enum Failure: Error, Equatable {
        case invalidState
        case invalidBinding
        case missingCreateReceipt
        case invalidCreateReceipt
        case conflictingCreateReceipt
        case expired
        case invalidUploadReceipt
    }

    private struct Chunk: Codable, Equatable, Sendable {
        let ciphertext: Data
        let idempotencyKey: Data
    }

    let transactionID: UUID
    let descriptor: DirectV5Attachment.Descriptor
    private let capabilityDigest: Data
    private let chunks: [Chunk]
    private(set) var expiresAt: Date?
    private(set) var uploadedChunks = 0

    private enum CodingKeys: String, CodingKey, CaseIterable {
        case transactionID, descriptor, capabilityDigest, chunks, expiresAt, uploadedChunks
    }

    init(
        transactionID: UUID, bytes: Data, mimeType: String, ttlSeconds: Int, binding: DirectV5Attachment.Binding
    ) throws {
        let descriptor = try DirectV5Attachment.prepare(bytes, mimeType: mimeType, ttlSeconds: ttlSeconds)
        var capability = try descriptor.blobCapability(binding: binding)
        defer { capability.secureWipe() }
        self.transactionID = transactionID
        self.descriptor = descriptor
        capabilityDigest = Data(SHA256.hash(data: capability))
        chunks = try (0..<descriptor.metadata.chunkCount).map { index in
            let lower = bytes.startIndex + index * DirectV5Attachment.chunkSize
            let upper = min(bytes.endIndex, lower + DirectV5Attachment.chunkSize)
            var plaintext = Data(bytes[lower..<upper])
            defer { plaintext.secureWipe() }
            return Chunk(
                ciphertext: try descriptor.sealChunk(plaintext, index: index, binding: binding),
                idempotencyKey: SymmetricKey(size: .bits256).dataRepresentation
            )
        }
    }

    init(from decoder: Decoder) throws {
        let values = try strictClientStateContainer(
            decoder, keyedBy: CodingKeys.self, description: "Direct v5 attachment upload",
            optionalKeys: [.expiresAt]
        )
        transactionID = try values.decode(UUID.self, forKey: .transactionID)
        var descriptorWire = try values.decode(Data.self, forKey: .descriptor)
        defer { descriptorWire.secureWipe() }
        descriptor = try DirectV5Attachment.openDescriptor(descriptorWire)
        capabilityDigest = try values.decode(Data.self, forKey: .capabilityDigest)
        chunks = try values.decode([Chunk].self, forKey: .chunks)
        expiresAt = try values.decodeIfPresent(Date.self, forKey: .expiresAt)
        uploadedChunks = try values.decode(Int.self, forKey: .uploadedChunks)
        guard isStructurallyValid else { throw Failure.invalidState }
    }

    func encode(to encoder: Encoder) throws {
        var values = encoder.container(keyedBy: CodingKeys.self)
        var descriptorWire = try descriptor.canonicalWire()
        defer { descriptorWire.secureWipe() }
        try values.encode(transactionID, forKey: .transactionID)
        try values.encode(descriptorWire, forKey: .descriptor)
        try values.encode(capabilityDigest, forKey: .capabilityDigest)
        try values.encode(chunks, forKey: .chunks)
        try values.encodeIfPresent(expiresAt, forKey: .expiresAt)
        try values.encode(uploadedChunks, forKey: .uploadedChunks)
    }

    var isStructurallyValid: Bool {
        let metadata = descriptor.metadata
        guard capabilityDigest.count == SHA256.Digest.byteCount,
              chunks.count == metadata.chunkCount, (0...chunks.count).contains(uploadedChunks),
              expiresAt.map(Self.isCanonicalRelayTime) ?? (uploadedChunks == 0),
              Set(chunks.map(\.idempotencyKey)).count == chunks.count else { return false }
        return chunks.enumerated().allSatisfy { index, chunk in
            let clearLength = min(DirectV5Attachment.chunkSize, metadata.byteCount - index * DirectV5Attachment.chunkSize)
            return chunk.ciphertext.count == clearLength + Self.sealedChunkOverhead
                && chunk.idempotencyKey.count == Self.idempotencyKeyBytes
        }
    }

    func validates(binding: DirectV5Attachment.Binding) throws -> Bool {
        var capability = try descriptor.blobCapability(binding: binding)
        defer { capability.secureWipe() }
        return Data(SHA256.hash(data: capability)) == capabilityDigest
    }

    func matches(bytes: Data, mimeType: String, ttlSeconds: Int) -> Bool {
        let metadata = descriptor.metadata
        return bytes.count == metadata.byteCount && mimeType == metadata.mimeType && ttlSeconds == metadata.ttlSeconds
            && Data(SHA384.hash(data: bytes)) == metadata.sha384
    }

    static func transactionDigest(bytes: Data, mimeType: String, ttlSeconds: Int) throws -> Data {
        try transactionDigest(contentDigest: Data(SHA384.hash(data: bytes)), mimeType: mimeType, ttlSeconds: ttlSeconds)
    }

    func transactionDigest() throws -> Data {
        let metadata = descriptor.metadata
        return try Self.transactionDigest(contentDigest: metadata.sha384, mimeType: metadata.mimeType, ttlSeconds: metadata.ttlSeconds)
    }

    private static func transactionDigest(contentDigest: Data, mimeType: String, ttlSeconds: Int) throws -> Data {
        struct Input: Encodable {
            let purpose = "nw.direct-v5.attachment.transaction"
            let contentDigest: Data
            let mimeType: String
            let ttlSeconds: Int
        }
        let input = Input(contentDigest: contentDigest, mimeType: mimeType, ttlSeconds: ttlSeconds)
        return try Data(SHA384.hash(data: NoctweaveCanonicalJSON.encode(input)))
    }

    func isReady(at now: Date) -> Bool {
        uploadedChunks == chunks.count && expiresAt.map { $0 > now } == true
    }

    func createRequest(binding: DirectV5Attachment.Binding) throws -> MediaBlobCreateRequestV1 {
        let metadata = descriptor.metadata
        return MediaBlobCreateRequestV1(
            blobID: metadata.id, blobCapability: try boundCapability(binding),
            chunkCount: metadata.chunkCount, ttlSeconds: metadata.ttlSeconds
        )
    }

    func nextUploadRequest(binding: DirectV5Attachment.Binding, at now: Date) throws -> MediaBlobUploadRequestV1? {
        try nextUploadRequests(binding: binding, at: now, limit: 1).first
    }

    static let checkpointChunks = 8

    func nextUploadRequests(binding: DirectV5Attachment.Binding, at now: Date, limit: Int) throws -> [MediaBlobUploadRequestV1] {
        try requireLiveCreateReceipt(at: now)
        guard (1...Self.checkpointChunks).contains(limit) else { throw Failure.invalidState }
        let end = min(chunks.count, uploadedChunks + limit)
        guard uploadedChunks < end else { return [] }
        let capability = try boundCapability(binding)
        return (uploadedChunks..<end).map { index in
            MediaBlobUploadRequestV1(blobID: descriptor.metadata.id, blobCapability: capability,
                chunkIndex: index, payload: chunks[index].ciphertext, idempotencyKey: chunks[index].idempotencyKey)
        }
    }

    mutating func acceptCreate(_ receipt: MediaBlobCreatedV1, binding: DirectV5Attachment.Binding, at now: Date) throws {
        let request = try createRequest(binding: binding)
        let latestExpiry = floor(now.timeIntervalSince1970) + Double(request.ttlSeconds)
        guard receipt.blobID == request.blobID, receipt.blobCapability == request.blobCapability,
              receipt.chunkCount == request.chunkCount, Self.isCanonicalRelayTime(receipt.expiresAt),
              receipt.expiresAt.timeIntervalSince1970 <= latestExpiry else { throw Failure.invalidCreateReceipt }
        guard receipt.expiresAt > now else { throw Failure.expired }
        if let expiresAt {
            guard receipt.expiresAt == expiresAt else { throw Failure.conflictingCreateReceipt }
            return
        }
        expiresAt = receipt.expiresAt
    }

    mutating func acceptUpload(_ receipt: MediaBlobChunkV1, at now: Date) throws {
        try requireLiveCreateReceipt(at: now)
        let index = receipt.chunkIndex
        guard receipt.blobID == descriptor.metadata.id, chunks.indices.contains(index), index <= uploadedChunks,
              receipt.payload == chunks[index].ciphertext else { throw Failure.invalidUploadReceipt }
        if index == uploadedChunks { uploadedChunks += 1 }
    }

    private func requireLiveCreateReceipt(at now: Date) throws {
        guard let expiresAt else { throw Failure.missingCreateReceipt }
        guard expiresAt > now else { throw Failure.expired }
    }

    private func boundCapability(_ binding: DirectV5Attachment.Binding) throws -> Data {
        var capability = try descriptor.blobCapability(binding: binding)
        guard Data(SHA256.hash(data: capability)) == capabilityDigest else {
            capability.secureWipe()
            throw Failure.invalidBinding
        }
        return capability
    }

    private static func isCanonicalRelayTime(_ date: Date) -> Bool {
        let seconds = date.timeIntervalSince1970
        return seconds.isFinite && seconds > 0 && seconds <= latestRelayTimestamp && floor(seconds) == seconds
    }

    var description: String { "DirectV5AttachmentUpload(<redacted>)" }
    var debugDescription: String { description }
    var customMirror: Mirror { Mirror(self, children: [:], displayStyle: .struct) }
}
