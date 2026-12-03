import CryptoKit
import Foundation

/// End-to-end attachment descriptors and chunk protection for an authenticated Direct v5 session.
public enum DirectV5Attachment {
    public static let type = "nw.direct-v5.attachment"
    public static let chunkSize = 64 * 1024
    public static let maximumBytes = 8 * 1024 * 1024
    public static let maximumDescriptorBytes = 1_024
    public static let defaultTTLSeconds = 86_400

    private static let version = 1
    private static let secretBytes = 32
    private static let digestBytes = 48
    private static let sealedOverhead = 12 + 16
    private static let mimePunctuation = Set("!#$&^_.+-".utf8)

    public enum Failure: Error, Equatable {
        case invalidDescriptor
        case invalidBinding
        case invalidChunk
        case authenticationFailed
        case invalidContent
    }

    /// Obtain these fields from the authenticated session and the direction of the attachment envelope.
    public struct Binding: Encodable, Equatable, Sendable {
        public let relationshipId: UUID
        public let conversationId: UUID
        public let transcriptHash: Data
        public let sender: DirectV5Bootstrap.Role

        public init(relationshipId: UUID, conversationId: UUID, transcriptHash: Data, sender: DirectV5Bootstrap.Role) {
            self.relationshipId = relationshipId
            self.conversationId = conversationId
            self.transcriptHash = transcriptHash
            self.sender = sender
        }
    }

    public struct Metadata: Codable, Equatable, Sendable {
        public let id: UUID
        public let mimeType: String
        public let byteCount: Int
        public let sha384: Data
        public let ttlSeconds: Int

        public var chunkCount: Int { (byteCount - 1) / chunkSize + 1 }

        fileprivate init(id: UUID, mimeType: String, byteCount: Int, sha384: Data, ttlSeconds: Int) {
            self.id = id
            self.mimeType = mimeType
            self.byteCount = byteCount
            self.sha384 = sha384
            self.ttlSeconds = ttlSeconds
        }

        public init(from decoder: Decoder) throws {
            let values = try decoder.container(keyedBy: CodingKeys.self)
            self.init(
                id: try values.decode(UUID.self, forKey: .id), mimeType: try values.decode(String.self, forKey: .mimeType),
                byteCount: try values.decode(Int.self, forKey: .byteCount), sha384: try values.decode(Data.self, forKey: .sha384),
                ttlSeconds: try values.decode(Int.self, forKey: .ttlSeconds)
            )
            guard isValid else { throw Failure.invalidDescriptor }
        }

        fileprivate var isValid: Bool {
            (1...maximumBytes).contains(byteCount) && sha384.count == digestBytes
                && (60...604_800).contains(ttlSeconds) && isCanonicalMIME(mimeType)
        }

        fileprivate func bytes(at index: Int) throws -> Int {
            guard (0..<chunkCount).contains(index) else { throw Failure.invalidChunk }
            return min(chunkSize, byteCount - index * chunkSize)
        }
    }

    public struct Descriptor: Equatable, Sendable, CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable {
        public let metadata: Metadata
        private let secret: SymmetricKey

        fileprivate init(metadata: Metadata, secret: Data) throws {
            guard metadata.isValid, secret.count == secretBytes, secret.contains(where: { $0 != 0 }) else {
                throw Failure.invalidDescriptor
            }
            self.metadata = metadata
            self.secret = SymmetricKey(data: secret)
        }

        /// These bytes contain the content secret. Seal them inside the typed attachment envelope.
        public func canonicalWire() throws -> Data {
            var bytes = secret.dataRepresentation
            defer { bytes.secureWipe() }
            return try NoctweaveCanonicalJSON.encode(Wire(type: type, version: version, metadata: metadata, secret: bytes))
        }

        public func blobCapability(binding: Binding) throws -> Data {
            let context = CapabilityContext(binding: binding, metadata: metadata)
            return try derive(context, binding: binding).dataRepresentation
        }

        public func sealChunk(_ bytes: Data, index: Int, binding: Binding) throws -> Data {
            guard bytes.count == (try metadata.bytes(at: index)) else { throw Failure.invalidChunk }
            let (key, aad) = try chunkMaterial(index: index, binding: binding)
            let nonce = AES.GCM.Nonce()
            let box = try AES.GCM.seal(bytes, using: key, nonce: nonce, authenticating: aad)
            return Data(nonce) + box.ciphertext + box.tag
        }

        public func openChunk(_ wire: Data, index: Int, binding: Binding) throws -> Data {
            guard wire.count == (try metadata.bytes(at: index)) + sealedOverhead else { throw Failure.invalidChunk }
            let (key, aad) = try chunkMaterial(index: index, binding: binding)
            do {
                return try AES.GCM.open(AES.GCM.SealedBox(combined: wire), using: key, authenticating: aad)
            } catch {
                throw Failure.authenticationFailed
            }
        }

        public func verifyComplete(_ bytes: Data) throws {
            guard bytes.count == metadata.byteCount, Data(SHA384.hash(data: bytes)) == metadata.sha384 else {
                throw Failure.invalidContent
            }
        }

        public var description: String { "DirectV5Attachment.Descriptor(<redacted>)" }
        public var debugDescription: String { description }
        public var customMirror: Mirror { Mirror(self, children: [:], displayStyle: .struct) }

        private func chunkMaterial(index: Int, binding: Binding) throws -> (SymmetricKey, Data) {
            let context = ChunkContext(purpose: "\(type).chunk-key", binding: binding, metadata: metadata, chunkIndex: index)
            let key = try derive(context, binding: binding)
            let authenticated = ChunkContext(purpose: "\(type).chunk", binding: binding, metadata: metadata, chunkIndex: index)
            return (key, try NoctweaveCanonicalJSON.encode(authenticated))
        }

        private func derive(_ context: some Encodable, binding: Binding) throws -> SymmetricKey {
            guard binding.transcriptHash.count == digestBytes else { throw Failure.invalidBinding }
            return try HKDF<SHA384>.deriveKey(
                inputKeyMaterial: secret, salt: binding.transcriptHash,
                info: NoctweaveCanonicalJSON.encode(context), outputByteCount: secretBytes
            )
        }
    }

    public static func prepare(_ bytes: Data, mimeType: String, ttlSeconds: Int = defaultTTLSeconds) throws -> Descriptor {
        guard (1...maximumBytes).contains(bytes.count), isCanonicalMIME(mimeType), (60...604_800).contains(ttlSeconds) else {
            throw Failure.invalidDescriptor
        }
        let metadata = Metadata(id: UUID(), mimeType: mimeType, byteCount: bytes.count, sha384: Data(SHA384.hash(data: bytes)), ttlSeconds: ttlSeconds)
        var secret = SymmetricKey(size: .bits256).dataRepresentation
        defer { secret.secureWipe() }
        return try Descriptor(metadata: metadata, secret: secret)
    }

    public static func openDescriptor(_ wire: Data) throws -> Descriptor {
        guard (1...maximumDescriptorBytes).contains(wire.count),
              var decoded = try? NoctweaveCoder.decode(Wire.self, from: wire) else {
            throw Failure.invalidDescriptor
        }
        defer { decoded.secret.secureWipe() }
        guard decoded.type == type, decoded.version == version,
              var encoded = try? NoctweaveCanonicalJSON.encode(decoded) else { throw Failure.invalidDescriptor }
        defer { encoded.secureWipe() }
        guard encoded == wire else { throw Failure.invalidDescriptor }
        return try Descriptor(metadata: decoded.metadata, secret: decoded.secret)
    }

    /// Checks whether the media type uses the attachment descriptor's canonical form.
    public static func isCanonicalMIME(_ mimeType: String) -> Bool {
        guard mimeType.utf8.count <= 128 else { return false }
        let parts = mimeType.split(separator: "/", omittingEmptySubsequences: false)
        return parts.count == 2 && parts.allSatisfy { part in
            !part.isEmpty && part.utf8.allSatisfy { byte in
                (97...122).contains(byte) || (48...57).contains(byte) || mimePunctuation.contains(byte)
            }
        }
    }

    private struct Wire: Codable {
        let type: String
        let version: Int
        let metadata: Metadata
        var secret: Data
    }

    private struct CapabilityContext: Encodable {
        let purpose = "nw.direct-v5.attachment.blob-capability"
        let version = DirectV5Attachment.version
        let binding: Binding
        let metadata: Metadata
    }

    private struct ChunkContext: Encodable {
        let purpose: String
        let version = DirectV5Attachment.version
        let binding: Binding
        let metadata: Metadata
        let chunkIndex: Int
    }
}
