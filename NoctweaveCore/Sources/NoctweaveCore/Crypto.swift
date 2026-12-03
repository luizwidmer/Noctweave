import CryptoKit
import Foundation

public enum CryptoError: Error, Equatable {
    case invalidPublicKey
    case invalidPrivateKey
    case invalidSignature
    case invalidPayload
    case counterOutOfOrder
    case counterReplay
    case counterWindowExceeded
    case algorithmUnavailable
    case operationFailed
}

public struct SigningKeyPair: Codable {
    public let privateKeyData: Data
    public let publicKeyData: Data

    private enum CodingKeys: String, CodingKey {
        case privateKeyData
        case publicKeyData
    }

    public static func generate() throws -> SigningKeyPair {
        let keyPair = try MLDSAAlgorithm.mlDsa65.generateKeyPair()
        return SigningKeyPair(uncheckedPrivateKeyData: keyPair.privateKeyData, publicKeyData: keyPair.publicKeyData)
    }

    public init(privateKeyData: Data, publicKeyData: Data) throws {
        let keyPair = try MLDSAAlgorithm.mlDsa65.importKeyPair(privateKeyData: privateKeyData, publicKeyData: publicKeyData)
        self.init(uncheckedPrivateKeyData: keyPair.privateKeyData, publicKeyData: keyPair.publicKeyData)
    }

    private init(uncheckedPrivateKeyData: Data, publicKeyData: Data) {
        self.privateKeyData = uncheckedPrivateKeyData
        self.publicKeyData = publicKeyData
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        let privateKeyData = try container.decode(Data.self, forKey: .privateKeyData)
        let publicKeyData = try container.decode(Data.self, forKey: .publicKeyData)
        try self.init(privateKeyData: privateKeyData, publicKeyData: publicKeyData)
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(privateKeyData, forKey: .privateKeyData)
        try container.encode(publicKeyData, forKey: .publicKeyData)
    }

    public func sign(_ data: Data) throws -> Data {
        try MLDSAAlgorithm.mlDsa65.sign(data, privateKeyData: privateKeyData, publicKeyData: publicKeyData)
    }

    /// Verifies peer-controlled signature material without hiding a local
    /// ML-DSA runtime or algorithm-availability failure.
    public static func verifyThrowing(
        signature: Data,
        data: Data,
        publicKeyData: Data
    ) throws -> Bool {
        try MLDSAAlgorithm.mlDsa65.verify(signature: signature, data: data, publicKeyData: publicKeyData)
    }

    public static func verify(signature: Data, data: Data, publicKeyData: Data) -> Bool {
        (try? verifyThrowing(
            signature: signature,
            data: data,
            publicKeyData: publicKeyData
        )) == true
    }

    public static func isValidPublicKeyThrowing(_ publicKeyData: Data) throws -> Bool {
        try MLDSAAlgorithm.mlDsa65.isValidPublicKey(publicKeyData)
    }

    public static func isValidPublicKey(_ publicKeyData: Data) -> Bool {
        (try? isValidPublicKeyThrowing(publicKeyData)) == true
    }
}

public struct KEMOutput: Codable, Equatable {
    public let ciphertext: Data
    public var sharedSecret: Data

    public init(ciphertext: Data, sharedSecret: Data) {
        self.ciphertext = ciphertext
        self.sharedSecret = sharedSecret
    }
}

public struct AgreementKeyPair: Codable {
    public let privateKeyData: Data
    public let publicKeyData: Data

    private enum CodingKeys: String, CodingKey {
        case privateKeyData
        case publicKeyData
    }

    public static func generate() throws -> AgreementKeyPair {
        let keyPair = try MLKEMAlgorithm.mlKem768.generateKeyPair()
        return AgreementKeyPair(uncheckedPrivateKeyData: keyPair.privateKeyData, publicKeyData: keyPair.publicKeyData)
    }

    public init(privateKeyData: Data, publicKeyData: Data) throws {
        let keyPair = try MLKEMAlgorithm.mlKem768.importKeyPair(privateKeyData: privateKeyData, publicKeyData: publicKeyData)
        self.init(uncheckedPrivateKeyData: keyPair.privateKeyData, publicKeyData: keyPair.publicKeyData)
    }

    private init(uncheckedPrivateKeyData: Data, publicKeyData: Data) {
        self.privateKeyData = uncheckedPrivateKeyData
        self.publicKeyData = publicKeyData
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        let privateKeyData = try container.decode(Data.self, forKey: .privateKeyData)
        let publicKeyData = try container.decode(Data.self, forKey: .publicKeyData)
        try self.init(privateKeyData: privateKeyData, publicKeyData: publicKeyData)
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(privateKeyData, forKey: .privateKeyData)
        try container.encode(publicKeyData, forKey: .publicKeyData)
    }

    public static func encapsulate(to publicKeyData: Data) throws -> KEMOutput {
        try MLKEMAlgorithm.mlKem768.encapsulate(to: publicKeyData)
    }

    public static func isValidPublicKeyThrowing(_ publicKeyData: Data) throws -> Bool {
        try MLKEMAlgorithm.mlKem768.isValidPublicKey(publicKeyData)
    }

    public static func isValidPublicKey(_ publicKeyData: Data) -> Bool {
        (try? isValidPublicKeyThrowing(publicKeyData)) == true
    }

    public func decapsulate(ciphertext: Data) throws -> Data {
        try MLKEMAlgorithm.mlKem768.decapsulate(
            ciphertext: ciphertext,
            privateKeyData: privateKeyData,
            publicKeyData: publicKeyData
        )
    }
}

public enum CryptoBox {
    public static func encrypt(_ plaintext: Data, key: SymmetricKey, authenticatedData: Data) throws -> EncryptedPayload {
        let nonce = AES.GCM.Nonce()
        let sealed = try AES.GCM.seal(plaintext, using: key, nonce: nonce, authenticating: authenticatedData)
        return EncryptedPayload(nonce: Data(sealed.nonce), ciphertext: sealed.ciphertext, tag: sealed.tag)
    }

    public static func decrypt(_ payload: EncryptedPayload, key: SymmetricKey, authenticatedData: Data) throws -> Data {
        do {
            let nonce = try AES.GCM.Nonce(data: payload.nonce)
            let box = try AES.GCM.SealedBox(
                nonce: nonce,
                ciphertext: payload.ciphertext,
                tag: payload.tag
            )
            return try AES.GCM.open(box, using: key, authenticating: authenticatedData)
        } catch {
            // Authentication failure and malformed sealed-box bytes are
            // deterministic properties of this envelope. Normalize them so
            // ordered opaque-route consumers can quarantine the event without
            // treating it as a transient crypto-runtime failure.
            throw CryptoError.invalidPayload
        }
    }

    public static func fingerprint(for publicKeyData: Data) -> String {
        let hash = SHA256.hash(data: publicKeyData)
        return Data(hash).base64EncodedString()
    }

    public static func deriveChainKey(sharedSecret: Data, salt: Data, info: Data) -> Data {
        let baseKey = SymmetricKey(data: sharedSecret)
        let derived = HKDF<SHA256>.deriveKey(inputKeyMaterial: baseKey, salt: salt, info: info, outputByteCount: 32)
        return derived.dataRepresentation
    }
}

public struct EncryptedPayload: Codable, Equatable {
    public static let nonceByteCount = 12
    public static let tagByteCount = 16
    /// The largest encrypted payload used by any current protocol module.
    /// Individual modules, including attachment upload, impose tighter bounds.
    public static let maximumCiphertextBytes = 2 * 1_024 * 1_024

    public let nonce: Data
    public let ciphertext: Data
    public let tag: Data

    private enum CodingKeys: String, CodingKey, CaseIterable {
        case nonce
        case ciphertext
        case tag
    }

    public init(nonce: Data, ciphertext: Data, tag: Data) {
        self.nonce = nonce
        self.ciphertext = ciphertext
        self.tag = tag
    }

    public init(from decoder: Decoder) throws {
        let strict = try decoder.container(keyedBy: EncryptedPayloadCodingKey.self)
        guard Set(strict.allKeys.map(\.stringValue))
                == Set(CodingKeys.allCases.map(\.rawValue)) else {
            throw DecodingError.dataCorrupted(
                .init(
                    codingPath: decoder.codingPath,
                    debugDescription: "Encrypted payload fields must match the current schema exactly"
                )
            )
        }
        let values = try decoder.container(keyedBy: CodingKeys.self)
        nonce = try values.decode(Data.self, forKey: .nonce)
        ciphertext = try values.decode(Data.self, forKey: .ciphertext)
        tag = try values.decode(Data.self, forKey: .tag)
        guard isStructurallyValid else {
            throw DecodingError.dataCorrupted(
                .init(
                    codingPath: decoder.codingPath,
                    debugDescription: "Encrypted payload has invalid cryptographic field lengths"
                )
            )
        }
    }

    public func encode(to encoder: Encoder) throws {
        guard isStructurallyValid else {
            throw EncodingError.invalidValue(
                self,
                .init(
                    codingPath: encoder.codingPath,
                    debugDescription: "Encrypted payload has invalid cryptographic field lengths"
                )
            )
        }
        var values = encoder.container(keyedBy: CodingKeys.self)
        try values.encode(nonce, forKey: .nonce)
        try values.encode(ciphertext, forKey: .ciphertext)
        try values.encode(tag, forKey: .tag)
    }

    public var isStructurallyValid: Bool {
        nonce.count == Self.nonceByteCount
            && tag.count == Self.tagByteCount
            && !ciphertext.isEmpty
            && ciphertext.count <= Self.maximumCiphertextBytes
    }
}

private struct EncryptedPayloadCodingKey: CodingKey {
    let stringValue: String
    let intValue: Int?

    init?(stringValue: String) {
        self.stringValue = stringValue
        intValue = nil
    }

    init?(intValue: Int) {
        stringValue = String(intValue)
        self.intValue = intValue
    }
}
