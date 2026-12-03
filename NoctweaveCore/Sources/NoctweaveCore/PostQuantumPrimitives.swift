import Foundation
import liboqs

private enum PQCLibrary {
    static let initialize: Void = OQS_init()
}

public enum MLDSAAlgorithm: Equatable, Sendable {
    case mlDsa65
    case mlDsa87

    public func generateKeyPair() throws -> MLDSAKeyPair {
        let signature = try makeSignature()
        defer { OQS_SIG_free(signature) }
        var publicKey = Data(count: Int(signature.pointee.length_public_key))
        var privateKey = Data(count: Int(signature.pointee.length_secret_key))
        let result = publicKey.withUnsafeMutableBytes { publicPointer in
            privateKey.withUnsafeMutableBytes { privatePointer in
                OQS_SIG_keypair(
                    signature,
                    publicPointer.baseAddress?.assumingMemoryBound(to: UInt8.self),
                    privatePointer.baseAddress?.assumingMemoryBound(to: UInt8.self)
                )
            }
        }
        guard result == OQS_SUCCESS else {
            privateKey.secureWipe()
            throw CryptoError.operationFailed
        }
        return MLDSAKeyPair(algorithm: self, privateKeyData: privateKey, publicKeyData: publicKey)
    }

    public func importKeyPair(privateKeyData: Data, publicKeyData: Data) throws -> MLDSAKeyPair {
        let signature = try makeSignature()
        defer { OQS_SIG_free(signature) }
        guard privateKeyData.count == Int(signature.pointee.length_secret_key),
              publicKeyData.count == Int(signature.pointee.length_public_key) else {
            throw CryptoError.invalidPrivateKey
        }
        let challenge = Data("Noctweave/\(liboqsName)/keypair-validation/v1".utf8)
        var proof = try sign(challenge, privateKeyData: privateKeyData, using: signature, failure: .operationFailed)
        defer { proof.secureWipe() }
        guard verify(proof, data: challenge, publicKeyData: publicKeyData, using: signature) else {
            throw CryptoError.invalidPrivateKey
        }
        return MLDSAKeyPair(algorithm: self, privateKeyData: privateKeyData, publicKeyData: publicKeyData)
    }

    public func verify(signature: Data, data: Data, publicKeyData: Data) throws -> Bool {
        let algorithm = try makeSignature()
        defer { OQS_SIG_free(algorithm) }
        guard data.count <= Self.maximumSignedMessageBytes,
              publicKeyData.count == Int(algorithm.pointee.length_public_key),
              signature.count == Int(algorithm.pointee.length_signature) else {
            return false
        }
        return verify(signature, data: data, publicKeyData: publicKeyData, using: algorithm)
    }

    /// Checks the raw public key length for this parameter set.
    public func isValidPublicKey(_ publicKeyData: Data) throws -> Bool {
        let signature = try makeSignature()
        defer { OQS_SIG_free(signature) }
        return publicKeyData.count == Int(signature.pointee.length_public_key)
    }

    func sign(_ data: Data, privateKeyData: Data, publicKeyData: Data) throws -> Data {
        let signature = try makeSignature()
        defer { OQS_SIG_free(signature) }
        guard data.count <= Self.maximumSignedMessageBytes else {
            throw CryptoError.invalidPayload
        }
        guard privateKeyData.count == Int(signature.pointee.length_secret_key),
              publicKeyData.count == Int(signature.pointee.length_public_key) else {
            throw CryptoError.invalidPrivateKey
        }
        return try sign(data, privateKeyData: privateKeyData, using: signature, failure: .invalidSignature)
    }

    private static let maximumSignedMessageBytes = 512 * 1024

    private var liboqsName: String {
        switch self {
        case .mlDsa65: return OQS_SIG_alg_ml_dsa_65
        case .mlDsa87: return OQS_SIG_alg_ml_dsa_87
        }
    }

    private func makeSignature() throws -> UnsafeMutablePointer<OQS_SIG> {
        _ = PQCLibrary.initialize
        guard let signature = OQS_SIG_new(liboqsName) else {
            throw CryptoError.algorithmUnavailable
        }
        return signature
    }

    private func sign(
        _ data: Data,
        privateKeyData: Data,
        using algorithm: UnsafeMutablePointer<OQS_SIG>,
        failure: CryptoError
    ) throws -> Data {
        var signature = Data(count: Int(algorithm.pointee.length_signature))
        var signatureLength: size_t = 0
        let messageStorage = data.isEmpty ? Data([0]) : data
        let result = signature.withUnsafeMutableBytes { signaturePointer in
            messageStorage.withUnsafeBytes { messagePointer in
                privateKeyData.withUnsafeBytes { privatePointer in
                    OQS_SIG_sign(
                        algorithm,
                        signaturePointer.baseAddress?.assumingMemoryBound(to: UInt8.self),
                        &signatureLength,
                        messagePointer.baseAddress?.assumingMemoryBound(to: UInt8.self),
                        data.count,
                        privatePointer.baseAddress?.assumingMemoryBound(to: UInt8.self)
                    )
                }
            }
        }
        guard result == OQS_SUCCESS,
              signatureLength == algorithm.pointee.length_signature else {
            signature.secureWipe()
            throw failure
        }
        return signature
    }

    private func verify(
        _ signature: Data,
        data: Data,
        publicKeyData: Data,
        using algorithm: UnsafeMutablePointer<OQS_SIG>
    ) -> Bool {
        let messageStorage = data.isEmpty ? Data([0]) : data
        return signature.withUnsafeBytes { signaturePointer in
            messageStorage.withUnsafeBytes { messagePointer in
                publicKeyData.withUnsafeBytes { publicPointer in
                    OQS_SIG_verify(
                        algorithm,
                        messagePointer.baseAddress?.assumingMemoryBound(to: UInt8.self),
                        data.count,
                        signaturePointer.baseAddress?.assumingMemoryBound(to: UInt8.self),
                        signature.count,
                        publicPointer.baseAddress?.assumingMemoryBound(to: UInt8.self)
                    )
                }
            }
        } == OQS_SUCCESS
    }
}

public struct MLDSAKeyPair: Sendable {
    public let algorithm: MLDSAAlgorithm
    public let privateKeyData: Data
    public let publicKeyData: Data

    fileprivate init(algorithm: MLDSAAlgorithm, privateKeyData: Data, publicKeyData: Data) {
        self.algorithm = algorithm
        self.privateKeyData = privateKeyData
        self.publicKeyData = publicKeyData
    }

    public func sign(_ data: Data) throws -> Data {
        try algorithm.sign(data, privateKeyData: privateKeyData, publicKeyData: publicKeyData)
    }
}

public enum MLKEMAlgorithm: Equatable, Sendable {
    case mlKem768
    case mlKem1024

    public func generateKeyPair() throws -> MLKEMKeyPair {
        let kem = try makeKEM()
        defer { OQS_KEM_free(kem) }
        var publicKey = Data(count: Int(kem.pointee.length_public_key))
        var privateKey = Data(count: Int(kem.pointee.length_secret_key))
        let result = publicKey.withUnsafeMutableBytes { publicPointer in
            privateKey.withUnsafeMutableBytes { privatePointer in
                OQS_KEM_keypair(
                    kem,
                    publicPointer.baseAddress?.assumingMemoryBound(to: UInt8.self),
                    privatePointer.baseAddress?.assumingMemoryBound(to: UInt8.self)
                )
            }
        }
        guard result == OQS_SUCCESS else {
            privateKey.secureWipe()
            throw CryptoError.operationFailed
        }
        return MLKEMKeyPair(algorithm: self, privateKeyData: privateKey, publicKeyData: publicKey)
    }

    public func importKeyPair(privateKeyData: Data, publicKeyData: Data) throws -> MLKEMKeyPair {
        let kem = try makeKEM()
        defer { OQS_KEM_free(kem) }
        guard privateKeyData.count == Int(kem.pointee.length_secret_key),
              publicKeyData.count == Int(kem.pointee.length_public_key) else {
            throw CryptoError.invalidPrivateKey
        }
        var encapsulated = try encapsulate(to: publicKeyData, using: kem)
        defer {
            encapsulated.ciphertext.secureWipe()
            encapsulated.sharedSecret.secureWipe()
        }
        var decapsulated = try decapsulate(ciphertext: encapsulated.ciphertext, privateKeyData: privateKeyData, using: kem)
        defer { decapsulated.secureWipe() }
        guard timingSafeEqual(encapsulated.sharedSecret, decapsulated) else {
            throw CryptoError.invalidPrivateKey
        }
        return MLKEMKeyPair(algorithm: self, privateKeyData: privateKeyData, publicKeyData: publicKeyData)
    }

    public func encapsulate(to publicKeyData: Data) throws -> KEMOutput {
        let kem = try makeKEM()
        defer { OQS_KEM_free(kem) }
        guard publicKeyData.count == Int(kem.pointee.length_public_key) else {
            throw CryptoError.invalidPublicKey
        }
        let output = try encapsulate(to: publicKeyData, using: kem)
        return KEMOutput(ciphertext: output.ciphertext, sharedSecret: output.sharedSecret)
    }

    /// Checks the raw public key length for this parameter set.
    public func isValidPublicKey(_ publicKeyData: Data) throws -> Bool {
        let kem = try makeKEM()
        defer { OQS_KEM_free(kem) }
        return publicKeyData.count == Int(kem.pointee.length_public_key)
    }

    func decapsulate(ciphertext: Data, privateKeyData: Data, publicKeyData: Data) throws -> Data {
        let kem = try makeKEM()
        defer { OQS_KEM_free(kem) }
        guard ciphertext.count == Int(kem.pointee.length_ciphertext),
              privateKeyData.count == Int(kem.pointee.length_secret_key),
              publicKeyData.count == Int(kem.pointee.length_public_key) else {
            throw CryptoError.invalidPayload
        }
        return try decapsulate(ciphertext: ciphertext, privateKeyData: privateKeyData, using: kem)
    }

    private func makeKEM() throws -> UnsafeMutablePointer<OQS_KEM> {
        _ = PQCLibrary.initialize
        let algorithm: String
        switch self {
        case .mlKem768: algorithm = OQS_KEM_alg_ml_kem_768
        case .mlKem1024: algorithm = OQS_KEM_alg_ml_kem_1024
        }
        guard let kem = OQS_KEM_new(algorithm) else {
            throw CryptoError.algorithmUnavailable
        }
        return kem
    }

    private func encapsulate(
        to publicKeyData: Data,
        using kem: UnsafeMutablePointer<OQS_KEM>
    ) throws -> (ciphertext: Data, sharedSecret: Data) {
        var ciphertext = Data(count: Int(kem.pointee.length_ciphertext))
        var sharedSecret = Data(count: Int(kem.pointee.length_shared_secret))
        let result = ciphertext.withUnsafeMutableBytes { ciphertextPointer in
            sharedSecret.withUnsafeMutableBytes { secretPointer in
                publicKeyData.withUnsafeBytes { publicPointer in
                    OQS_KEM_encaps(
                        kem,
                        ciphertextPointer.baseAddress?.assumingMemoryBound(to: UInt8.self),
                        secretPointer.baseAddress?.assumingMemoryBound(to: UInt8.self),
                        publicPointer.baseAddress?.assumingMemoryBound(to: UInt8.self)
                    )
                }
            }
        }
        guard result == OQS_SUCCESS else {
            ciphertext.secureWipe()
            sharedSecret.secureWipe()
            throw CryptoError.operationFailed
        }
        return (ciphertext, sharedSecret)
    }

    private func decapsulate(
        ciphertext: Data,
        privateKeyData: Data,
        using kem: UnsafeMutablePointer<OQS_KEM>
    ) throws -> Data {
        var sharedSecret = Data(count: Int(kem.pointee.length_shared_secret))
        let result = sharedSecret.withUnsafeMutableBytes { secretPointer in
            ciphertext.withUnsafeBytes { ciphertextPointer in
                privateKeyData.withUnsafeBytes { privatePointer in
                    OQS_KEM_decaps(
                        kem,
                        secretPointer.baseAddress?.assumingMemoryBound(to: UInt8.self),
                        ciphertextPointer.baseAddress?.assumingMemoryBound(to: UInt8.self),
                        privatePointer.baseAddress?.assumingMemoryBound(to: UInt8.self)
                    )
                }
            }
        }
        guard result == OQS_SUCCESS else {
            sharedSecret.secureWipe()
            throw CryptoError.operationFailed
        }
        return sharedSecret
    }
}

public struct MLKEMKeyPair: Sendable {
    public let algorithm: MLKEMAlgorithm
    public let privateKeyData: Data
    public let publicKeyData: Data

    fileprivate init(algorithm: MLKEMAlgorithm, privateKeyData: Data, publicKeyData: Data) {
        self.algorithm = algorithm
        self.privateKeyData = privateKeyData
        self.publicKeyData = publicKeyData
    }

    /// Returns a shared secret. Authenticate the resulting session or payload
    /// to confirm the peer derived the same secret.
    public func decapsulate(ciphertext: Data) throws -> Data {
        try algorithm.decapsulate(ciphertext: ciphertext, privateKeyData: privateKeyData, publicKeyData: publicKeyData)
    }
}

private func timingSafeEqual(_ lhs: Data, _ rhs: Data) -> Bool {
    var difference = lhs.count ^ rhs.count
    for index in 0..<max(lhs.count, rhs.count) {
        let left = index < lhs.count ? lhs[index] : 0
        let right = index < rhs.count ? rhs[index] : 0
        difference |= Int(left ^ right)
    }
    return difference == 0
}
