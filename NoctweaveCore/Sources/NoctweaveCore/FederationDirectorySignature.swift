import Foundation

public enum FederationDirectorySignature {
    public static let version = 2
    public static let algorithm = "ML-DSA-87"
    public static let publicKeyBytes = 2_592
    public static let signatureBytes = 4_627

    public static func privateKeyDataThrowing(from raw: Data?) throws -> Data {
        if let raw {
            _ = try importKeyBundle(raw)
            return raw
        }
        let keyPair = try MLDSAAlgorithm.mlDsa87.generateKeyPair()
        let bundle = DirectorySigningKeyBundle(
            version: version,
            algorithm: algorithm,
            privateKeyData: keyPair.privateKeyData,
            publicKeyData: keyPair.publicKeyData
        )
        return try NoctweaveCanonicalJSON.encode(bundle)
    }

    public static func publicKeyDataThrowing(from privateKeyData: Data) throws -> Data {
        try importKeyBundle(privateKeyData).publicKeyData
    }

    public static func signedSnapshot(
        from unsigned: FederationDirectorySnapshot,
        privateKeyData: Data
    ) throws -> FederationDirectorySnapshot {
        guard unsigned.isStructurallyValid else {
            throw CryptoError.invalidPayload
        }
        let key = try importKeyBundle(privateKeyData)
        let payload = try signingPayloadData(from: unsigned)
        let signature = try key.sign(payload)
        return FederationDirectorySnapshot(
            version: unsigned.version,
            mode: unsigned.mode,
            federationName: unsigned.federationName,
            issuedAt: unsigned.issuedAt,
            validUntil: unsigned.validUntil,
            maxStalenessSeconds: unsigned.maxStalenessSeconds,
            nodes: unsigned.nodes,
            signatureAlgorithm: algorithm,
            signature: signature
        )
    }

    /// Keeps local ML-DSA availability failures distinct from a deterministic
    /// invalid coordinator signature.
    public static func verifyThrowing(
        snapshot: FederationDirectorySnapshot,
        trustedPublicKey: Data
    ) throws -> Bool {
        guard snapshot.isStructurallyValid,
              snapshot.signatureAlgorithm == algorithm,
              trustedPublicKey.count == publicKeyBytes,
              let signature = snapshot.signature else {
            return false
        }
        let payload = try signingPayloadData(from: snapshot)
        return try MLDSAAlgorithm.mlDsa87.verify(
            signature: signature,
            data: payload,
            publicKeyData: trustedPublicKey
        )
    }

    private static func importKeyBundle(_ raw: Data) throws -> MLDSAKeyPair {
        guard raw.count <= 16_384,
              let bundle = try? NoctweaveCoder.decode(DirectorySigningKeyBundle.self, from: raw),
              bundle.version == version,
              bundle.algorithm == algorithm else {
            throw CryptoError.invalidPrivateKey
        }
        return try MLDSAAlgorithm.mlDsa87.importKeyPair(
            privateKeyData: bundle.privateKeyData,
            publicKeyData: bundle.publicKeyData
        )
    }

    private struct DirectorySigningKeyBundle: Codable {
        let version: Int
        let algorithm: String
        let privateKeyData: Data
        let publicKeyData: Data
    }

    private struct SnapshotSigningPayload: Codable {
        let version: Int
        let mode: FederationMode
        let federationName: String?
        let issuedAt: Date
        let validUntil: Date
        let maxStalenessSeconds: Int
        let nodes: [FederationNodeRecord]
    }

    private static func signingPayloadData(from snapshot: FederationDirectorySnapshot) throws -> Data {
        let payload = SnapshotSigningPayload(
            version: snapshot.version,
            mode: snapshot.mode,
            federationName: snapshot.federationName,
            issuedAt: snapshot.issuedAt,
            validUntil: snapshot.validUntil,
            maxStalenessSeconds: snapshot.maxStalenessSeconds,
            nodes: snapshot.nodes
        )
        var transcript = Data("Noctweave/FederationDirectorySnapshot/v2\u{0}".utf8)
        transcript.append(try NoctweaveCanonicalJSON.encode(payload))
        return transcript
    }
}
