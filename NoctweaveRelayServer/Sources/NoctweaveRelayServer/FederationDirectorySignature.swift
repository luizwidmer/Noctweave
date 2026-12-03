import Foundation

enum FederationDirectorySignature {
    static let version = 2
    static let signingAlgorithm = OQSSignatureVerifier.Algorithm.mlDSA87
    static let algorithm = signingAlgorithm.rawValue
    static let publicKeyBytes = signingAlgorithm.publicKeyBytes
    static let signatureBytes = signingAlgorithm.signatureBytes
    private static let maximumKeyBundleBytes = 16_384

    static func privateKeyDataThrowing(from raw: Data?) throws -> Data {
        if let raw {
            _ = try importKeyBundle(raw)
            return raw
        }
        let keyPair = try OQSSignatureVerifier.shared.generateKeyPairThrowing(algorithm: signingAlgorithm)
        let bundle = DirectorySigningKeyBundle(
            version: version,
            algorithm: algorithm,
            privateKeyData: keyPair.privateKey,
            publicKeyData: keyPair.publicKey
        )
        return try RelayCanonicalJSON.encode(bundle)
    }

    static func loadOrGenerate(in directory: URL, configuredKey: Data?) throws -> Data {
        let entries = try FileManager.default.contentsOfDirectory(atPath: directory.path)
        guard !entries.contains("coordinator_directory_signing_key"),
              !entries.contains("relay_identity_v1.json") else {
            throw DirectorySigningError.invalidKeyBundle
        }
        if let configuredKey {
            return try privateKeyDataThrowing(from: configuredKey)
        }
        let keyURL = directory.appendingPathComponent("coordinator_directory_signing_key_v2")
        func readKey() throws -> Data {
            try privateKeyDataThrowing(from: RelayServerSecureFileIO.read(
                from: keyURL, maximumBytes: maximumKeyBundleBytes
            ))
        }
        do {
            return try readKey()
        } catch RelayServerSecureFileIOError.notFound {
            guard !entries.contains(where: {
                $0 == "relay_store.sqlite" || $0.hasPrefix("relay_store.sqlite-")
            }) else {
                throw DirectorySigningError.invalidKeyBundle
            }
        }
        let freshKey = try privateKeyDataThrowing(from: nil)
        do {
            try RelayServerSecureFileIO.writePrivate(
                freshKey, to: keyURL, maximumBytes: maximumKeyBundleBytes, replacingExisting: false
            )
        } catch RelayServerSecureFileIOError.alreadyExists {
            return try readKey()
        }
        return freshKey
    }

    static func publicKeyDataThrowing(from privateKeyData: Data) throws -> Data {
        try importKeyBundle(privateKeyData).publicKeyData
    }

    static func signedSnapshot(
        from unsigned: FederationDirectorySnapshot,
        privateKeyData: Data
    ) throws -> FederationDirectorySnapshot {
        guard unsigned.isStructurallyValid else {
            throw DirectorySigningError.signingUnavailable
        }
        let bundle = try importKeyBundle(privateKeyData)
        let signature = try OQSSignatureVerifier.shared.signThrowing(
            data: try signingPayloadData(from: unsigned),
            privateKey: bundle.privateKeyData,
            publicKey: bundle.publicKeyData,
            algorithm: signingAlgorithm
        )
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

    static func verifyThrowing(
        snapshot: FederationDirectorySnapshot,
        trustedPublicKey: Data
    ) throws -> Bool {
        guard snapshot.isStructurallyValid,
              snapshot.signatureAlgorithm == algorithm,
              trustedPublicKey.count == publicKeyBytes,
              let signature = snapshot.signature,
              !signature.isEmpty else {
            return false
        }
        return try OQSSignatureVerifier.shared.verifyThrowing(
            signature: signature,
            data: try signingPayloadData(from: snapshot),
            publicKey: trustedPublicKey,
            algorithm: signingAlgorithm
        )
    }

    private static func importKeyBundle(_ raw: Data) throws -> DirectorySigningKeyBundle {
        guard raw.count <= maximumKeyBundleBytes,
              let bundle = try? RelayCodec.decoder().decode(DirectorySigningKeyBundle.self, from: raw),
              bundle.version == version,
              bundle.algorithm == algorithm else {
            throw DirectorySigningError.invalidKeyBundle
        }
        let probeSignature = try OQSSignatureVerifier.shared.signThrowing(
            data: keyProbeDomain,
            privateKey: bundle.privateKeyData,
            publicKey: bundle.publicKeyData,
            algorithm: signingAlgorithm
        )
        guard try OQSSignatureVerifier.shared.verifyThrowing(
            signature: probeSignature,
            data: keyProbeDomain,
            publicKey: bundle.publicKeyData,
            algorithm: signingAlgorithm
        ) else {
            throw DirectorySigningError.invalidKeyBundle
        }
        return bundle
    }

    static let keyProbeDomain = Data("org.noctweave.federation.directory-key-probe/v2".utf8)

    private enum DirectorySigningError: Error {
        case invalidKeyBundle
        case signingUnavailable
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
        transcript.append(try RelayCanonicalJSON.encode(payload))
        return transcript
    }
}
