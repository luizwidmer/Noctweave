import Foundation

struct NoctweaveNetHostSigningKeyV2: Codable {
    private static let filename = "noctweave_net_host_signing_key_v2.json"
    private static let maximumFileBytes = 16_384
    private static let algorithm = OQSSignatureVerifier.Algorithm.mlDSA87

    private let version: Int
    private let signingAlgorithm: String
    private let privateKey: Data
    let publicKey: Data

    private enum CodingKeys: String, CodingKey, CaseIterable {
        case version
        case signingAlgorithm
        case privateKey
        case publicKey
    }

    static func generate() throws -> Self {
        let pair = try OQSSignatureVerifier.shared.generateKeyPairThrowing(algorithm: algorithm)
        return Self(privateKey: pair.privateKey, publicKey: pair.publicKey)
    }

    static func loadOrGenerate(in directory: URL) throws -> Self {
        let entries = try FileManager.default.contentsOfDirectory(atPath: directory.path)
        guard !entries.contains("noctweave_net_host_signing_key"),
              !entries.contains("relay_identity_v1.json") else {
            throw NoctweaveNetHostStoreError.corruptPersistence
        }
        let keyURL = directory.appendingPathComponent(filename, isDirectory: false)
        func readKey() throws -> Self {
            let data = try RelayServerSecureFileIO.read(from: keyURL, maximumBytes: maximumFileBytes)
            return try JSONDecoder().decode(Self.self, from: data)
        }
        do {
            return try readKey()
        } catch RelayServerSecureFileIOError.notFound {
            guard !entries.contains("net-host") else {
                throw NoctweaveNetHostStoreError.corruptPersistence
            }
        }
        let freshKey = try generate()
        do {
            try RelayServerSecureFileIO.writePrivate(
                JSONEncoder().encode(freshKey), to: keyURL, maximumBytes: maximumFileBytes,
                replacingExisting: false
            )
        } catch RelayServerSecureFileIOError.alreadyExists {
            return try readKey()
        }
        return freshKey
    }

    private init(privateKey: Data, publicKey: Data) {
        version = NoctweaveNetHostingReceiptV2.version
        signingAlgorithm = Self.algorithm.rawValue
        self.privateKey = privateKey
        self.publicKey = publicKey
    }

    init(from decoder: Decoder) throws {
        try requireExactModelFields(decoder, CodingKeys.self, context: "V2 Noctweave Net host signing key")
        let values = try decoder.container(keyedBy: CodingKeys.self)
        guard try values.decode(Int.self, forKey: .version) == NoctweaveNetHostingReceiptV2.version,
              try values.decode(String.self, forKey: .signingAlgorithm) == Self.algorithm.rawValue else {
            throw NoctweaveNetHostStoreError.corruptPersistence
        }
        self.init(
            privateKey: try values.decode(Data.self, forKey: .privateKey),
            publicKey: try values.decode(Data.self, forKey: .publicKey)
        )
        let challenge = Data("org.noctweave.net/hosting-receipt-key-probe/v2".utf8)
        let proof = try sign(challenge)
        guard try OQSSignatureVerifier.shared.verifyThrowing(
            signature: proof, data: challenge, publicKey: publicKey, algorithm: Self.algorithm
        ) else {
            throw NoctweaveNetHostStoreError.corruptPersistence
        }
    }

    func sign(_ message: Data) throws -> Data {
        try OQSSignatureVerifier.shared.signThrowing(
            data: message, privateKey: privateKey, publicKey: publicKey, algorithm: Self.algorithm
        )
    }
}
