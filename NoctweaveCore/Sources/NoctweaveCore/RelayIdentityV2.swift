import CryptoKit
import Foundation

public enum RelayIdentityV2 {
    public static let version = 2
    public static let relayIDPrefix = "nwr2"
    public static let relayIDDigestBytes = 48
    public static let capabilityDigestBytes = 48
    public static let maximumEndpoints = 16
    public static let maximumClaimLifetime: TimeInterval = 7 * 24 * 60 * 60
    public static let maximumClockSkew: TimeInterval = 5 * 60
    public static let maximumSequence = 9_007_199_254_740_991
    public static let signatureAlgorithm = "ML-DSA-87"
    public static let signingPublicKeyBytes = 2_592
    public static let signatureBytes = 4_627
    static let signingAlgorithm = MLDSAAlgorithm.mlDsa87
}

public struct RelayIdentityIDV2: RawRepresentable, Codable, Equatable, Hashable, Comparable {
    public let rawValue: String

    public init?(rawValue: String) {
        guard Self.isCanonical(rawValue) else {
            return nil
        }
        self.rawValue = rawValue
    }

    public static func derived(from signingPublicKey: Data) -> RelayIdentityIDV2 {
        let digest = Data(SHA384.hash(data: signingPublicKey))
        let value = RelayIdentityV2.relayIDPrefix + digest.map {
            String(format: "%02x", $0)
        }.joined()
        return RelayIdentityIDV2(rawValue: value)!
    }

    public static func < (lhs: RelayIdentityIDV2, rhs: RelayIdentityIDV2) -> Bool {
        lhs.rawValue < rhs.rawValue
    }

    public var isStructurallyValid: Bool {
        Self.isCanonical(rawValue)
    }

    private static func isCanonical(_ value: String) -> Bool {
        let expectedCount = RelayIdentityV2.relayIDPrefix.utf8.count
            + RelayIdentityV2.relayIDDigestBytes * 2
        guard value.utf8.count == expectedCount,
              value.hasPrefix(RelayIdentityV2.relayIDPrefix) else {
            return false
        }
        return value.utf8.dropFirst(RelayIdentityV2.relayIDPrefix.utf8.count).allSatisfy {
            (0x30...0x39).contains($0) || (0x61...0x66).contains($0)
        }
    }
}

/// A federation-local, relay-owned Noctweb suffix. The restricted ASCII form
/// deliberately excludes Unicode and case folding ambiguity.
public struct NoctwebRelaySuffixV1: RawRepresentable, Codable, Equatable, Hashable, Comparable {
    public let rawValue: String

    public init?(rawValue: String) {
        guard Self.isCanonical(rawValue) else {
            return nil
        }
        self.rawValue = rawValue
    }

    public static func < (lhs: NoctwebRelaySuffixV1, rhs: NoctwebRelaySuffixV1) -> Bool {
        lhs.rawValue < rhs.rawValue
    }

    public var isStructurallyValid: Bool {
        Self.isCanonical(rawValue)
    }

    private static func isCanonical(_ value: String) -> Bool {
        guard value == value.lowercased(),
              value.hasPrefix("."),
              value.utf8.count >= 3,
              value.utf8.count <= 64 else {
            return false
        }
        let label = value.dropFirst()
        guard label.first != "-", label.last != "-" else {
            return false
        }
        return label.allSatisfy {
            $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "-")
        }
    }
}

public struct RelayIdentityClaimV2: Codable, Equatable {
    public let version: Int
    public let relayID: RelayIdentityIDV2
    public let signingPublicKey: Data
    public let sequence: Int
    public let relayKind: RelayKind
    public let federationMode: FederationMode
    public let federationName: String?
    public let advertisedEndpoints: [RelayEndpoint]
    public let noctwebSuffix: NoctwebRelaySuffixV1?
    public let hostSigningPublicKey: Data?
    public let capabilityDigest: Data
    public let issuedAt: Date
    public let expiresAt: Date

    private enum CodingKeys: String, CodingKey, CaseIterable {
        case version
        case relayID
        case signingPublicKey
        case sequence
        case relayKind
        case federationMode
        case federationName
        case advertisedEndpoints
        case noctwebSuffix
        case hostSigningPublicKey
        case capabilityDigest
        case issuedAt
        case expiresAt
    }

    public init(
        relayID: RelayIdentityIDV2,
        signingPublicKey: Data,
        sequence: Int,
        relayKind: RelayKind,
        federationMode: FederationMode,
        federationName: String?,
        advertisedEndpoints: [RelayEndpoint],
        noctwebSuffix: NoctwebRelaySuffixV1?,
        hostSigningPublicKey: Data? = nil,
        capabilityDigest: Data,
        issuedAt: Date,
        expiresAt: Date
    ) {
        version = RelayIdentityV2.version
        self.relayID = relayID
        self.signingPublicKey = signingPublicKey
        self.sequence = sequence
        self.relayKind = relayKind
        self.federationMode = federationMode
        self.federationName = federationName
        self.advertisedEndpoints = Self.canonicalEndpoints(advertisedEndpoints)
        self.noctwebSuffix = noctwebSuffix
        self.hostSigningPublicKey = hostSigningPublicKey
        self.capabilityDigest = capabilityDigest
        self.issuedAt = Self.canonicalDate(issuedAt)
        self.expiresAt = Self.canonicalDate(expiresAt)
    }

    public init(from decoder: Decoder) throws {
        try relayIdentityRequireExactFields(decoder, CodingKeys.self)
        let values = try decoder.container(keyedBy: CodingKeys.self)
        self.init(
            relayID: try values.decode(RelayIdentityIDV2.self, forKey: .relayID),
            signingPublicKey: try values.decode(Data.self, forKey: .signingPublicKey),
            sequence: try values.decode(Int.self, forKey: .sequence),
            relayKind: try values.decode(RelayKind.self, forKey: .relayKind),
            federationMode: try values.decode(FederationMode.self, forKey: .federationMode),
            federationName: try values.decodeIfPresent(String.self, forKey: .federationName),
            advertisedEndpoints: try values.decode([RelayEndpoint].self, forKey: .advertisedEndpoints),
            noctwebSuffix: try values.decodeIfPresent(NoctwebRelaySuffixV1.self, forKey: .noctwebSuffix),
            hostSigningPublicKey: try values.decodeIfPresent(Data.self, forKey: .hostSigningPublicKey),
            capabilityDigest: try values.decode(Data.self, forKey: .capabilityDigest),
            issuedAt: try values.decode(Date.self, forKey: .issuedAt),
            expiresAt: try values.decode(Date.self, forKey: .expiresAt)
        )
        guard try isStructurallyValidThrowing,
              try values.decode(Int.self, forKey: .version) == RelayIdentityV2.version else {
            throw relayIdentityDecodingError(decoder, "Relay identity claim is invalid")
        }
    }

    public func encode(to encoder: Encoder) throws {
        guard try isStructurallyValidThrowing else {
            throw relayIdentityEncodingError(encoder, "Relay identity claim is invalid")
        }
        var values = encoder.container(keyedBy: CodingKeys.self)
        try values.encode(version, forKey: .version)
        try values.encode(relayID, forKey: .relayID)
        try values.encode(signingPublicKey, forKey: .signingPublicKey)
        try values.encode(sequence, forKey: .sequence)
        try values.encode(relayKind, forKey: .relayKind)
        try values.encode(federationMode, forKey: .federationMode)
        try values.encode(federationName, forKey: .federationName)
        try values.encode(advertisedEndpoints, forKey: .advertisedEndpoints)
        try values.encode(noctwebSuffix, forKey: .noctwebSuffix)
        try values.encode(hostSigningPublicKey, forKey: .hostSigningPublicKey)
        try values.encode(capabilityDigest, forKey: .capabilityDigest)
        try values.encode(issuedAt, forKey: .issuedAt)
        try values.encode(expiresAt, forKey: .expiresAt)
    }

    public var isStructurallyValidThrowing: Bool {
        get throws {
            guard version == RelayIdentityV2.version,
                  signingPublicKey.count == RelayIdentityV2.signingPublicKeyBytes,
                  relayID == RelayIdentityIDV2.derived(from: signingPublicKey),
                  (0...RelayIdentityV2.maximumSequence).contains(sequence),
                  [.standard, .passthrough, .host, .coordinator].contains(relayKind),
                  federationName.map(Self.isCanonicalFederationName) ?? true,
                  !advertisedEndpoints.isEmpty,
                  advertisedEndpoints.count <= RelayIdentityV2.maximumEndpoints,
                  advertisedEndpoints == Self.canonicalEndpoints(advertisedEndpoints),
                  Set(advertisedEndpoints.map(Self.endpointKey)).count == advertisedEndpoints.count,
                  advertisedEndpoints.allSatisfy(\.isStructurallyValid),
                  noctwebSuffix?.isStructurallyValid != false,
                  hostSigningPublicKey == nil || (
                      hostSigningPublicKey?.count == NoctweaveNetHostingReceiptV2.publicKeyBytes
                          && hostSigningPublicKey != signingPublicKey
                  ),
                  capabilityDigest.count == RelayIdentityV2.capabilityDigestBytes,
                  Self.isCanonicalDate(issuedAt),
                  Self.isCanonicalDate(expiresAt),
                  expiresAt > issuedAt,
                  expiresAt.timeIntervalSince(issuedAt) <= RelayIdentityV2.maximumClaimLifetime else {
                return false
            }
            return true
        }
    }

    public var isStructurallyValid: Bool {
        (try? isStructurallyValidThrowing) == true
    }

    public func transcript() throws -> Data {
        guard try isStructurallyValidThrowing else {
            throw CryptoError.invalidPayload
        }
        var transcript = Data("Noctweave/RelayIdentityClaim/v2\u{0}".utf8)
        transcript.append(try NoctweaveCanonicalJSON.encode(self))
        return transcript
    }

    public static func capabilityDigest(
        for manifest: RelayCapabilityManifestV2
    ) throws -> Data {
        Data(SHA384.hash(data: try NoctweaveCanonicalJSON.encode(manifest)))
    }

    private static func canonicalDate(_ date: Date) -> Date {
        Date(timeIntervalSince1970: floor(date.timeIntervalSince1970))
    }

    private static func isCanonicalDate(_ date: Date) -> Bool {
        let value = date.timeIntervalSince1970
        return value.isFinite
            && value >= 0
            && value <= 4_102_444_800
            && floor(value) == value
    }

    private static func isCanonicalFederationName(_ value: String) -> Bool {
        let normalized = value.trimmingCharacters(in: .whitespacesAndNewlines)
        return !normalized.isEmpty
            && normalized == value
            && value.utf8.count <= 1_024
            && !value.unicodeScalars.contains {
                CharacterSet.controlCharacters.contains($0)
            }
    }

    private static func canonicalEndpoints(_ endpoints: [RelayEndpoint]) -> [RelayEndpoint] {
        endpoints.sorted { endpointKey($0) < endpointKey($1) }
    }

    private static func endpointKey(_ endpoint: RelayEndpoint) -> String {
        [
            endpoint.transport.rawValue,
            endpoint.host.lowercased(),
            String(endpoint.port),
            endpoint.useTLS ? "1" : "0",
            endpoint.tlsCertificateFingerprintSHA256?.base64EncodedString() ?? "",
            endpoint.directorySigningPublicKey?.base64EncodedString() ?? ""
        ].joined(separator: "\u{0}")
    }
}

public struct SignedRelayIdentityClaimV2: Codable, Equatable {
    public let claim: RelayIdentityClaimV2
    public let signatureAlgorithm: String
    public let signature: Data

    private enum CodingKeys: String, CodingKey, CaseIterable {
        case claim
        case signatureAlgorithm
        case signature
    }

    public init(
        claim: RelayIdentityClaimV2,
        signatureAlgorithm: String = RelayIdentityV2.signatureAlgorithm,
        signature: Data
    ) {
        self.claim = claim
        self.signatureAlgorithm = signatureAlgorithm
        self.signature = signature
    }

    public static func signed(
        claim: RelayIdentityClaimV2,
        by keyMaterial: RelayIdentityKeyMaterialV2
    ) throws -> SignedRelayIdentityClaimV2 {
        guard claim.relayID == keyMaterial.relayID,
              claim.signingPublicKey == keyMaterial.signingPublicKey else {
            throw CryptoError.invalidPrivateKey
        }
        return SignedRelayIdentityClaimV2(
            claim: claim,
            signature: try keyMaterial.sign(claim.transcript())
        )
    }

    public func verifyThrowing(
        at now: Date? = nil,
        maximumClockSkew: TimeInterval = RelayIdentityV2.maximumClockSkew
    ) throws -> Bool {
        guard signatureAlgorithm == RelayIdentityV2.signatureAlgorithm,
              try claim.isStructurallyValidThrowing,
              maximumClockSkew.isFinite,
              maximumClockSkew >= 0,
              try RelayIdentityV2.signingAlgorithm.verify(
                  signature: signature,
                  data: claim.transcript(),
                  publicKeyData: claim.signingPublicKey
              ) else {
            return false
        }
        guard let now else {
            return true
        }
        return claim.issuedAt <= now.addingTimeInterval(maximumClockSkew)
            && claim.expiresAt >= now.addingTimeInterval(-maximumClockSkew)
    }

    public var isStructurallyValid: Bool {
        (try? verifyThrowing()) == true
    }

    public init(from decoder: Decoder) throws {
        try relayIdentityRequireExactFields(decoder, CodingKeys.self)
        let values = try decoder.container(keyedBy: CodingKeys.self)
        self.init(
            claim: try values.decode(RelayIdentityClaimV2.self, forKey: .claim),
            signatureAlgorithm: try values.decode(String.self, forKey: .signatureAlgorithm),
            signature: try values.decode(Data.self, forKey: .signature)
        )
        guard try verifyThrowing() else {
            throw relayIdentityDecodingError(decoder, "Signed relay identity claim is invalid")
        }
    }

    public func encode(to encoder: Encoder) throws {
        guard try verifyThrowing() else {
            throw relayIdentityEncodingError(encoder, "Signed relay identity claim is invalid")
        }
        var values = encoder.container(keyedBy: CodingKeys.self)
        try values.encode(claim, forKey: .claim)
        try values.encode(signatureAlgorithm, forKey: .signatureAlgorithm)
        try values.encode(signature, forKey: .signature)
    }
}

public struct RelayIdentityKeyMaterialV2: Codable {
    public let signingPrivateKey: Data
    public let signingPublicKey: Data

    private enum CodingKeys: String, CodingKey, CaseIterable {
        case version
        case signingPrivateKey
        case signingPublicKey
    }

    public static func generate() throws -> RelayIdentityKeyMaterialV2 {
        let pair = try RelayIdentityV2.signingAlgorithm.generateKeyPair()
        return try RelayIdentityKeyMaterialV2(
            signingPrivateKey: pair.privateKeyData,
            signingPublicKey: pair.publicKeyData
        )
    }

    public init(signingPrivateKey: Data, signingPublicKey: Data) throws {
        _ = try RelayIdentityV2.signingAlgorithm.importKeyPair(
            privateKeyData: signingPrivateKey,
            publicKeyData: signingPublicKey
        )
        self.signingPrivateKey = signingPrivateKey
        self.signingPublicKey = signingPublicKey
    }

    public var relayID: RelayIdentityIDV2 {
        RelayIdentityIDV2.derived(from: signingPublicKey)
    }

    public func sign(_ data: Data) throws -> Data {
        try RelayIdentityV2.signingAlgorithm.sign(
            data, privateKeyData: signingPrivateKey, publicKeyData: signingPublicKey
        )
    }

    public func makeSignedClaim(
        sequence: Int,
        relayKind: RelayKind,
        federation: FederationDescriptor,
        advertisedEndpoints: [RelayEndpoint],
        noctwebSuffix: NoctwebRelaySuffixV1?,
        hostSigningPublicKey: Data? = nil,
        capabilities: RelayCapabilityManifestV2,
        issuedAt: Date = Date(),
        lifetime: TimeInterval = 24 * 60 * 60
    ) throws -> SignedRelayIdentityClaimV2 {
        guard lifetime.isFinite,
              lifetime > 0,
              lifetime <= RelayIdentityV2.maximumClaimLifetime else {
            throw CryptoError.invalidPayload
        }
        let claim = RelayIdentityClaimV2(
            relayID: relayID,
            signingPublicKey: signingPublicKey,
            sequence: sequence,
            relayKind: relayKind,
            federationMode: federation.mode,
            federationName: federation.name,
            advertisedEndpoints: advertisedEndpoints,
            noctwebSuffix: noctwebSuffix,
            hostSigningPublicKey: hostSigningPublicKey,
            capabilityDigest: try RelayIdentityClaimV2.capabilityDigest(for: capabilities),
            issuedAt: issuedAt,
            expiresAt: issuedAt.addingTimeInterval(lifetime)
        )
        return try SignedRelayIdentityClaimV2.signed(claim: claim, by: self)
    }

    public init(from decoder: Decoder) throws {
        try relayIdentityRequireExactFields(decoder, CodingKeys.self)
        let values = try decoder.container(keyedBy: CodingKeys.self)
        guard try values.decode(Int.self, forKey: .version) == RelayIdentityV2.version else {
            throw DecodingError.dataCorruptedError(
                forKey: .version, in: values, debugDescription: "Relay identity key version is invalid"
            )
        }
        try self.init(
            signingPrivateKey: try values.decode(Data.self, forKey: .signingPrivateKey),
            signingPublicKey: try values.decode(Data.self, forKey: .signingPublicKey)
        )
    }

    public func encode(to encoder: Encoder) throws {
        var values = encoder.container(keyedBy: CodingKeys.self)
        try values.encode(RelayIdentityV2.version, forKey: .version)
        try values.encode(signingPrivateKey, forKey: .signingPrivateKey)
        try values.encode(signingPublicKey, forKey: .signingPublicKey)
    }
}

public struct RelayIdentityRotationV2: Codable, Equatable {
    public let version: Int
    public let oldRelayID: RelayIdentityIDV2
    public let newRelayID: RelayIdentityIDV2
    public let oldSigningPublicKey: Data
    public let newSigningPublicKey: Data
    public let sequence: Int
    public let issuedAt: Date
    public let oldKeySignature: Data
    public let newKeySignature: Data

    private struct Unsigned: Codable {
        let version: Int
        let oldRelayID: RelayIdentityIDV2
        let newRelayID: RelayIdentityIDV2
        let oldSigningPublicKey: Data
        let newSigningPublicKey: Data
        let sequence: Int
        let issuedAt: Date
    }

    public static func signed(
        from oldKey: RelayIdentityKeyMaterialV2,
        to newKey: RelayIdentityKeyMaterialV2,
        sequence: Int,
        issuedAt: Date = Date()
    ) throws -> RelayIdentityRotationV2 {
        let canonicalIssuedAt = Date(
            timeIntervalSince1970: floor(issuedAt.timeIntervalSince1970)
        )
        let unsigned = Unsigned(
            version: RelayIdentityV2.version,
            oldRelayID: oldKey.relayID,
            newRelayID: newKey.relayID,
            oldSigningPublicKey: oldKey.signingPublicKey,
            newSigningPublicKey: newKey.signingPublicKey,
            sequence: sequence,
            issuedAt: canonicalIssuedAt
        )
        let transcript = try Self.transcript(unsigned)
        return RelayIdentityRotationV2(
            version: RelayIdentityV2.version,
            oldRelayID: oldKey.relayID,
            newRelayID: newKey.relayID,
            oldSigningPublicKey: oldKey.signingPublicKey,
            newSigningPublicKey: newKey.signingPublicKey,
            sequence: sequence,
            issuedAt: canonicalIssuedAt,
            oldKeySignature: try oldKey.sign(transcript),
            newKeySignature: try newKey.sign(transcript)
        )
    }

    public func verifyThrowing() throws -> Bool {
        guard version == RelayIdentityV2.version,
              oldRelayID != newRelayID,
              oldRelayID == RelayIdentityIDV2.derived(from: oldSigningPublicKey),
              newRelayID == RelayIdentityIDV2.derived(from: newSigningPublicKey),
              (1...RelayIdentityV2.maximumSequence).contains(sequence),
              issuedAt.timeIntervalSince1970.isFinite,
              floor(issuedAt.timeIntervalSince1970) == issuedAt.timeIntervalSince1970 else {
            return false
        }
        let transcript = try Self.transcript(Unsigned(
            version: version,
            oldRelayID: oldRelayID,
            newRelayID: newRelayID,
            oldSigningPublicKey: oldSigningPublicKey,
            newSigningPublicKey: newSigningPublicKey,
            sequence: sequence,
            issuedAt: issuedAt
        ))
        return try RelayIdentityV2.signingAlgorithm.verify(
            signature: oldKeySignature,
            data: transcript,
            publicKeyData: oldSigningPublicKey
        ) && RelayIdentityV2.signingAlgorithm.verify(
            signature: newKeySignature,
            data: transcript,
            publicKeyData: newSigningPublicKey
        )
    }

    public var isStructurallyValid: Bool {
        (try? verifyThrowing()) == true
    }

    private static func transcript(_ unsigned: Unsigned) throws -> Data {
        var data = Data("Noctweave/RelayIdentityRotation/v2\u{0}".utf8)
        data.append(try NoctweaveCanonicalJSON.encode(unsigned))
        return data
    }
}

private func relayIdentityRequireExactFields<Key: CodingKey & CaseIterable>(
    _ decoder: Decoder,
    _ keyType: Key.Type
) throws where Key.AllCases: Collection, Key.AllCases.Element == Key {
    let expected = Set(Key.allCases.map(\.stringValue))
    let values = try decoder.container(keyedBy: RelayIdentityDynamicCodingKey.self)
    guard Set(values.allKeys.map(\.stringValue)) == expected else {
        throw relayIdentityDecodingError(
            decoder,
            "Relay identity fields must match the current protocol exactly"
        )
    }
}

private struct RelayIdentityDynamicCodingKey: CodingKey {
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

private func relayIdentityDecodingError(
    _ decoder: Decoder,
    _ message: String
) -> DecodingError {
    DecodingError.dataCorrupted(
        .init(codingPath: decoder.codingPath, debugDescription: message)
    )
}

private func relayIdentityEncodingError(
    _ encoder: Encoder,
    _ message: String
) -> EncodingError {
    EncodingError.invalidValue(
        message,
        .init(codingPath: encoder.codingPath, debugDescription: message)
    )
}
