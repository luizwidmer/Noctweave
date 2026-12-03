import Crypto
import Foundation

/// Fresh signing authority for hosted capsules and their relay name claims.
enum NoctwebCapsulePublisherV2 {
    static let signatureAlgorithm = "ML-DSA-87"
    static let publicKeyBytes = 2_592
    static let privateKeyBytes = 4_896
    static let signatureBytes = 4_627

    static func publisherID(for publicKey: Data) -> String {
        var transcript = Data("org.noctweave.noctweb/capsule-publisher-id/v2\u{0}".utf8)
        transcript.append(publicKey)
        let digest = SHA384.hash(data: transcript)
        return "nwpub2_" + digest.map { String(format: "%02x", $0) }.joined()
    }
}

struct NoctweaveNetHostNameBindingRequestV2: Codable, Equatable {
    let version: Int
    let relaySuffix: NoctwebRelaySuffixV1
    let siteLabel: String
    let objectID: String
    let publisherID: String
    let headID: String
    let revision: UInt64
    let previousObjectID: String?
    let idempotencyKey: Data
    let publisherSigningPublicKey: Data
    let hostSigningKeyDigest: Data
    let signatureAlgorithm: String
    let signature: Data

    private enum CodingKeys: String, CodingKey, CaseIterable {
        case version, relaySuffix, siteLabel, objectID, publisherID, headID
        case revision, previousObjectID, idempotencyKey, publisherSigningPublicKey
        case hostSigningKeyDigest, signatureAlgorithm, signature
    }

    private struct SigningFields: Encodable {
        let binding: NoctweaveNetHostNameBindingRequestV2

        func encode(to encoder: Encoder) throws {
            var values = encoder.container(keyedBy: CodingKeys.self)
            try binding.encodeFields(into: &values)
        }
    }

    static func signed(
        relaySuffix: NoctwebRelaySuffixV1,
        siteLabel: String,
        objectID: String,
        headID: String,
        revision: UInt64,
        previousObjectID: String?,
        idempotencyKey: Data,
        publisherSigningPublicKey: Data,
        hostSigningPublicKey: Data,
        sign: (Data) throws -> Data
    ) throws -> Self {
        guard hostSigningPublicKey.count == NoctweaveNetHostingReceiptV2.publicKeyBytes else {
            throw Error.invalidClaim
        }
        let binding = Self(
            version: 2,
            relaySuffix: relaySuffix,
            siteLabel: siteLabel,
            objectID: objectID,
            publisherID: NoctwebCapsulePublisherV2.publisherID(for: publisherSigningPublicKey),
            headID: headID,
            revision: revision,
            previousObjectID: previousObjectID,
            idempotencyKey: idempotencyKey,
            publisherSigningPublicKey: publisherSigningPublicKey,
            hostSigningKeyDigest: Data(SHA384.hash(data: hostSigningPublicKey)),
            signatureAlgorithm: NoctwebCapsulePublisherV2.signatureAlgorithm,
            signature: Data()
        )
        guard binding.hasValidFields else { throw Error.invalidClaim }
        let signed = Self(
            version: binding.version,
            relaySuffix: binding.relaySuffix,
            siteLabel: binding.siteLabel,
            objectID: binding.objectID,
            publisherID: binding.publisherID,
            headID: binding.headID,
            revision: binding.revision,
            previousObjectID: binding.previousObjectID,
            idempotencyKey: binding.idempotencyKey,
            publisherSigningPublicKey: binding.publisherSigningPublicKey,
            hostSigningKeyDigest: binding.hostSigningKeyDigest,
            signatureAlgorithm: binding.signatureAlgorithm,
            signature: try sign(binding.signingPayload())
        )
        guard try signed.verifyThrowing(expectedHostSigningPublicKey: hostSigningPublicKey) else {
            throw Error.invalidClaim
        }
        return signed
    }

    private enum Error: Swift.Error {
        case invalidClaim
    }

    private init(
        version: Int,
        relaySuffix: NoctwebRelaySuffixV1,
        siteLabel: String,
        objectID: String,
        publisherID: String,
        headID: String,
        revision: UInt64,
        previousObjectID: String?,
        idempotencyKey: Data,
        publisherSigningPublicKey: Data,
        hostSigningKeyDigest: Data,
        signatureAlgorithm: String,
        signature: Data
    ) {
        self.version = version
        self.relaySuffix = relaySuffix
        self.siteLabel = siteLabel
        self.objectID = objectID
        self.publisherID = publisherID
        self.headID = headID
        self.revision = revision
        self.previousObjectID = previousObjectID
        self.idempotencyKey = idempotencyKey
        self.publisherSigningPublicKey = publisherSigningPublicKey
        self.hostSigningKeyDigest = hostSigningKeyDigest
        self.signatureAlgorithm = signatureAlgorithm
        self.signature = signature
    }

    private var hasValidFields: Bool {
        version == 2
            && relaySuffix.isStructurallyValid
            && netSiteLabelIsValid(siteLabel)
            && netObjectIDIsValid(objectID)
            && netPublisherIDIsValid(publisherID)
            && netDigestIDIsValid(headID)
            && revision > 0
            && revision <= UInt64(RelayIdentityV2.maximumSequence)
            && previousObjectID.map(netObjectIDIsValid) != false
            && idempotencyKey.count == NoctweaveNetLimits.idempotencyKeyBytes
            && publisherSigningPublicKey.count == NoctwebCapsulePublisherV2.publicKeyBytes
            && hostSigningKeyDigest.count == SHA384.byteCount
            && signatureAlgorithm == NoctwebCapsulePublisherV2.signatureAlgorithm
    }

    var isStructurallyValid: Bool {
        hasValidFields && signature.count == NoctwebCapsulePublisherV2.signatureBytes
    }

    func verifyThrowing(expectedHostSigningPublicKey: Data) throws -> Bool {
        guard isStructurallyValid,
              expectedHostSigningPublicKey.count == NoctweaveNetHostingReceiptV2.publicKeyBytes,
              hostSigningKeyDigest == Data(SHA384.hash(data: expectedHostSigningPublicKey)),
              publisherID == NoctwebCapsulePublisherV2.publisherID(for: publisherSigningPublicKey)
        else { return false }
        return try OQSSignatureVerifier.shared.verifyThrowing(
            signature: signature,
            data: signingPayload(),
            publicKey: publisherSigningPublicKey,
            algorithm: .mlDSA87
        )
    }

    private func signingPayload() throws -> Data {
        var payload = Data("Noctweave/NetHostNameBinding/v2\u{0}".utf8)
        payload.append(try RelayCanonicalJSON.encode(SigningFields(binding: self)))
        return payload
    }

    init(from decoder: Decoder) throws {
        try requireExactModelFields(decoder, CodingKeys.self, context: "Noctweave Net host name binding request")
        let values = try decoder.container(keyedBy: CodingKeys.self)
        self.init(
            version: try values.decode(Int.self, forKey: .version),
            relaySuffix: try values.decode(NoctwebRelaySuffixV1.self, forKey: .relaySuffix),
            siteLabel: try values.decode(String.self, forKey: .siteLabel),
            objectID: try values.decode(String.self, forKey: .objectID),
            publisherID: try values.decode(String.self, forKey: .publisherID),
            headID: try values.decode(String.self, forKey: .headID),
            revision: try values.decode(UInt64.self, forKey: .revision),
            previousObjectID: try values.decodeIfPresent(String.self, forKey: .previousObjectID),
            idempotencyKey: try values.decode(Data.self, forKey: .idempotencyKey),
            publisherSigningPublicKey: try values.decode(Data.self, forKey: .publisherSigningPublicKey),
            hostSigningKeyDigest: try values.decode(Data.self, forKey: .hostSigningKeyDigest),
            signatureAlgorithm: try values.decode(String.self, forKey: .signatureAlgorithm),
            signature: try values.decode(Data.self, forKey: .signature)
        )
        guard isStructurallyValid else {
            throw DecodingError.dataCorruptedError(
                forKey: .version,
                in: values,
                debugDescription: "Noctweave Net host name binding request is invalid"
            )
        }
    }

    func encode(to encoder: Encoder) throws {
        guard isStructurallyValid else {
            throw EncodingError.invalidValue(
                self,
                .init(codingPath: encoder.codingPath, debugDescription: "Invalid Noctweb name claim")
            )
        }
        var values = encoder.container(keyedBy: CodingKeys.self)
        try encodeFields(into: &values)
        try values.encode(signature, forKey: .signature)
    }

    private func encodeFields(into values: inout KeyedEncodingContainer<CodingKeys>) throws {
        try values.encode(version, forKey: .version)
        try values.encode(relaySuffix, forKey: .relaySuffix)
        try values.encode(siteLabel, forKey: .siteLabel)
        try values.encode(objectID, forKey: .objectID)
        try values.encode(publisherID, forKey: .publisherID)
        try values.encode(headID, forKey: .headID)
        try values.encode(revision, forKey: .revision)
        try values.encode(previousObjectID, forKey: .previousObjectID)
        try values.encode(idempotencyKey, forKey: .idempotencyKey)
        try values.encode(publisherSigningPublicKey, forKey: .publisherSigningPublicKey)
        try values.encode(hostSigningKeyDigest, forKey: .hostSigningKeyDigest)
        try values.encode(signatureAlgorithm, forKey: .signatureAlgorithm)
    }
}

struct NoctweaveNetHostNameRequestV1: Codable, Equatable {
    let version: Int
    let relaySuffix: NoctwebRelaySuffixV1
    let siteLabel: String

    private enum CodingKeys: String, CodingKey, CaseIterable {
        case version
        case relaySuffix
        case siteLabel
    }

    init(relaySuffix: NoctwebRelaySuffixV1, siteLabel: String) {
        version = 1
        self.relaySuffix = relaySuffix
        self.siteLabel = siteLabel
    }

    var isStructurallyValid: Bool {
        version == 1
            && relaySuffix.isStructurallyValid
            && netSiteLabelIsValid(siteLabel)
    }

    init(from decoder: Decoder) throws {
        try requireExactModelFields(
            decoder,
            CodingKeys.self,
            context: "Noctweave Net host name request"
        )
        let values = try decoder.container(keyedBy: CodingKeys.self)
        self.init(
            relaySuffix: try values.decode(
                NoctwebRelaySuffixV1.self,
                forKey: .relaySuffix
            ),
            siteLabel: try values.decode(String.self, forKey: .siteLabel)
        )
        guard try values.decode(Int.self, forKey: .version) == version,
              isStructurallyValid else {
            throw DecodingError.dataCorruptedError(
                forKey: .version,
                in: values,
                debugDescription:
                    "Noctweave Net host name request is invalid"
            )
        }
    }

    func encode(to encoder: Encoder) throws {
        guard isStructurallyValid else {
            throw invalidModelEncoding(
                self,
                encoder,
                context: "Noctweave Net host name request"
            )
        }
        var values = encoder.container(keyedBy: CodingKeys.self)
        try values.encode(version, forKey: .version)
        try values.encode(relaySuffix, forKey: .relaySuffix)
        try values.encode(siteLabel, forKey: .siteLabel)
    }
}

struct NoctweaveNetHostNameResolutionV3: Codable, Equatable {
    static let signatureAlgorithm = RelayIdentityV2.signatureAlgorithm

    let version: Int
    let relayID: RelayIdentityIDV2
    let relaySuffix: NoctwebRelaySuffixV1
    let siteLabel: String
    let objectID: String
    let publisherID: String
    let headID: String
    let revision: UInt64
    let updatedAt: Date
    let expiresAt: Date
    let signatureAlgorithm: String
    let signature: Data

    private struct Unsigned: Codable {
        let version: Int
        let relayID: RelayIdentityIDV2
        let relaySuffix: NoctwebRelaySuffixV1
        let siteLabel: String
        let objectID: String
        let publisherID: String
        let headID: String
        let revision: UInt64
        let updatedAt: Date
        let expiresAt: Date
        let signatureAlgorithm: String
    }

    private enum CodingKeys: String, CodingKey, CaseIterable {
        case version
        case relayID
        case relaySuffix
        case siteLabel
        case objectID
        case publisherID
        case headID
        case revision
        case updatedAt
        case expiresAt
        case signatureAlgorithm
        case signature
    }

    static func signed(
        binding: NoctweaveNetHostNameBindingRequestV2,
        updatedAt: Date,
        signer: RelayIdentityKeyMaterialV2,
        at now: Date = Date()
    ) throws -> NoctweaveNetHostNameResolutionV3 {
        let unsigned = Unsigned(
            version: 3,
            relayID: signer.relayID,
            relaySuffix: binding.relaySuffix,
            siteLabel: binding.siteLabel,
            objectID: binding.objectID,
            publisherID: binding.publisherID,
            headID: binding.headID,
            revision: binding.revision,
            updatedAt: netCanonicalDate(updatedAt),
            expiresAt: netCanonicalDate(
                now.addingTimeInterval(
                    NoctweaveNetLimits.maximumNameResolutionLifetime
                )
            ),
            signatureAlgorithm: signatureAlgorithm
        )
        return NoctweaveNetHostNameResolutionV3(
            unsigned: unsigned,
            signature: try OQSSignatureVerifier.shared.signThrowing(
                data: transcript(for: unsigned),
                privateKey: signer.signingPrivateKey,
                publicKey: signer.signingPublicKey,
                algorithm: RelayIdentityV2.signingAlgorithm
            )
        )
    }

    private init(unsigned: Unsigned, signature: Data) {
        version = unsigned.version
        relayID = unsigned.relayID
        relaySuffix = unsigned.relaySuffix
        siteLabel = unsigned.siteLabel
        objectID = unsigned.objectID
        publisherID = unsigned.publisherID
        headID = unsigned.headID
        revision = unsigned.revision
        updatedAt = unsigned.updatedAt
        expiresAt = unsigned.expiresAt
        signatureAlgorithm = unsigned.signatureAlgorithm
        self.signature = signature
    }

    var isStructurallyValid: Bool {
        version == 3
            && relayID.isStructurallyValid
            && relaySuffix.isStructurallyValid
            && netSiteLabelIsValid(siteLabel)
            && netObjectIDIsValid(objectID)
            && netPublisherIDIsValid(publisherID)
            && netDigestIDIsValid(headID)
            && revision > 0
            && revision <= UInt64(RelayIdentityV2.maximumSequence)
            && netIsCanonicalDate(updatedAt)
            && netIsCanonicalDate(expiresAt)
            && expiresAt > updatedAt
            && expiresAt.timeIntervalSince(updatedAt)
                <= TimeInterval(
                    NoctweaveNetLimits.maximumNameResolutionLifetime
                )
            && signatureAlgorithm == Self.signatureAlgorithm
            && signature.count == RelayIdentityV2.signatureBytes
    }

    func verifyThrowing(
        expectedRelayIdentity: SignedRelayIdentityClaimV2,
        at now: Date = Date()
    ) throws -> Bool {
        guard isStructurallyValid,
              try expectedRelayIdentity.verifyThrowing(at: now),
              relayID == expectedRelayIdentity.claim.relayID,
              relaySuffix == expectedRelayIdentity.claim.noctwebSuffix,
              expiresAt >= now.addingTimeInterval(
                -RelayIdentityV2.maximumClockSkew
              ) else {
            return false
        }
        return try OQSSignatureVerifier.shared.verifyThrowing(
            signature: signature,
            data: Self.transcript(for: unsigned),
            publicKey: expectedRelayIdentity.claim.signingPublicKey,
            algorithm: RelayIdentityV2.signingAlgorithm
        )
    }

    private var unsigned: Unsigned {
        Unsigned(
            version: version,
            relayID: relayID,
            relaySuffix: relaySuffix,
            siteLabel: siteLabel,
            objectID: objectID,
            publisherID: publisherID,
            headID: headID,
            revision: revision,
            updatedAt: updatedAt,
            expiresAt: expiresAt,
            signatureAlgorithm: signatureAlgorithm
        )
    }

    private static func transcript(for value: Unsigned) throws -> Data {
        var transcript = Data(
            "Noctweave/NoctwebHostNameResolution/v3\u{0}".utf8
        )
        transcript.append(try RelayCanonicalJSON.encode(value))
        return transcript
    }

    init(from decoder: Decoder) throws {
        try requireExactModelFields(
            decoder,
            CodingKeys.self,
            context: "Noctweave Net host name resolution"
        )
        let values = try decoder.container(keyedBy: CodingKeys.self)
        let unsigned = Unsigned(
            version: try values.decode(Int.self, forKey: .version),
            relayID: try values.decode(
                RelayIdentityIDV2.self,
                forKey: .relayID
            ),
            relaySuffix: try values.decode(
                NoctwebRelaySuffixV1.self,
                forKey: .relaySuffix
            ),
            siteLabel: try values.decode(String.self, forKey: .siteLabel),
            objectID: try values.decode(String.self, forKey: .objectID),
            publisherID: try values.decode(
                String.self,
                forKey: .publisherID
            ),
            headID: try values.decode(
                String.self,
                forKey: .headID
            ),
            revision: try values.decode(UInt64.self, forKey: .revision),
            updatedAt: try values.decode(Date.self, forKey: .updatedAt),
            expiresAt: try values.decode(Date.self, forKey: .expiresAt),
            signatureAlgorithm: try values.decode(
                String.self,
                forKey: .signatureAlgorithm
            )
        )
        self.init(
            unsigned: unsigned,
            signature: try values.decode(Data.self, forKey: .signature)
        )
        guard isStructurallyValid else {
            throw DecodingError.dataCorruptedError(
                forKey: .signature,
                in: values,
                debugDescription:
                    "Noctweave Net host name resolution is invalid"
            )
        }
    }

    func encode(to encoder: Encoder) throws {
        guard isStructurallyValid else {
            throw invalidModelEncoding(
                self,
                encoder,
                context: "Noctweave Net host name resolution"
            )
        }
        var values = encoder.container(keyedBy: CodingKeys.self)
        try values.encode(version, forKey: .version)
        try values.encode(relayID, forKey: .relayID)
        try values.encode(relaySuffix, forKey: .relaySuffix)
        try values.encode(siteLabel, forKey: .siteLabel)
        try values.encode(objectID, forKey: .objectID)
        try values.encode(publisherID, forKey: .publisherID)
        try values.encode(headID, forKey: .headID)
        try values.encode(revision, forKey: .revision)
        try values.encode(updatedAt, forKey: .updatedAt)
        try values.encode(expiresAt, forKey: .expiresAt)
        try values.encode(signatureAlgorithm, forKey: .signatureAlgorithm)
        try values.encode(signature, forKey: .signature)
    }
}

private func netSiteLabelIsValid(_ value: String) -> Bool {
    guard value == value.lowercased(),
          !value.isEmpty,
          value.utf8.count <= NoctweaveNetLimits.maximumSiteLabelBytes,
          value.first != "-",
          value.last != "-" else {
        return false
    }
    return value.utf8.allSatisfy {
        (48...57).contains($0)
            || (97...122).contains($0)
            || $0 == 45
    }
}

private func netPublisherIDIsValid(_ value: String) -> Bool {
    guard value.hasPrefix("nwpub2_"),
          value.utf8.count == "nwpub2_".utf8.count + 96,
          value.utf8.count
            <= NoctweaveNetLimits.maximumPublisherIDBytes else {
        return false
    }
    return value.dropFirst("nwpub2_".count).utf8.allSatisfy {
        (48...57).contains($0) || (97...102).contains($0)
    }
}

private func netDigestIDIsValid(_ value: String) -> Bool {
    guard value.hasPrefix("sha384:"),
          value.utf8.count == NoctweaveNetLimits.maximumHeadIDBytes else {
        return false
    }
    return value.dropFirst("sha384:".count).utf8.allSatisfy {
        (48...57).contains($0) || (97...102).contains($0)
    }
}
