import Crypto
import Foundation

enum NoctwebNamespaceConsensusV2 {
    static let version = 2
    static let maximumRecords = 4_096
    static let maximumSigners = 64
    static let maximumSnapshotLifetime: TimeInterval = 60 * 60
    static let snapshotTimeBucket: TimeInterval = 5 * 60
    static let defaultSnapshotLifetime: TimeInterval = 15 * 60
    static let digestBytes = 48
    static let signatureAlgorithm = RelayIdentityV2.signatureAlgorithm
}

struct NoctwebNamespaceSnapshotRequestV2: Codable, Equatable {
    let version: Int
    let federationMode: FederationMode
    let federationName: String?

    private enum CodingKeys: String, CodingKey, CaseIterable {
        case version
        case federationMode
        case federationName
    }

    init(federationMode: FederationMode, federationName: String?) {
        version = NoctwebNamespaceConsensusV2.version
        self.federationMode = federationMode
        self.federationName = federationName
    }

    var isStructurallyValid: Bool {
        version == NoctwebNamespaceConsensusV2.version
            && namespaceFederationNameIsCanonical(federationName)
    }

    init(from decoder: Decoder) throws {
        try requireExactModelFields(
            decoder,
            CodingKeys.self,
            context: "Noctweb namespace snapshot request"
        )
        let values = try decoder.container(keyedBy: CodingKeys.self)
        version = try values.decode(Int.self, forKey: .version)
        federationMode = try values.decode(
            FederationMode.self,
            forKey: .federationMode
        )
        federationName = try values.decodeIfPresent(
            String.self,
            forKey: .federationName
        )
        guard isStructurallyValid else {
            throw DecodingError.dataCorruptedError(
                forKey: .version,
                in: values,
                debugDescription:
                    "Noctweb namespace snapshot request is invalid"
            )
        }
    }

    func encode(to encoder: Encoder) throws {
        guard isStructurallyValid else {
            throw invalidModelEncoding(
                self,
                encoder,
                context: "Noctweb namespace snapshot request"
            )
        }
        var values = encoder.container(keyedBy: CodingKeys.self)
        try values.encode(version, forKey: .version)
        try values.encode(federationMode, forKey: .federationMode)
        try values.encode(federationName, forKey: .federationName)
    }
}

struct NoctwebNamespaceClaimRequestV2: Codable, Equatable {
    let identity: SignedRelayIdentityClaimV2
}

struct NoctwebNamespaceRotationRequestV2: Codable, Equatable {
    let rotation: RelayIdentityRotationV2
    let newIdentity: SignedRelayIdentityClaimV2
}

enum NoctwebNamespaceRecordStatusV2: String, Codable, Equatable {
    case active
    case tombstoned
}

enum NoctwebNamespaceLedgerErrorV2: Error, Equatable {
    case invalidClaim
    case suffixAlreadyOwned
    case suffixTombstoned
    case staleSequence
    case ownershipMismatch
    case invalidRotation
    case invalidRelease
}

/// Ownership outlives endpoint health. An expired identity claim removes live
/// routing data, but does not free the suffix for another relay.
struct NoctwebNamespaceRecordV2: Codable, Equatable {
    let suffix: NoctwebRelaySuffixV1
    let ownerRelayID: RelayIdentityIDV2
    let ownerSigningPublicKey: Data
    let ownershipSequence: Int
    let status: NoctwebNamespaceRecordStatusV2
    let assignedAt: Date
    let updatedAt: Date
    let activeIdentityClaim: SignedRelayIdentityClaimV2?

    private enum CodingKeys: String, CodingKey, CaseIterable {
        case suffix
        case ownerRelayID
        case ownerSigningPublicKey
        case ownershipSequence
        case status
        case assignedAt
        case updatedAt
        case activeIdentityClaim
    }

    init(
        suffix: NoctwebRelaySuffixV1,
        ownerRelayID: RelayIdentityIDV2,
        ownerSigningPublicKey: Data,
        ownershipSequence: Int,
        status: NoctwebNamespaceRecordStatusV2,
        assignedAt: Date,
        updatedAt: Date,
        activeIdentityClaim: SignedRelayIdentityClaimV2?
    ) {
        self.suffix = suffix
        self.ownerRelayID = ownerRelayID
        self.ownerSigningPublicKey = ownerSigningPublicKey
        self.ownershipSequence = ownershipSequence
        self.status = status
        self.assignedAt = namespaceCanonicalDate(assignedAt)
        self.updatedAt = namespaceCanonicalDate(updatedAt)
        self.activeIdentityClaim = activeIdentityClaim
    }

    var isStructurallyValidThrowing: Bool {
        get throws {
            guard suffix.isStructurallyValid,
                  ownerSigningPublicKey.count
                    == RelayIdentityV2.signingPublicKeyBytes,
                  ownerRelayID == RelayIdentityIDV2.derived(
                      from: ownerSigningPublicKey
                  ),
                  (0...RelayIdentityV2.maximumSequence).contains(
                      ownershipSequence
                  ),
                  namespaceIsCanonicalDate(assignedAt),
                  namespaceIsCanonicalDate(updatedAt),
                  updatedAt >= assignedAt else {
                return false
            }
            switch status {
            case .active:
                if let activeIdentityClaim {
                    guard try activeIdentityClaim.verifyThrowing(),
                          activeIdentityClaim.claim.relayID == ownerRelayID,
                          activeIdentityClaim.claim.signingPublicKey
                            == ownerSigningPublicKey,
                          activeIdentityClaim.claim.noctwebSuffix == suffix,
                          activeIdentityClaim.claim.sequence
                            >= ownershipSequence else {
                        return false
                    }
                }
            case .tombstoned:
                guard activeIdentityClaim == nil else { return false }
            }
            return true
        }
    }

    init(from decoder: Decoder) throws {
        try requireExactModelFields(
            decoder,
            CodingKeys.self,
            context: "Noctweb namespace record"
        )
        let values = try decoder.container(keyedBy: CodingKeys.self)
        self.init(
            suffix: try values.decode(NoctwebRelaySuffixV1.self, forKey: .suffix),
            ownerRelayID: try values.decode(RelayIdentityIDV2.self, forKey: .ownerRelayID),
            ownerSigningPublicKey: try values.decode(Data.self, forKey: .ownerSigningPublicKey),
            ownershipSequence: try values.decode(Int.self, forKey: .ownershipSequence),
            status: try values.decode(NoctwebNamespaceRecordStatusV2.self, forKey: .status),
            assignedAt: try values.decode(Date.self, forKey: .assignedAt),
            updatedAt: try values.decode(Date.self, forKey: .updatedAt),
            activeIdentityClaim: try values.decodeIfPresent(
                SignedRelayIdentityClaimV2.self,
                forKey: .activeIdentityClaim
            )
        )
        guard try isStructurallyValidThrowing else {
            throw DecodingError.dataCorruptedError(
                forKey: .suffix,
                in: values,
                debugDescription: "Noctweb namespace record is invalid"
            )
        }
    }

    func encode(to encoder: Encoder) throws {
        guard try isStructurallyValidThrowing else {
            throw invalidModelEncoding(
                self,
                encoder,
                context: "Noctweb namespace record"
            )
        }
        var values = encoder.container(keyedBy: CodingKeys.self)
        try values.encode(suffix, forKey: .suffix)
        try values.encode(ownerRelayID, forKey: .ownerRelayID)
        try values.encode(ownerSigningPublicKey, forKey: .ownerSigningPublicKey)
        try values.encode(ownershipSequence, forKey: .ownershipSequence)
        try values.encode(status, forKey: .status)
        try values.encode(assignedAt, forKey: .assignedAt)
        try values.encode(updatedAt, forKey: .updatedAt)
        try values.encode(activeIdentityClaim, forKey: .activeIdentityClaim)
    }
}

struct NoctwebNamespaceReleaseV2: Codable, Equatable {
    let version: Int
    let suffix: NoctwebRelaySuffixV1
    let ownerRelayID: RelayIdentityIDV2
    let sequence: Int
    let issuedAt: Date
    let signatureAlgorithm: String
    let signature: Data

    private struct Unsigned: Codable {
        let version: Int
        let suffix: NoctwebRelaySuffixV1
        let ownerRelayID: RelayIdentityIDV2
        let sequence: Int
        let issuedAt: Date
        let signatureAlgorithm: String
    }

    static func signed(
        suffix: NoctwebRelaySuffixV1,
        owner: RelayIdentityKeyMaterialV2,
        sequence: Int,
        issuedAt: Date = Date()
    ) throws -> NoctwebNamespaceReleaseV2 {
        let canonicalIssuedAt = namespaceCanonicalDate(issuedAt)
        let unsigned = Unsigned(
            version: NoctwebNamespaceConsensusV2.version,
            suffix: suffix,
            ownerRelayID: owner.relayID,
            sequence: sequence,
            issuedAt: canonicalIssuedAt,
            signatureAlgorithm: NoctwebNamespaceConsensusV2.signatureAlgorithm
        )
        return NoctwebNamespaceReleaseV2(
            version: unsigned.version,
            suffix: suffix,
            ownerRelayID: owner.relayID,
            sequence: sequence,
            issuedAt: canonicalIssuedAt,
            signatureAlgorithm: unsigned.signatureAlgorithm,
            signature: try OQSSignatureVerifier.shared.signThrowing(
                data: try Self.transcript(unsigned),
                privateKey: owner.signingPrivateKey,
                publicKey: owner.signingPublicKey,
                algorithm: RelayIdentityV2.signingAlgorithm
            )
        )
    }

    func verifyThrowing(ownerSigningPublicKey: Data) throws -> Bool {
        guard version == NoctwebNamespaceConsensusV2.version,
              suffix.isStructurallyValid,
              ownerRelayID == RelayIdentityIDV2.derived(
                  from: ownerSigningPublicKey
              ),
              (1...RelayIdentityV2.maximumSequence).contains(sequence),
              namespaceIsCanonicalDate(issuedAt),
              signatureAlgorithm
                == NoctwebNamespaceConsensusV2.signatureAlgorithm else {
            return false
        }
        return try OQSSignatureVerifier.shared.verifyThrowing(
            signature: signature,
            data: Self.transcript(Unsigned(
                version: version,
                suffix: suffix,
                ownerRelayID: ownerRelayID,
                sequence: sequence,
                issuedAt: issuedAt,
                signatureAlgorithm: signatureAlgorithm
            )),
            publicKey: ownerSigningPublicKey,
            algorithm: RelayIdentityV2.signingAlgorithm
        )
    }

    private static func transcript(_ unsigned: Unsigned) throws -> Data {
        var transcript = Data(
            "Noctweave/NoctwebNamespaceRelease/v2\u{0}".utf8
        )
        transcript.append(try RelayCanonicalJSON.encode(unsigned))
        return transcript
    }
}

struct NoctwebNamespaceLedgerV2: Codable, Equatable {
    private var recordsBySuffix:
        [NoctwebRelaySuffixV1: NoctwebNamespaceRecordV2]

    private enum CodingKeys: String, CodingKey, CaseIterable {
        case records
    }

    init() {
        recordsBySuffix = [:]
    }

    init(records: [NoctwebNamespaceRecordV2]) throws {
        guard records.count <= NoctwebNamespaceConsensusV2.maximumRecords,
              Set(records.map(\.suffix)).count == records.count,
              try records.allSatisfy({
                  try $0.isStructurallyValidThrowing
              }) else {
            throw NoctwebNamespaceLedgerErrorV2.invalidClaim
        }
        recordsBySuffix = Dictionary(
            uniqueKeysWithValues: records.map { ($0.suffix, $0) }
        )
    }

    mutating func claim(
        _ identity: SignedRelayIdentityClaimV2,
        now: Date = Date()
    ) throws {
        guard try identity.verifyThrowing(at: now),
              let suffix = identity.claim.noctwebSuffix else {
            throw NoctwebNamespaceLedgerErrorV2.invalidClaim
        }
        if let existing = recordsBySuffix[suffix] {
            guard existing.status != .tombstoned else {
                throw NoctwebNamespaceLedgerErrorV2.suffixTombstoned
            }
            guard existing.ownerRelayID == identity.claim.relayID,
                  existing.ownerSigningPublicKey
                    == identity.claim.signingPublicKey else {
                throw NoctwebNamespaceLedgerErrorV2.suffixAlreadyOwned
            }
            if existing.activeIdentityClaim == identity {
                return
            }
            guard identity.claim.sequence > existing.ownershipSequence else {
                throw NoctwebNamespaceLedgerErrorV2.staleSequence
            }
            recordsBySuffix[suffix] = NoctwebNamespaceRecordV2(
                suffix: suffix,
                ownerRelayID: existing.ownerRelayID,
                ownerSigningPublicKey: existing.ownerSigningPublicKey,
                ownershipSequence: identity.claim.sequence,
                status: .active,
                assignedAt: existing.assignedAt,
                updatedAt: identity.claim.issuedAt,
                activeIdentityClaim: identity
            )
            return
        }
        guard recordsBySuffix.count
                < NoctwebNamespaceConsensusV2.maximumRecords else {
            throw NoctwebNamespaceLedgerErrorV2.invalidClaim
        }
        recordsBySuffix[suffix] = NoctwebNamespaceRecordV2(
            suffix: suffix,
            ownerRelayID: identity.claim.relayID,
            ownerSigningPublicKey: identity.claim.signingPublicKey,
            ownershipSequence: identity.claim.sequence,
            status: .active,
            assignedAt: identity.claim.issuedAt,
            updatedAt: identity.claim.issuedAt,
            activeIdentityClaim: identity
        )
    }

    mutating func rotate(
        _ rotation: RelayIdentityRotationV2,
        to newIdentity: SignedRelayIdentityClaimV2,
        now: Date = Date()
    ) throws {
        guard try rotation.verifyThrowing(),
              try newIdentity.verifyThrowing(at: now),
              let suffix = newIdentity.claim.noctwebSuffix,
              let existing = recordsBySuffix[suffix],
              existing.status == .active else {
            throw NoctwebNamespaceLedgerErrorV2.invalidRotation
        }
        guard existing.ownerRelayID == rotation.oldRelayID,
              existing.ownerSigningPublicKey
                == rotation.oldSigningPublicKey,
              newIdentity.claim.relayID == rotation.newRelayID,
              newIdentity.claim.signingPublicKey
                == rotation.newSigningPublicKey else {
            throw NoctwebNamespaceLedgerErrorV2.ownershipMismatch
        }
        guard rotation.sequence > existing.ownershipSequence,
              newIdentity.claim.sequence >= rotation.sequence else {
            throw NoctwebNamespaceLedgerErrorV2.staleSequence
        }
        recordsBySuffix[suffix] = NoctwebNamespaceRecordV2(
            suffix: suffix,
            ownerRelayID: rotation.newRelayID,
            ownerSigningPublicKey: rotation.newSigningPublicKey,
            ownershipSequence: rotation.sequence,
            status: .active,
            assignedAt: existing.assignedAt,
            updatedAt: rotation.issuedAt,
            activeIdentityClaim: newIdentity
        )
    }

    mutating func release(
        _ release: NoctwebNamespaceReleaseV2,
        now: Date = Date()
    ) throws {
        guard let existing = recordsBySuffix[release.suffix],
              existing.status == .active,
              existing.ownerRelayID == release.ownerRelayID else {
            throw NoctwebNamespaceLedgerErrorV2.ownershipMismatch
        }
        guard release.sequence > existing.ownershipSequence else {
            throw NoctwebNamespaceLedgerErrorV2.staleSequence
        }
        guard try release.verifyThrowing(
            ownerSigningPublicKey: existing.ownerSigningPublicKey
        ) else {
            throw NoctwebNamespaceLedgerErrorV2.invalidRelease
        }
        recordsBySuffix[release.suffix] = NoctwebNamespaceRecordV2(
            suffix: existing.suffix,
            ownerRelayID: existing.ownerRelayID,
            ownerSigningPublicKey: existing.ownerSigningPublicKey,
            ownershipSequence: release.sequence,
            status: .tombstoned,
            assignedAt: existing.assignedAt,
            updatedAt: release.issuedAt,
            activeIdentityClaim: nil
        )
    }

    func record(
        for suffix: NoctwebRelaySuffixV1
    ) -> NoctwebNamespaceRecordV2? {
        recordsBySuffix[suffix]
    }

    var records: [NoctwebNamespaceRecordV2] {
        recordsBySuffix.values.sorted { $0.suffix < $1.suffix }
    }

    func snapshotRecords(
        at now: Date = Date()
    ) -> [NoctwebNamespaceRecordV2] {
        recordsBySuffix.values.map { record in
            guard record.status == .active,
                  let claim = record.activeIdentityClaim,
                  (try? claim.verifyThrowing(
                      at: now,
                      maximumClockSkew: 0
                  )) != true else {
                return record
            }
            return NoctwebNamespaceRecordV2(
                suffix: record.suffix,
                ownerRelayID: record.ownerRelayID,
                ownerSigningPublicKey: record.ownerSigningPublicKey,
                ownershipSequence: record.ownershipSequence,
                status: record.status,
                assignedAt: record.assignedAt,
                updatedAt: record.updatedAt,
                activeIdentityClaim: nil
            )
        }.sorted { $0.suffix < $1.suffix }
    }

    func snapshotPayload(
        federation: FederationDescriptor,
        at now: Date = Date()
    ) throws -> NoctwebNamespaceSnapshotPayloadV2 {
        let bucket = NoctwebNamespaceConsensusV2.snapshotTimeBucket
        let issuedAt = Date(
            timeIntervalSince1970:
                floor(now.timeIntervalSince1970 / bucket) * bucket
        )
        let records = snapshotRecords(at: now)
        return try NoctwebNamespaceSnapshotPayloadV2(
            federationMode: federation.mode,
            federationName: federation.name,
            epoch: max(
                1,
                records.map(\.ownershipSequence).max() ?? 1
            ),
            previousSnapshotDigest: nil,
            records: records,
            issuedAt: issuedAt,
            lifetime:
                NoctwebNamespaceConsensusV2.defaultSnapshotLifetime
        )
    }

    init(from decoder: Decoder) throws {
        try requireExactModelFields(
            decoder,
            CodingKeys.self,
            context: "Noctweb namespace ledger"
        )
        let values = try decoder.container(keyedBy: CodingKeys.self)
        let records = try values.decode(
            [NoctwebNamespaceRecordV2].self,
            forKey: .records
        )
        try self.init(records: records)
    }

    func encode(to encoder: Encoder) throws {
        var values = encoder.container(keyedBy: CodingKeys.self)
        try values.encode(snapshotRecords(), forKey: .records)
    }
}

struct NoctwebNamespaceSnapshotPayloadV2: Codable, Equatable {
    let version: Int
    let federationMode: FederationMode
    let federationName: String?
    let epoch: Int
    let previousSnapshotDigest: Data?
    let records: [NoctwebNamespaceRecordV2]
    let recordsDigest: Data
    let issuedAt: Date
    let validUntil: Date

    private enum CodingKeys: String, CodingKey, CaseIterable {
        case version
        case federationMode
        case federationName
        case epoch
        case previousSnapshotDigest
        case records
        case recordsDigest
        case issuedAt
        case validUntil
    }

    init(
        federationMode: FederationMode,
        federationName: String?,
        epoch: Int,
        previousSnapshotDigest: Data?,
        records: [NoctwebNamespaceRecordV2],
        issuedAt: Date = Date(),
        lifetime: TimeInterval =
            NoctwebNamespaceConsensusV2.defaultSnapshotLifetime
    ) throws {
        let canonicalRecords = records.sorted { $0.suffix < $1.suffix }
        let canonicalIssuedAt = namespaceCanonicalDate(issuedAt)
        version = NoctwebNamespaceConsensusV2.version
        self.federationMode = federationMode
        self.federationName = federationName
        self.epoch = epoch
        self.previousSnapshotDigest = previousSnapshotDigest
        self.records = canonicalRecords
        recordsDigest = Data(
            SHA384.hash(
                data: try RelayCanonicalJSON.encode(canonicalRecords)
            )
        )
        self.issuedAt = canonicalIssuedAt
        validUntil = namespaceCanonicalDate(
            canonicalIssuedAt.addingTimeInterval(lifetime)
        )
        guard try isStructurallyValidThrowing else {
            throw NoctwebNamespaceLedgerErrorV2.invalidClaim
        }
    }

    var isStructurallyValidThrowing: Bool {
        get throws {
            guard version == NoctwebNamespaceConsensusV2.version,
                  namespaceFederationNameIsCanonical(federationName),
                  (1...RelayIdentityV2.maximumSequence).contains(epoch),
                  previousSnapshotDigest == nil
                    || previousSnapshotDigest?.count
                        == NoctwebNamespaceConsensusV2.digestBytes,
                  records.count
                    <= NoctwebNamespaceConsensusV2.maximumRecords,
                  records
                    == records.sorted(by: { $0.suffix < $1.suffix }),
                  Set(records.map(\.suffix)).count == records.count,
                  recordsDigest.count
                    == NoctwebNamespaceConsensusV2.digestBytes,
                  namespaceIsCanonicalDate(issuedAt),
                  namespaceIsCanonicalDate(validUntil),
                  validUntil > issuedAt,
                  validUntil.timeIntervalSince(issuedAt)
                    <= NoctwebNamespaceConsensusV2
                        .maximumSnapshotLifetime else {
                return false
            }
            guard try records.allSatisfy({
                try $0.isStructurallyValidThrowing
            }) else {
                return false
            }
            return recordsDigest == Data(
                SHA384.hash(
                    data: try RelayCanonicalJSON.encode(records)
                )
            )
        }
    }

    func transcript() throws -> Data {
        guard try isStructurallyValidThrowing else {
            throw NoctwebNamespaceLedgerErrorV2.invalidClaim
        }
        var transcript = Data(
            "Noctweave/NoctwebNamespaceSnapshot/v2\u{0}".utf8
        )
        transcript.append(try RelayCanonicalJSON.encode(self))
        return transcript
    }

    init(from decoder: Decoder) throws {
        try requireExactModelFields(
            decoder,
            CodingKeys.self,
            context: "Noctweb namespace snapshot payload"
        )
        let values = try decoder.container(keyedBy: CodingKeys.self)
        version = try values.decode(Int.self, forKey: .version)
        federationMode = try values.decode(
            FederationMode.self,
            forKey: .federationMode
        )
        federationName = try values.decodeIfPresent(
            String.self,
            forKey: .federationName
        )
        epoch = try values.decode(Int.self, forKey: .epoch)
        previousSnapshotDigest = try values.decodeIfPresent(
            Data.self,
            forKey: .previousSnapshotDigest
        )
        records = try values.decode(
            [NoctwebNamespaceRecordV2].self,
            forKey: .records
        )
        recordsDigest = try values.decode(
            Data.self,
            forKey: .recordsDigest
        )
        issuedAt = try values.decode(Date.self, forKey: .issuedAt)
        validUntil = try values.decode(Date.self, forKey: .validUntil)
        guard try isStructurallyValidThrowing else {
            throw DecodingError.dataCorruptedError(
                forKey: .records,
                in: values,
                debugDescription:
                    "Noctweb namespace snapshot payload is invalid"
            )
        }
    }

    func encode(to encoder: Encoder) throws {
        guard try isStructurallyValidThrowing else {
            throw invalidModelEncoding(
                self,
                encoder,
                context: "Noctweb namespace snapshot payload"
            )
        }
        var values = encoder.container(keyedBy: CodingKeys.self)
        try values.encode(version, forKey: .version)
        try values.encode(federationMode, forKey: .federationMode)
        try values.encode(federationName, forKey: .federationName)
        try values.encode(epoch, forKey: .epoch)
        try values.encode(
            previousSnapshotDigest,
            forKey: .previousSnapshotDigest
        )
        try values.encode(records, forKey: .records)
        try values.encode(recordsDigest, forKey: .recordsDigest)
        try values.encode(issuedAt, forKey: .issuedAt)
        try values.encode(validUntil, forKey: .validUntil)
    }
}

struct NoctwebNamespaceSnapshotSignatureV2: Codable, Equatable {
    let signerRelayID: RelayIdentityIDV2
    let signerPublicKey: Data
    let signatureAlgorithm: String
    let signature: Data

    private enum CodingKeys: String, CodingKey, CaseIterable {
        case signerRelayID
        case signerPublicKey
        case signatureAlgorithm
        case signature
    }

    static func signed(
        payload: NoctwebNamespaceSnapshotPayloadV2,
        by signer: RelayIdentityKeyMaterialV2
    ) throws -> NoctwebNamespaceSnapshotSignatureV2 {
        NoctwebNamespaceSnapshotSignatureV2(
            signerRelayID: signer.relayID,
            signerPublicKey: signer.signingPublicKey,
            signatureAlgorithm:
                NoctwebNamespaceConsensusV2.signatureAlgorithm,
            signature: try OQSSignatureVerifier.shared.signThrowing(
                data: payload.transcript(),
                privateKey: signer.signingPrivateKey,
                publicKey: signer.signingPublicKey,
                algorithm: RelayIdentityV2.signingAlgorithm
            )
        )
    }

    func verifyThrowing(
        payload: NoctwebNamespaceSnapshotPayloadV2
    ) throws -> Bool {
        guard signerRelayID == RelayIdentityIDV2.derived(
            from: signerPublicKey
        ), signatureAlgorithm
            == NoctwebNamespaceConsensusV2.signatureAlgorithm else {
            return false
        }
        return try OQSSignatureVerifier.shared.verifyThrowing(
            signature: signature,
            data: payload.transcript(),
            publicKey: signerPublicKey,
            algorithm: RelayIdentityV2.signingAlgorithm
        )
    }
}

struct NoctwebNamespaceSnapshotV2: Codable, Equatable {
    let payload: NoctwebNamespaceSnapshotPayloadV2
    let signatures: [NoctwebNamespaceSnapshotSignatureV2]

    private enum CodingKeys: String, CodingKey, CaseIterable {
        case payload
        case signatures
    }

    init(
        payload: NoctwebNamespaceSnapshotPayloadV2,
        signatures: [NoctwebNamespaceSnapshotSignatureV2]
    ) {
        self.payload = payload
        self.signatures = signatures.sorted {
            $0.signerRelayID < $1.signerRelayID
        }
    }

    static func signed(
        payload: NoctwebNamespaceSnapshotPayloadV2,
        by signer: RelayIdentityKeyMaterialV2
    ) throws -> NoctwebNamespaceSnapshotV2 {
        try NoctwebNamespaceSnapshotV2(
            payload: payload,
            signatures: [
                NoctwebNamespaceSnapshotSignatureV2.signed(
                    payload: payload,
                    by: signer
                )
            ]
        )
    }

    var isStructurallyValidThrowing: Bool {
        get throws {
            try payload.isStructurallyValidThrowing
                && !signatures.isEmpty
                && signatures.count
                    <= NoctwebNamespaceConsensusV2.maximumSigners
                && signatures == signatures.sorted(by: {
                    $0.signerRelayID < $1.signerRelayID
                })
                && Set(signatures.map(\.signerRelayID)).count
                    == signatures.count
                && signatures.allSatisfy {
                    try $0.verifyThrowing(payload: payload)
                }
        }
    }

    init(from decoder: Decoder) throws {
        try requireExactModelFields(
            decoder,
            CodingKeys.self,
            context: "Noctweb namespace snapshot"
        )
        let values = try decoder.container(keyedBy: CodingKeys.self)
        self.init(
            payload: try values.decode(
                NoctwebNamespaceSnapshotPayloadV2.self,
                forKey: .payload
            ),
            signatures: try values.decode(
                [NoctwebNamespaceSnapshotSignatureV2].self,
                forKey: .signatures
            )
        )
        guard try isStructurallyValidThrowing else {
            throw DecodingError.dataCorruptedError(
                forKey: .signatures,
                in: values,
                debugDescription: "Noctweb namespace snapshot is invalid"
            )
        }
    }

    func encode(to encoder: Encoder) throws {
        guard try isStructurallyValidThrowing else {
            throw invalidModelEncoding(
                self,
                encoder,
                context: "Noctweb namespace snapshot"
            )
        }
        var values = encoder.container(keyedBy: CodingKeys.self)
        try values.encode(payload, forKey: .payload)
        try values.encode(signatures, forKey: .signatures)
    }
}

private func namespaceCanonicalDate(_ value: Date) -> Date {
    Date(timeIntervalSince1970: floor(value.timeIntervalSince1970))
}

private func namespaceFederationNameIsCanonical(
    _ value: String?
) -> Bool {
    guard let value else { return true }
    let normalized = value.trimmingCharacters(
        in: .whitespacesAndNewlines
    )
    return !normalized.isEmpty
        && normalized == value
        && value.utf8.count <= 1_024
        && !value.unicodeScalars.contains {
            CharacterSet.controlCharacters.contains($0)
        }
}

private func namespaceIsCanonicalDate(_ value: Date) -> Bool {
    let seconds = value.timeIntervalSince1970
    return seconds.isFinite
        && seconds >= 0
        && seconds <= 4_102_444_800
        && floor(seconds) == seconds
}
