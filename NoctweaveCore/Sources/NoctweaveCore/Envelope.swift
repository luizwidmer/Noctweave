import Foundation

public enum DirectBootstrapV4: Codable, Equatable {
    case none
    case signedPrekey(kemCiphertext: Data, prekey: PrekeyReference)

    private enum Kind: String, Codable {
        case none
        case signedPrekey
    }

    private enum CodingKeys: String, CodingKey, CaseIterable {
        case kind
        case kemCiphertext
        case prekey
    }

    public init(from decoder: Decoder) throws {
        let strict = try decoder.container(keyedBy: StrictEnvelopeCodingKey.self)
        let keys = Set(strict.allKeys.map(\.stringValue))
        let container = try decoder.container(keyedBy: CodingKeys.self)
        let kind = try container.decode(Kind.self, forKey: .kind)
        switch kind {
        case .none:
            guard keys == [CodingKeys.kind.rawValue] else {
                throw DecodingError.dataCorruptedError(
                    forKey: .kind,
                    in: container,
                    debugDescription: "The none bootstrap case accepts no payload fields."
                )
            }
            self = .none
        case .signedPrekey:
            guard keys == Set(CodingKeys.allCases.map(\.rawValue)) else {
                throw DecodingError.dataCorruptedError(
                    forKey: .kind,
                    in: container,
                    debugDescription: "The signed-prekey bootstrap case requires exactly one KEM ciphertext and prekey reference."
                )
            }
            self = .signedPrekey(
                kemCiphertext: try container.decode(Data.self, forKey: .kemCiphertext),
                prekey: try container.decode(PrekeyReference.self, forKey: .prekey)
            )
        }
        guard isStructurallyValid else {
            throw DecodingError.dataCorruptedError(
                forKey: .kind,
                in: container,
                debugDescription: "Invalid direct bootstrap."
            )
        }
    }

    public func encode(to encoder: Encoder) throws {
        guard isStructurallyValid else {
            throw EncodingError.invalidValue(
                self,
                EncodingError.Context(
                    codingPath: encoder.codingPath,
                    debugDescription: "Invalid direct bootstrap."
                )
            )
        }
        var container = encoder.container(keyedBy: CodingKeys.self)
        switch self {
        case .none:
            try container.encode(Kind.none, forKey: .kind)
        case .signedPrekey(let kemCiphertext, let prekey):
            try container.encode(Kind.signedPrekey, forKey: .kind)
            try container.encode(kemCiphertext, forKey: .kemCiphertext)
            try container.encode(prekey, forKey: .prekey)
        }
    }

    public var isStructurallyValid: Bool {
        switch self {
        case .none:
            return true
        case .signedPrekey(let kemCiphertext, let prekey):
            return kemCiphertext.count == 1_088 && prekey.kind == .signed
        }
    }

    public var signedPrekeyMaterial: (kemCiphertext: Data, prekey: PrekeyReference)? {
        guard case .signedPrekey(let kemCiphertext, let prekey) = self else { return nil }
        return (kemCiphertext, prekey)
    }
}

/// The only direct-message inner envelope for the 1.0 protocol baseline.
/// Every authenticated field is required and appears in both the signature
/// transcript and the AEAD associated-data transcript.
public struct DirectEnvelopeV4: Codable, Identifiable, Equatable {
    public static let version = 4

    public let version: Int
    public let id: UUID
    public let payloadFormat: String
    public let conversationId: String
    public let sessionId: String
    public let eventId: UUID
    public let senderEndpointHandle: RelationshipEndpointHandle
    public let senderBindingDigest: Data
    public let recipientEndpointHandle: RelationshipEndpointHandle
    public let recipientBindingDigest: Data
    public let cipherSuite: String
    public let negotiatedCapabilitiesDigest: Data
    public let bootstrap: DirectBootstrapV4
    public let sentAt: Date
    public let messageCounter: UInt64
    public let payload: EncryptedPayload
    public let signature: Data

    private enum CodingKeys: String, CodingKey, CaseIterable {
        case version
        case id
        case payloadFormat
        case conversationId
        case sessionId
        case eventId
        case senderEndpointHandle
        case senderBindingDigest
        case recipientEndpointHandle
        case recipientBindingDigest
        case cipherSuite
        case negotiatedCapabilitiesDigest
        case bootstrap
        case sentAt
        case messageCounter
        case payload
        case signature
    }

    public init(
        version: Int = DirectEnvelopeV4.version,
        id: UUID,
        payloadFormat: String = NoctweaveWirePayloadV2.directV4Format,
        conversationId: String,
        sessionId: String,
        eventId: UUID,
        senderEndpointHandle: RelationshipEndpointHandle,
        senderBindingDigest: Data,
        recipientEndpointHandle: RelationshipEndpointHandle,
        recipientBindingDigest: Data,
        cipherSuite: String,
        negotiatedCapabilitiesDigest: Data,
        bootstrap: DirectBootstrapV4,
        sentAt: Date,
        messageCounter: UInt64,
        payload: EncryptedPayload,
        signature: Data
    ) {
        self.version = version
        self.id = id
        self.payloadFormat = payloadFormat
        self.conversationId = conversationId
        self.sessionId = sessionId
        self.eventId = eventId
        self.senderEndpointHandle = senderEndpointHandle
        self.senderBindingDigest = senderBindingDigest
        self.recipientEndpointHandle = recipientEndpointHandle
        self.recipientBindingDigest = recipientBindingDigest
        self.cipherSuite = cipherSuite
        self.negotiatedCapabilitiesDigest = negotiatedCapabilitiesDigest
        self.bootstrap = bootstrap
        self.sentAt = sentAt
        self.messageCounter = messageCounter
        self.payload = payload
        self.signature = signature
    }

    public init(from decoder: Decoder) throws {
        let strict = try decoder.container(keyedBy: StrictEnvelopeCodingKey.self)
        let keys = Set(strict.allKeys.map(\.stringValue))
        guard keys == Set(CodingKeys.allCases.map(\.rawValue)) else {
            throw DecodingError.dataCorrupted(
                DecodingError.Context(
                    codingPath: decoder.codingPath,
                    debugDescription: "A direct-v4 envelope requires exactly its canonical field set."
                )
            )
        }
        let container = try decoder.container(keyedBy: CodingKeys.self)
        version = try container.decode(Int.self, forKey: .version)
        id = try container.decode(UUID.self, forKey: .id)
        payloadFormat = try container.decode(String.self, forKey: .payloadFormat)
        conversationId = try container.decode(String.self, forKey: .conversationId)
        sessionId = try container.decode(String.self, forKey: .sessionId)
        eventId = try container.decode(UUID.self, forKey: .eventId)
        senderEndpointHandle = try container.decode(
            RelationshipEndpointHandle.self,
            forKey: .senderEndpointHandle
        )
        senderBindingDigest = try container.decode(Data.self, forKey: .senderBindingDigest)
        recipientEndpointHandle = try container.decode(
            RelationshipEndpointHandle.self,
            forKey: .recipientEndpointHandle
        )
        recipientBindingDigest = try container.decode(
            Data.self,
            forKey: .recipientBindingDigest
        )
        cipherSuite = try container.decode(String.self, forKey: .cipherSuite)
        negotiatedCapabilitiesDigest = try container.decode(
            Data.self,
            forKey: .negotiatedCapabilitiesDigest
        )
        bootstrap = try container.decode(DirectBootstrapV4.self, forKey: .bootstrap)
        sentAt = try container.decode(Date.self, forKey: .sentAt)
        messageCounter = try container.decode(UInt64.self, forKey: .messageCounter)
        payload = try container.decode(EncryptedPayload.self, forKey: .payload)
        signature = try container.decode(Data.self, forKey: .signature)
        guard isStructurallyValid else {
            throw DecodingError.dataCorrupted(
                DecodingError.Context(
                    codingPath: decoder.codingPath,
                    debugDescription: "Structurally invalid direct-v4 envelope."
                )
            )
        }
    }

    public var isStructurallyValid: Bool {
        let ciphertextBytes = payload.ciphertext.count
        return version == Self.version
            && payloadFormat == NoctweaveWirePayloadV2.directV4Format
            && !conversationId.isEmpty
            && conversationId.utf8.count <= 256
            && !sessionId.isEmpty
            && sessionId.utf8.count <= 128
            && senderEndpointHandle.isStructurallyValid
            && senderBindingDigest.count == 32
            && recipientEndpointHandle.isStructurallyValid
            && recipientBindingDigest.count == 32
            && cipherSuite == DirectV4CipherSuite.identifier
            && negotiatedCapabilitiesDigest.count == 32
            && bootstrap.isStructurallyValid
            && sentAt.timeIntervalSince1970.isFinite
            && payload.nonce.count == 12
            && payload.tag.count == 16
            && (PaddedMessagePlaintext.minimumPaddedBytes...PaddedMessagePlaintext.maximumPaddedBytes)
                .contains(ciphertextBytes)
            && ciphertextBytes > 0
            && (ciphertextBytes & (ciphertextBytes - 1)) == 0
            && signature.count == 3_309
    }

    public func authenticatedData() throws -> Data {
        try Self.authenticatedData(
            id: id,
            payloadFormat: payloadFormat,
            conversationId: conversationId,
            sessionId: sessionId,
            eventId: eventId,
            senderEndpointHandle: senderEndpointHandle,
            senderBindingDigest: senderBindingDigest,
            recipientEndpointHandle: recipientEndpointHandle,
            recipientBindingDigest: recipientBindingDigest,
            cipherSuite: cipherSuite,
            negotiatedCapabilitiesDigest: negotiatedCapabilitiesDigest,
            bootstrap: bootstrap,
            sentAt: sentAt,
            messageCounter: messageCounter
        )
    }

    public static func authenticatedData(
        id: UUID,
        payloadFormat: String = NoctweaveWirePayloadV2.directV4Format,
        conversationId: String,
        sessionId: String,
        eventId: UUID,
        senderEndpointHandle: RelationshipEndpointHandle,
        senderBindingDigest: Data,
        recipientEndpointHandle: RelationshipEndpointHandle,
        recipientBindingDigest: Data,
        cipherSuite: String,
        negotiatedCapabilitiesDigest: Data,
        bootstrap: DirectBootstrapV4,
        sentAt: Date,
        messageCounter: UInt64
    ) throws -> Data {
        try NoctweaveCoder.encode(
            DirectEnvelopeAuthenticatedDataV4(
                version: Self.version,
                id: id,
                payloadFormat: payloadFormat,
                conversationId: conversationId,
                sessionId: sessionId,
                eventId: eventId,
                senderEndpointHandle: senderEndpointHandle,
                senderBindingDigest: senderBindingDigest,
                recipientEndpointHandle: recipientEndpointHandle,
                recipientBindingDigest: recipientBindingDigest,
                cipherSuite: cipherSuite,
                negotiatedCapabilitiesDigest: negotiatedCapabilitiesDigest,
                bootstrap: bootstrap,
                sentAt: sentAt,
                messageCounter: messageCounter
            ),
            sortedKeys: true
        )
    }

    public func signableData() throws -> Data {
        try NoctweaveCoder.encode(
            DirectEnvelopeSignaturePayloadV4(
                version: version,
                id: id,
                payloadFormat: payloadFormat,
                conversationId: conversationId,
                sessionId: sessionId,
                eventId: eventId,
                senderEndpointHandle: senderEndpointHandle,
                senderBindingDigest: senderBindingDigest,
                recipientEndpointHandle: recipientEndpointHandle,
                recipientBindingDigest: recipientBindingDigest,
                cipherSuite: cipherSuite,
                negotiatedCapabilitiesDigest: negotiatedCapabilitiesDigest,
                bootstrap: bootstrap,
                sentAt: sentAt,
                messageCounter: messageCounter,
                payload: payload
            ),
            sortedKeys: true
        )
    }

    public func verifySignatureThrowing(publicSigningKey: Data) throws -> Bool {
        guard isStructurallyValid else { return false }
        return try SigningKeyPair.verifyThrowing(
            signature: signature,
            data: signableData(),
            publicKeyData: publicSigningKey
        )
    }

    public func verifySignature(publicSigningKey: Data) -> Bool {
        (try? verifySignatureThrowing(publicSigningKey: publicSigningKey)) == true
    }
}

/// Strict group-only application envelope for an exact experimental profile.
/// It intentionally contains no endpoint, generation, or relationship data.
public struct GroupApplicationEnvelopeV2: Codable, Identifiable, Equatable {
    public static let timestampBucketSeconds: TimeInterval = 300

    public var id: UUID { eventId }
    public let version: Int
    public let profile: GroupProtocolProfile
    public let cipherSuite: String
    public let groupId: UUID
    public let epoch: UInt64
    public let transcriptHash: Data
    public let senderCredentialHandle: GroupScopedCredentialHandleV2
    public let eventId: UUID
    public let messageCounter: UInt64
    public let sentAt: Date
    public let payload: EncryptedPayload
    public let signature: Data

    var selection: GroupProtocolSelectionV2 {
        GroupProtocolSelectionV2(profile: profile, cipherSuite: cipherSuite)
    }

    private enum CodingKeys: String, CodingKey, CaseIterable {
        case version
        case profile
        case cipherSuite
        case groupId
        case epoch
        case transcriptHash
        case senderCredentialHandle
        case eventId
        case messageCounter
        case sentAt
        case payload
        case signature
    }

    public init(
        version: Int? = nil,
        profile: GroupProtocolProfile,
        cipherSuite: String,
        groupId: UUID,
        epoch: UInt64,
        transcriptHash: Data,
        senderCredentialHandle: GroupScopedCredentialHandleV2,
        eventId: UUID,
        messageCounter: UInt64,
        sentAt: Date,
        payload: EncryptedPayload,
        signature: Data
    ) {
        self.version = version
            ?? GroupExperimentalParameters(profile: profile, cipherSuite: cipherSuite)?.version
            ?? NoctweaveSignedGroupV2.version
        self.profile = profile
        self.cipherSuite = cipherSuite
        self.groupId = groupId
        self.epoch = epoch
        self.transcriptHash = transcriptHash
        self.senderCredentialHandle = senderCredentialHandle
        self.eventId = eventId
        self.messageCounter = messageCounter
        self.sentAt = sentAt
        self.payload = payload
        self.signature = signature
    }

    public init(from decoder: Decoder) throws {
        let strict = try decoder.container(keyedBy: StrictEnvelopeCodingKey.self)
        let keys = Set(strict.allKeys.map(\.stringValue))
        guard keys == Set(CodingKeys.allCases.map(\.rawValue)) else {
            throw DecodingError.dataCorrupted(
                DecodingError.Context(
                    codingPath: decoder.codingPath,
                    debugDescription: "A group application envelope requires exactly its canonical field set."
                )
            )
        }
        let container = try decoder.container(keyedBy: CodingKeys.self)
        version = try container.decode(Int.self, forKey: .version)
        profile = try container.decode(GroupProtocolProfile.self, forKey: .profile)
        cipherSuite = try container.decode(String.self, forKey: .cipherSuite)
        groupId = try container.decode(UUID.self, forKey: .groupId)
        epoch = try container.decode(UInt64.self, forKey: .epoch)
        transcriptHash = try container.decode(Data.self, forKey: .transcriptHash)
        senderCredentialHandle = try container.decode(
            GroupScopedCredentialHandleV2.self,
            forKey: .senderCredentialHandle
        )
        eventId = try container.decode(UUID.self, forKey: .eventId)
        messageCounter = try container.decode(UInt64.self, forKey: .messageCounter)
        sentAt = try container.decode(Date.self, forKey: .sentAt)
        payload = try container.decode(EncryptedPayload.self, forKey: .payload)
        signature = try container.decode(Data.self, forKey: .signature)
        guard isStructurallyValid else {
            throw DecodingError.dataCorrupted(
                DecodingError.Context(
                    codingPath: decoder.codingPath,
                    debugDescription: "Structurally invalid group application envelope."
                )
            )
        }
    }

    public static func create(
        groupId: UUID,
        epoch: UInt64,
        transcriptHash: Data,
        senderCredentialHandle: GroupScopedCredentialHandleV2,
        eventId: UUID = UUID(),
        messageCounter: UInt64,
        sentAt: Date = Date(),
        payload: EncryptedPayload,
        signingKey: GroupSigningKeyPairV2
    ) throws -> GroupApplicationEnvelopeV2 {
        let selection = signingKey.selection
        guard let parameters = GroupExperimentalParameters(selection: selection) else {
            throw SignedGroupV2Error.unsupportedProfile
        }
        let bucketedSentAt = Date(
            timeIntervalSince1970: floor(
                sentAt.timeIntervalSince1970 / timestampBucketSeconds
            ) * timestampBucketSeconds
        )
        var envelope = GroupApplicationEnvelopeV2(
            version: parameters.version,
            profile: selection.profile,
            cipherSuite: selection.cipherSuite,
            groupId: groupId,
            epoch: epoch,
            transcriptHash: transcriptHash,
            senderCredentialHandle: senderCredentialHandle,
            eventId: eventId,
            messageCounter: messageCounter,
            sentAt: bucketedSentAt,
            payload: payload,
            signature: Data()
        )
        let signature = try signingKey.sign(envelope.signableData())
        envelope = GroupApplicationEnvelopeV2(
            version: envelope.version,
            profile: envelope.profile,
            cipherSuite: envelope.cipherSuite,
            groupId: envelope.groupId,
            epoch: envelope.epoch,
            transcriptHash: envelope.transcriptHash,
            senderCredentialHandle: envelope.senderCredentialHandle,
            eventId: envelope.eventId,
            messageCounter: envelope.messageCounter,
            sentAt: envelope.sentAt,
            payload: envelope.payload,
            signature: signature
        )
        guard envelope.isStructurallyValid else { throw SignedGroupV2Error.invalidStructure }
        return envelope
    }

    static func create(
        groupId: UUID,
        epoch: UInt64,
        transcriptHash: Data,
        senderCredentialHandle: GroupScopedCredentialHandleV2,
        eventId: UUID = UUID(),
        messageCounter: UInt64,
        sentAt: Date = Date(),
        payload: EncryptedPayload,
        signingKey: SigningKeyPair
    ) throws -> Self {
        try create(
            groupId: groupId,
            epoch: epoch,
            transcriptHash: transcriptHash,
            senderCredentialHandle: senderCredentialHandle,
            eventId: eventId,
            messageCounter: messageCounter,
            sentAt: sentAt,
            payload: payload,
            signingKey: GroupSigningKeyPairV2(archived: signingKey)
        )
    }

    public var isStructurallyValid: Bool {
        guard let parameters = GroupExperimentalParameters(selection: selection) else { return false }
        let timestamp = sentAt.timeIntervalSince1970
        return version == parameters.version
            && epoch > 0
            && transcriptHash.count == parameters.digestBytes
            && senderCredentialHandle.isStructurallyValid
            && timestamp.isFinite
            && timestamp.truncatingRemainder(dividingBy: Self.timestampBucketSeconds) == 0
            && payload.nonce.count == 12
            && !payload.ciphertext.isEmpty
            && payload.ciphertext.count <= NoctweaveArchitectureV2.maximumContentPayloadBytes
            && payload.tag.count == 16
            && signature.count == parameters.signatureBytes
    }

    public func signableData() throws -> Data {
        try NoctweaveCoder.encode(
            GroupApplicationSignaturePayloadV2(
                version: version,
                profile: profile,
                cipherSuite: cipherSuite,
                groupId: groupId,
                epoch: epoch,
                transcriptHash: transcriptHash,
                senderCredentialHandle: senderCredentialHandle,
                eventId: eventId,
                messageCounter: messageCounter,
                sentAt: sentAt,
                payload: payload
            ),
            sortedKeys: true
        )
    }

    public func verifySignatureThrowing(
        groupCredentialSigningPublicKey: Data
    ) throws -> Bool {
        guard isStructurallyValid,
              let parameters = GroupExperimentalParameters(selection: selection) else {
            return false
        }
        return try parameters.signatureAlgorithm.verify(
            signature: signature,
            data: try signableData(),
            publicKeyData: groupCredentialSigningPublicKey
        )
    }

    public func verifySignature(groupCredentialSigningPublicKey: Data) -> Bool {
        (try? verifySignatureThrowing(
            groupCredentialSigningPublicKey: groupCredentialSigningPublicKey
        )) == true
    }
}

/// Exact-one inner protocol union. Unknown keys, missing cases, multiple cases,
/// and structurally invalid nested envelopes all fail during decoding.
public enum ProtocolEnvelopeV1: Codable, Identifiable, Equatable {
    public static let version = 1

    case directV4(DirectEnvelopeV4)
    case groupApplicationV2(GroupApplicationEnvelopeV2)
    case groupCommitV2(GroupEpochTransitionEnvelopeV2)
    case groupWelcomeV2(SignedGroupWelcomeV2)
    case groupDeletionV2(SignedGroupDeletionTombstoneV2)
    case groupRouteSetV2(SignedGroupRouteSetAnnouncementV2)

    private enum CodingKeys: String, CodingKey, CaseIterable {
        case version
        case directV4
        case groupApplicationV2
        case groupCommitV2
        case groupWelcomeV2
        case groupDeletionV2
        case groupRouteSetV2
    }

    public init(from decoder: Decoder) throws {
        let strict = try decoder.container(keyedBy: StrictEnvelopeCodingKey.self)
        let keyNames = Set(strict.allKeys.map(\.stringValue))
        let allowed = Set(CodingKeys.allCases.map(\.rawValue))
        guard keyNames.isSubset(of: allowed) else {
            throw DecodingError.dataCorrupted(
                DecodingError.Context(
                    codingPath: decoder.codingPath,
                    debugDescription: "Unknown protocol-envelope case or field."
                )
            )
        }
        let container = try decoder.container(keyedBy: CodingKeys.self)
        guard try container.decode(Int.self, forKey: .version) == Self.version else {
            throw DecodingError.dataCorruptedError(
                forKey: .version,
                in: container,
                debugDescription: "Unsupported protocol-envelope version."
            )
        }
        let cases = CodingKeys.allCases.filter { $0 != .version && container.contains($0) }
        guard keyNames.count == 2, cases.count == 1 else {
            throw DecodingError.dataCorrupted(
                DecodingError.Context(
                    codingPath: decoder.codingPath,
                    debugDescription: "A protocol envelope must contain exactly one case."
                )
            )
        }
        switch cases[0] {
        case .directV4:
            self = .directV4(try container.decode(DirectEnvelopeV4.self, forKey: .directV4))
        case .groupApplicationV2:
            self = .groupApplicationV2(
                try container.decode(GroupApplicationEnvelopeV2.self, forKey: .groupApplicationV2)
            )
        case .groupCommitV2:
            self = .groupCommitV2(
                try container.decode(
                    GroupEpochTransitionEnvelopeV2.self,
                    forKey: .groupCommitV2
                )
            )
        case .groupWelcomeV2:
            self = .groupWelcomeV2(
                try container.decode(SignedGroupWelcomeV2.self, forKey: .groupWelcomeV2)
            )
        case .groupDeletionV2:
            self = .groupDeletionV2(
                try container.decode(SignedGroupDeletionTombstoneV2.self, forKey: .groupDeletionV2)
            )
        case .groupRouteSetV2:
            self = .groupRouteSetV2(
                try container.decode(
                    SignedGroupRouteSetAnnouncementV2.self,
                    forKey: .groupRouteSetV2
                )
            )
        case .version:
            throw DecodingError.dataCorruptedError(
                forKey: .version,
                in: container,
                debugDescription: "Missing protocol-envelope case."
            )
        }
        guard isStructurallyValid else {
            throw DecodingError.dataCorrupted(
                DecodingError.Context(
                    codingPath: decoder.codingPath,
                    debugDescription: "Structurally invalid protocol envelope."
                )
            )
        }
    }

    public func encode(to encoder: Encoder) throws {
        guard isStructurallyValid else {
            throw EncodingError.invalidValue(
                self,
                EncodingError.Context(
                    codingPath: encoder.codingPath,
                    debugDescription: "Structurally invalid protocol envelope."
                )
            )
        }
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(Self.version, forKey: .version)
        switch self {
        case .directV4(let envelope):
            try container.encode(envelope, forKey: .directV4)
        case .groupApplicationV2(let envelope):
            try container.encode(envelope, forKey: .groupApplicationV2)
        case .groupCommitV2(let commit):
            try container.encode(commit, forKey: .groupCommitV2)
        case .groupWelcomeV2(let welcome):
            try container.encode(welcome, forKey: .groupWelcomeV2)
        case .groupDeletionV2(let deletion):
            try container.encode(deletion, forKey: .groupDeletionV2)
        case .groupRouteSetV2(let announcement):
            try container.encode(announcement, forKey: .groupRouteSetV2)
        }
    }

    public var id: UUID {
        switch self {
        case .directV4(let envelope): return envelope.id
        case .groupApplicationV2(let envelope): return envelope.id
        case .groupCommitV2(let commit): return commit.id
        case .groupWelcomeV2(let welcome): return welcome.id
        case .groupDeletionV2(let deletion): return deletion.id
        case .groupRouteSetV2(let announcement): return announcement.id
        }
    }

    public var isStructurallyValid: Bool {
        switch self {
        case .directV4(let envelope): return envelope.isStructurallyValid
        case .groupApplicationV2(let envelope): return envelope.isStructurallyValid
        case .groupCommitV2(let commit): return commit.isStructurallyValid
        case .groupWelcomeV2(let welcome): return welcome.isStructurallyValid
        case .groupDeletionV2(let deletion): return deletion.isStructurallyValid
        case .groupRouteSetV2(let announcement): return announcement.isStructurallyValid
        }
    }

    public var encodedPayloadByteCount: Int {
        switch self {
        case .directV4(let envelope):
            return envelope.payload.nonce.count
                + envelope.payload.ciphertext.count
                + envelope.payload.tag.count
        case .groupApplicationV2(let envelope):
            return envelope.payload.nonce.count
                + envelope.payload.ciphertext.count
                + envelope.payload.tag.count
        case .groupCommitV2, .groupWelcomeV2, .groupDeletionV2, .groupRouteSetV2:
            return (try? NoctweaveCoder.encode(self).count) ?? Int.max
        }
    }
}

private struct DirectEnvelopeAuthenticatedDataV4: Codable {
    let version: Int
    let id: UUID
    let payloadFormat: String
    let conversationId: String
    let sessionId: String
    let eventId: UUID
    let senderEndpointHandle: RelationshipEndpointHandle
    let senderBindingDigest: Data
    let recipientEndpointHandle: RelationshipEndpointHandle
    let recipientBindingDigest: Data
    let cipherSuite: String
    let negotiatedCapabilitiesDigest: Data
    let bootstrap: DirectBootstrapV4
    let sentAt: Date
    let messageCounter: UInt64
}

private struct DirectEnvelopeSignaturePayloadV4: Codable {
    let version: Int
    let id: UUID
    let payloadFormat: String
    let conversationId: String
    let sessionId: String
    let eventId: UUID
    let senderEndpointHandle: RelationshipEndpointHandle
    let senderBindingDigest: Data
    let recipientEndpointHandle: RelationshipEndpointHandle
    let recipientBindingDigest: Data
    let cipherSuite: String
    let negotiatedCapabilitiesDigest: Data
    let bootstrap: DirectBootstrapV4
    let sentAt: Date
    let messageCounter: UInt64
    let payload: EncryptedPayload
}

private struct GroupApplicationSignaturePayloadV2: Codable {
    let version: Int
    let profile: GroupProtocolProfile
    let cipherSuite: String
    let groupId: UUID
    let epoch: UInt64
    let transcriptHash: Data
    let senderCredentialHandle: GroupScopedCredentialHandleV2
    let eventId: UUID
    let messageCounter: UInt64
    let sentAt: Date
    let payload: EncryptedPayload
}

private struct StrictEnvelopeCodingKey: CodingKey, Hashable {
    let stringValue: String
    let intValue: Int?

    init?(stringValue: String) {
        self.stringValue = stringValue
        self.intValue = nil
    }

    init?(intValue: Int) {
        self.stringValue = String(intValue)
        self.intValue = intValue
    }
}
