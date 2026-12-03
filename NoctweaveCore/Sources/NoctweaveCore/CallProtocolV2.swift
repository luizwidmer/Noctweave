import CryptoKit
import Foundation

/// Experimental, transport-independent one-to-one call protocol.
///
/// Signaling is carried in a dedicated frame on an authenticated Direct v5 session.
/// Media keys are derived from fresh contributions supplied by both peers in
/// that encrypted transcript. A WebRTC, datagram, or relay transport therefore
/// carries only independently encrypted, padded media frames.
public enum NoctweaveCallV2 {
    public static let version = 2
    public static let module = "nw.call"
    public static let agreementPublicKeyBytes = 1_568
    public static let kemCiphertextBytes = 1_568
    public static let sharedSecretBytes = 32
    public static let digestBytes = 48
    public static let rootKeyBytes = 48
    public static let maximumTracks = 4
    public static let maximumCodecsPerTrack = 8
    public static let maximumCodecParameters = 16
    public static let maximumCandidates = 8
    public static let maximumCandidateDescriptorBytes = 4_096
    public static let maximumSignalLifetime: TimeInterval = 5 * 60
    public static let maximumCanonicalSequence: UInt64 = 9_007_199_254_740_991
    public static let maximumCallDurationSeconds: UInt32 = 4 * 60 * 60
    public static let minimumCallDurationSeconds: UInt32 = 30
    public static let maximumMediaPayloadBytes = 16_000
    public static let replayWindowSize: UInt64 = 256
    public static let allowedSealedMediaByteCounts = [512, 1_024, 2_048, 4_096, 8_192, 16_384]

    static let rootDomain = Data("org.noctweave.call.root/v2".utf8)
    static let transcriptDomain = Data("org.noctweave.call.transcript/v2".utf8)
    static let mediaKeyDomain = Data("org.noctweave.call.media-key/v2".utf8)
    static let mediaAADDomain = Data("org.noctweave.call.media-aad/v2".utf8)

    static func relationshipBinding(
        directTranscriptHash: Data,
        initiatorRole: DirectV5Bootstrap.Role
    ) -> Data {
        var input = Data("org.noctweave.call.relationship/v2".utf8)
        input.append(0)
        input.append(directTranscriptHash)
        input.append(0)
        input.append(contentsOf: initiatorRole.rawValue.utf8)
        return Data(SHA384.hash(data: input))
    }

    static func canonicalTimestamp(_ date: Date) -> Bool {
        let value = date.timeIntervalSince1970
        return value.isFinite && floor(value) == value
    }

    static func boundedIdentifier(_ value: String, maximumBytes: Int = 64) -> Bool {
        guard !value.isEmpty,
              value == value.trimmingCharacters(in: .whitespacesAndNewlines),
              value.utf8.count <= maximumBytes else {
            return false
        }
        let allowed = CharacterSet(
            charactersIn: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-"
        )
        return value.unicodeScalars.allSatisfy(allowed.contains)
    }
}

public enum CallRoleV2: String, Codable, CaseIterable, Equatable {
    case initiator
    case responder

    public var peer: CallRoleV2 { self == .initiator ? .responder : .initiator }
}

public enum CallMediaKindV2: String, Codable, CaseIterable, Equatable {
    case audio
    case video
}

public enum CallMediaDirectionV2: String, Codable, CaseIterable, Equatable {
    case sendReceive
    case sendOnly
    case receiveOnly
}

public enum CallTransportKindV2: String, Codable, CaseIterable, Equatable {
    case webRTC
    case datagram
    case relayWebSocket
}

public enum CallTransportPrivacyV2: String, Codable, CaseIterable, Equatable {
    /// The peer-to-peer path can reveal each endpoint's network address to the other peer.
    case peerAddressVisible
    /// Peers see only the intermediary; the intermediary still observes both network addresses.
    case relayMediated
}

public enum CallSignalKindV2: String, Codable, CaseIterable, Equatable {
    case offer
    case ringing
    case answer
    case candidate
    case connected
    case declined
    case canceled
    case ended
}

public enum CallTerminationReasonV2: String, Codable, CaseIterable, Equatable {
    case declined
    case canceled
    case completed
    case busy
    case unavailable
    case failed
    case securityError
    case expired
}

public struct CallCodecV2: Codable, Equatable, Hashable {
    public let identifier: String
    public let mediaKind: CallMediaKindV2
    public let clockRate: UInt32
    public let channels: UInt8
    public let parameters: [String: String]

    private enum CodingKeys: String, CodingKey, CaseIterable {
        case identifier
        case mediaKind
        case clockRate
        case channels
        case parameters
    }

    public init(
        identifier: String,
        mediaKind: CallMediaKindV2,
        clockRate: UInt32,
        channels: UInt8 = 1,
        parameters: [String: String] = [:]
    ) {
        self.identifier = identifier
        self.mediaKind = mediaKind
        self.clockRate = clockRate
        self.channels = channels
        self.parameters = parameters
    }

    public static let opus = CallCodecV2(
        identifier: "opus",
        mediaKind: .audio,
        clockRate: 48_000,
        channels: 2,
        parameters: ["frameDurationMs": "20"]
    )

    public var isStructurallyValid: Bool {
        NoctweaveCallV2.boundedIdentifier(identifier)
            && (8_000...192_000).contains(clockRate)
            && (1...8).contains(channels)
            && parameters.count <= NoctweaveCallV2.maximumCodecParameters
            && parameters.allSatisfy { key, value in
                NoctweaveCallV2.boundedIdentifier(key, maximumBytes: 96)
                    && value.utf8.count <= 256
                    && !value.unicodeScalars.contains(where: CharacterSet.controlCharacters.contains)
            }
    }

    public init(from decoder: Decoder) throws {
        try callRequireExactFields(decoder, CodingKeys.self)
        let container = try decoder.container(keyedBy: CodingKeys.self)
        self.init(
            identifier: try container.decode(String.self, forKey: .identifier),
            mediaKind: try container.decode(CallMediaKindV2.self, forKey: .mediaKind),
            clockRate: try container.decode(UInt32.self, forKey: .clockRate),
            channels: try container.decode(UInt8.self, forKey: .channels),
            parameters: try container.decode([String: String].self, forKey: .parameters)
        )
        guard isStructurallyValid else { throw callCodingError(decoder, "Invalid call codec") }
    }

    public func encode(to encoder: Encoder) throws {
        guard isStructurallyValid else { throw callCodingError(encoder, "Invalid call codec") }
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(identifier, forKey: .identifier)
        try container.encode(mediaKind, forKey: .mediaKind)
        try container.encode(clockRate, forKey: .clockRate)
        try container.encode(channels, forKey: .channels)
        try container.encode(parameters, forKey: .parameters)
    }
}

public struct CallTrackOfferV2: Codable, Equatable {
    public let trackID: UInt16
    public let mediaKind: CallMediaKindV2
    public let direction: CallMediaDirectionV2
    public let codecs: [CallCodecV2]

    private enum CodingKeys: String, CodingKey, CaseIterable {
        case trackID
        case mediaKind
        case direction
        case codecs
    }

    public init(
        trackID: UInt16,
        mediaKind: CallMediaKindV2,
        direction: CallMediaDirectionV2 = .sendReceive,
        codecs: [CallCodecV2]
    ) {
        self.trackID = trackID
        self.mediaKind = mediaKind
        self.direction = direction
        self.codecs = codecs
    }

    public var isStructurallyValid: Bool {
        trackID > 0
            && !codecs.isEmpty
            && codecs.count <= NoctweaveCallV2.maximumCodecsPerTrack
            && Set(codecs.map(\.identifier)).count == codecs.count
            && codecs.allSatisfy { $0.isStructurallyValid && $0.mediaKind == mediaKind }
    }

    public init(from decoder: Decoder) throws {
        try callRequireExactFields(decoder, CodingKeys.self)
        let container = try decoder.container(keyedBy: CodingKeys.self)
        self.init(
            trackID: try container.decode(UInt16.self, forKey: .trackID),
            mediaKind: try container.decode(CallMediaKindV2.self, forKey: .mediaKind),
            direction: try container.decode(CallMediaDirectionV2.self, forKey: .direction),
            codecs: try container.decode([CallCodecV2].self, forKey: .codecs)
        )
        guard isStructurallyValid else { throw callCodingError(decoder, "Invalid call track") }
    }

    public func encode(to encoder: Encoder) throws {
        guard isStructurallyValid else { throw callCodingError(encoder, "Invalid call track") }
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(trackID, forKey: .trackID)
        try container.encode(mediaKind, forKey: .mediaKind)
        try container.encode(direction, forKey: .direction)
        try container.encode(codecs, forKey: .codecs)
    }
}

public struct CallTransportCandidateV2: Codable, Equatable {
    public let candidateID: UUID
    public let kind: CallTransportKindV2
    public let privacy: CallTransportPrivacyV2
    public let priority: UInt16
    /// Transport-specific bytes such as a canonical ICE candidate or an opaque
    /// relay route. They remain inside relationship encryption.
    public let descriptor: Data

    private enum CodingKeys: String, CodingKey, CaseIterable {
        case candidateID
        case kind
        case privacy
        case priority
        case descriptor
    }

    public init(
        candidateID: UUID = UUID(),
        kind: CallTransportKindV2,
        privacy: CallTransportPrivacyV2,
        priority: UInt16,
        descriptor: Data
    ) {
        self.candidateID = candidateID
        self.kind = kind
        self.privacy = privacy
        self.priority = priority
        self.descriptor = descriptor
    }

    public var isStructurallyValid: Bool {
        !descriptor.isEmpty
            && descriptor.count <= NoctweaveCallV2.maximumCandidateDescriptorBytes
            && (kind == .relayWebSocket ? privacy == .relayMediated : true)
    }

    public init(from decoder: Decoder) throws {
        try callRequireExactFields(decoder, CodingKeys.self)
        let container = try decoder.container(keyedBy: CodingKeys.self)
        self.init(
            candidateID: try container.decode(UUID.self, forKey: .candidateID),
            kind: try container.decode(CallTransportKindV2.self, forKey: .kind),
            privacy: try container.decode(CallTransportPrivacyV2.self, forKey: .privacy),
            priority: try container.decode(UInt16.self, forKey: .priority),
            descriptor: try container.decode(Data.self, forKey: .descriptor)
        )
        guard isStructurallyValid else {
            throw callCodingError(decoder, "Invalid call transport candidate")
        }
    }

    public func encode(to encoder: Encoder) throws {
        guard isStructurallyValid else {
            throw callCodingError(encoder, "Invalid call transport candidate")
        }
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(candidateID, forKey: .candidateID)
        try container.encode(kind, forKey: .kind)
        try container.encode(privacy, forKey: .privacy)
        try container.encode(priority, forKey: .priority)
        try container.encode(descriptor, forKey: .descriptor)
    }
}

public struct CallOfferV2: Codable, Equatable {
    /// Fresh ML-KEM-1024 public key generated solely for this call attempt.
    public let initiatorAgreementPublicKey: Data
    public let tracks: [CallTrackOfferV2]
    public let candidates: [CallTransportCandidateV2]
    public let maximumDurationSeconds: UInt32

    private enum CodingKeys: String, CodingKey, CaseIterable {
        case initiatorAgreementPublicKey
        case tracks
        case candidates
        case maximumDurationSeconds
    }

    public init(
        initiatorAgreementPublicKey: Data,
        tracks: [CallTrackOfferV2],
        candidates: [CallTransportCandidateV2],
        maximumDurationSeconds: UInt32 = NoctweaveCallV2.maximumCallDurationSeconds
    ) {
        self.initiatorAgreementPublicKey = initiatorAgreementPublicKey
        self.tracks = tracks
        self.candidates = candidates
        self.maximumDurationSeconds = maximumDurationSeconds
    }

    public var isStructurallyValid: Bool {
        initiatorAgreementPublicKey.count == NoctweaveCallV2.agreementPublicKeyBytes
            && initiatorAgreementPublicKey.contains { $0 != 0 }
            && !tracks.isEmpty
            && tracks.count <= NoctweaveCallV2.maximumTracks
            && Set(tracks.map(\.trackID)).count == tracks.count
            && tracks.allSatisfy(\.isStructurallyValid)
            && !candidates.isEmpty
            && candidates.count <= NoctweaveCallV2.maximumCandidates
            && Set(candidates.map(\.candidateID)).count == candidates.count
            && candidates.allSatisfy(\.isStructurallyValid)
            && (NoctweaveCallV2.minimumCallDurationSeconds...NoctweaveCallV2.maximumCallDurationSeconds)
                .contains(maximumDurationSeconds)
    }

    public var canonicalDigest: Data? {
        guard isStructurallyValid,
              let bytes = try? NoctweaveCoder.encode(self, sortedKeys: true) else { return nil }
        return Data(SHA384.hash(data: bytes))
    }

    public init(from decoder: Decoder) throws {
        try callRequireExactFields(decoder, CodingKeys.self)
        let container = try decoder.container(keyedBy: CodingKeys.self)
        self.init(
            initiatorAgreementPublicKey: try container.decode(
                Data.self,
                forKey: .initiatorAgreementPublicKey
            ),
            tracks: try container.decode([CallTrackOfferV2].self, forKey: .tracks),
            candidates: try container.decode([CallTransportCandidateV2].self, forKey: .candidates),
            maximumDurationSeconds: try container.decode(UInt32.self, forKey: .maximumDurationSeconds)
        )
        guard isStructurallyValid else { throw callCodingError(decoder, "Invalid call offer") }
    }

    public func encode(to encoder: Encoder) throws {
        guard isStructurallyValid else { throw callCodingError(encoder, "Invalid call offer") }
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(initiatorAgreementPublicKey, forKey: .initiatorAgreementPublicKey)
        try container.encode(tracks, forKey: .tracks)
        try container.encode(candidates, forKey: .candidates)
        try container.encode(maximumDurationSeconds, forKey: .maximumDurationSeconds)
    }
}

public struct CallTrackSelectionV2: Codable, Equatable {
    public let trackID: UInt16
    public let codecIdentifier: String

    private enum CodingKeys: String, CodingKey, CaseIterable {
        case trackID
        case codecIdentifier
    }

    public init(trackID: UInt16, codecIdentifier: String) {
        self.trackID = trackID
        self.codecIdentifier = codecIdentifier
    }

    public var isStructurallyValid: Bool {
        trackID > 0 && NoctweaveCallV2.boundedIdentifier(codecIdentifier)
    }

    public init(from decoder: Decoder) throws {
        try callRequireExactFields(decoder, CodingKeys.self)
        let container = try decoder.container(keyedBy: CodingKeys.self)
        self.init(
            trackID: try container.decode(UInt16.self, forKey: .trackID),
            codecIdentifier: try container.decode(String.self, forKey: .codecIdentifier)
        )
        guard isStructurallyValid else { throw callCodingError(decoder, "Invalid call track selection") }
    }

    public func encode(to encoder: Encoder) throws {
        guard isStructurallyValid else { throw callCodingError(encoder, "Invalid call track selection") }
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(trackID, forKey: .trackID)
        try container.encode(codecIdentifier, forKey: .codecIdentifier)
    }
}

public struct CallAnswerV2: Codable, Equatable {
    public let offerDigest: Data
    /// ML-KEM-1024 encapsulation to the offer's fresh call public key.
    public let kemCiphertext: Data
    public let tracks: [CallTrackSelectionV2]
    public let selectedCandidateID: UUID
    public let responderCandidates: [CallTransportCandidateV2]

    private enum CodingKeys: String, CodingKey, CaseIterable {
        case offerDigest
        case kemCiphertext
        case tracks
        case selectedCandidateID
        case responderCandidates
    }

    public init(
        offerDigest: Data,
        kemCiphertext: Data,
        tracks: [CallTrackSelectionV2],
        selectedCandidateID: UUID,
        responderCandidates: [CallTransportCandidateV2] = []
    ) {
        self.offerDigest = offerDigest
        self.kemCiphertext = kemCiphertext
        self.tracks = tracks
        self.selectedCandidateID = selectedCandidateID
        self.responderCandidates = responderCandidates
    }

    public var isStructurallyValid: Bool {
        offerDigest.count == NoctweaveCallV2.digestBytes
            && kemCiphertext.count == NoctweaveCallV2.kemCiphertextBytes
            && kemCiphertext.contains { $0 != 0 }
            && !tracks.isEmpty
            && tracks.count <= NoctweaveCallV2.maximumTracks
            && Set(tracks.map(\.trackID)).count == tracks.count
            && tracks.allSatisfy(\.isStructurallyValid)
            && responderCandidates.count <= NoctweaveCallV2.maximumCandidates
            && Set(responderCandidates.map(\.candidateID)).count == responderCandidates.count
            && responderCandidates.allSatisfy(\.isStructurallyValid)
    }

    public func isCompatible(with offer: CallOfferV2) -> Bool {
        guard isStructurallyValid,
              let digest = offer.canonicalDigest,
              constantTimeEqual(digest, offerDigest),
              offer.candidates.contains(where: { $0.candidateID == selectedCandidateID }) else {
            return false
        }
        let offeredTracks = Dictionary(uniqueKeysWithValues: offer.tracks.map { ($0.trackID, $0) })
        return tracks.allSatisfy { selection in
            offeredTracks[selection.trackID]?.codecs.contains {
                $0.identifier == selection.codecIdentifier
            } == true
        }
    }

    public init(from decoder: Decoder) throws {
        try callRequireExactFields(decoder, CodingKeys.self)
        let container = try decoder.container(keyedBy: CodingKeys.self)
        self.init(
            offerDigest: try container.decode(Data.self, forKey: .offerDigest),
            kemCiphertext: try container.decode(Data.self, forKey: .kemCiphertext),
            tracks: try container.decode([CallTrackSelectionV2].self, forKey: .tracks),
            selectedCandidateID: try container.decode(UUID.self, forKey: .selectedCandidateID),
            responderCandidates: try container.decode(
                [CallTransportCandidateV2].self,
                forKey: .responderCandidates
            )
        )
        guard isStructurallyValid else { throw callCodingError(decoder, "Invalid call answer") }
    }

    public func encode(to encoder: Encoder) throws {
        guard isStructurallyValid else { throw callCodingError(encoder, "Invalid call answer") }
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(offerDigest, forKey: .offerDigest)
        try container.encode(kemCiphertext, forKey: .kemCiphertext)
        try container.encode(tracks, forKey: .tracks)
        try container.encode(selectedCandidateID, forKey: .selectedCandidateID)
        try container.encode(responderCandidates, forKey: .responderCandidates)
    }
}

public struct CallSignalV2: Codable, Equatable {
    public let version: Int
    public let callID: UUID
    public let relationshipBinding: Data
    public let senderRole: CallRoleV2
    public let sequence: UInt64
    public let kind: CallSignalKindV2
    public let createdAt: Date
    public let expiresAt: Date
    public let offer: CallOfferV2?
    public let answer: CallAnswerV2?
    public let candidate: CallTransportCandidateV2?
    public let terminationReason: CallTerminationReasonV2?

    private enum CodingKeys: String, CodingKey, CaseIterable {
        case version
        case callID
        case relationshipBinding
        case senderRole
        case sequence
        case kind
        case createdAt
        case expiresAt
        case offer
        case answer
        case candidate
        case terminationReason
    }

    public init(
        version: Int = NoctweaveCallV2.version,
        callID: UUID,
        relationshipBinding: Data,
        senderRole: CallRoleV2,
        sequence: UInt64,
        kind: CallSignalKindV2,
        createdAt: Date,
        expiresAt: Date,
        offer: CallOfferV2? = nil,
        answer: CallAnswerV2? = nil,
        candidate: CallTransportCandidateV2? = nil,
        terminationReason: CallTerminationReasonV2? = nil
    ) {
        self.version = version
        self.callID = callID
        self.relationshipBinding = relationshipBinding
        self.senderRole = senderRole
        self.sequence = sequence
        self.kind = kind
        self.createdAt = createdAt
        self.expiresAt = expiresAt
        self.offer = offer
        self.answer = answer
        self.candidate = candidate
        self.terminationReason = terminationReason
    }

    public static func offer(
        callID: UUID = UUID(),
        relationshipBinding: Data,
        offer: CallOfferV2,
        createdAt: Date = Date()
    ) -> CallSignalV2 {
        let canonical = Date(timeIntervalSince1970: floor(createdAt.timeIntervalSince1970))
        return CallSignalV2(
            callID: callID,
            relationshipBinding: relationshipBinding,
            senderRole: .initiator,
            sequence: 1,
            kind: .offer,
            createdAt: canonical,
            expiresAt: canonical.addingTimeInterval(NoctweaveCallV2.maximumSignalLifetime),
            offer: offer
        )
    }

    public static func answer(
        callID: UUID,
        relationshipBinding: Data,
        sequence: UInt64,
        answer: CallAnswerV2,
        createdAt: Date = Date(),
        noLaterThan offerExpiry: Date
    ) throws -> CallSignalV2 {
        let canonical = Date(timeIntervalSince1970: floor(createdAt.timeIntervalSince1970))
        let expiresAt = min(
            canonical.addingTimeInterval(NoctweaveCallV2.maximumSignalLifetime),
            offerExpiry
        )
        let signal = CallSignalV2(
            callID: callID,
            relationshipBinding: relationshipBinding,
            senderRole: .responder,
            sequence: sequence,
            kind: .answer,
            createdAt: canonical,
            expiresAt: expiresAt,
            answer: answer
        )
        guard signal.isStructurallyValid else { throw CallProtocolV2Error.invalidAnswer }
        return signal
    }

    public var isStructurallyValid: Bool {
        guard version == NoctweaveCallV2.version,
              relationshipBinding.count == NoctweaveCallV2.digestBytes,
              relationshipBinding.contains(where: { $0 != 0 }),
              sequence > 0,
              sequence <= NoctweaveCallV2.maximumCanonicalSequence,
              NoctweaveCallV2.canonicalTimestamp(createdAt),
              NoctweaveCallV2.canonicalTimestamp(expiresAt),
              expiresAt > createdAt,
              expiresAt.timeIntervalSince(createdAt) <= NoctweaveCallV2.maximumSignalLifetime else {
            return false
        }
        switch kind {
        case .offer:
            return senderRole == .initiator && sequence == 1 && offer?.isStructurallyValid == true
                && answer == nil && candidate == nil && terminationReason == nil
        case .answer:
            return senderRole == .responder && answer?.isStructurallyValid == true
                && offer == nil && candidate == nil && terminationReason == nil
        case .candidate:
            return candidate?.isStructurallyValid == true
                && offer == nil && answer == nil && terminationReason == nil
        case .ringing, .connected:
            return offer == nil && answer == nil && candidate == nil && terminationReason == nil
        case .declined:
            return senderRole == .responder
                && terminationReason.map { [.declined, .busy, .unavailable].contains($0) } == true
                && offer == nil && answer == nil && candidate == nil
        case .canceled:
            return senderRole == .initiator && terminationReason == .canceled
                && offer == nil && answer == nil && candidate == nil
        case .ended:
            return terminationReason != nil && offer == nil && answer == nil && candidate == nil
        }
    }

    public var canonicalDigest: Data? {
        guard isStructurallyValid,
              let encoded = try? NoctweaveCoder.encode(self, sortedKeys: true) else { return nil }
        return Data(SHA384.hash(data: encoded))
    }

    public func isFresh(at now: Date = Date()) -> Bool {
        isStructurallyValid && now >= createdAt.addingTimeInterval(-30) && now < expiresAt
    }

    public init(from decoder: Decoder) throws {
        try callRequireExactFields(decoder, CodingKeys.self)
        let container = try decoder.container(keyedBy: CodingKeys.self)
        self.init(
            version: try container.decode(Int.self, forKey: .version),
            callID: try container.decode(UUID.self, forKey: .callID),
            relationshipBinding: try container.decode(Data.self, forKey: .relationshipBinding),
            senderRole: try container.decode(CallRoleV2.self, forKey: .senderRole),
            sequence: try container.decode(UInt64.self, forKey: .sequence),
            kind: try container.decode(CallSignalKindV2.self, forKey: .kind),
            createdAt: try container.decode(Date.self, forKey: .createdAt),
            expiresAt: try container.decode(Date.self, forKey: .expiresAt),
            offer: try container.decodeIfPresent(CallOfferV2.self, forKey: .offer),
            answer: try container.decodeIfPresent(CallAnswerV2.self, forKey: .answer),
            candidate: try container.decodeIfPresent(CallTransportCandidateV2.self, forKey: .candidate),
            terminationReason: try container.decodeIfPresent(
                CallTerminationReasonV2.self,
                forKey: .terminationReason
            )
        )
        guard isStructurallyValid else { throw callCodingError(decoder, "Invalid call signal") }
    }

    public func encode(to encoder: Encoder) throws {
        guard isStructurallyValid else { throw callCodingError(encoder, "Invalid call signal") }
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(version, forKey: .version)
        try container.encode(callID, forKey: .callID)
        try container.encode(relationshipBinding, forKey: .relationshipBinding)
        try container.encode(senderRole, forKey: .senderRole)
        try container.encode(sequence, forKey: .sequence)
        try container.encode(kind, forKey: .kind)
        try container.encode(createdAt, forKey: .createdAt)
        try container.encode(expiresAt, forKey: .expiresAt)
        try callEncodeOptional(offer, forKey: .offer, into: &container)
        try callEncodeOptional(answer, forKey: .answer, into: &container)
        try callEncodeOptional(candidate, forKey: .candidate, into: &container)
        try callEncodeOptional(terminationReason, forKey: .terminationReason, into: &container)
    }
}

public extension ContentTypeId {
    static let callSignal = ContentTypeId(
        authority: "org.noctweave.call",
        name: "signal",
        major: 2,
        minor: 0
    )
}

public extension EncodedContent {
    static func callSignal(_ signal: CallSignalV2) throws -> EncodedContent {
        guard signal.isStructurallyValid else { throw CallProtocolV2Error.invalidSignal }
        let content = EncodedContent(
            type: .callSignal,
            payload: try NoctweaveCoder.encode(signal, sortedKeys: true),
            fallbackText: nil,
            disposition: .silent
        )
        guard content.isStructurallyValid else { throw CallProtocolV2Error.invalidSignal }
        return content
    }

    func decodeCallSignalV2() throws -> CallSignalV2 {
        guard type == .callSignal, disposition == .silent,
              fallbackText == nil, parameters.isEmpty else {
            throw CallProtocolV2Error.invalidSignal
        }
        let decoded = try NoctweaveCoder.decode(CallSignalV2.self, from: payload)
        guard try NoctweaveCoder.encode(decoded, sortedKeys: true) == payload else {
            throw CallProtocolV2Error.nonCanonicalSignal
        }
        return decoded
    }
}

public extension ProtocolCapabilityManifest {
    static let callV2ModuleCapability = ProtocolModuleCapability(
        module: NoctweaveCallV2.module,
        versions: [UInt16(NoctweaveCallV2.version)],
        status: .experimental,
        limits: [
            "maxCallDurationSeconds": UInt64(NoctweaveCallV2.maximumCallDurationSeconds),
            "maxCandidates": UInt64(NoctweaveCallV2.maximumCandidates),
            "maxMediaPayloadBytes": UInt64(NoctweaveCallV2.maximumMediaPayloadBytes),
            "maxSignalLifetimeSeconds": UInt64(NoctweaveCallV2.maximumSignalLifetime),
            "maxTracks": UInt64(NoctweaveCallV2.maximumTracks),
            "replayWindow": NoctweaveCallV2.replayWindowSize
        ]
    )

    /// Explicit opt-in. Call support is intentionally absent from the Direct v5
    /// baseline until a client wires media permissions and a transport adapter.
    func enablingCallV2() -> ProtocolCapabilityManifest {
        ProtocolCapabilityManifest(
            architectureVersion: architectureVersion,
            modules: modules.filter { $0.module != NoctweaveCallV2.module }
                + [Self.callV2ModuleCapability],
            contentTypes: contentTypes.filter {
                $0.authority != ContentTypeId.callSignal.authority
                    || $0.name != ContentTypeId.callSignal.name
            } + [ContentTypeCapabilityV2(.callSignal)]
        )
    }

    var supportsCallV2: Bool {
        supports(module: NoctweaveCallV2.module, version: UInt16(NoctweaveCallV2.version))
            && supports(contentType: .callSignal)
    }
}

public struct CallKeyMaterialV2: Equatable {
    public let callID: UUID
    public let transcriptDigest: Data
    public let rootKey: Data

    public var isStructurallyValid: Bool {
        transcriptDigest.count == NoctweaveCallV2.digestBytes
            && rootKey.count == NoctweaveCallV2.rootKeyBytes
    }
}

public enum CallKeyScheduleV2 {
    public static func derive(
        offerSignal: CallSignalV2,
        answerSignal: CallSignalV2,
        sharedSecret: Data
    ) throws -> CallKeyMaterialV2 {
        guard sharedSecret.count == NoctweaveCallV2.sharedSecretBytes else {
            throw CallProtocolV2Error.invalidKeyMaterial
        }
        guard offerSignal.kind == .offer,
              answerSignal.kind == .answer,
              offerSignal.callID == answerSignal.callID,
              constantTimeEqual(offerSignal.relationshipBinding, answerSignal.relationshipBinding),
              let offer = offerSignal.offer,
              let answer = answerSignal.answer,
              answer.isCompatible(with: offer) else {
            throw CallProtocolV2Error.transcriptMismatch
        }
        let offerBytes = try NoctweaveCoder.encode(offerSignal, sortedKeys: true)
        let answerBytes = try NoctweaveCoder.encode(answerSignal, sortedKeys: true)
        var transcript = NoctweaveCallV2.transcriptDomain
        transcript.append(0)
        transcript.append(offerBytes)
        transcript.append(0)
        transcript.append(answerBytes)
        let transcriptDigest = Data(SHA384.hash(data: transcript))

        var info = NoctweaveCallV2.rootDomain
        info.append(0)
        info.append(Data(offerSignal.callID.uuidString.uppercased().utf8))
        let root = HKDF<SHA384>.deriveKey(
            inputKeyMaterial: SymmetricKey(data: sharedSecret),
            salt: transcriptDigest,
            info: info,
            outputByteCount: NoctweaveCallV2.rootKeyBytes
        ).dataRepresentation
        return CallKeyMaterialV2(
            callID: offerSignal.callID,
            transcriptDigest: transcriptDigest,
            rootKey: root
        )
    }

    public static func mediaKey(
        material: CallKeyMaterialV2,
        senderRole: CallRoleV2,
        epoch: UInt32
    ) throws -> SymmetricKey {
        guard material.isStructurallyValid else { throw CallProtocolV2Error.invalidKeyMaterial }
        var info = NoctweaveCallV2.mediaKeyDomain
        info.append(0)
        info.append(Data(material.callID.uuidString.uppercased().utf8))
        info.append(0)
        info.append(Data(senderRole.rawValue.utf8))
        appendBigEndian(epoch, to: &info)
        return HKDF<SHA384>.deriveKey(
            inputKeyMaterial: SymmetricKey(data: material.rootKey),
            salt: material.transcriptDigest,
            info: info,
            outputByteCount: 32
        )
    }
}

/// Secret initiator state for one call attempt. Persist it only inside the
/// application's encrypted state store; the ML-KEM private key is never sent.
public struct PendingCallOfferV2: Codable {
    public let offerSignal: CallSignalV2
    private let agreementKey: MLKEMKeyPair
    public private(set) var acceptedAnswerDigest: Data?

    private enum CodingKeys: String, CodingKey, CaseIterable {
        case offerSignal
        case agreementPrivateKey
        case acceptedAnswerDigest
    }

    private init(
        offerSignal: CallSignalV2,
        agreementKey: MLKEMKeyPair,
        acceptedAnswerDigest: Data? = nil
    ) {
        self.offerSignal = offerSignal
        self.agreementKey = agreementKey
        self.acceptedAnswerDigest = acceptedAnswerDigest
    }

    public static func create(
        callID: UUID = UUID(),
        relationshipBinding: Data,
        tracks: [CallTrackOfferV2],
        candidates: [CallTransportCandidateV2],
        maximumDurationSeconds: UInt32 = NoctweaveCallV2.maximumCallDurationSeconds,
        createdAt: Date = Date()
    ) throws -> PendingCallOfferV2 {
        let agreementKey = try MLKEMAlgorithm.mlKem1024.generateKeyPair()
        let offer = CallOfferV2(
            initiatorAgreementPublicKey: agreementKey.publicKeyData,
            tracks: tracks,
            candidates: candidates,
            maximumDurationSeconds: maximumDurationSeconds
        )
        guard offer.isStructurallyValid else { throw CallProtocolV2Error.invalidOffer }
        let pending = PendingCallOfferV2(
            offerSignal: .offer(
                callID: callID, relationshipBinding: relationshipBinding, offer: offer, createdAt: createdAt
            ),
            agreementKey: agreementKey
        )
        guard pending.isStructurallyValid else { throw CallProtocolV2Error.invalidOffer }
        return pending
    }

    public var isStructurallyValid: Bool {
        offerSignal.kind == .offer
            && offerSignal.isStructurallyValid
            && offerSignal.offer?.initiatorAgreementPublicKey == agreementKey.publicKeyData
            && acceptedAnswerDigest.map { $0.count == NoctweaveCallV2.digestBytes } ?? true
    }

    /// Accepts an exact answer idempotently but refuses a competing answer for
    /// the same local call attempt.
    public mutating func accept(
        _ answerSignal: CallSignalV2,
        at now: Date = Date()
    ) throws -> CallKeyMaterialV2 {
        guard isStructurallyValid,
              answerSignal.callID == offerSignal.callID,
              constantTimeEqual(offerSignal.relationshipBinding, answerSignal.relationshipBinding),
              answerSignal.isFresh(at: now),
              let answerDigest = answerSignal.canonicalDigest,
              let answer = answerSignal.answer,
              let offer = offerSignal.offer,
              answer.isCompatible(with: offer) else {
            throw CallProtocolV2Error.invalidAnswer
        }
        if let acceptedAnswerDigest,
           !constantTimeEqual(acceptedAnswerDigest, answerDigest) {
            throw CallProtocolV2Error.signalFork
        }
        var sharedSecret: Data
        do {
            sharedSecret = try agreementKey.decapsulate(ciphertext: answer.kemCiphertext)
        } catch {
            throw CallProtocolV2Error.invalidAnswer
        }
        defer { sharedSecret.secureWipe() }
        let material = try CallKeyScheduleV2.derive(
            offerSignal: offerSignal,
            answerSignal: answerSignal,
            sharedSecret: sharedSecret
        )
        acceptedAnswerDigest = answerDigest
        return material
    }

    public init(from decoder: Decoder) throws {
        try callRequireExactFields(decoder, CodingKeys.self)
        let container = try decoder.container(keyedBy: CodingKeys.self)
        let offerSignal = try container.decode(CallSignalV2.self, forKey: .offerSignal)
        guard let publicKey = offerSignal.offer?.initiatorAgreementPublicKey else {
            throw callCodingError(decoder, "Invalid pending call offer")
        }
        let agreementKey = try MLKEMAlgorithm.mlKem1024.importKeyPair(
            privateKeyData: container.decode(Data.self, forKey: .agreementPrivateKey),
            publicKeyData: publicKey
        )
        self.init(
            offerSignal: offerSignal,
            agreementKey: agreementKey,
            acceptedAnswerDigest: try container.decodeIfPresent(
                Data.self,
                forKey: .acceptedAnswerDigest
            )
        )
        guard isStructurallyValid else {
            throw callCodingError(decoder, "Invalid pending call offer")
        }
    }

    public func encode(to encoder: Encoder) throws {
        guard isStructurallyValid else {
            throw callCodingError(encoder, "Invalid pending call offer")
        }
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(offerSignal, forKey: .offerSignal)
        try container.encode(agreementKey.privateKeyData, forKey: .agreementPrivateKey)
        try callEncodeOptional(
            acceptedAnswerDigest,
            forKey: .acceptedAnswerDigest,
            into: &container
        )
    }
}

public struct CallResponderAcceptanceV2: Equatable {
    public let answerSignal: CallSignalV2
    public let keyMaterial: CallKeyMaterialV2
}

public enum CallResponderHandshakeV2 {
    /// Performs a fresh ML-KEM-1024 encapsulation for this call and returns the
    /// answer plus media key material. The raw shared secret is wiped locally.
    public static func answer(
        _ offerSignal: CallSignalV2,
        tracks: [CallTrackSelectionV2],
        selectedCandidateID: UUID,
        responderCandidates: [CallTransportCandidateV2] = [],
        sequence: UInt64 = 1,
        at now: Date = Date()
    ) throws -> CallResponderAcceptanceV2 {
        guard offerSignal.kind == .offer,
              offerSignal.isFresh(at: now),
              let offer = offerSignal.offer,
              let offerDigest = offer.canonicalDigest else {
            throw CallProtocolV2Error.invalidOffer
        }
        var encapsulation: KEMOutput
        do {
            encapsulation = try MLKEMAlgorithm.mlKem1024.encapsulate(
                to: offer.initiatorAgreementPublicKey
            )
        } catch {
            throw CallProtocolV2Error.invalidOffer
        }
        defer { encapsulation.sharedSecret.secureWipe() }
        let answer = CallAnswerV2(
            offerDigest: offerDigest,
            kemCiphertext: encapsulation.ciphertext,
            tracks: tracks,
            selectedCandidateID: selectedCandidateID,
            responderCandidates: responderCandidates
        )
        guard answer.isCompatible(with: offer) else {
            throw CallProtocolV2Error.invalidAnswer
        }
        let answerSignal = try CallSignalV2.answer(
            callID: offerSignal.callID,
            relationshipBinding: offerSignal.relationshipBinding,
            sequence: sequence,
            answer: answer,
            createdAt: now,
            noLaterThan: offerSignal.expiresAt
        )
        return CallResponderAcceptanceV2(
            answerSignal: answerSignal,
            keyMaterial: try CallKeyScheduleV2.derive(
                offerSignal: offerSignal,
                answerSignal: answerSignal,
                sharedSecret: encapsulation.sharedSecret
            )
        )
    }
}

public struct CallMediaFlagsV2: OptionSet, Equatable {
    public let rawValue: UInt8

    public init(rawValue: UInt8) { self.rawValue = rawValue }

    public static let keyFrame = CallMediaFlagsV2(rawValue: 1 << 0)
    public static let comfortNoise = CallMediaFlagsV2(rawValue: 1 << 1)
    public static let endOfTrack = CallMediaFlagsV2(rawValue: 1 << 2)

    static let allowedMask: UInt8 = keyFrame.rawValue | comfortNoise.rawValue | endOfTrack.rawValue
    public var isStructurallyValid: Bool { rawValue & ~Self.allowedMask == 0 }
}

public struct CallMediaFrameV2: Equatable {
    public let trackID: UInt16
    public let timestamp: UInt64
    public let flags: CallMediaFlagsV2
    public let payload: Data

    public init(
        trackID: UInt16,
        timestamp: UInt64,
        flags: CallMediaFlagsV2 = [],
        payload: Data
    ) {
        self.trackID = trackID
        self.timestamp = timestamp
        self.flags = flags
        self.payload = payload
    }

    public var isStructurallyValid: Bool {
        trackID > 0
            && flags.isStructurallyValid
            && !payload.isEmpty
            && payload.count <= NoctweaveCallV2.maximumMediaPayloadBytes
    }
}

public struct SealedCallMediaFrameV2: Codable, Equatable {
    public let version: Int
    public let epoch: UInt32
    public let sequence: UInt64
    public let ciphertext: Data

    private enum CodingKeys: String, CodingKey, CaseIterable {
        case version
        case epoch
        case sequence
        case ciphertext
    }

    public init(
        version: Int = NoctweaveCallV2.version,
        epoch: UInt32,
        sequence: UInt64,
        ciphertext: Data
    ) {
        self.version = version
        self.epoch = epoch
        self.sequence = sequence
        self.ciphertext = ciphertext
    }

    public var isStructurallyValid: Bool {
        version == NoctweaveCallV2.version
            && sequence > 0
            && sequence <= NoctweaveCallV2.maximumCanonicalSequence
            && NoctweaveCallV2.allowedSealedMediaByteCounts.contains(ciphertext.count)
    }

    public init(from decoder: Decoder) throws {
        try callRequireExactFields(decoder, CodingKeys.self)
        let container = try decoder.container(keyedBy: CodingKeys.self)
        self.init(
            version: try container.decode(Int.self, forKey: .version),
            epoch: try container.decode(UInt32.self, forKey: .epoch),
            sequence: try container.decode(UInt64.self, forKey: .sequence),
            ciphertext: try container.decode(Data.self, forKey: .ciphertext)
        )
        guard isStructurallyValid else { throw callCodingError(decoder, "Invalid sealed call frame") }
    }

    public func encode(to encoder: Encoder) throws {
        guard isStructurallyValid else { throw callCodingError(encoder, "Invalid sealed call frame") }
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(version, forKey: .version)
        try container.encode(epoch, forKey: .epoch)
        try container.encode(sequence, forKey: .sequence)
        try container.encode(ciphertext, forKey: .ciphertext)
    }
}

public enum CallMediaCipherV2 {
    private static let headerBytes = 14
    private static let tagBytes = 16

    public static func seal(
        _ frame: CallMediaFrameV2,
        material: CallKeyMaterialV2,
        senderRole: CallRoleV2,
        epoch: UInt32,
        sequence: UInt64,
        targetByteCount: Int? = nil,
        deterministicPadding: Data? = nil
    ) throws -> SealedCallMediaFrameV2 {
        guard frame.isStructurallyValid,
              sequence > 0,
              sequence <= NoctweaveCallV2.maximumCanonicalSequence else {
            throw CallProtocolV2Error.invalidMediaFrame
        }
        let minimum = headerBytes + frame.payload.count + tagBytes
        let sealedByteCount: Int
        if let targetByteCount {
            guard NoctweaveCallV2.allowedSealedMediaByteCounts.contains(targetByteCount),
                  targetByteCount >= minimum else {
                throw CallProtocolV2Error.invalidMediaFrame
            }
            sealedByteCount = targetByteCount
        } else if let selected = NoctweaveCallV2.allowedSealedMediaByteCounts.first(where: { $0 >= minimum }) {
            sealedByteCount = selected
        } else {
            throw CallProtocolV2Error.mediaPayloadTooLarge
        }

        let plaintextByteCount = sealedByteCount - tagBytes
        let paddingCount = plaintextByteCount - headerBytes - frame.payload.count
        var plaintext = Data()
        plaintext.reserveCapacity(plaintextByteCount)
        plaintext.append(UInt8(NoctweaveCallV2.version))
        appendBigEndian(frame.trackID, to: &plaintext)
        appendBigEndian(frame.timestamp, to: &plaintext)
        plaintext.append(frame.flags.rawValue)
        appendBigEndian(UInt16(frame.payload.count), to: &plaintext)
        plaintext.append(frame.payload)
        if let deterministicPadding {
            guard deterministicPadding.count == paddingCount else {
                throw CallProtocolV2Error.invalidMediaFrame
            }
            plaintext.append(deterministicPadding)
        } else {
            var generator = SystemRandomNumberGenerator()
            for _ in 0..<paddingCount {
                plaintext.append(UInt8.random(in: .min ... .max, using: &generator))
            }
        }

        let nonce = try AES.GCM.Nonce(data: mediaNonce(epoch: epoch, sequence: sequence))
        let aad = mediaAAD(
            material: material,
            senderRole: senderRole,
            epoch: epoch,
            sequence: sequence,
            sealedByteCount: sealedByteCount
        )
        let box = try AES.GCM.seal(
            plaintext,
            using: CallKeyScheduleV2.mediaKey(
                material: material,
                senderRole: senderRole,
                epoch: epoch
            ),
            nonce: nonce,
            authenticating: aad
        )
        var ciphertext = Data()
        ciphertext.reserveCapacity(sealedByteCount)
        ciphertext.append(contentsOf: box.ciphertext)
        ciphertext.append(contentsOf: box.tag)
        guard ciphertext.count == sealedByteCount else {
            throw CallProtocolV2Error.invalidMediaFrame
        }
        return SealedCallMediaFrameV2(epoch: epoch, sequence: sequence, ciphertext: ciphertext)
    }

    public static func open(
        _ sealed: SealedCallMediaFrameV2,
        material: CallKeyMaterialV2,
        senderRole: CallRoleV2
    ) throws -> CallMediaFrameV2 {
        guard sealed.isStructurallyValid, sealed.ciphertext.count > tagBytes else {
            throw CallProtocolV2Error.invalidMediaFrame
        }
        let ciphertextEnd = sealed.ciphertext.count - tagBytes
        let ciphertext = sealed.ciphertext.prefix(ciphertextEnd)
        let tag = sealed.ciphertext.suffix(tagBytes)
        let nonce = try AES.GCM.Nonce(
            data: mediaNonce(epoch: sealed.epoch, sequence: sealed.sequence)
        )
        let box = try AES.GCM.SealedBox(
            nonce: nonce,
            ciphertext: ciphertext,
            tag: tag
        )
        let plaintext: Data
        do {
            plaintext = try AES.GCM.open(
                box,
                using: CallKeyScheduleV2.mediaKey(
                    material: material,
                    senderRole: senderRole,
                    epoch: sealed.epoch
                ),
                authenticating: mediaAAD(
                    material: material,
                    senderRole: senderRole,
                    epoch: sealed.epoch,
                    sequence: sealed.sequence,
                    sealedByteCount: sealed.ciphertext.count
                )
            )
        } catch {
            throw CallProtocolV2Error.authenticationFailed
        }
        let plaintextStart = plaintext.startIndex
        guard plaintext.count >= headerBytes,
              plaintext[plaintextStart] == UInt8(NoctweaveCallV2.version) else {
            throw CallProtocolV2Error.invalidMediaFrame
        }
        let trackID = readUInt16(plaintext, at: 1)
        let timestamp = readUInt64(plaintext, at: 3)
        let flagsIndex = plaintext.index(plaintextStart, offsetBy: 11)
        let flags = CallMediaFlagsV2(rawValue: plaintext[flagsIndex])
        let payloadLength = Int(readUInt16(plaintext, at: 12))
        guard payloadLength > 0,
              headerBytes + payloadLength <= plaintext.count else {
            throw CallProtocolV2Error.invalidMediaFrame
        }
        let payloadStart = plaintext.index(plaintextStart, offsetBy: headerBytes)
        let payloadEnd = plaintext.index(payloadStart, offsetBy: payloadLength)
        let frame = CallMediaFrameV2(
            trackID: trackID,
            timestamp: timestamp,
            flags: flags,
            payload: Data(plaintext[payloadStart..<payloadEnd])
        )
        guard frame.isStructurallyValid else { throw CallProtocolV2Error.invalidMediaFrame }
        return frame
    }

    private static func mediaNonce(epoch: UInt32, sequence: UInt64) -> Data {
        var nonce = Data()
        appendBigEndian(epoch, to: &nonce)
        appendBigEndian(sequence, to: &nonce)
        return nonce
    }

    private static func mediaAAD(
        material: CallKeyMaterialV2,
        senderRole: CallRoleV2,
        epoch: UInt32,
        sequence: UInt64,
        sealedByteCount: Int
    ) -> Data {
        var aad = NoctweaveCallV2.mediaAADDomain
        aad.append(0)
        aad.append(Data(material.callID.uuidString.uppercased().utf8))
        aad.append(0)
        aad.append(material.transcriptDigest)
        aad.append(0)
        aad.append(Data(senderRole.rawValue.utf8))
        appendBigEndian(epoch, to: &aad)
        appendBigEndian(sequence, to: &aad)
        appendBigEndian(UInt32(sealedByteCount), to: &aad)
        return aad
    }
}

public struct CallMediaSenderV2 {
    public let material: CallKeyMaterialV2
    public let role: CallRoleV2
    public private(set) var epoch: UInt32
    public private(set) var nextSequence: UInt64

    public init(material: CallKeyMaterialV2, role: CallRoleV2, epoch: UInt32 = 0) throws {
        guard material.isStructurallyValid else { throw CallProtocolV2Error.invalidKeyMaterial }
        self.material = material
        self.role = role
        self.epoch = epoch
        nextSequence = 1
    }

    public mutating func seal(
        _ frame: CallMediaFrameV2,
        targetByteCount: Int? = nil
    ) throws -> SealedCallMediaFrameV2 {
        guard nextSequence <= NoctweaveCallV2.maximumCanonicalSequence else {
            throw CallProtocolV2Error.sequenceExhausted
        }
        let sealed = try CallMediaCipherV2.seal(
            frame,
            material: material,
            senderRole: role,
            epoch: epoch,
            sequence: nextSequence,
            targetByteCount: targetByteCount
        )
        if nextSequence < NoctweaveCallV2.maximumCanonicalSequence {
            nextSequence += 1
        } else {
            nextSequence = NoctweaveCallV2.maximumCanonicalSequence + 1
        }
        return sealed
    }

    public mutating func rotateEpoch() throws {
        guard epoch < UInt32.max else { throw CallProtocolV2Error.sequenceExhausted }
        epoch += 1
        nextSequence = 1
    }
}

public struct CallMediaReceiverV2 {
    public let material: CallKeyMaterialV2
    public let remoteRole: CallRoleV2
    public private(set) var highestEpoch: UInt32?
    private var replayWindows: [UInt32: CallReplayWindowV2] = [:]

    public init(material: CallKeyMaterialV2, remoteRole: CallRoleV2) throws {
        guard material.isStructurallyValid else { throw CallProtocolV2Error.invalidKeyMaterial }
        self.material = material
        self.remoteRole = remoteRole
    }

    public mutating func open(_ sealed: SealedCallMediaFrameV2) throws -> CallMediaFrameV2 {
        if highestEpoch == nil {
            guard sealed.epoch == 0 else { throw CallProtocolV2Error.invalidEpoch }
        } else if let highestEpoch {
            let maximumAcceptedEpoch = highestEpoch == UInt32.max ? highestEpoch : highestEpoch + 1
            let minimumAcceptedEpoch = highestEpoch == 0 ? 0 : highestEpoch - 1
            guard sealed.epoch <= maximumAcceptedEpoch,
                  sealed.epoch >= minimumAcceptedEpoch else {
                throw CallProtocolV2Error.invalidEpoch
            }
        }
        var window = replayWindows[sealed.epoch] ?? CallReplayWindowV2()
        guard !window.contains(sealed.sequence) else { throw CallProtocolV2Error.replay }
        let frame = try CallMediaCipherV2.open(
            sealed,
            material: material,
            senderRole: remoteRole
        )
        guard window.insert(sealed.sequence) else { throw CallProtocolV2Error.replay }
        replayWindows[sealed.epoch] = window
        highestEpoch = max(highestEpoch ?? sealed.epoch, sealed.epoch)
        if let highestEpoch {
            replayWindows = replayWindows.filter { epoch, _ in
                epoch == highestEpoch || (highestEpoch > 0 && epoch == highestEpoch - 1)
            }
        }
        return frame
    }
}

public enum CallSessionPhaseV2: String, Codable, Equatable {
    case ringing
    case connecting
    case active
    case ended
}

public enum CallSignalApplyResultV2: Equatable {
    case applied
    case exactReplay
    case stale
}

public struct CallStateMachineV2 {
    public let callID: UUID
    public let offerSignal: CallSignalV2
    public private(set) var phase: CallSessionPhaseV2
    public private(set) var terminationReason: CallTerminationReasonV2?
    public private(set) var answerSignal: CallSignalV2?

    private var lastSequence: [CallRoleV2: UInt64]
    private var lastDigest: [CallRoleV2: Data]

    public init(offerSignal: CallSignalV2, now: Date = Date()) throws {
        guard offerSignal.kind == .offer,
              offerSignal.isFresh(at: now),
              let digest = offerSignal.canonicalDigest else {
            throw CallProtocolV2Error.invalidOffer
        }
        callID = offerSignal.callID
        self.offerSignal = offerSignal
        phase = .ringing
        terminationReason = nil
        answerSignal = nil
        lastSequence = [.initiator: offerSignal.sequence]
        lastDigest = [.initiator: digest]
    }

    public mutating func apply(
        _ signal: CallSignalV2,
        now: Date = Date()
    ) throws -> CallSignalApplyResultV2 {
        guard signal.callID == callID,
              constantTimeEqual(offerSignal.relationshipBinding, signal.relationshipBinding),
              signal.isFresh(at: now),
              let digest = signal.canonicalDigest else {
            throw CallProtocolV2Error.invalidSignal
        }
        if let previous = lastSequence[signal.senderRole] {
            if signal.sequence < previous { return .stale }
            if signal.sequence == previous {
                guard let priorDigest = lastDigest[signal.senderRole],
                      constantTimeEqual(priorDigest, digest) else {
                    throw CallProtocolV2Error.signalFork
                }
                return .exactReplay
            }
        }
        guard phase != .ended else { return .stale }

        switch signal.kind {
        case .offer:
            throw CallProtocolV2Error.invalidTransition
        case .ringing:
            guard phase == .ringing, signal.senderRole == .responder else {
                throw CallProtocolV2Error.invalidTransition
            }
        case .answer:
            guard phase == .ringing,
                  let answer = signal.answer,
                  let offer = offerSignal.offer,
                  answer.isCompatible(with: offer) else {
                throw CallProtocolV2Error.transcriptMismatch
            }
            answerSignal = signal
            phase = .connecting
        case .candidate:
            guard phase == .ringing || phase == .connecting || phase == .active else {
                throw CallProtocolV2Error.invalidTransition
            }
        case .connected:
            guard phase == .connecting || phase == .active else {
                throw CallProtocolV2Error.invalidTransition
            }
            phase = .active
        case .declined, .canceled, .ended:
            phase = .ended
            terminationReason = signal.terminationReason
        }
        lastSequence[signal.senderRole] = signal.sequence
        lastDigest[signal.senderRole] = digest
        return .applied
    }

}

public enum CallProtocolV2Error: Error, Equatable {
    case invalidOffer
    case invalidAnswer
    case invalidSignal
    case relationshipBindingMismatch
    case nonCanonicalSignal
    case transcriptMismatch
    case invalidKeyMaterial
    case invalidMediaFrame
    case mediaPayloadTooLarge
    case authenticationFailed
    case replay
    case invalidEpoch
    case sequenceExhausted
    case signalFork
    case invalidTransition
}

private struct CallReplayWindowV2 {
    private var highest: UInt64 = 0
    private var seen: Set<UInt64> = []

    func contains(_ sequence: UInt64) -> Bool {
        guard sequence > 0 else { return true }
        if highest >= NoctweaveCallV2.replayWindowSize,
           sequence <= highest - NoctweaveCallV2.replayWindowSize {
            return true
        }
        return seen.contains(sequence)
    }

    mutating func insert(_ sequence: UInt64) -> Bool {
        guard !contains(sequence) else { return false }
        highest = max(highest, sequence)
        let floor = highest > NoctweaveCallV2.replayWindowSize
            ? highest - NoctweaveCallV2.replayWindowSize
            : 0
        seen = Set(seen.filter { $0 > floor })
        seen.insert(sequence)
        return true
    }
}

private struct CallDynamicCodingKey: CodingKey, Hashable {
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

private func callRequireExactFields<Key: CodingKey & CaseIterable>(
    _ decoder: Decoder,
    _ keyType: Key.Type
) throws {
    let container = try decoder.container(keyedBy: CallDynamicCodingKey.self)
    let actual = Set(container.allKeys.map(\.stringValue))
    let expected = Set(Key.allCases.map(\.stringValue))
    guard actual == expected else { throw callCodingError(decoder, "Unexpected call protocol fields") }
}

private func callEncodeOptional<T: Encodable, Key: CodingKey>(
    _ value: T?,
    forKey key: Key,
    into container: inout KeyedEncodingContainer<Key>
) throws {
    if let value {
        try container.encode(value, forKey: key)
    } else {
        try container.encodeNil(forKey: key)
    }
}

private func callCodingError(_ decoder: Decoder, _ description: String) -> DecodingError {
    DecodingError.dataCorrupted(
        DecodingError.Context(codingPath: decoder.codingPath, debugDescription: description)
    )
}

private func callCodingError(_ encoder: Encoder, _ description: String) -> EncodingError {
    EncodingError.invalidValue(
        description,
        EncodingError.Context(codingPath: encoder.codingPath, debugDescription: description)
    )
}

private func appendBigEndian<T: FixedWidthInteger>(_ value: T, to data: inout Data) {
    var bigEndian = value.bigEndian
    withUnsafeBytes(of: &bigEndian) { data.append(contentsOf: $0) }
}

private func readUInt16(_ data: Data, at offset: Int) -> UInt16 {
    let first = data.index(data.startIndex, offsetBy: offset)
    let second = data.index(after: first)
    return (UInt16(data[first]) << 8) | UInt16(data[second])
}

private func readUInt64(_ data: Data, at offset: Int) -> UInt64 {
    var result: UInt64 = 0
    let start = data.index(data.startIndex, offsetBy: offset)
    let end = data.index(start, offsetBy: 8)
    for index in start..<end {
        result = (result << 8) | UInt64(data[index])
    }
    return result
}

private func constantTimeEqual(_ left: Data, _ right: Data) -> Bool {
    guard left.count == right.count else { return false }
    var difference: UInt8 = 0
    for (leftByte, rightByte) in zip(left, right) {
        difference |= leftByte ^ rightByte
    }
    return difference == 0
}
