import CryptoKit
import Foundation
#if canImport(Security)
import Security
#endif

private protocol DirectV5IdentityBody: Codable {
    var type: String { get }
    var authorityKey: Data { get }
    var endpointKey: Data { get }
}

/// A fresh Direct v5 handshake over an already authenticated invitation.
/// The caller owns invitation replay protection and durable relationship commit.
public enum DirectV5Bootstrap {
    public static let profile = "nw.direct-v5.ml-kem-1024.ml-dsa-87.sha384.aes-256-gcm.attachments-v1"
    public static let maximumFrameBytes = 64 * 1024
    public static let generation = 2

    private static let version = 5
    private static let digestBytes = 48
    private static let nonceBytes = 32
    private static let signingPublicKeyBytes = 2592
    private static let signatureBytes = 4627
    private static let kemPublicKeyBytes = 1568
    private static let kemCiphertextBytes = 1568
    private static let offerType = "nw.direct-v5.offer"
    private static let answerType = "nw.direct-v5.answer"
    private static let finishType = "nw.direct-v5.finish"
    private static let confirmationType = "nw.direct-v5.confirm"

    public enum Failure: Error, Equatable {
        case invalidContext
        case invalidLocalIdentity
        case invalidFrame
        case invalidPeerSignature
        case invalidConfirmation
        case consumedPhase
    }

    public enum Role: String, Codable, Equatable, Sendable {
        case initiator
        case responder
    }

    /// These pins and identifiers must come from the same authenticated invitation.
    public struct Context: Equatable, Sendable {
        public let invitationDigest: Data
        public let relationshipId: UUID
        public let conversationId: UUID
        public let initiatorAuthorityKey: Data
        public let responderAuthorityKey: Data

        public init(
            invitationDigest: Data,
            relationshipId: UUID,
            conversationId: UUID,
            initiatorAuthorityKey: Data,
            responderAuthorityKey: Data
        ) throws {
            guard invitationDigest.count == digestBytes,
                  relationshipId != conversationId,
                  initiatorAuthorityKey.count == signingPublicKeyBytes,
                  responderAuthorityKey.count == signingPublicKeyBytes,
                  initiatorAuthorityKey != responderAuthorityKey else {
                throw Failure.invalidContext
            }
            self.invitationDigest = invitationDigest
            self.relationshipId = relationshipId
            self.conversationId = conversationId
            self.initiatorAuthorityKey = initiatorAuthorityKey
            self.responderAuthorityKey = responderAuthorityKey
        }
    }

    /// A verified handshake result for the caller's durable commit.
    public struct AuthenticatedResult: Sendable {
        public let context: Context
        public let role: Role
        public let transcriptHash: Data
        public let initiatorEndpointKey: Data
        public let responderEndpointKey: Data
        public let sessionRoot: SymmetricKey
        /// The exact responder confirmation that can be cached for retransmission.
        public let outboundConfirmation: Data?

        public var profile: String { DirectV5Bootstrap.profile }
        public var generation: Int { DirectV5Bootstrap.generation }

        fileprivate init(
            context: Context,
            role: Role,
            transcriptHash: Data,
            initiatorEndpointKey: Data,
            responderEndpointKey: Data,
            sessionRoot: SymmetricKey,
            outboundConfirmation: Data?
        ) {
            self.context = context
            self.role = role
            self.transcriptHash = transcriptHash
            self.initiatorEndpointKey = initiatorEndpointKey
            self.responderEndpointKey = responderEndpointKey
            self.sessionRoot = sessionRoot
            self.outboundConfirmation = outboundConfirmation
        }
    }

    public final class InitiatorAwaitingAnswer {
        private let pending: PendingFrame<(finish: Data, state: InitiatorAwaitingConfirmation)>

        fileprivate init(_ receive: @escaping (Data) throws -> (finish: Data, state: InitiatorAwaitingConfirmation)) {
            pending = PendingFrame(receive)
        }

        public func finishOffer(_ answer: Data) throws -> (finish: Data, state: InitiatorAwaitingConfirmation) {
            try pending.receive(answer)
        }
    }

    public final class ResponderAwaitingFinish {
        private let pending: PendingFrame<(confirmation: Data, result: AuthenticatedResult)>

        fileprivate init(_ receive: @escaping (Data) throws -> (confirmation: Data, result: AuthenticatedResult)) {
            pending = PendingFrame(receive)
        }

        public func confirmFinish(_ finish: Data) throws -> (confirmation: Data, result: AuthenticatedResult) {
            try pending.receive(finish)
        }
    }

    public final class InitiatorAwaitingConfirmation {
        private let pending: PendingFrame<AuthenticatedResult>

        fileprivate init(_ receive: @escaping (Data) throws -> AuthenticatedResult) {
            pending = PendingFrame(receive)
        }

        public func acceptConfirmation(_ confirmation: Data) throws -> AuthenticatedResult {
            try pending.receive(confirmation)
        }
    }

    public static func createOffer(
        context: Context,
        authority: MLDSAKeyPair,
        endpoint: MLDSAKeyPair
    ) throws -> (offer: Data, state: InitiatorAwaitingAnswer) {
        try validateLocalIdentity(context: context, role: .initiator, authority: authority, endpoint: endpoint)
        let offer = try sign(
            OfferBody(
                type: offerType,
                version: version,
                invitationDigest: context.invitationDigest,
                relationshipId: context.relationshipId,
                conversationId: context.conversationId,
                generation: generation,
                profiles: [profile],
                nonce: randomNonce(),
                authorityKey: authority.publicKeyData,
                endpointKey: endpoint.publicKeyData
            ),
            authority: authority,
            endpoint: endpoint
        )
        let wire = try encodeFrame(offer)
        let offerDigest = digest(wire)
        let state = InitiatorAwaitingAnswer { answer in
            try finishOffer(answer, context: context, endpoint: endpoint, offer: offer, offerDigest: offerDigest)
        }
        return (wire, state)
    }

    public static func answerOffer(
        _ offerWire: Data,
        context: Context,
        authority: MLDSAKeyPair,
        endpoint: MLDSAKeyPair
    ) throws -> (answer: Data, state: ResponderAwaitingFinish) {
        try validateLocalIdentity(context: context, role: .responder, authority: authority, endpoint: endpoint)
        let offer = try decodeFrame(SignedIdentity<OfferBody>.self, from: offerWire)
        guard offer.body.type == offerType,
              offer.body.version == version,
              offer.body.invitationDigest == context.invitationDigest,
              offer.body.relationshipId == context.relationshipId,
              offer.body.conversationId == context.conversationId,
              offer.body.generation == generation,
              offer.body.profiles == [profile],
              offer.body.authorityKey == context.initiatorAuthorityKey,
              isDistinctEndpoint(offer.body.endpointKey, context: context),
              offer.body.endpointKey != endpoint.publicKeyData,
              offer.body.nonce.count == nonceBytes else {
            throw Failure.invalidFrame
        }
        try verify(offer)

        let nonce = try randomNonce()
        guard nonce != offer.body.nonce else { throw CryptoError.operationFailed }
        let prekey = try MLKEMAlgorithm.mlKem1024.generateKeyPair()
        let answer = try sign(
            AnswerBody(
                type: answerType,
                version: version,
                offerDigest: digest(offerWire),
                profile: profile,
                nonce: nonce,
                authorityKey: authority.publicKeyData,
                endpointKey: endpoint.publicKeyData,
                prekey: prekey.publicKeyData
            ),
            authority: authority,
            endpoint: endpoint
        )
        let wire = try encodeFrame(answer)
        let state = ResponderAwaitingFinish { finish in
            try confirmFinish(finish, context: context, offer: offer, answer: answer, prekey: prekey)
        }
        return (wire, state)
    }

    private static func finishOffer(
        _ answerWire: Data,
        context: Context,
        endpoint: MLDSAKeyPair,
        offer: SignedIdentity<OfferBody>,
        offerDigest: Data
    ) throws -> (finish: Data, state: InitiatorAwaitingConfirmation) {
        let answer = try decodeFrame(SignedIdentity<AnswerBody>.self, from: answerWire)
        guard answer.body.type == answerType,
              answer.body.version == version,
              answer.body.offerDigest == offerDigest,
              answer.body.profile == profile,
              answer.body.nonce.count == nonceBytes,
              answer.body.nonce != offer.body.nonce,
              answer.body.authorityKey == context.responderAuthorityKey,
              isDistinctEndpoint(answer.body.endpointKey, context: context),
              answer.body.endpointKey != offer.body.endpointKey,
              answer.body.prekey.count == kemPublicKeyBytes else {
            throw Failure.invalidFrame
        }
        try verify(answer)

        var kem = try MLKEMAlgorithm.mlKem1024.encapsulate(to: answer.body.prekey)
        defer { kem.sharedSecret.secureWipe() }
        let transcriptHash = try transcriptHash(offer: offer, answer: answer, ciphertext: kem.ciphertext)
        let keys = try deriveKeys(sharedSecret: kem.sharedSecret, transcriptHash: transcriptHash)
        let confirmationInput = try initiatorConfirmationInput(transcriptHash: transcriptHash)
        let tag = Data(HMAC<SHA384>.authenticationCode(for: confirmationInput, using: keys.initiatorConfirmation))
        let body = FinishBody(type: finishType, version: version, transcriptHash: transcriptHash, ciphertext: kem.ciphertext)
        let finish = Finish(
            body: body,
            endpointSignature: try endpoint.sign(signatureInput(body, purpose: finishType + ".endpoint")),
            tag: tag
        )
        let wire = try encodeFrame(finish)
        let acknowledgement = try responderConfirmationInput(transcriptHash: transcriptHash, initiatorTag: tag)
        let responderConfirmation = keys.responderConfirmation
        let sessionRoot = keys.sessionRoot
        let initiatorEndpointKey = offer.body.endpointKey
        let responderEndpointKey = answer.body.endpointKey
        let state = InitiatorAwaitingConfirmation { confirmationWire in
            let confirmation = try decodeFrame(Confirmation.self, from: confirmationWire)
            guard confirmation.type == confirmationType,
                  confirmation.version == version,
                  confirmation.transcriptHash == transcriptHash,
                  confirmation.tag.count == digestBytes else {
                throw Failure.invalidFrame
            }
            guard HMAC<SHA384>.isValidAuthenticationCode(
                confirmation.tag, authenticating: acknowledgement, using: responderConfirmation
            ) else {
                throw Failure.invalidConfirmation
            }
            return AuthenticatedResult(
                context: context,
                role: .initiator,
                transcriptHash: transcriptHash,
                initiatorEndpointKey: initiatorEndpointKey,
                responderEndpointKey: responderEndpointKey,
                sessionRoot: sessionRoot,
                outboundConfirmation: nil
            )
        }
        return (wire, state)
    }

    private static func confirmFinish(
        _ finishWire: Data,
        context: Context,
        offer: SignedIdentity<OfferBody>,
        answer: SignedIdentity<AnswerBody>,
        prekey: MLKEMKeyPair
    ) throws -> (confirmation: Data, result: AuthenticatedResult) {
        let finish = try decodeFrame(Finish.self, from: finishWire)
        guard finish.body.type == finishType,
              finish.body.version == version,
              finish.body.ciphertext.count == kemCiphertextBytes,
              finish.endpointSignature.count == signatureBytes,
              finish.tag.count == digestBytes else {
            throw Failure.invalidFrame
        }
        let transcriptHash = try transcriptHash(offer: offer, answer: answer, ciphertext: finish.body.ciphertext)
        guard finish.body.transcriptHash == transcriptHash else { throw Failure.invalidFrame }
        let signedBytes = try signatureInput(finish.body, purpose: finishType + ".endpoint")
        guard try MLDSAAlgorithm.mlDsa87.verify(
            signature: finish.endpointSignature, data: signedBytes, publicKeyData: offer.body.endpointKey
        ) else {
            throw Failure.invalidPeerSignature
        }

        var sharedSecret = try prekey.decapsulate(ciphertext: finish.body.ciphertext)
        defer { sharedSecret.secureWipe() }
        let keys = try deriveKeys(sharedSecret: sharedSecret, transcriptHash: transcriptHash)
        let receivedContext = try initiatorConfirmationInput(transcriptHash: transcriptHash)
        guard HMAC<SHA384>.isValidAuthenticationCode(
            finish.tag, authenticating: receivedContext, using: keys.initiatorConfirmation
        ) else {
            throw Failure.invalidConfirmation
        }
        let acknowledgement = try responderConfirmationInput(transcriptHash: transcriptHash, initiatorTag: finish.tag)
        let tag = Data(HMAC<SHA384>.authenticationCode(for: acknowledgement, using: keys.responderConfirmation))
        let confirmation = try encodeFrame(
            Confirmation(type: confirmationType, version: version, transcriptHash: transcriptHash, tag: tag)
        )
        let result = AuthenticatedResult(
            context: context,
            role: .responder,
            transcriptHash: transcriptHash,
            initiatorEndpointKey: offer.body.endpointKey,
            responderEndpointKey: answer.body.endpointKey,
            sessionRoot: keys.sessionRoot,
            outboundConfirmation: confirmation
        )
        return (confirmation, result)
    }

    private static func validateLocalIdentity(
        context: Context,
        role: Role,
        authority: MLDSAKeyPair,
        endpoint: MLDSAKeyPair
    ) throws {
        let expectedAuthority = role == .initiator ? context.initiatorAuthorityKey : context.responderAuthorityKey
        guard authority.algorithm == .mlDsa87,
              endpoint.algorithm == .mlDsa87,
              authority.publicKeyData == expectedAuthority,
              isDistinctEndpoint(endpoint.publicKeyData, context: context) else {
            throw Failure.invalidLocalIdentity
        }
    }

    private static func isDistinctEndpoint(_ key: Data, context: Context) -> Bool {
        key.count == signingPublicKeyBytes && key != context.initiatorAuthorityKey && key != context.responderAuthorityKey
    }

    private static func randomNonce() throws -> Data {
        #if canImport(Security)
        var bytes = [UInt8](repeating: 0, count: nonceBytes)
        guard SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes) == errSecSuccess else {
            throw CryptoError.operationFailed
        }
        return Data(bytes)
        #else
        var generator = SystemRandomNumberGenerator()
        return Data((0..<nonceBytes).map { _ in UInt8.random(in: UInt8.min...UInt8.max, using: &generator) })
        #endif
    }

    private static func sign<Body: DirectV5IdentityBody>(
        _ body: Body,
        authority: MLDSAKeyPair,
        endpoint: MLDSAKeyPair
    ) throws -> SignedIdentity<Body> {
        try SignedIdentity(
            body: body,
            authoritySignature: authority.sign(signatureInput(body, purpose: body.type + ".authority")),
            endpointSignature: endpoint.sign(signatureInput(body, purpose: body.type + ".endpoint"))
        )
    }

    private static func verify<Body: DirectV5IdentityBody>(_ frame: SignedIdentity<Body>) throws {
        guard frame.authoritySignature.count == signatureBytes,
              frame.endpointSignature.count == signatureBytes else {
            throw Failure.invalidFrame
        }
        let authorityInput = try signatureInput(frame.body, purpose: frame.body.type + ".authority")
        let endpointInput = try signatureInput(frame.body, purpose: frame.body.type + ".endpoint")
        guard try MLDSAAlgorithm.mlDsa87.verify(
            signature: frame.authoritySignature, data: authorityInput, publicKeyData: frame.body.authorityKey
        ), try MLDSAAlgorithm.mlDsa87.verify(
            signature: frame.endpointSignature, data: endpointInput, publicKeyData: frame.body.endpointKey
        ) else {
            throw Failure.invalidPeerSignature
        }
    }

    private static func signatureInput<Body: Encodable>(_ body: Body, purpose: String) throws -> Data {
        try NoctweaveCanonicalJSON.encode(SignatureInput(purpose: purpose, body: body))
    }

    private static func transcriptHash(
        offer: SignedIdentity<OfferBody>,
        answer: SignedIdentity<AnswerBody>,
        ciphertext: Data
    ) throws -> Data {
        let transcript = Transcript(
            purpose: "nw.direct-v5.transcript",
            version: version,
            offer: offer,
            answer: answer,
            ciphertext: ciphertext
        )
        return digest(try NoctweaveCanonicalJSON.encode(transcript))
    }

    private static func digest(_ bytes: Data) -> Data { Data(SHA384.hash(data: bytes)) }

    private static func deriveKeys(sharedSecret: Data, transcriptHash: Data) throws -> SessionKeys {
        let prk = HKDF<SHA384>.extract(inputKeyMaterial: SymmetricKey(data: sharedSecret), salt: transcriptHash)
        func expand(_ label: String) throws -> SymmetricKey {
            let context = KeyInput(
                purpose: "nw.direct-v5.key",
                version: version,
                label: label,
                transcriptHash: transcriptHash
            )
            return try HKDF<SHA384>.expand(
                pseudoRandomKey: prk,
                info: NoctweaveCanonicalJSON.encode(context),
                outputByteCount: digestBytes
            )
        }
        return try SessionKeys(
            initiatorConfirmation: expand("initiator-confirmation"),
            responderConfirmation: expand("responder-confirmation"),
            sessionRoot: expand("session-root")
        )
    }

    private static func initiatorConfirmationInput(transcriptHash: Data) throws -> Data {
        try NoctweaveCanonicalJSON.encode(
            InitiatorTagInput(
                purpose: "nw.direct-v5.initiator-confirmation",
                version: version,
                transcriptHash: transcriptHash
            )
        )
    }

    private static func responderConfirmationInput(transcriptHash: Data, initiatorTag: Data) throws -> Data {
        try NoctweaveCanonicalJSON.encode(
            ResponderTagInput(
                purpose: "nw.direct-v5.responder-confirmation",
                version: version,
                transcriptHash: transcriptHash,
                initiatorTag: initiatorTag
            )
        )
    }

    private static func encodeFrame<Frame: Encodable>(_ value: Frame) throws -> Data {
        let bytes = try NoctweaveCanonicalJSON.encode(value)
        guard bytes.count <= maximumFrameBytes else { throw Failure.invalidFrame }
        return bytes
    }

    private static func decodeFrame<Frame: Codable>(_ type: Frame.Type, from bytes: Data) throws -> Frame {
        guard bytes.count <= maximumFrameBytes else { throw Failure.invalidFrame }
        guard let frame = try? NoctweaveCoder.decode(type, from: bytes),
              let canonical = try? NoctweaveCanonicalJSON.encode(frame),
              canonical == bytes else {
            throw Failure.invalidFrame
        }
        return frame
    }

    private final class PendingFrame<Next> {
        private let lock = NSLock()
        private var advance: ((Data) throws -> Next)?

        init(_ advance: @escaping (Data) throws -> Next) {
            self.advance = advance
        }

        func receive(_ bytes: Data) throws -> Next {
            try lock.withLock {
                guard let advance else { throw Failure.consumedPhase }
                let next = try advance(bytes)
                self.advance = nil
                return next
            }
        }
    }

    private struct SignedIdentity<Body: DirectV5IdentityBody>: Codable {
        let body: Body
        let authoritySignature: Data
        let endpointSignature: Data
    }

    private struct OfferBody: DirectV5IdentityBody {
        let type: String
        let version: Int
        let invitationDigest: Data
        let relationshipId: UUID
        let conversationId: UUID
        let generation: Int
        let profiles: [String]
        let nonce: Data
        let authorityKey: Data
        let endpointKey: Data
    }

    private struct AnswerBody: DirectV5IdentityBody {
        let type: String
        let version: Int
        let offerDigest: Data
        let profile: String
        let nonce: Data
        let authorityKey: Data
        let endpointKey: Data
        let prekey: Data
    }

    private struct FinishBody: Codable {
        let type: String
        let version: Int
        let transcriptHash: Data
        let ciphertext: Data
    }

    private struct Finish: Codable {
        let body: FinishBody
        let endpointSignature: Data
        let tag: Data
    }

    private struct Confirmation: Codable {
        let type: String
        let version: Int
        let transcriptHash: Data
        let tag: Data
    }

    private struct Transcript: Encodable {
        let purpose: String
        let version: Int
        let offer: SignedIdentity<OfferBody>
        let answer: SignedIdentity<AnswerBody>
        let ciphertext: Data
    }

    private struct SignatureInput<Body: Encodable>: Encodable {
        let purpose: String
        let body: Body
    }

    private struct SessionKeys {
        let initiatorConfirmation: SymmetricKey
        let responderConfirmation: SymmetricKey
        let sessionRoot: SymmetricKey
    }

    private struct KeyInput: Encodable {
        let purpose: String
        let version: Int
        let label: String
        let transcriptHash: Data
    }

    private struct InitiatorTagInput: Encodable {
        let purpose: String
        let version: Int
        let transcriptHash: Data
    }

    private struct ResponderTagInput: Encodable {
        let purpose: String
        let version: Int
        let transcriptHash: Data
        let initiatorTag: Data
    }
}
