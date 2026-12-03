import CryptoKit
import Foundation

/// An invitation that binds a fresh Direct v5 relationship to two ordered authorities.
public enum DirectV5Invitation {
    public static let maximumBytes = 1024
    public static let maximumLifetimeSeconds: UInt64 = 600

    public enum Failure: Error, Equatable {
        case invalidAuthorityKeys
        case invalidValidityWindow
        case invalidFrame
        case digestMismatch
        case authorityCommitmentMismatch
        case outsideValidityWindow
    }

    private static let type = "nw.direct-v5.invitation"
    private static let version = 5
    private static let authorityKeyBytes = 2592
    private static let digestBytes = 48
    private static let nonceBytes = 32
    private static let maximumSafeSecond: UInt64 = 9_007_199_254_740_991

    /// Create an invitation using fresh, relationship-scoped role authority keys.
    public static func create(
        initiatorAuthorityKey: Data,
        responderAuthorityKey: Data,
        issuedAt: UInt64,
        expiresAt: UInt64
    ) throws -> (bytes: Data, digest: Data) {
        try validateAuthorityKeys(initiatorAuthorityKey, responderAuthorityKey)
        try validateValidityWindow(issuedAt: issuedAt, expiresAt: expiresAt)

        let relationshipId = UUID()
        var conversationId = UUID()
        while conversationId == relationshipId {
            conversationId = UUID()
        }
        var generator = SystemRandomNumberGenerator()
        let nonce = Data((0..<nonceBytes).map { _ in
            UInt8.random(in: UInt8.min...UInt8.max, using: &generator)
        })

        let invitation = Wire(
            type: type,
            version: version,
            profile: DirectV5Bootstrap.profile,
            nonce: nonce,
            relationshipId: relationshipId,
            conversationId: conversationId,
            initiatorAuthorityDigest: digest(initiatorAuthorityKey),
            responderAuthorityDigest: digest(responderAuthorityKey),
            issuedAt: issuedAt,
            expiresAt: expiresAt
        )
        let bytes = try NoctweaveCanonicalJSON.encode(invitation)
        guard bytes.count <= maximumBytes else { throw Failure.invalidFrame }
        return (bytes, digest(bytes))
    }

    /// Authenticate with a digest obtained through a separate authenticated exchange.
    public static func authenticate(
        _ bytes: Data,
        expectedDigest: Data,
        initiatorAuthorityKey: Data,
        responderAuthorityKey: Data,
        now: UInt64
    ) throws -> DirectV5Bootstrap.Context {
        try authenticateWithExpiry(
            bytes, expectedDigest: expectedDigest, initiatorAuthorityKey: initiatorAuthorityKey,
            responderAuthorityKey: responderAuthorityKey, now: now
        ).context
    }

    static func authenticateWithExpiry(
        _ bytes: Data,
        expectedDigest: Data,
        initiatorAuthorityKey: Data,
        responderAuthorityKey: Data,
        now: UInt64
    ) throws -> (context: DirectV5Bootstrap.Context, expiresAt: UInt64) {
        guard !bytes.isEmpty, bytes.count <= maximumBytes else { throw Failure.invalidFrame }
        guard expectedDigest.count == digestBytes, digest(bytes) == expectedDigest else {
            throw Failure.digestMismatch
        }
        guard let invitation = try? NoctweaveCoder.decode(Wire.self, from: bytes),
              (try? NoctweaveCanonicalJSON.encode(invitation)) == bytes,
              invitation.type == type,
              invitation.version == version,
              invitation.profile == DirectV5Bootstrap.profile,
              invitation.nonce.count == nonceBytes,
              invitation.relationshipId != invitation.conversationId,
              invitation.initiatorAuthorityDigest.count == digestBytes,
              invitation.responderAuthorityDigest.count == digestBytes else {
            throw Failure.invalidFrame
        }
        try validateValidityWindow(issuedAt: invitation.issuedAt, expiresAt: invitation.expiresAt)
        guard invitation.issuedAt <= now, now < invitation.expiresAt else {
            throw Failure.outsideValidityWindow
        }
        try validateAuthorityKeys(initiatorAuthorityKey, responderAuthorityKey)
        guard digest(initiatorAuthorityKey) == invitation.initiatorAuthorityDigest,
              digest(responderAuthorityKey) == invitation.responderAuthorityDigest else {
            throw Failure.authorityCommitmentMismatch
        }
        let context = try DirectV5Bootstrap.Context(
            invitationDigest: expectedDigest,
            relationshipId: invitation.relationshipId,
            conversationId: invitation.conversationId,
            initiatorAuthorityKey: initiatorAuthorityKey,
            responderAuthorityKey: responderAuthorityKey
        )
        return (context, invitation.expiresAt)
    }

    private static func validateAuthorityKeys(_ initiator: Data, _ responder: Data) throws {
        guard initiator.count == authorityKeyBytes,
              responder.count == authorityKeyBytes,
              initiator != responder else {
            throw Failure.invalidAuthorityKeys
        }
    }

    private static func validateValidityWindow(issuedAt: UInt64, expiresAt: UInt64) throws {
        guard expiresAt <= maximumSafeSecond,
              issuedAt < expiresAt,
              expiresAt - issuedAt <= maximumLifetimeSeconds else {
            throw Failure.invalidValidityWindow
        }
    }

    private static func digest(_ bytes: Data) -> Data {
        Data(SHA384.hash(data: bytes))
    }

    private struct Wire: Codable {
        let type: String
        let version: Int
        let profile: String
        let nonce: Data
        let relationshipId: UUID
        let conversationId: UUID
        let initiatorAuthorityDigest: Data
        let responderAuthorityDigest: Data
        let issuedAt: UInt64
        let expiresAt: UInt64
    }
}
