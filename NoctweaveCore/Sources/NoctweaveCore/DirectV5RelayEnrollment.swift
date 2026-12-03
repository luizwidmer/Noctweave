import CryptoKit
import Foundation

/// A fresh Direct v5 invitation and independent relay carrier secret for confidential transfer.
public enum DirectV5RelayEnrollment {
    public static let maximumBytes = 2048
    public static let digestBytes = 48

    private static let type = "nw.direct-v5.relay-enrollment"
    private static let version = 5
    private static let carrierSecretBytes = 32

    public enum Failure: Error, Equatable {
        case invalidFrame
        case digestMismatch
        case invalidCarrierSecret
    }

    public struct AuthenticatedEnrollment: Sendable, CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable {
        public let invitation: Data
        public let carrierSecret: Data
        public let context: DirectV5Bootstrap.Context
        public let expiresAt: UInt64

        public var invitationDigest: Data { context.invitationDigest }
        public var description: String { "DirectV5RelayEnrollment.AuthenticatedEnrollment(<redacted>)" }
        public var debugDescription: String { description }
        public var customMirror: Mirror { Mirror(self, children: [:], displayStyle: .struct) }

        fileprivate init(invitation: Data, carrierSecret: Data, context: DirectV5Bootstrap.Context, expiresAt: UInt64) {
            self.invitation = invitation
            self.carrierSecret = carrierSecret
            self.context = context
            self.expiresAt = expiresAt
        }
    }

    /// Create bytes for confidential transfer and a digest for independent authentication.
    public static func create(
        initiatorAuthorityKey: Data,
        responderAuthorityKey: Data,
        issuedAt: UInt64,
        expiresAt: UInt64
    ) throws -> (bytes: Data, digest: Data) {
        let invitation = try DirectV5Invitation.create(
            initiatorAuthorityKey: initiatorAuthorityKey,
            responderAuthorityKey: responderAuthorityKey,
            issuedAt: issuedAt,
            expiresAt: expiresAt
        )
        var carrierSecret: Data
        repeat {
            carrierSecret = SymmetricKey(size: .bits256).dataRepresentation
        } while !RendezvousRelayTransportV2.isValidOpaqueValue(carrierSecret, byteCount: carrierSecretBytes)

        let wire = Wire(type: type, version: version, invitation: invitation.bytes, carrierSecret: carrierSecret)
        let bytes = try NoctweaveCanonicalJSON.encode(wire)
        guard bytes.count <= maximumBytes else { throw Failure.invalidFrame }
        return (bytes, digest(bytes))
    }

    /// Authenticate the whole artifact with a digest obtained through a separate authenticated exchange.
    public static func authenticate(
        _ bytes: Data,
        expectedDigest: Data,
        initiatorAuthorityKey: Data,
        responderAuthorityKey: Data,
        now: UInt64
    ) throws -> AuthenticatedEnrollment {
        guard !bytes.isEmpty, bytes.count <= maximumBytes else { throw Failure.invalidFrame }
        guard expectedDigest.count == digestBytes, digest(bytes) == expectedDigest else {
            throw Failure.digestMismatch
        }
        guard let wire = try? NoctweaveCoder.decode(Wire.self, from: bytes),
              (try? NoctweaveCanonicalJSON.encode(wire)) == bytes,
              wire.type == type,
              wire.version == version,
              !wire.invitation.isEmpty,
              wire.invitation.count <= DirectV5Invitation.maximumBytes else {
            throw Failure.invalidFrame
        }
        guard RendezvousRelayTransportV2.isValidOpaqueValue(wire.carrierSecret, byteCount: carrierSecretBytes) else {
            throw Failure.invalidCarrierSecret
        }

        let verified = try DirectV5Invitation.authenticateWithExpiry(
            wire.invitation,
            expectedDigest: digest(wire.invitation),
            initiatorAuthorityKey: initiatorAuthorityKey,
            responderAuthorityKey: responderAuthorityKey,
            now: now
        )
        return AuthenticatedEnrollment(
            invitation: wire.invitation,
            carrierSecret: wire.carrierSecret,
            context: verified.context,
            expiresAt: verified.expiresAt
        )
    }

    private static func digest(_ bytes: Data) -> Data {
        Data(SHA384.hash(data: bytes))
    }

    private struct Wire: Codable {
        let type: String
        let version: Int
        let invitation: Data
        let carrierSecret: Data
    }
}
