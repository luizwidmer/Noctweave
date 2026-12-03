import CryptoKit
import Foundation
import NoctweaveCore
import XCTest

final class DirectV5RelayEnrollmentTests: XCTestCase {
    private typealias Enrollment = DirectV5RelayEnrollment

    func testCreateBindsExactFreshInvitationAndIndependentRedactedSecret() throws {
        let authorities = try Authorities()
        let first = try authorities.create()
        let second = try authorities.create()
        let result = try authorities.authenticate(first.bytes, digest: first.digest)
        let next = try authorities.authenticate(second.bytes, digest: second.digest)
        let wire = try record(first.bytes)
        let invitation = try record(result.invitation)
        let nonce = try XCTUnwrap(invitation["nonce"] as? String)

        XCTAssertTrue(NoctweaveCanonicalJSON.isCanonical(first.bytes))
        XCTAssertLessThanOrEqual(first.bytes.count, Enrollment.maximumBytes)
        XCTAssertEqual(Set(wire.keys), Set(["type", "version", "invitation", "carrierSecret"]))
        XCTAssertEqual(wire["type"] as? String, "nw.direct-v5.relay-enrollment")
        XCTAssertEqual(wire["version"] as? Int, 5)
        XCTAssertEqual(first.digest, digest(first.bytes))
        XCTAssertEqual(result.invitationDigest, digest(result.invitation))
        XCTAssertEqual(wire["invitation"] as? String, result.invitation.base64EncodedString())
        XCTAssertTrue(wire["carrierSecret"] as? String == result.carrierSecret.base64EncodedString())
        XCTAssertEqual(result.carrierSecret.count, 32)
        XCTAssertTrue(result.carrierSecret.contains { $0 != 0 })
        XCTAssertFalse(result.carrierSecret.base64EncodedString() == nonce)
        XCTAssertFalse(result.carrierSecret == next.carrierSecret)
        XCTAssertNotEqual(result.context.relationshipId, next.context.relationshipId)
        XCTAssertEqual(result.context.invitationDigest, result.invitationDigest)
        XCTAssertEqual(result.context.initiatorAuthorityKey, authorities.initiator)
        XCTAssertEqual(result.context.responderAuthorityKey, authorities.responder)
        XCTAssertEqual(result.expiresAt, 1120)
        XCTAssertEqual(String(describing: result), "DirectV5RelayEnrollment.AuthenticatedEnrollment(<redacted>)")
        XCTAssertEqual(String(reflecting: result), String(describing: result))
        XCTAssertTrue(Mirror(reflecting: result).children.isEmpty)
    }

    func testExternalDigestBindsBothEmbeddedValuesBeforeDecoding() throws {
        let authorities = try Authorities()
        let first = try authorities.create()
        let second = try authorities.create()
        let firstWire = try record(first.bytes)
        let secondWire = try record(second.bytes)

        for field in ["invitation", "carrierSecret"] {
            var changed = firstWire
            changed[field] = try XCTUnwrap(secondWire[field])
            let bytes = try canonical(changed)
            XCTAssertThrowsError(try authorities.authenticate(bytes, digest: first.digest)) {
                XCTAssertEqual($0 as? Enrollment.Failure, .digestMismatch)
            }
        }
        let verified = try authorities.authenticate(first.bytes, digest: first.digest)
        XCTAssertThrowsError(try authorities.authenticate(first.bytes, digest: verified.invitationDigest)) {
            XCTAssertEqual($0 as? Enrollment.Failure, .digestMismatch)
        }
        XCTAssertThrowsError(try authorities.authenticate(first.bytes + Data([0x0A]), digest: first.digest)) {
            XCTAssertEqual($0 as? Enrollment.Failure, .digestMismatch)
        }
    }

    func testChecksAuthorityPinsExpiryAndEmbeddedInvitationCanonicality() throws {
        let authorities = try Authorities()
        let artifact = try authorities.create()
        XCTAssertThrowsError(try Enrollment.authenticate(
            artifact.bytes,
            expectedDigest: artifact.digest,
            initiatorAuthorityKey: authorities.responder,
            responderAuthorityKey: authorities.initiator,
            now: 1000
        )) {
            XCTAssertEqual($0 as? DirectV5Invitation.Failure, .authorityCommitmentMismatch)
        }
        _ = try authorities.authenticate(artifact.bytes, digest: artifact.digest, now: 1119)
        for now: UInt64 in [999, 1120] {
            XCTAssertThrowsError(try authorities.authenticate(artifact.bytes, digest: artifact.digest, now: now)) {
                XCTAssertEqual($0 as? DirectV5Invitation.Failure, .outsideValidityWindow)
            }
        }

        let verified = try authorities.authenticate(artifact.bytes, digest: artifact.digest)
        var changed = try record(artifact.bytes)
        changed["invitation"] = (verified.invitation + Data([0x0A])).base64EncodedString()
        let bytes = try canonical(changed)
        XCTAssertThrowsError(try authorities.authenticate(bytes, digest: digest(bytes))) {
            XCTAssertEqual($0 as? DirectV5Invitation.Failure, .invalidFrame)
        }
    }

    func testRejectsInvalidSecretsAndNoncanonicalOuterFramesWithMatchingDigests() throws {
        let authorities = try Authorities()
        let artifact = try authorities.create()
        let wire = try record(artifact.bytes)
        for rejectedSecret in [Data(count: 32), Data(repeating: 1, count: 31)] {
            var changed = wire
            changed["carrierSecret"] = rejectedSecret.base64EncodedString()
            let bytes = try canonical(changed)
            XCTAssertThrowsError(try authorities.authenticate(bytes, digest: digest(bytes))) {
                XCTAssertEqual($0 as? Enrollment.Failure, .invalidCarrierSecret)
            }
        }

        let secret = try XCTUnwrap(wire["carrierSecret"] as? String)
        var invalid = [
            artifact.bytes + Data([0x0A]),
            Data("{\"version\":5,".utf8) + artifact.bytes.dropFirst(),
            Data(repeating: 0x20, count: Enrollment.maximumBytes + 1)
        ]
        let changes: [(String, Any)] = [
            ("unexpected", true),
            ("version", 4),
            ("type", "nw.direct-v4.relay-enrollment"),
            ("carrierSecret", String(secret.dropLast())),
            ("invitation", Data(count: DirectV5Invitation.maximumBytes + 1).base64EncodedString())
        ]
        for (field, value) in changes {
            var changed = wire
            changed[field] = value
            invalid.append(try canonical(changed))
        }
        for bytes in invalid {
            XCTAssertThrowsError(try authorities.authenticate(bytes, digest: digest(bytes))) {
                XCTAssertEqual($0 as? Enrollment.Failure, .invalidFrame)
            }
        }
    }

    private func record(_ bytes: Data) throws -> [String: Any] {
        try XCTUnwrap(JSONSerialization.jsonObject(with: bytes) as? [String: Any])
    }

    private func canonical(_ value: [String: Any]) throws -> Data {
        try NoctweaveCanonicalJSON.canonicalize(JSONSerialization.data(withJSONObject: value))
    }

    private func digest(_ bytes: Data) -> Data {
        Data(SHA384.hash(data: bytes))
    }

    private struct Authorities {
        let initiator: Data
        let responder: Data

        init() throws {
            initiator = try MLDSAAlgorithm.mlDsa87.generateKeyPair().publicKeyData
            responder = try MLDSAAlgorithm.mlDsa87.generateKeyPair().publicKeyData
        }

        func create() throws -> (bytes: Data, digest: Data) {
            try Enrollment.create(
                initiatorAuthorityKey: initiator,
                responderAuthorityKey: responder,
                issuedAt: 1000,
                expiresAt: 1120
            )
        }

        func authenticate(_ bytes: Data, digest: Data, now: UInt64 = 1000) throws -> Enrollment.AuthenticatedEnrollment {
            try Enrollment.authenticate(
                bytes,
                expectedDigest: digest,
                initiatorAuthorityKey: initiator,
                responderAuthorityKey: responder,
                now: now
            )
        }
    }
}
