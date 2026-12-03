import CryptoKit
import Foundation
import NoctweaveCore
import XCTest

final class DirectV5InvitationTests: XCTestCase {
    private typealias Invitation = DirectV5Invitation

    func testFreshInvitationsBindDistinctIdentifiersAndOrderedAuthorities() throws {
        let authorities = try Authorities()
        let first = try authorities.create()
        let second = try authorities.create()
        let firstContext = try authorities.authenticate(first.bytes, digest: first.digest)
        let secondContext = try authorities.authenticate(second.bytes, digest: second.digest)
        let firstWire = try record(first.bytes)
        let secondWire = try record(second.bytes)

        XCTAssertLessThanOrEqual(first.bytes.count, Invitation.maximumBytes)
        XCTAssertTrue(NoctweaveCanonicalJSON.isCanonical(first.bytes))
        XCTAssertEqual(first.digest, digest(first.bytes))
        XCTAssertNotEqual(first.digest, second.digest)
        XCTAssertEqual(firstContext.invitationDigest, first.digest)
        XCTAssertEqual(firstContext.initiatorAuthorityKey, authorities.initiator)
        XCTAssertEqual(firstContext.responderAuthorityKey, authorities.responder)
        XCTAssertEqual(firstWire["initiatorAuthorityDigest"] as? String, digest(authorities.initiator).base64EncodedString())
        XCTAssertEqual(firstWire["responderAuthorityDigest"] as? String, digest(authorities.responder).base64EncodedString())
        XCTAssertEqual(firstWire["relationshipId"] as? String, firstContext.relationshipId.uuidString)
        XCTAssertEqual(firstWire["conversationId"] as? String, firstContext.conversationId.uuidString)
        XCTAssertEqual(Set([
            firstContext.relationshipId, firstContext.conversationId,
            secondContext.relationshipId, secondContext.conversationId
        ]).count, 4)

        let firstNonce = try XCTUnwrap(firstWire["nonce"] as? String)
        let secondNonce = try XCTUnwrap(secondWire["nonce"] as? String)
        let nonceBytes = try XCTUnwrap(Data(base64Encoded: firstNonce))
        XCTAssertEqual(nonceBytes.count, 32)
        XCTAssertEqual(firstNonce, nonceBytes.base64EncodedString())
        XCTAssertNotEqual(firstNonce, secondNonce)
    }

    func testDigestAndRolePinsMustMatch() throws {
        let authorities = try Authorities()
        let invitation = try authorities.create()
        let unrelated = try authorities.create()

        XCTAssertThrowsError(try authorities.authenticate(invitation.bytes, digest: unrelated.digest)) {
            XCTAssertEqual($0 as? Invitation.Failure, .digestMismatch)
        }
        XCTAssertThrowsError(try authorities.authenticate(invitation.bytes, digest: Data(invitation.digest.dropLast()))) {
            XCTAssertEqual($0 as? Invitation.Failure, .digestMismatch)
        }
        XCTAssertThrowsError(try authorities.authenticate(invitation.bytes + Data([0x0A]), digest: invitation.digest)) {
            XCTAssertEqual($0 as? Invitation.Failure, .digestMismatch)
        }
        XCTAssertThrowsError(try Invitation.authenticate(
            invitation.bytes,
            expectedDigest: invitation.digest,
            initiatorAuthorityKey: authorities.responder,
            responderAuthorityKey: authorities.initiator,
            now: 1000
        )) {
            XCTAssertEqual($0 as? Invitation.Failure, .authorityCommitmentMismatch)
        }
        XCTAssertThrowsError(try Invitation.create(
            initiatorAuthorityKey: authorities.initiator,
            responderAuthorityKey: authorities.initiator,
            issuedAt: 1000,
            expiresAt: 1600
        )) {
            XCTAssertEqual($0 as? Invitation.Failure, .invalidAuthorityKeys)
        }
        XCTAssertThrowsError(try Invitation.authenticate(
            invitation.bytes,
            expectedDigest: invitation.digest,
            initiatorAuthorityKey: Data(authorities.initiator.dropLast()),
            responderAuthorityKey: authorities.responder,
            now: 1000
        )) {
            XCTAssertEqual($0 as? Invitation.Failure, .invalidAuthorityKeys)
        }
    }

    func testValidityWindowIncludesIssueTimeAndExcludesExpiry() throws {
        let authorities = try Authorities()
        let invitation = try authorities.create()
        for now: UInt64 in [1000, 1599] {
            _ = try authorities.authenticate(invitation.bytes, digest: invitation.digest, now: now)
        }
        for now: UInt64 in [999, 1600, UInt64.max] {
            XCTAssertThrowsError(try authorities.authenticate(invitation.bytes, digest: invitation.digest, now: now)) {
                XCTAssertEqual($0 as? Invitation.Failure, .outsideValidityWindow)
            }
        }
        for expiresAt: UInt64 in [999, 1000, 1601, UInt64.max] {
            XCTAssertThrowsError(try authorities.create(issuedAt: 1000, expiresAt: expiresAt)) {
                XCTAssertEqual($0 as? Invitation.Failure, .invalidValidityWindow)
            }
        }

        let latestSafeSecond: UInt64 = 9_007_199_254_740_991
        let nearLimit = try authorities.create(issuedAt: latestSafeSecond - 1, expiresAt: latestSafeSecond)
        _ = try authorities.authenticate(nearLimit.bytes, digest: nearLimit.digest, now: latestSafeSecond - 1)
        XCTAssertThrowsError(try authorities.create(issuedAt: latestSafeSecond - 1, expiresAt: latestSafeSecond + 1)) {
            XCTAssertEqual($0 as? Invitation.Failure, .invalidValidityWindow)
        }

        var invalidWindow = try record(invitation.bytes)
        invalidWindow["expiresAt"] = 1601
        let bytes = try canonical(invalidWindow)
        XCTAssertThrowsError(try authorities.authenticate(bytes, digest: digest(bytes))) {
            XCTAssertEqual($0 as? Invitation.Failure, .invalidValidityWindow)
        }
    }

    func testRejectsNoncanonicalAndUnrecognizedFramesWithMatchingDigests() throws {
        let authorities = try Authorities()
        let invitation = try authorities.create()
        let wire = try record(invitation.bytes)
        let nonce = try XCTUnwrap(wire["nonce"] as? String)
        let conversationId = try XCTUnwrap(wire["conversationId"] as? String)
        let duplicateKey = Data("{\"type\":\"duplicate\",".utf8) + invitation.bytes.dropFirst()
        var malformed = [
            invitation.bytes + Data([0x0A]),
            Data([0xEF, 0xBB, 0xBF]) + invitation.bytes,
            duplicateKey,
            Data(repeating: 0x20, count: Invitation.maximumBytes + 1)
        ]
        let changes: [(String, Any)] = [
            ("unexpected", true),
            ("relationshipId", "a18bed02-66b6-4872-81ed-a70e554d54f0"),
            ("relationshipId", conversationId),
            ("nonce", String(nonce.dropLast())),
            ("profile", "nw.direct-v4"),
            ("profile", "nw.direct-v5.ml-kem-1024.ml-dsa-87.sha384.aes-256-gcm"),
            ("version", 4)
        ]
        for (key, value) in changes {
            var changed = wire
            changed[key] = value
            malformed.append(try canonical(changed))
        }
        for bytes in malformed {
            XCTAssertThrowsError(try authorities.authenticate(bytes, digest: digest(bytes))) {
                XCTAssertEqual($0 as? Invitation.Failure, .invalidFrame)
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

        func create(issuedAt: UInt64 = 1000, expiresAt: UInt64 = 1600) throws -> (bytes: Data, digest: Data) {
            try Invitation.create(
                initiatorAuthorityKey: initiator,
                responderAuthorityKey: responder,
                issuedAt: issuedAt,
                expiresAt: expiresAt
            )
        }

        func authenticate(_ bytes: Data, digest: Data, now: UInt64 = 1000) throws -> DirectV5Bootstrap.Context {
            try Invitation.authenticate(
                bytes,
                expectedDigest: digest,
                initiatorAuthorityKey: initiator,
                responderAuthorityKey: responder,
                now: now
            )
        }
    }
}
