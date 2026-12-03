import CryptoKit
import Foundation
import NoctweaveCore
import XCTest

final class DirectV5BootstrapTests: XCTestCase {
    private typealias Bootstrap = DirectV5Bootstrap

    func testBilateralConfirmationProducesTheSameRootAndConsumesEachPhase() throws {
        let parties = try Parties()
        let offer = try parties.offer()
        let answer = try parties.answer(offer.offer)
        let finish = try offer.state.finishOffer(answer.answer)
        let confirmed = try answer.state.confirmFinish(finish.finish)
        let accepted = try finish.state.acceptConfirmation(confirmed.confirmation)

        for frame in [offer.offer, answer.answer, finish.finish, confirmed.confirmation] {
            XCTAssertTrue(NoctweaveCanonicalJSON.isCanonical(frame))
            XCTAssertLessThanOrEqual(frame.count, Bootstrap.maximumFrameBytes)
        }
        XCTAssertEqual(accepted.context, parties.context)
        XCTAssertEqual(confirmed.result.context, parties.context)
        XCTAssertEqual(accepted.role, .initiator)
        XCTAssertEqual(confirmed.result.role, .responder)
        XCTAssertEqual(accepted.profile, Bootstrap.profile)
        XCTAssertEqual(accepted.generation, 2)
        XCTAssertEqual(accepted.initiatorEndpointKey, parties.initiatorEndpoint.publicKeyData)
        XCTAssertEqual(accepted.responderEndpointKey, parties.responderEndpoint.publicKeyData)
        XCTAssertEqual(accepted.transcriptHash.count, 48)
        XCTAssertEqual(accepted.transcriptHash, confirmed.result.transcriptHash)
        XCTAssertEqual(accepted.sessionRoot.bitCount, 384)
        XCTAssertEqual(accepted.sessionRoot, confirmed.result.sessionRoot)
        XCTAssertNil(accepted.outboundConfirmation)
        XCTAssertEqual(confirmed.result.outboundConfirmation, confirmed.confirmation)

        XCTAssertThrowsError(try offer.state.finishOffer(answer.answer)) {
            XCTAssertEqual($0 as? Bootstrap.Failure, .consumedPhase)
        }
        XCTAssertThrowsError(try answer.state.confirmFinish(finish.finish)) {
            XCTAssertEqual($0 as? Bootstrap.Failure, .consumedPhase)
        }
        XCTAssertThrowsError(try finish.state.acceptConfirmation(confirmed.confirmation)) {
            XCTAssertEqual($0 as? Bootstrap.Failure, .consumedPhase)
        }
    }

    func testRejectsExtraneousFieldsNoncanonicalEncodingAndWrongProfile() throws {
        let parties = try Parties()
        let wire = try parties.offer().offer
        var offer = try record(wire)
        let originalBody = try XCTUnwrap(offer["body"] as? [String: Any])
        let duplicateKey = Data("{\"body\":{},".utf8) + wire.dropFirst()
        let oversized = Data(repeating: 0x20, count: Bootstrap.maximumFrameBytes + 1)
        for malformed in [wire + Data([0x0A]), Data([0xEF, 0xBB, 0xBF]) + wire, duplicateKey, oversized] {
            XCTAssertThrowsError(try parties.answer(malformed)) {
                XCTAssertEqual($0 as? Bootstrap.Failure, .invalidFrame)
            }
        }
        offer["unexpected"] = true
        XCTAssertThrowsError(try parties.answer(canonical(offer))) {
            XCTAssertEqual($0 as? Bootstrap.Failure, .invalidFrame)
        }
        offer.removeValue(forKey: "unexpected")

        var body = originalBody
        body["relationshipId"] = parties.context.relationshipId.uuidString.lowercased()
        offer["body"] = body
        XCTAssertThrowsError(try parties.answer(canonical(offer))) {
            XCTAssertEqual($0 as? Bootstrap.Failure, .invalidFrame)
        }

        body = originalBody
        body["profiles"] = ["nw.direct-v4.ml-kem-768.ml-dsa-65.hkdf-sha256.hmac-sha256.aes-256-gcm"]
        offer["body"] = body
        XCTAssertThrowsError(try parties.answer(canonical(offer))) {
            XCTAssertEqual($0 as? Bootstrap.Failure, .invalidFrame)
        }

        body = originalBody
        body["nonce"] = " " + (try XCTUnwrap(originalBody["nonce"] as? String))
        offer["body"] = body
        XCTAssertThrowsError(try parties.answer(canonical(offer))) {
            XCTAssertEqual($0 as? Bootstrap.Failure, .invalidFrame)
        }
    }

    func testPinsAndKeySeparationAreEnforcedBeforeAuthenticatingThePeer() throws {
        let parties = try Parties()
        XCTAssertThrowsError(try Bootstrap.Context(
            invitationDigest: parties.context.invitationDigest,
            relationshipId: parties.context.relationshipId,
            conversationId: parties.context.relationshipId,
            initiatorAuthorityKey: parties.context.initiatorAuthorityKey,
            responderAuthorityKey: parties.context.responderAuthorityKey
        )) {
            XCTAssertEqual($0 as? Bootstrap.Failure, .invalidContext)
        }
        XCTAssertThrowsError(try Bootstrap.createOffer(
            context: parties.context, authority: parties.responderAuthority, endpoint: parties.initiatorEndpoint
        )) {
            XCTAssertEqual($0 as? Bootstrap.Failure, .invalidLocalIdentity)
        }
        XCTAssertThrowsError(try Bootstrap.createOffer(
            context: parties.context, authority: parties.initiatorAuthority, endpoint: parties.responderAuthority
        )) {
            XCTAssertEqual($0 as? Bootstrap.Failure, .invalidLocalIdentity)
        }
        let unsupportedEndpoint = try MLDSAAlgorithm.mlDsa65.generateKeyPair()
        XCTAssertThrowsError(try Bootstrap.createOffer(
            context: parties.context, authority: parties.initiatorAuthority, endpoint: unsupportedEndpoint
        )) {
            XCTAssertEqual($0 as? Bootstrap.Failure, .invalidLocalIdentity)
        }
        let offer = try parties.offer()
        XCTAssertThrowsError(try Bootstrap.answerOffer(
            offer.offer, context: parties.context, authority: parties.responderAuthority, endpoint: parties.initiatorEndpoint
        )) {
            XCTAssertEqual($0 as? Bootstrap.Failure, .invalidFrame)
        }

        let unrelatedAuthority = try MLDSAAlgorithm.mlDsa87.generateKeyPair()
        let otherContext = try Bootstrap.Context(
            invitationDigest: parties.context.invitationDigest,
            relationshipId: parties.context.relationshipId,
            conversationId: parties.context.conversationId,
            initiatorAuthorityKey: unrelatedAuthority.publicKeyData,
            responderAuthorityKey: parties.responderAuthority.publicKeyData
        )
        XCTAssertThrowsError(try Bootstrap.answerOffer(
            offer.offer, context: otherContext, authority: parties.responderAuthority, endpoint: parties.responderEndpoint
        )) {
            XCTAssertEqual($0 as? Bootstrap.Failure, .invalidFrame)
        }
    }

    func testAnswerCommitsToOneOfferAndBothSignatures() throws {
        let parties = try Parties()
        let offer = try parties.offer()
        let unrelatedOffer = try parties.offer()
        let answer = try parties.answer(offer.offer)
        XCTAssertThrowsError(try unrelatedOffer.state.finishOffer(answer.answer)) {
            XCTAssertEqual($0 as? Bootstrap.Failure, .invalidFrame)
        }

        var frame = try record(answer.answer)
        var body = try XCTUnwrap(frame["body"] as? [String: Any])
        let offerBody = try XCTUnwrap(record(offer.offer)["body"] as? [String: Any])
        body["nonce"] = try XCTUnwrap(offerBody["nonce"])
        frame["body"] = body
        XCTAssertThrowsError(try offer.state.finishOffer(canonical(frame))) {
            XCTAssertEqual($0 as? Bootstrap.Failure, .invalidFrame)
        }

        frame = try record(answer.answer)
        frame["endpointSignature"] = try XCTUnwrap(frame["authoritySignature"])
        XCTAssertThrowsError(try offer.state.finishOffer(canonical(frame))) {
            XCTAssertEqual($0 as? Bootstrap.Failure, .invalidPeerSignature)
        }
        _ = try offer.state.finishOffer(answer.answer)
    }

    func testRejectsAlteredCiphertextAndReflectedConfirmationWithoutConsumingTheAttempt() throws {
        let parties = try Parties()
        let offer = try parties.offer()
        let answer = try parties.answer(offer.offer)
        let finish = try offer.state.finishOffer(answer.answer)

        // Give the changed ciphertext a valid endpoint signature. The responder
        // must still reject it when ML-KEM yields implicit-rejection output.
        var frame = try record(finish.finish)
        var body = try XCTUnwrap(frame["body"] as? [String: Any])
        let ciphertextBase64 = try XCTUnwrap(body["ciphertext"] as? String)
        var ciphertext = try XCTUnwrap(Data(base64Encoded: ciphertextBase64))
        ciphertext[0] ^= 1
        body["ciphertext"] = ciphertext.base64EncodedString()
        let changedTranscript = try canonical([
            "purpose": "nw.direct-v5.transcript", "version": 5,
            "offer": record(offer.offer), "answer": record(answer.answer),
            "ciphertext": ciphertext.base64EncodedString()
        ])
        body["transcriptHash"] = Data(SHA384.hash(data: changedTranscript)).base64EncodedString()
        frame["body"] = body
        frame["endpointSignature"] = try parties.initiatorEndpoint.sign(
            canonical(["purpose": "nw.direct-v5.finish.endpoint", "body": body])
        ).base64EncodedString()
        XCTAssertThrowsError(try answer.state.confirmFinish(canonical(frame))) {
            XCTAssertEqual($0 as? Bootstrap.Failure, .invalidConfirmation)
        }

        let confirmed = try answer.state.confirmFinish(finish.finish)
        var reflected = try record(confirmed.confirmation)
        reflected["tag"] = try XCTUnwrap(record(finish.finish)["tag"])
        XCTAssertThrowsError(try finish.state.acceptConfirmation(canonical(reflected))) {
            XCTAssertEqual($0 as? Bootstrap.Failure, .invalidConfirmation)
        }
        _ = try finish.state.acceptConfirmation(confirmed.confirmation)
    }

    private func record(_ bytes: Data) throws -> [String: Any] {
        try XCTUnwrap(JSONSerialization.jsonObject(with: bytes) as? [String: Any])
    }

    private func canonical(_ value: [String: Any]) throws -> Data {
        try NoctweaveCanonicalJSON.canonicalize(JSONSerialization.data(withJSONObject: value))
    }

    private struct Parties {
        let context: Bootstrap.Context
        let initiatorAuthority: MLDSAKeyPair
        let initiatorEndpoint: MLDSAKeyPair
        let responderAuthority: MLDSAKeyPair
        let responderEndpoint: MLDSAKeyPair

        init() throws {
            initiatorAuthority = try MLDSAAlgorithm.mlDsa87.generateKeyPair()
            initiatorEndpoint = try MLDSAAlgorithm.mlDsa87.generateKeyPair()
            responderAuthority = try MLDSAAlgorithm.mlDsa87.generateKeyPair()
            responderEndpoint = try MLDSAAlgorithm.mlDsa87.generateKeyPair()
            context = try Bootstrap.Context(
                invitationDigest: Data(repeating: 0x23, count: 48),
                relationshipId: XCTUnwrap(UUID(uuidString: "A18BED02-66B6-4872-81ED-A70E554D54F0")),
                conversationId: XCTUnwrap(UUID(uuidString: "14BDED02-66B6-4872-81ED-A70E554D54F1")),
                initiatorAuthorityKey: initiatorAuthority.publicKeyData,
                responderAuthorityKey: responderAuthority.publicKeyData
            )
        }

        func offer() throws -> (offer: Data, state: Bootstrap.InitiatorAwaitingAnswer) {
            try Bootstrap.createOffer(context: context, authority: initiatorAuthority, endpoint: initiatorEndpoint)
        }

        func answer(_ offer: Data) throws -> (answer: Data, state: Bootstrap.ResponderAwaitingFinish) {
            try Bootstrap.answerOffer(offer, context: context, authority: responderAuthority, endpoint: responderEndpoint)
        }
    }
}
