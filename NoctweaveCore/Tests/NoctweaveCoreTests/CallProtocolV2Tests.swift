import Foundation
import XCTest
@testable import NoctweaveCore

final class CallProtocolV2Tests: XCTestCase {
    private let now = Date(timeIntervalSince1970: 1_930_000_000)
    private let callID = UUID(uuidString: "7D5A399D-D3B1-487A-9BDD-2D2F04B93476")!
    private let candidateID = UUID(uuidString: "2566A7F0-E735-4E4A-B0EB-2AF080EAA024")!
    private let relationshipBinding = Data(repeating: 0x35, count: NoctweaveCallV2.digestBytes)

    func testRealMLKEMHandshakeDerivesMatchingMediaKeys() throws {
        var pending = try makePending()
        let responder = try CallResponderHandshakeV2.answer(
            pending.offerSignal,
            tracks: [CallTrackSelectionV2(trackID: 1, codecIdentifier: "opus")],
            selectedCandidateID: candidateID,
            at: now.addingTimeInterval(1)
        )
        let initiatorMaterial = try pending.accept(
            responder.answerSignal,
            at: now.addingTimeInterval(1)
        )

        XCTAssertEqual(initiatorMaterial, responder.keyMaterial)
        XCTAssertEqual(initiatorMaterial.rootKey.count, NoctweaveCallV2.rootKeyBytes)

        let frame = CallMediaFrameV2(
            trackID: 1,
            timestamp: 960,
            payload: Data("authenticated audio".utf8)
        )
        var sender = try CallMediaSenderV2(material: initiatorMaterial, role: .initiator)
        var receiver = try CallMediaReceiverV2(
            material: responder.keyMaterial,
            remoteRole: .initiator
        )
        let sealed = try sender.seal(frame, targetByteCount: 512)

        XCTAssertEqual(sealed.ciphertext.count, 512)
        XCTAssertEqual(try receiver.open(sealed), frame)
        XCTAssertThrowsError(try receiver.open(sealed)) { error in
            XCTAssertEqual(error as? CallProtocolV2Error, .replay)
        }
    }

    func testSharedJavaScriptVectorMatchesCanonicalKDFAndMediaCiphertext() throws {
        let vector = try loadSharedVector()
        let callID = try XCTUnwrap(UUID(uuidString: vector.callID))
        let candidateID = try XCTUnwrap(UUID(uuidString: vector.candidateID))
        let createdAt = try parseDate(vector.createdAt)
        let expiresAt = try parseDate(vector.expiresAt)
        let answerAt = try parseDate(vector.answerAt)
        XCTAssertEqual(
            NoctweaveCallV2.relationshipBinding(
                directTranscriptHash: vector.directTranscriptHashBase64, initiatorRole: vector.initiatorDirectRole
            ),
            vector.relationshipBindingBase64
        )
        let offer = CallOfferV2(
            initiatorAgreementPublicKey: Data(
                repeating: vector.offerPublicKeyRepeatedByte,
                count: vector.offerPublicKeyBytes
            ),
            tracks: [
                CallTrackOfferV2(
                    trackID: 1,
                    mediaKind: .audio,
                    codecs: [.opus]
                )
            ],
            candidates: [
                CallTransportCandidateV2(
                    candidateID: candidateID,
                    kind: .relayWebSocket,
                    privacy: .relayMediated,
                    priority: 100,
                    descriptor: Data(vector.descriptor.utf8)
                )
            ]
        )
        let offerSignal = CallSignalV2(
            callID: callID,
            relationshipBinding: vector.relationshipBindingBase64,
            senderRole: .initiator,
            sequence: 1,
            kind: .offer,
            createdAt: createdAt,
            expiresAt: expiresAt,
            offer: offer
        )
        XCTAssertEqual(offer.canonicalDigest?.base64EncodedString(), vector.expectedOfferDigestBase64)
        let answer = CallAnswerV2(
            offerDigest: try XCTUnwrap(offer.canonicalDigest),
            kemCiphertext: Data(
                repeating: vector.kemCiphertextRepeatedByte,
                count: vector.kemCiphertextBytes
            ),
            tracks: [CallTrackSelectionV2(trackID: 1, codecIdentifier: "opus")],
            selectedCandidateID: candidateID
        )
        let answerSignal = CallSignalV2(
            callID: callID,
            relationshipBinding: vector.relationshipBindingBase64,
            senderRole: .responder,
            sequence: 1,
            kind: .answer,
            createdAt: answerAt,
            expiresAt: expiresAt,
            answer: answer
        )
        let material = try CallKeyScheduleV2.derive(
            offerSignal: offerSignal,
            answerSignal: answerSignal,
            sharedSecret: Data(
                repeating: vector.sharedSecretRepeatedByte,
                count: vector.sharedSecretBytes
            )
        )
        XCTAssertEqual(
            material.transcriptDigest.base64EncodedString(),
            vector.expectedTranscriptDigestBase64
        )
        XCTAssertEqual(material.rootKey.base64EncodedString(), vector.expectedRootKeyBase64)
        XCTAssertEqual(
            try CallKeyScheduleV2.mediaKey(
                material: material,
                senderRole: .initiator,
                epoch: 0
            ).dataRepresentation.base64EncodedString(),
            vector.expectedInitiatorMediaKeyEpoch0Base64
        )
        let payload = try XCTUnwrap(Data(base64Encoded: vector.mediaFrame.payloadBase64))
        let sealed = try CallMediaCipherV2.seal(
            CallMediaFrameV2(
                trackID: vector.mediaFrame.trackID,
                timestamp: vector.mediaFrame.timestamp,
                flags: CallMediaFlagsV2(rawValue: vector.mediaFrame.flags),
                payload: payload
            ),
            material: material,
            senderRole: .initiator,
            epoch: 0,
            sequence: 1,
            targetByteCount: vector.mediaFrame.targetByteCount,
            deterministicPadding: Data(
                repeating: vector.mediaFrame.paddingRepeatedByte,
                count: vector.mediaFrame.targetByteCount - 16 - 14 - payload.count
            )
        )
        XCTAssertEqual(
            sealed.ciphertext.base64EncodedString(),
            vector.mediaFrame.expectedCiphertextBase64
        )
    }

    func testPendingOfferRoundTripPreservesEncryptedStoreState() throws {
        let pending = try makePending()
        let encoded = try NoctweaveCoder.encode(pending, sortedKeys: true)
        var restored = try NoctweaveCoder.decode(PendingCallOfferV2.self, from: encoded)
        let responder = try CallResponderHandshakeV2.answer(
            restored.offerSignal,
            tracks: [CallTrackSelectionV2(trackID: 1, codecIdentifier: "opus")],
            selectedCandidateID: candidateID,
            at: now.addingTimeInterval(1)
        )

        XCTAssertEqual(
            try restored.accept(responder.answerSignal, at: now.addingTimeInterval(1)),
            responder.keyMaterial
        )
    }

    func testTamperingAndWrongDirectionFailAuthentication() throws {
        let material = fixedMaterial()
        let frame = CallMediaFrameV2(trackID: 1, timestamp: 20, payload: Data([1, 2, 3]))
        let sealed = try CallMediaCipherV2.seal(
            frame,
            material: material,
            senderRole: .initiator,
            epoch: 0,
            sequence: 1,
            targetByteCount: 512,
            deterministicPadding: Data(repeating: 0xA5, count: 479)
        )
        var tamperedBytes = sealed.ciphertext
        tamperedBytes[tamperedBytes.startIndex] ^= 0x80
        let tampered = SealedCallMediaFrameV2(
            epoch: sealed.epoch,
            sequence: sealed.sequence,
            ciphertext: tamperedBytes
        )

        XCTAssertThrowsError(
            try CallMediaCipherV2.open(tampered, material: material, senderRole: .initiator)
        ) { error in
            XCTAssertEqual(error as? CallProtocolV2Error, .authenticationFailed)
        }
        XCTAssertThrowsError(
            try CallMediaCipherV2.open(sealed, material: material, senderRole: .responder)
        ) { error in
            XCTAssertEqual(error as? CallProtocolV2Error, .authenticationFailed)
        }
    }

    func testReplayWindowAllowsReorderingAndOnlyAdjacentEpochs() throws {
        let material = fixedMaterial()
        let frame = CallMediaFrameV2(trackID: 1, timestamp: 1, payload: Data([9]))
        var receiver = try CallMediaReceiverV2(material: material, remoteRole: .initiator)

        let first = try seal(frame, material: material, epoch: 0, sequence: 2)
        let reordered = try seal(frame, material: material, epoch: 0, sequence: 1)
        XCTAssertEqual(try receiver.open(first), frame)
        XCTAssertEqual(try receiver.open(reordered), frame)

        let skippedEpoch = try seal(frame, material: material, epoch: 2, sequence: 1)
        XCTAssertThrowsError(try receiver.open(skippedEpoch)) { error in
            XCTAssertEqual(error as? CallProtocolV2Error, .invalidEpoch)
        }

        let epochOne = try seal(frame, material: material, epoch: 1, sequence: 1)
        let epochTwo = try seal(frame, material: material, epoch: 2, sequence: 1)
        XCTAssertEqual(try receiver.open(epochOne), frame)
        XCTAssertEqual(try receiver.open(epochTwo), frame)

        let retiredEpoch = try seal(frame, material: material, epoch: 0, sequence: 3)
        XCTAssertThrowsError(try receiver.open(retiredEpoch)) { error in
            XCTAssertEqual(error as? CallProtocolV2Error, .invalidEpoch)
        }
    }

    func testCallCapabilityRequiresExplicitModuleAndContentOptIn() throws {
        let baseline = ProtocolCapabilityManifest()
        XCTAssertFalse(baseline.supportsCallV2)
        XCTAssertFalse(baseline.supports(module: NoctweaveCallV2.module, version: 2))
        XCTAssertFalse(baseline.supports(contentType: .callSignal))

        let enabled = baseline.enablingCallV2()
        XCTAssertTrue(enabled.isStructurallyValid)
        XCTAssertTrue(enabled.supportsCallV2)
        XCTAssertEqual(
            enabled.modules.first { $0.module == NoctweaveCallV2.module }?.status,
            .experimental
        )

        XCTAssertFalse(try XCTUnwrap(enabled.negotiated(with: baseline)).supportsCallV2)
        XCTAssertTrue(try XCTUnwrap(enabled.negotiated(with: enabled)).supportsCallV2)
        XCTAssertFalse(enabled.supports(module: NoctweaveCallV2.module, version: 1))
    }

    func testSignalEncodingIsStrictCanonicalAndSilent() throws {
        let signal = try makePending().offerSignal
        let content = try EncodedContent.callSignal(signal)

        XCTAssertEqual(content.type, .callSignal)
        XCTAssertEqual(content.disposition, .silent)
        XCTAssertEqual(try content.decodeCallSignalV2(), signal)

        var object = try XCTUnwrap(
            JSONSerialization.jsonObject(with: content.payload) as? [String: Any]
        )
        object["futureField"] = true
        let withUnknownField = try JSONSerialization.data(withJSONObject: object)
        XCTAssertThrowsError(
            try NoctweaveCoder.decode(CallSignalV2.self, from: withUnknownField)
        )

        let prettyPrinted = try JSONSerialization.data(
            withJSONObject: object.filter { $0.key != "futureField" },
            options: [.prettyPrinted, .sortedKeys]
        )
        let nonCanonicalContent = EncodedContent(
            type: .callSignal,
            payload: prettyPrinted,
            fallbackText: nil,
            disposition: .silent
        )
        XCTAssertThrowsError(try nonCanonicalContent.decodeCallSignalV2()) { error in
            XCTAssertEqual(error as? CallProtocolV2Error, .nonCanonicalSignal)
        }
    }

    func testRejectsLegacySignalingAndMediaVersions() throws {
        let signal = try makePending().offerSignal
        let canonical = try EncodedContent.callSignal(signal)
        let legacyContent = EncodedContent(
            type: ContentTypeId(authority: "org.noctweave.call", name: "signal", major: 1, minor: 0),
            payload: canonical.payload,
            disposition: .silent
        )
        XCTAssertThrowsError(try legacyContent.decodeCallSignalV2())
        var body = try XCTUnwrap(JSONSerialization.jsonObject(with: canonical.payload) as? [String: Any])
        body["version"] = 1
        let versionOne = try JSONSerialization.data(withJSONObject: body, options: .sortedKeys)
        XCTAssertThrowsError(try NoctweaveCoder.decode(CallSignalV2.self, from: versionOne))

        var sender = try CallMediaSenderV2(material: fixedMaterial(), role: .initiator)
        let frame = try sender.seal(
            CallMediaFrameV2(trackID: 1, timestamp: 0, payload: Data([1])), targetByteCount: 512
        )
        var media = try XCTUnwrap(
            JSONSerialization.jsonObject(with: NoctweaveCoder.encode(frame)) as? [String: Any]
        )
        media["version"] = 1
        XCTAssertThrowsError(
            try NoctweaveCoder.decode(SealedCallMediaFrameV2.self, from: JSONSerialization.data(withJSONObject: media))
        )
    }

    func testAnswerMustSelectAnOfferedCandidateAndCodec() throws {
        let pending = try makePending()
        XCTAssertThrowsError(try CallResponderHandshakeV2.answer(
            pending.offerSignal,
            tracks: [CallTrackSelectionV2(trackID: 1, codecIdentifier: "not-offered")],
            selectedCandidateID: candidateID,
            at: now.addingTimeInterval(1)
        )) { error in
            XCTAssertEqual(error as? CallProtocolV2Error, .invalidAnswer)
        }
        XCTAssertThrowsError(try CallResponderHandshakeV2.answer(
            pending.offerSignal,
            tracks: [CallTrackSelectionV2(trackID: 1, codecIdentifier: "opus")],
            selectedCandidateID: UUID(),
            at: now.addingTimeInterval(1)
        )) { error in
            XCTAssertEqual(error as? CallProtocolV2Error, .invalidAnswer)
        }
    }

    func testStateMachineHandlesReplayForkAndTwoConnectedSignals() throws {
        let pending = try makePending()
        var state = try CallStateMachineV2(offerSignal: pending.offerSignal, now: now)
        let ringing = signal(
            callID: callID,
            role: .responder,
            sequence: 1,
            kind: .ringing,
            at: now.addingTimeInterval(1)
        )
        XCTAssertEqual(try state.apply(ringing, now: now.addingTimeInterval(1)), .applied)
        XCTAssertEqual(try state.apply(ringing, now: now.addingTimeInterval(1)), .exactReplay)

        let fork = signal(
            callID: callID,
            role: .responder,
            sequence: 1,
            kind: .candidate,
            at: now.addingTimeInterval(1),
            candidate: candidate()
        )
        XCTAssertThrowsError(try state.apply(fork, now: now.addingTimeInterval(1))) { error in
            XCTAssertEqual(error as? CallProtocolV2Error, .signalFork)
        }

        let answer = try CallResponderHandshakeV2.answer(
            pending.offerSignal,
            tracks: [CallTrackSelectionV2(trackID: 1, codecIdentifier: "opus")],
            selectedCandidateID: candidateID,
            sequence: 2,
            at: now.addingTimeInterval(2)
        ).answerSignal
        XCTAssertEqual(try state.apply(answer, now: now.addingTimeInterval(2)), .applied)
        XCTAssertEqual(state.phase, .connecting)

        let initiatorConnected = signal(
            callID: callID,
            role: .initiator,
            sequence: 2,
            kind: .connected,
            at: now.addingTimeInterval(3)
        )
        let responderConnected = signal(
            callID: callID,
            role: .responder,
            sequence: 3,
            kind: .connected,
            at: now.addingTimeInterval(3)
        )
        XCTAssertEqual(try state.apply(initiatorConnected, now: now.addingTimeInterval(3)), .applied)
        XCTAssertEqual(try state.apply(responderConnected, now: now.addingTimeInterval(3)), .applied)
        XCTAssertEqual(state.phase, .active)

        let ended = signal(
            callID: callID,
            role: .initiator,
            sequence: 3,
            kind: .ended,
            at: now.addingTimeInterval(4),
            terminationReason: .completed
        )
        XCTAssertEqual(try state.apply(ended, now: now.addingTimeInterval(4)), .applied)
        XCTAssertEqual(state.phase, .ended)
        XCTAssertEqual(state.terminationReason, .completed)
    }

    func testMediaBoundsAreEnforcedBeforeEncryption() throws {
        let oversized = CallMediaFrameV2(
            trackID: 1,
            timestamp: 0,
            payload: Data(repeating: 0, count: NoctweaveCallV2.maximumMediaPayloadBytes + 1)
        )
        XCTAssertFalse(oversized.isStructurallyValid)
        XCTAssertThrowsError(try CallMediaCipherV2.seal(
            oversized,
            material: fixedMaterial(),
            senderRole: .initiator,
            epoch: 0,
            sequence: 1
        )) { error in
            XCTAssertEqual(error as? CallProtocolV2Error, .invalidMediaFrame)
        }
    }

    private func makePending() throws -> PendingCallOfferV2 {
        try PendingCallOfferV2.create(
            callID: callID,
            relationshipBinding: relationshipBinding,
            tracks: [
                CallTrackOfferV2(
                    trackID: 1,
                    mediaKind: .audio,
                    codecs: [.opus]
                )
            ],
            candidates: [candidate()],
            createdAt: now
        )
    }

    private func loadSharedVector() throws -> SharedCallVector {
        let repositoryRoot = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .deletingLastPathComponent()
        return try JSONDecoder().decode(
            SharedCallVector.self,
            from: Data(contentsOf: repositoryRoot.appendingPathComponent(
                "NoctweaveDocumentation/test_vectors/call_v2.json"
            ))
        )
    }

    private func parseDate(_ value: String) throws -> Date {
        try XCTUnwrap(ISO8601DateFormatter().date(from: value))
    }

    private func candidate() -> CallTransportCandidateV2 {
        CallTransportCandidateV2(
            candidateID: candidateID,
            kind: .relayWebSocket,
            privacy: .relayMediated,
            priority: 100,
            descriptor: Data("wss://relay.example/call/opaque-route".utf8)
        )
    }

    private func fixedMaterial() -> CallKeyMaterialV2 {
        CallKeyMaterialV2(
            callID: callID,
            transcriptDigest: Data(repeating: 0x11, count: NoctweaveCallV2.digestBytes),
            rootKey: Data(repeating: 0x22, count: NoctweaveCallV2.rootKeyBytes)
        )
    }

    private func seal(
        _ frame: CallMediaFrameV2,
        material: CallKeyMaterialV2,
        epoch: UInt32,
        sequence: UInt64
    ) throws -> SealedCallMediaFrameV2 {
        try CallMediaCipherV2.seal(
            frame,
            material: material,
            senderRole: .initiator,
            epoch: epoch,
            sequence: sequence,
            targetByteCount: 512,
            deterministicPadding: Data(repeating: 0, count: 481)
        )
    }

    private func signal(
        callID: UUID,
        role: CallRoleV2,
        sequence: UInt64,
        kind: CallSignalKindV2,
        at date: Date,
        candidate: CallTransportCandidateV2? = nil,
        terminationReason: CallTerminationReasonV2? = nil
    ) -> CallSignalV2 {
        CallSignalV2(
            callID: callID,
            relationshipBinding: relationshipBinding,
            senderRole: role,
            sequence: sequence,
            kind: kind,
            createdAt: date,
            expiresAt: date.addingTimeInterval(300),
            candidate: candidate,
            terminationReason: terminationReason
        )
    }
}

private struct SharedCallVector: Decodable {
    let callID: String
    let relationshipBindingBase64: Data
    let directTranscriptHashBase64: Data
    let initiatorDirectRole: DirectV5Bootstrap.Role
    let candidateID: String
    let createdAt: String
    let expiresAt: String
    let answerAt: String
    let descriptor: String
    let offerPublicKeyBytes: Int
    let offerPublicKeyRepeatedByte: UInt8
    let kemCiphertextBytes: Int
    let kemCiphertextRepeatedByte: UInt8
    let sharedSecretBytes: Int
    let sharedSecretRepeatedByte: UInt8
    let expectedOfferDigestBase64: String
    let expectedTranscriptDigestBase64: String
    let expectedRootKeyBase64: String
    let expectedInitiatorMediaKeyEpoch0Base64: String
    let mediaFrame: SharedCallMediaVector
}

private struct SharedCallMediaVector: Decodable {
    let trackID: UInt16
    let timestamp: UInt64
    let flags: UInt8
    let payloadBase64: String
    let targetByteCount: Int
    let paddingRepeatedByte: UInt8
    let expectedCiphertextBase64: String
}
