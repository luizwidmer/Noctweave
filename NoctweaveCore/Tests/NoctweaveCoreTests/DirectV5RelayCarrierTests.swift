import CryptoKit
import Foundation
@testable import NoctweaveCore
import XCTest

final class DirectV5RelayCarrierTests: XCTestCase {
    private typealias Carrier = DirectV5RelayCarrier
    private typealias Stage = DirectV5RelayCarrier.Stage

    func testAllFourStagesCarryExactBootstrapFrames() throws {
        let initiatorAuthority = try MLDSAAlgorithm.mlDsa87.generateKeyPair()
        let responderAuthority = try MLDSAAlgorithm.mlDsa87.generateKeyPair()
        let initiatorEndpoint = try MLDSAAlgorithm.mlDsa87.generateKeyPair()
        let responderEndpoint = try MLDSAAlgorithm.mlDsa87.generateKeyPair()
        let issuedAt = Self.now
        let expiresAt = issuedAt + 120
        let invitation = try DirectV5Invitation.create(
            initiatorAuthorityKey: initiatorAuthority.publicKeyData,
            responderAuthorityKey: responderAuthority.publicKeyData,
            issuedAt: issuedAt,
            expiresAt: expiresAt
        )
        let context = try DirectV5Invitation.authenticate(
            invitation.bytes,
            expectedDigest: invitation.digest,
            initiatorAuthorityKey: initiatorAuthority.publicKeyData,
            responderAuthorityKey: responderAuthority.publicKeyData,
            now: issuedAt
        )
        let peers = try Peers(digest: context.invitationDigest, expiresAt: expiresAt)

        let offer = try DirectV5Bootstrap.createOffer(
            context: context, authority: initiatorAuthority, endpoint: initiatorEndpoint
        )
        let receivedOffer = try transport(offer.offer, stage: .offer, peers: peers)
        let answer = try DirectV5Bootstrap.answerOffer(
            receivedOffer, context: context, authority: responderAuthority, endpoint: responderEndpoint
        )
        let receivedAnswer = try transport(answer.answer, stage: .answer, peers: peers)
        let finish = try offer.state.finishOffer(receivedAnswer)
        let receivedFinish = try transport(finish.finish, stage: .finish, peers: peers)
        let confirmed = try answer.state.confirmFinish(receivedFinish)
        let receivedConfirmation = try transport(confirmed.confirmation, stage: .confirmation, peers: peers)
        let accepted = try finish.state.acceptConfirmation(receivedConfirmation)
        XCTAssertEqual(accepted.sessionRoot, confirmed.result.sessionRoot)
        XCTAssertEqual(accepted.transcriptHash, confirmed.result.transcriptHash)
    }

    func testFixedDerivationBuildsOrderedRelayRequestsAndStableStageIDs() throws {
        let peers = try Peers()
        let registration = peers.initiator.registrationRequest
        XCTAssertEqual(registration, peers.responder.registrationRequest)
        XCTAssertTrue(registration.isStructurallyValid())
        XCTAssertEqual(registration.routeCapability.rawValue.base64EncodedString(),
                       "JZOkDX9+fSKIzOi/88/e4rTggpgkyfv/a+MF+Rv0uxU=")
        XCTAssertEqual(registration.lanes.map { $0.laneId.rawValue.base64EncodedString() }, [
            "bd/yhRbhypugRXZ7TbIxuO1wEh32A83zx1zhzn/tDQQ=",
            "MCrYQtHltz63keLCIHHe6n36vipVubCiq3Juf+t/IPQ="
        ])

        let offer = try peers.initiator.seal(payload(.offer), stage: .offer)
        let retry = try NoctweaveCoder.decode(
            AppendRendezvousTransportV2Request.self, from: NoctweaveCoder.encode(offer, sortedKeys: true)
        )
        XCTAssertEqual(offer, retry)
        let separateSeal = try peers.initiator.seal(payload(.offer), stage: .offer)
        XCTAssertEqual(offer.frame.frameId.rawValue.base64EncodedString(), "lts4O3O8PpH+6tXuXywbAw==")
        XCTAssertEqual(offer.frame.frameId, separateSeal.frame.frameId)
        XCTAssertNotEqual(offer.frame.ciphertext.prefix(12), separateSeal.frame.ciphertext.prefix(12))
        let confirmation = try peers.responder.seal(payload(.confirmation), stage: .confirmation)
        XCTAssertEqual(confirmation.frame.frameId.rawValue.base64EncodedString(), "Qvl3PrWNtrs+/tRdKM1q7Q==")
        XCTAssertEqual(confirmation.frame.sequence, 2)

        let deletions = peers.initiator.deletionRequests()
        XCTAssertEqual(deletions, peers.responder.deletionRequests())
        XCTAssertEqual(deletions.map(\.laneId), registration.lanes.map(\.laneId))
        XCTAssertEqual(deletions.map(\.deleteCapability), registration.lanes.map(\.deleteCapability))
        XCTAssertTrue(deletions.allSatisfy(\.isStructurallyValid))
    }

    func testRejectsInvalidMaterialDirectionsAndOuterFrame() throws {
        let expiresAt = Self.now + 120
        for secret in [Data(count: 32), Data(repeating: 1, count: 31)] {
            XCTAssertThrowsError(try Peers(expiresAt: expiresAt, secret: secret)) {
                XCTAssertEqual($0 as? Carrier.Failure, .invalidMaterial)
            }
        }
        XCTAssertThrowsError(try Peers(digest: Data(count: 47))) {
            XCTAssertEqual($0 as? Carrier.Failure, .invalidMaterial)
        }
        for expiration in [Self.now - 1, Self.now + 900, UInt64.max] {
            XCTAssertThrowsError(try Peers(expiresAt: expiration)) {
                XCTAssertEqual($0 as? Carrier.Failure, .invalidRegistration)
            }
        }

        let peers = try Peers()
        let offer = try payload(.offer)
        let valid = try peers.initiator.seal(offer, stage: .offer).frame
        XCTAssertThrowsError(try peers.responder.seal(offer, stage: .offer)) {
            XCTAssertEqual($0 as? Carrier.Failure, .invalidDirection)
        }
        XCTAssertThrowsError(try peers.initiator.open(valid, stage: .offer)) {
            XCTAssertEqual($0 as? Carrier.Failure, .invalidDirection)
        }
        XCTAssertThrowsError(try peers.initiator.syncRequest(stage: .finish)) {
            XCTAssertEqual($0 as? Carrier.Failure, .invalidDirection)
        }
        XCTAssertThrowsError(try peers.responder.open(valid, stage: .finish)) {
            XCTAssertEqual($0 as? Carrier.Failure, .invalidFrame)
        }
        let anotherInvitation = try Peers(digest: Data(repeating: 0xD3, count: 48))
        XCTAssertThrowsError(try anotherInvitation.responder.open(valid, stage: .offer)) {
            XCTAssertEqual($0 as? Carrier.Failure, .invalidFrame)
        }
        let malformed = [
            RendezvousRelayCiphertextFrameV2(frameId: .generate(), sequence: 1, ciphertext: valid.ciphertext),
            RendezvousRelayCiphertextFrameV2(frameId: valid.frameId, sequence: 2, ciphertext: valid.ciphertext),
            RendezvousRelayCiphertextFrameV2(frameId: valid.frameId, sequence: 1, ciphertext: Data(count: 4096))
        ]
        for frame in malformed {
            XCTAssertThrowsError(try peers.responder.open(frame, stage: .offer)) {
                XCTAssertEqual($0 as? Carrier.Failure, .invalidFrame)
            }
        }
        var changed = valid.ciphertext
        changed[changed.index(before: changed.endIndex)] ^= 1
        XCTAssertThrowsError(try peers.responder.open(
            .init(frameId: valid.frameId, sequence: 1, ciphertext: changed), stage: .offer
        )) {
            XCTAssertEqual($0 as? Carrier.Failure, .decryptionFailed)
        }
    }

    func testRejectsInvalidInnerLengthsCanonicalBytesAndPadding() throws {
        let peers = try Peers()
        let offer = try payload(.offer)
        let invalidOffers = [Data(), offer + Data([0x0A]), try payload(.answer), Data(count: Carrier.maximumPayloadBytes + 1)]
        for bytes in invalidOffers {
            XCTAssertThrowsError(try peers.initiator.seal(bytes, stage: .offer)) {
                XCTAssertEqual($0 as? Carrier.Failure, .invalidPayload)
            }
        }

        let valid = try peers.initiator.seal(offer, stage: .offer).frame
        let lane = peers.initiator.registrationRequest.lanes[0]
        let aad = try canonical([
            "purpose": "nw.direct-v5.relay.frame", "version": 5, "stage": "offer",
            "invitationDigest": peers.digest.base64EncodedString(),
            "routeCapability": peers.initiator.registrationRequest.routeCapability.rawValue.base64EncodedString(),
            "laneId": lane.laneId.rawValue.base64EncodedString(), "frameId": valid.frameId.rawValue.base64EncodedString(),
            "sequence": 1
        ])
        let key = HKDF<SHA384>.deriveKey(
            inputKeyMaterial: SymmetricKey(data: peers.secret), salt: peers.digest,
            info: Data("nw.direct-v5.relay/offer/key".utf8), outputByteCount: 32
        )
        let validBox = try AES.GCM.SealedBox(combined: valid.ciphertext)
        let validPlaintext = try AES.GCM.open(validBox, using: key, authenticating: aad)
        XCTAssertEqual(validPlaintext.count, 65_508)
        XCTAssertEqual(Data(validPlaintext.dropFirst(4).prefix(offer.count)), offer)
        XCTAssertTrue(validPlaintext.dropFirst(4 + offer.count).allSatisfy { $0 == 0 })

        var badPadding = validPlaintext
        badPadding[badPadding.index(before: badPadding.endIndex)] = 1
        var badLength = validPlaintext
        badLength.replaceSubrange(badLength.startIndex..<badLength.index(badLength.startIndex, offsetBy: 4),
                                  with: [0xFF, 0xFF, 0xFF, 0xFF])
        for plaintext in [badPadding, badLength] {
            let box = try AES.GCM.seal(plaintext, using: key, authenticating: aad)
            let ciphertext = try XCTUnwrap(box.combined)
            XCTAssertThrowsError(try peers.responder.open(
                .init(frameId: valid.frameId, sequence: 1, ciphertext: ciphertext), stage: .offer
            )) {
                XCTAssertEqual($0 as? Carrier.Failure, .invalidPayload)
            }
        }
    }

    func testRecoveryStagesUseDedicatedDomainAndMatchedLanes() throws {
        let digest = Data(repeating: 0x62, count: 48)
        let secret = Data(repeating: 0x35, count: 32)
        let expiry = Self.now + 120
        let initiator = try Carrier(invitationDigest: digest, expiresAt: expiry, recoverySecret: secret, role: .initiator)
        let responder = try Carrier(invitationDigest: digest, expiresAt: expiry, recoverySecret: secret, role: .responder)
        let bootstrap = try Carrier(invitationDigest: digest, expiresAt: expiry, secret: secret, role: .initiator)
        let routing = try Carrier(
            invitationDigest: digest, expiresAt: expiry, routingSeed: SymmetricKey(data: secret), role: .initiator
        )
        let registration = initiator.registrationRequest
        XCTAssertEqual(registration, responder.registrationRequest)
        XCTAssertNotEqual(registration.routeCapability, bootstrap.registrationRequest.routeCapability)
        XCTAssertNotEqual(registration.routeCapability, routing.registrationRequest.routeCapability)
        XCTAssertEqual(registration.routeCapability.rawValue.base64EncodedString(), "Rlb0RxsNpzZ++kHjxr0Aaap0wyRPZjbjY6gkpwfCKGI=")
        XCTAssertEqual(registration.lanes.map { $0.laneId.rawValue.base64EncodedString() }, [
            "V0S5AOxld+ods28B/PySlmWt/dHysPTjr9dELPyDQXQ=", "BsfUDFu82TvyOhK2reZVwiXi9vvBv/ox9DPDAG5ezNw=",
        ])

        let coordinates: [(Carrier.RecoveryStage, Int, UInt64, String, String)] = [
            (.initiatorRecoveryGrant, 0, 1, "grant", "soM6urcs9JmRjoATlAe+yA=="),
            (.responderRecoveryGrant, 1, 1, "grant", "uAEmyqxFXOsZg3GGD7Z27Q=="),
            (.initiatorRecoveryReady, 0, 2, "ready", "NcKCnxSifWHaVHX7wfB6Qw=="),
            (.responderRecoveryReady, 1, 2, "ready", "iBVzp7/r0Y4NUt7JS8dAOA=="),
        ]
        for (stage, laneIndex, sequence, kind, frameID) in coordinates {
            let outbound = laneIndex == 0 ? initiator : responder
            let inbound = laneIndex == 0 ? responder : initiator
            let lane = registration.lanes[laneIndex]
            let bytes = try canonical(["body": ["type": "nw.direct-v5.route-recovery-\(kind)", "version": 5]])
            let append = try outbound.seal(bytes, recoveryStage: stage)
            let sync = try inbound.syncRequest(recoveryStage: stage)
            XCTAssertEqual(append.routeCapability, registration.routeCapability)
            XCTAssertEqual(append.laneId, lane.laneId)
            XCTAssertEqual(append.publishCapability, lane.publishCapability)
            XCTAssertEqual(append.frame.sequence, sequence)
            XCTAssertEqual(append.frame.frameId.rawValue.base64EncodedString(), frameID)
            XCTAssertEqual(append.frame.ciphertext.count, Carrier.ciphertextBytes)
            XCTAssertEqual(sync.laneId, lane.laneId)
            XCTAssertEqual(sync.readCapability, lane.readCapability)
            XCTAssertEqual(sync.afterSequence, sequence - 1)
            XCTAssertEqual(sync.maxCount, 1)
            XCTAssertEqual(try inbound.open(append.frame, recoveryStage: stage), bytes)
            XCTAssertNoThrow(try outbound.validateRecoveryAppend(append, wire: bytes, stage: stage))
            XCTAssertThrowsError(try inbound.seal(bytes, recoveryStage: stage)) {
                XCTAssertEqual($0 as? Carrier.Failure, .invalidDirection)
            }
            XCTAssertThrowsError(try outbound.syncRequest(recoveryStage: stage)) {
                XCTAssertEqual($0 as? Carrier.Failure, .invalidDirection)
            }
        }

        let grant = try canonical(["body": ["type": "nw.direct-v5.route-recovery-grant", "version": 5]])
        XCTAssertThrowsError(try initiator.seal(grant, recoveryStage: .initiatorRecoveryReady)) {
            XCTAssertEqual($0 as? Carrier.Failure, .invalidPayload)
        }
        XCTAssertThrowsError(try bootstrap.seal(grant, recoveryStage: .initiatorRecoveryGrant)) {
            XCTAssertEqual($0 as? Carrier.Failure, .invalidFrame)
        }
        let append = try initiator.seal(grant, recoveryStage: .initiatorRecoveryGrant)
        XCTAssertThrowsError(try responder.open(append.frame, recoveryStage: .initiatorRecoveryReady)) {
            XCTAssertEqual($0 as? Carrier.Failure, .invalidFrame)
        }
        XCTAssertThrowsError(try initiator.validateRecoveryAppend(append, wire: Data(), stage: .initiatorRecoveryGrant)) {
            XCTAssertEqual($0 as? Carrier.Failure, .invalidPayload)
        }
        let wrongLane = AppendRendezvousTransportV2Request(
            routeCapability: append.routeCapability, laneId: registration.lanes[1].laneId,
            publishCapability: append.publishCapability, frame: append.frame
        )
        XCTAssertThrowsError(try initiator.validateRecoveryAppend(wrongLane, wire: grant, stage: .initiatorRecoveryGrant)) {
            XCTAssertEqual($0 as? Carrier.Failure, .invalidFrame)
        }
    }

    func testRecoveryReadyOpensSharedCiphertextVector() throws {
        let digest = Data(repeating: 0x62, count: 48)
        let secret = Data(repeating: 0x35, count: 32)
        let receiver = try Carrier(invitationDigest: digest, expiresAt: Self.now + 120, recoverySecret: secret, role: .responder)
        let stage = Carrier.RecoveryStage.initiatorRecoveryReady
        let frameID = try XCTUnwrap(Data(base64Encoded: "NcKCnxSifWHaVHX7wfB6Qw=="))
        let sync = try receiver.syncRequest(recoveryStage: stage)
        let payload = try canonical(["body": ["type": "nw.direct-v5.route-recovery-ready", "version": 5]])
        let aad = try canonical([
            "purpose": "nw.direct-v5.relay-recovery.frame", "version": 5, "stage": stage.rawValue,
            "invitationDigest": digest.base64EncodedString(), "frameId": frameID.base64EncodedString(),
            "laneId": sync.laneId.rawValue.base64EncodedString(),
            "routeCapability": sync.routeCapability.rawValue.base64EncodedString(), "sequence": 2,
        ])
        let key = HKDF<SHA384>.deriveKey(
            inputKeyMaterial: SymmetricKey(data: secret), salt: digest,
            info: Data("nw.direct-v5.relay-recovery/initiator-recovery-ready/key".utf8), outputByteCount: 32
        )
        var length = UInt32(payload.count).bigEndian
        var clear = withUnsafeBytes(of: &length) { Data($0) }
        clear.append(payload)
        clear.append(Data(count: Carrier.maximumPayloadBytes - payload.count))
        let nonce = try AES.GCM.Nonce(data: Data(repeating: 0x29, count: 12))
        let cipher = try XCTUnwrap(AES.GCM.seal(clear, using: key, nonce: nonce, authenticating: aad).combined)
        XCTAssertEqual(Data(SHA384.hash(data: cipher)).base64EncodedString(),
                       "W0kvmZHE+MvityznyAY9x2/G8hZQiFOyET2YHyyeODAxlFEZ1p9/RaK/GsRE1Y4I")
        let frame = RendezvousRelayCiphertextFrameV2(frameId: .init(rawValue: frameID), sequence: 2, ciphertext: cipher)
        XCTAssertEqual(try receiver.open(frame, recoveryStage: stage), payload)
    }

    private func transport(_ bytes: Data, stage: Stage, peers: Peers) throws -> Data {
        let isInitiator = stage.sender == .initiator
        let sender = isInitiator ? peers.initiator : peers.responder
        let receiver = isInitiator ? peers.responder : peers.initiator
        let lane = sender.registrationRequest.lanes[isInitiator ? 0 : 1]
        let append = try sender.seal(bytes, stage: stage)
        let sync = try receiver.syncRequest(stage: stage)
        XCTAssertTrue(append.isStructurallyValid)
        XCTAssertTrue(sync.isStructurallyValid)
        XCTAssertEqual(append.routeCapability, sync.routeCapability)
        XCTAssertEqual(append.laneId, lane.laneId)
        XCTAssertEqual(sync.laneId, lane.laneId)
        XCTAssertEqual(append.publishCapability, lane.publishCapability)
        XCTAssertEqual(sync.readCapability, lane.readCapability)
        XCTAssertEqual(append.frame.sequence, stage.sequence)
        XCTAssertEqual(sync.afterSequence, stage.sequence - 1)
        XCTAssertEqual(sync.maxCount, 1)
        XCTAssertEqual(append.frame.ciphertext.count, 65_536)
        let opened = try receiver.open(append.frame, stage: stage)
        XCTAssertEqual(opened, bytes)
        return opened
    }

    private func payload(_ stage: Stage) throws -> Data {
        let name = stage == .confirmation ? "confirm" : stage.rawValue
        let header: [String: Any] = ["type": "nw.direct-v5.\(name)", "version": 5]
        return try canonical(stage == .confirmation ? header : ["body": header])
    }

    private func canonical(_ fields: [String: Any]) throws -> Data {
        try NoctweaveCanonicalJSON.canonicalize(JSONSerialization.data(withJSONObject: fields))
    }

    private static var now: UInt64 { UInt64(Date().timeIntervalSince1970) }

    private struct Peers {
        let digest: Data
        let secret: Data
        let initiator: Carrier
        let responder: Carrier

        init(
            digest: Data = Data(32..<80),
            expiresAt: UInt64 = DirectV5RelayCarrierTests.now + 120,
            secret: Data = Data(0..<32)
        ) throws {
            self.digest = digest
            self.secret = secret
            initiator = try Carrier(invitationDigest: digest, expiresAt: expiresAt, secret: secret, role: .initiator)
            responder = try Carrier(invitationDigest: digest, expiresAt: expiresAt, secret: secret, role: .responder)
        }
    }
}
