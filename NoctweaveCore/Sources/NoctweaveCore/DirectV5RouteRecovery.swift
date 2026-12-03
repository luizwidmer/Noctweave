import CryptoKit
import Foundation

/// Signed control artifacts for replacing the routes of an established v5 session.
/// The invitation and grants carry secrets and require confidential handling.
enum DirectV5RouteRecovery {
    typealias Role = DirectV5Bootstrap.Role
    private static let maximumWireBytes = 8_192
    private static let maximumLifetime: UInt64 = 300
    private static let maximumUnixSecond: UInt64 = 253_402_300_799

    enum Failure: Error, Equatable {
        case invalidContext
        case invalidInvitation
        case invalidGrant
        case invalidReady
        case invalidContinuation
        case continuationAuthenticationFailed
        case invalidAbandonment
    }

    enum Cause: String, Codable, Sendable {
        case retentionLoss = "retention-loss"
    }

    enum Eligibility: Sendable {
        case expiredRoutes
        case retentionLoss
        case peerInvitationOnly
    }

    struct Material: Sendable {
        let session: DirectV5MessageSession.State
        let context: Context
        let eligibility: Eligibility
    }

    struct Context: Codable, Equatable, @unchecked Sendable {
        let recoveryGeneration: UInt64
        let relay: RelayEndpoint
        let initiatorPreviousRouteID: OpaqueReceiveRouteIDV2
        let responderPreviousRouteID: OpaqueReceiveRouteIDV2

        func validate(allowInsecureLoopback: Bool) throws {
            guard (1...(DirectV5MessageSession.maximumCounter + 1)).contains(recoveryGeneration),
                  initiatorPreviousRouteID.isStructurallyValid, responderPreviousRouteID.isStructurallyValid,
                  initiatorPreviousRouteID != responderPreviousRouteID,
                  try relay.isStructurallyValidRelationshipRouteEndpointV2Throwing,
                  relay.transport == .http,
                  relay.useTLS || (allowInsecureLoopback && ["127.0.0.1", "::1"].contains(relay.host)) else {
                throw Failure.invalidContext
            }
        }
    }

    struct SessionBinding: Equatable, Sendable {
        let relationshipID: UUID
        let conversationID: UUID
        let transcriptHash: Data
    }

    protocol Payload: Codable, Sendable {
        static var type: String { get }
    }

    struct Body<Content: Payload>: Codable {
        let type: String
        let version: Int
        let profile: String
        let generation: Int
        let relationshipId: UUID
        let conversationId: UUID
        let transcriptHash: Data
        let sender: Role
        let payload: Content

        var binding: SessionBinding {
            .init(relationshipID: relationshipId, conversationID: conversationId, transcriptHash: transcriptHash)
        }
    }

    struct EndpointInput<Content: Payload>: Encodable {
        let body: Body<Content>
        var purpose: String { Content.type + ".endpoint" }

        private enum CodingKeys: String, CodingKey { case purpose, body }

        func encode(to encoder: Encoder) throws {
            var container = encoder.container(keyedBy: CodingKeys.self)
            try container.encode(purpose, forKey: .purpose)
            try container.encode(body, forKey: .body)
        }
    }

    private struct Signed<Content: Payload>: Codable {
        let body: Body<Content>
        let endpointSignature: Data
    }

    struct InvitationPayload: Payload, @unchecked Sendable {
        static let type = "nw.direct-v5.route-recovery-invitation"
        let recoveryGeneration: UInt64
        let relay: RelayEndpoint
        let initiatorPreviousRouteID: OpaqueReceiveRouteIDV2
        let responderPreviousRouteID: OpaqueReceiveRouteIDV2
        let issuedAt: UInt64
        let expiresAt: UInt64
        let carrierSecret: Data
        let cause: Cause?

        var context: Context {
            Context(
                recoveryGeneration: recoveryGeneration, relay: relay,
                initiatorPreviousRouteID: initiatorPreviousRouteID, responderPreviousRouteID: responderPreviousRouteID
            )
        }
    }

    struct Invitation: @unchecked Sendable, CustomReflectable {
        let wire: Data
        let digest: Data
        let binding: SessionBinding
        let context: Context
        let sender: Role
        let issuedAt: UInt64
        let expiresAt: UInt64
        let cause: Cause?
        fileprivate let bearer: SymmetricKey

        fileprivate init(wire: Data, body: Body<InvitationPayload>) {
            let payload = body.payload
            self.wire = wire
            digest = DirectV5RouteRecovery.digest(wire)
            binding = body.binding
            context = payload.context
            sender = body.sender
            issuedAt = payload.issuedAt
            expiresAt = payload.expiresAt
            cause = payload.cause
            bearer = SymmetricKey(data: payload.carrierSecret)
        }

        func carrier(for role: Role, at now: Date = Date()) throws -> DirectV5RelayCarrier {
            var secret = bearer.dataRepresentation
            defer { secret.secureWipe() }
            return try DirectV5RelayCarrier(
                invitationDigest: digest, expiresAt: expiresAt, recoverySecret: secret, role: role, at: now
            )
        }

        func routeID(for role: Role) -> OpaqueReceiveRouteIDV2 {
            let key = HKDF<SHA384>.deriveKey(
                inputKeyMaterial: bearer, salt: digest,
                info: Data("\(DirectV5RouteRecovery.routeIDDomain)/\(role.rawValue)".utf8), outputByteCount: 32
            )
            return OpaqueReceiveRouteIDV2(rawValue: key.dataRepresentation)
        }

        var customMirror: Mirror { Mirror(self, children: [:], displayStyle: .struct) }
    }

    private static let routeIDDomain = "nw.direct-v5.route-recovery/application-route"

    static func createInvitation(
        session: DirectV5MessageSession.State, context: Context, issuedAt: UInt64,
        expiresAt: UInt64, cause: Cause? = nil, allowInsecureLoopback: Bool = false
    ) throws -> Invitation {
        try context.validate(allowInsecureLoopback: allowInsecureLoopback)
        let payload = InvitationPayload(
            recoveryGeneration: context.recoveryGeneration, relay: context.relay,
            initiatorPreviousRouteID: context.initiatorPreviousRouteID,
            responderPreviousRouteID: context.responderPreviousRouteID, issuedAt: issuedAt, expiresAt: expiresAt,
            carrierSecret: SymmetricKey(size: .bits256).dataRepresentation, cause: cause
        )
        try validateInvitation(payload, expected: context, now: issuedAt)
        let body = session.recoveryBody(payload)
        let invitation = try Invitation(wire: encode(body, session: session), body: body)
        try validateDerivedRoutes(invitation)
        return invitation
    }

    static func openInvitation(
        _ wire: Data, session: DirectV5MessageSession.State, expected: Context,
        expectedSender: Role, now: UInt64, allowInsecureLoopback: Bool = false
    ) throws -> Invitation {
        try expected.validate(allowInsecureLoopback: allowInsecureLoopback)
        let body = try decode(wire, as: InvitationPayload.self, session: session, sender: expectedSender, failure: .invalidInvitation)
        try validateInvitation(body.payload, expected: expected, now: now)
        let invitation = Invitation(wire: wire, body: body)
        try validateDerivedRoutes(invitation)
        return invitation
    }

    static func openExpiredInvitation(
        _ wire: Data, session: DirectV5MessageSession.State, expected: Context, expectedSender: Role,
        at now: Date, allowInsecureLoopback: Bool = false
    ) throws -> Invitation {
        try expected.validate(allowInsecureLoopback: allowInsecureLoopback)
        let body = try decode(wire, as: InvitationPayload.self, session: session, sender: expectedSender, failure: .invalidAbandonment)
        let expiry = body.payload.expiresAt
        guard expiry > 0, now.timeIntervalSince1970 >= Double(expiry) else { throw Failure.invalidAbandonment }
        try validateInvitation(body.payload, expected: expected, now: expiry - 1)
        let invitation = Invitation(wire: wire, body: body)
        try validateDerivedRoutes(invitation)
        return invitation
    }

    struct AnchoredInvitation: Sendable {
        let invitation: Invitation
        fileprivate init(_ invitation: Invitation) { self.invitation = invitation }
    }

    static func openAnchoredInvitation(
        _ wire: Data, session: DirectV5MessageSession.State, expected: Context, expectedSender: Role,
        expectedDigest: Data, expiresAt: UInt64, at now: Date, allowInsecureLoopback: Bool = false
    ) throws -> AnchoredInvitation {
        guard expiresAt > 0, now.timeIntervalSince1970 >= Double(expiresAt), digest(wire) == expectedDigest else {
            throw Failure.invalidContinuation
        }
        let invitation = try openInvitation(
            wire, session: session, expected: expected, expectedSender: expectedSender, now: expiresAt - 1,
            allowInsecureLoopback: allowInsecureLoopback
        )
        guard invitation.expiresAt == expiresAt else { throw Failure.invalidContinuation }
        return AnchoredInvitation(invitation)
    }

    struct GrantPayload: Payload, @unchecked Sendable {
        static let type = "nw.direct-v5.route-recovery-grant"
        let invitationDigest: Data
        let route: OpaqueSendRouteV2
        let checkpoint: DirectV5DeliveryReceipt.Checkpoint?

        init(invitationDigest: Data, route: OpaqueSendRouteV2, checkpoint: DirectV5DeliveryReceipt.Checkpoint?) {
            self.invitationDigest = invitationDigest
            self.route = route
            self.checkpoint = checkpoint
        }

        private enum CodingKeys: String, CodingKey { case invitationDigest, route, checkpoint }

        init(from decoder: Decoder) throws {
            let container = try decoder.container(keyedBy: CodingKeys.self)
            invitationDigest = try container.decode(Data.self, forKey: .invitationDigest)
            route = try container.decode(OpaqueSendRouteV2.self, forKey: .route)
            checkpoint = try container.decodeIfPresent(DirectV5DeliveryReceipt.Checkpoint.self, forKey: .checkpoint)
        }

        func encode(to encoder: Encoder) throws {
            var container = encoder.container(keyedBy: CodingKeys.self)
            try container.encode(invitationDigest, forKey: .invitationDigest)
            try container.encode(route, forKey: .route)
            try container.encode(checkpoint, forKey: .checkpoint)
        }
    }

    struct Grant: @unchecked Sendable, CustomReflectable {
        let wire: Data
        let digest: Data
        let binding: SessionBinding
        let sender: Role
        let invitationDigest: Data
        let route: OpaqueSendRouteV2
        let checkpoint: DirectV5DeliveryReceipt.Checkpoint?

        fileprivate init(wire: Data, body: Body<GrantPayload>) {
            self.wire = wire
            digest = DirectV5RouteRecovery.digest(wire)
            binding = body.binding
            sender = body.sender
            invitationDigest = body.payload.invitationDigest
            route = body.payload.route
            checkpoint = body.payload.checkpoint
        }

        var customMirror: Mirror { Mirror(self, children: [:], displayStyle: .struct) }
    }

    static func createGrant(
        session: DirectV5MessageSession.State, invitation: Invitation, route: OpaqueSendRouteV2,
        checkpoint: DirectV5DeliveryReceipt.Checkpoint?, at now: Date
    ) throws -> Grant {
        guard invitation.binding == session.recoveryBinding, checkpoint?.isStructurallyValid != false,
              session.receiveCounter == (checkpoint.map { $0.counter + 1 } ?? 0),
              now.timeIntervalSince1970 < Double(invitation.expiresAt) else {
            throw Failure.invalidGrant
        }
        let payload = GrantPayload(invitationDigest: invitation.digest, route: route, checkpoint: checkpoint)
        try validateGrant(payload, invitation: invitation, sender: session.role, at: now)
        let body = session.recoveryBody(payload)
        return try Grant(wire: encode(body, session: session), body: body)
    }

    static func openGrant(
        _ wire: Data, session: DirectV5MessageSession.State, invitation: Invitation,
        expectedSender: Role, at now: Date
    ) throws -> Grant {
        guard now.timeIntervalSince1970 < Double(invitation.expiresAt) else { throw Failure.invalidGrant }
        return try authenticateGrant(wire, session: session, invitation: invitation, expectedSender: expectedSender, at: now)
    }

    static func openAnchoredGrant(
        _ wire: Data, session: DirectV5MessageSession.State, anchored: AnchoredInvitation,
        expectedSender: Role, at now: Date
    ) throws -> Grant {
        let invitation = anchored.invitation
        guard now.timeIntervalSince1970 >= Double(invitation.expiresAt) else { throw Failure.invalidContinuation }
        // The final invitation second was inside every valid original grant's lease.
        // The store checks current route eligibility independently before committing.
        let originalWindow = Date(timeIntervalSince1970: Double(invitation.expiresAt - 1))
        return try authenticateGrant(
            wire, session: session, invitation: invitation, expectedSender: expectedSender, at: originalWindow
        )
    }

    private static func authenticateGrant(
        _ wire: Data, session: DirectV5MessageSession.State, invitation: Invitation, expectedSender: Role, at now: Date
    ) throws -> Grant {
        guard invitation.binding == session.recoveryBinding else { throw Failure.invalidGrant }
        let body = try decode(wire, as: GrantPayload.self, session: session, sender: expectedSender, failure: .invalidGrant)
        try validateGrant(body.payload, invitation: invitation, sender: expectedSender, at: now)
        return Grant(wire: wire, body: body)
    }

    struct Pair: @unchecked Sendable, CustomReflectable {
        let invitationDigest: Data
        let digest: Data
        let binding: SessionBinding
        let initiator: Grant
        let responder: Grant

        fileprivate init(invitation: Invitation, digest: Data, initiator: Grant, responder: Grant) {
            invitationDigest = invitation.digest
            self.digest = digest
            binding = invitation.binding
            self.initiator = initiator
            self.responder = responder
        }

        func grant(for role: Role) -> Grant {
            role == .initiator ? initiator : responder
        }

        var customMirror: Mirror { Mirror(self, children: [:], displayStyle: .struct) }
    }

    private struct PairBinding: Encodable {
        let purpose = "nw.direct-v5.route-recovery-pair"
        let invitationDigest: Data
        let initiatorGrantDigest: Data
        let responderGrantDigest: Data
    }

    static func preparePair(invitation: Invitation, initiator: Grant, responder: Grant) throws -> Pair {
        let previousIDs = [invitation.context.initiatorPreviousRouteID.rawValue, invitation.context.responderPreviousRouteID.rawValue]
        guard initiator.sender == .initiator, responder.sender == .responder,
              initiator.binding == invitation.binding, responder.binding == invitation.binding,
              initiator.invitationDigest == invitation.digest, responder.invitationDigest == invitation.digest,
              initiator.digest != responder.digest,
              Set(previousIDs + grantSecrets(initiator.route) + grantSecrets(responder.route)).count == 8 else {
            throw Failure.invalidGrant
        }
        let binding = PairBinding(
            invitationDigest: invitation.digest, initiatorGrantDigest: initiator.digest, responderGrantDigest: responder.digest
        )
        return try Pair(
            invitation: invitation, digest: digest(NoctweaveCanonicalJSON.encode(binding)),
            initiator: initiator, responder: responder
        )
    }

    struct ReadyPayload: Payload {
        static let type = "nw.direct-v5.route-recovery-ready"
        let invitationDigest: Data
        let pairDigest: Data
    }

    struct Ready: Sendable {
        let wire: Data
        let binding: SessionBinding
        let sender: Role
        let invitationDigest: Data
        let pairDigest: Data

        var digest: Data { DirectV5RouteRecovery.digest(wire) }

        fileprivate init(wire: Data, body: Body<ReadyPayload>) {
            self.wire = wire
            binding = body.binding
            sender = body.sender
            invitationDigest = body.payload.invitationDigest
            pairDigest = body.payload.pairDigest
        }
    }

    static func createReady(session: DirectV5MessageSession.State, pair: Pair) throws -> Ready {
        guard pair.binding == session.recoveryBinding else { throw Failure.invalidReady }
        let body = session.recoveryBody(ReadyPayload(invitationDigest: pair.invitationDigest, pairDigest: pair.digest))
        return try Ready(wire: encode(body, session: session), body: body)
    }

    static func openReady(
        _ wire: Data, session: DirectV5MessageSession.State, pair: Pair, expectedSender: Role
    ) throws -> Ready {
        guard pair.binding == session.recoveryBinding else { throw Failure.invalidReady }
        let body = try decode(wire, as: ReadyPayload.self, session: session, sender: expectedSender, failure: .invalidReady)
        guard body.payload.invitationDigest == pair.invitationDigest, body.payload.pairDigest == pair.digest else {
            throw Failure.invalidReady
        }
        return Ready(wire: wire, body: body)
    }

    struct ReadyReceiptPayload: Payload {
        static let type = "nw.direct-v5.route-recovery-ready-receipt"
        let invitationDigest: Data
        let pairDigest: Data
        let readyDigest: Data
    }

    struct ReadyReceipt: Sendable {
        let wire: Data
        let binding: SessionBinding
        let sender: Role
        let invitationDigest: Data
        let pairDigest: Data
        let readyDigest: Data

        fileprivate init(wire: Data, body: Body<ReadyReceiptPayload>) {
            self.wire = wire
            binding = body.binding
            sender = body.sender
            invitationDigest = body.payload.invitationDigest
            pairDigest = body.payload.pairDigest
            readyDigest = body.payload.readyDigest
        }
    }

    static func createReadyReceipt(session: DirectV5MessageSession.State, peerReady: Ready) throws -> ReadyReceipt {
        guard peerReady.binding == session.recoveryBinding, peerReady.sender != session.role else {
            throw Failure.invalidContinuation
        }
        let body = session.recoveryBody(ReadyReceiptPayload(
            invitationDigest: peerReady.invitationDigest, pairDigest: peerReady.pairDigest, readyDigest: peerReady.digest
        ))
        return try ReadyReceipt(wire: encode(body, session: session), body: body)
    }

    static func openReadyReceipt(
        _ wire: Data, session: DirectV5MessageSession.State, acknowledging ready: Ready, expectedSender: Role
    ) throws -> ReadyReceipt {
        guard ready.binding == session.recoveryBinding, ready.sender != expectedSender else {
            throw Failure.invalidContinuation
        }
        let body = try decode(
            wire, as: ReadyReceiptPayload.self, session: session, sender: expectedSender, failure: .invalidContinuation
        )
        guard body.payload.invitationDigest == ready.invitationDigest, body.payload.pairDigest == ready.pairDigest,
              body.payload.readyDigest == ready.digest else { throw Failure.invalidContinuation }
        return ReadyReceipt(wire: wire, body: body)
    }

    fileprivate struct AbandonmentPayload: Payload {
        static let type = "nw.direct-v5.route-recovery-abandonment"
        let invitationDigest: Data
    }

    struct Abandonment: Sendable, CustomReflectable {
        let wire: Data
        let binding: SessionBinding
        let sender: Role
        let invitationDigest: Data

        fileprivate init(wire: Data, body: Body<AbandonmentPayload>) {
            self.wire = wire
            binding = body.binding
            sender = body.sender
            invitationDigest = body.payload.invitationDigest
        }

        var customMirror: Mirror { Mirror(self, children: [:], displayStyle: .struct) }
    }

    static let maximumAbandonmentBytes = maximumWireBytes

    static func createAbandonment(session: DirectV5MessageSession.State, invitationDigest: Data) throws -> Abandonment {
        guard invitationDigest.count == SHA384.Digest.byteCount else { throw Failure.invalidAbandonment }
        let body = session.recoveryBody(AbandonmentPayload(invitationDigest: invitationDigest))
        return try Abandonment(wire: encode(body, session: session), body: body)
    }

    static func openAbandonment(
        _ wire: Data, session: DirectV5MessageSession.State, expectedSender: Role
    ) throws -> Abandonment {
        let body = try decode(wire, as: AbandonmentPayload.self, session: session, sender: expectedSender, failure: .invalidAbandonment)
        guard body.payload.invitationDigest.count == SHA384.Digest.byteCount else { throw Failure.invalidAbandonment }
        return Abandonment(wire: wire, body: body)
    }

    struct ContinuationPackage: Codable, Sendable, CustomReflectable {
        let grant: Data
        let ready: Data?
        let readyReceipt: Data?

        init(grant: Data, ready: Data?, readyReceipt: Data?) {
            self.grant = grant
            self.ready = ready
            self.readyReceipt = readyReceipt
        }

        private enum CodingKeys: String, CodingKey { case grant, ready, readyReceipt }

        func encode(to encoder: Encoder) throws {
            var container = encoder.container(keyedBy: CodingKeys.self)
            try container.encode(grant, forKey: .grant)
            try container.encode(ready, forKey: .ready)
            try container.encode(readyReceipt, forKey: .readyReceipt)
        }

        var isStructurallyValid: Bool {
            Self.validWire(grant) && ready.map(Self.validWire) != false && readyReceipt.map(Self.validWire) != false
                && (readyReceipt == nil || ready != nil)
        }

        private static func validWire(_ wire: Data) -> Bool { (1...maximumWireBytes).contains(wire.count) }
        var customMirror: Mirror { Mirror(self, children: [:], displayStyle: .struct) }
    }

    static let maximumContinuationBytes = 32_768
    private static let continuationPurpose = "nw.direct-v5.route-recovery-continuation"

    private struct ContinuationAAD: Encodable {
        let purpose = continuationPurpose
        let version = 5
        let invitationDigest: Data
        let sender: Role
    }

    static func sealContinuation(_ package: ContinuationPackage, anchored: AnchoredInvitation, sender: Role) throws -> Data {
        guard package.isStructurallyValid else { throw Failure.invalidContinuation }
        let invitation = anchored.invitation
        var plaintext = try NoctweaveCanonicalJSON.encode(package)
        defer { plaintext.secureWipe() }
        let aad = try NoctweaveCanonicalJSON.encode(ContinuationAAD(invitationDigest: invitation.digest, sender: sender))
        let box = try AES.GCM.seal(plaintext, using: continuationKey(invitation, sender: sender), authenticating: aad)
        guard let combined = box.combined, combined.count <= maximumContinuationBytes else { throw Failure.invalidContinuation }
        return combined
    }

    static func openContinuation(_ wire: Data, anchored: AnchoredInvitation, expectedSender: Role) throws -> ContinuationPackage {
        guard (29...maximumContinuationBytes).contains(wire.count) else { throw Failure.invalidContinuation }
        let invitation = anchored.invitation
        let aad = try NoctweaveCanonicalJSON.encode(ContinuationAAD(invitationDigest: invitation.digest, sender: expectedSender))
        guard let box = try? AES.GCM.SealedBox(combined: wire),
              var plaintext = try? AES.GCM.open(box, using: continuationKey(invitation, sender: expectedSender), authenticating: aad) else {
            throw Failure.continuationAuthenticationFailed
        }
        defer { plaintext.secureWipe() }
        guard let package = try? NoctweaveCoder.decode(ContinuationPackage.self, from: plaintext),
              package.isStructurallyValid, (try? NoctweaveCanonicalJSON.encode(package)) == plaintext else {
            throw Failure.invalidContinuation
        }
        return package
    }

    private static func continuationKey(_ invitation: Invitation, sender: Role) -> SymmetricKey {
        HKDF<SHA384>.deriveKey(
            inputKeyMaterial: invitation.bearer, salt: invitation.digest,
            info: Data("\(continuationPurpose)/\(sender.rawValue)".utf8), outputByteCount: 32
        )
    }

    private static func encode<Content: Payload>(_ body: Body<Content>, session: DirectV5MessageSession.State) throws -> Data {
        try NoctweaveCanonicalJSON.encode(Signed(body: body, endpointSignature: session.signRecoveryBody(body)))
    }

    private static func decode<Content: Payload>(
        _ wire: Data, as: Content.Type, session: DirectV5MessageSession.State, sender: Role, failure: Failure
    ) throws -> Body<Content> {
        guard !wire.isEmpty, wire.count <= maximumWireBytes,
              let signed = try? NoctweaveCoder.decode(Signed<Content>.self, from: wire),
              (try? NoctweaveCanonicalJSON.encode(signed)) == wire,
              try session.verifyRecoveryBody(signed.body, signature: signed.endpointSignature, sender: sender) else {
            throw failure
        }
        return signed.body
    }

    private static func validateInvitation(_ payload: InvitationPayload, expected: Context, now: UInt64) throws {
        guard payload.context == expected, payload.issuedAt <= now, now < payload.expiresAt,
              payload.expiresAt <= maximumUnixSecond, payload.expiresAt - payload.issuedAt <= maximumLifetime,
              RendezvousRelayTransportV2.isValidOpaqueValue(payload.carrierSecret, byteCount: 32) else {
            throw Failure.invalidInvitation
        }
    }

    private static func validateDerivedRoutes(_ invitation: Invitation) throws {
        let initiator = invitation.routeID(for: .initiator)
        let responder = invitation.routeID(for: .responder)
        guard initiator.isStructurallyValid, responder.isStructurallyValid,
              Set([initiator, responder, invitation.context.initiatorPreviousRouteID,
                   invitation.context.responderPreviousRouteID]).count == 4 else {
            throw Failure.invalidInvitation
        }
    }

    private static func validateGrant(_ payload: GrantPayload, invitation: Invitation, sender: Role, at now: Date) throws {
        let route = payload.route
        let issuedAt = route.validFrom.timeIntervalSince1970
        guard payload.invitationDigest == invitation.digest, payload.checkpoint?.isStructurallyValid != false,
              route.routeID == invitation.routeID(for: sender), route.relay == invitation.context.relay,
              route.routeRevision == 0, route.state == .active, route.policy == DirectV5RelayRouteExchange.policy,
              route.priority == 100, route.testedAt == route.validFrom,
              issuedAt.rounded(.down) == issuedAt, issuedAt >= Double(invitation.issuedAt),
              issuedAt < Double(invitation.expiresAt),
              route.expiresAt.timeIntervalSince(route.validFrom) == DirectV5RelayRouteExchange.leaseDuration,
              route.isUsable(at: now), Set(grantSecrets(route)).count == 3 else {
            throw Failure.invalidGrant
        }
    }

    private static func grantSecrets(_ route: OpaqueSendRouteV2) -> [Data] {
        [route.routeID.rawValue, route.sendCapability.rawValue, route.payloadKey.rawValue]
    }

    private static func digest(_ wire: Data) -> Data {
        Data(SHA384.hash(data: wire))
    }
}
