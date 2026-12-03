import CryptoKit
import Foundation

/// Provisions the two application delivery routes for a fresh Direct v5 session.
/// Keep this actor alive through ambiguous relay responses so it can retry
/// the same create and append requests.
public actor DirectV5RelayRouteExchange: CustomDebugStringConvertible, CustomReflectable {
    public enum Progress: Sendable {
        case advanced
        case waiting
        case authenticated(Completion)
    }

    public enum Failure: Error, Equatable {
        case invalidSession
        case insecureRelay
        case expired
        case advanceInProgress
        case invalidGrant
        case invalidRelayResponse
        case relayRejected(code: RelayErrorCode?, retryable: Bool)
    }

    // Both routes are value snapshots, including their credentials and cursors.
    public struct Completion: @unchecked Sendable, CustomDebugStringConvertible, CustomReflectable {
        public let invitationDigest: Data
        public let relationshipID: UUID
        public let conversationID: UUID
        public let transcriptHash: Data
        public let role: DirectV5Bootstrap.Role
        public let localReceiveRoute: LocalOpaqueReceiveRouteV2
        public let peerSendRoute: OpaqueSendRouteV2

        fileprivate init(
            material: SessionMaterial, role: DirectV5Bootstrap.Role,
            localReceiveRoute: LocalOpaqueReceiveRouteV2, peerSendRoute: OpaqueSendRouteV2
        ) {
            invitationDigest = material.invitationDigest
            relationshipID = material.relationshipID
            conversationID = material.conversationID
            transcriptHash = material.transcriptHash
            self.role = role
            self.localReceiveRoute = localReceiveRoute
            self.peerSendRoute = peerSendRoute
        }

        public var debugDescription: String { "DirectV5RelayRouteExchange.Completion(<redacted>)" }
        public var customMirror: Mirror { Mirror(self, children: [:], displayStyle: .struct) }
    }

    static let grantType = "nw.direct-v5.route-grant"
    private static let version = 5
    static let leaseDuration: TimeInterval = 86_400
    static let policy = OpaqueRoutePolicyV2(
        paddingBucket: .bytes4096, retentionBucket: .oneDay, quotaBucket: .packets256
    )

    struct SessionMaterial {
        let invitationDigest: Data
        let relationshipID: UUID
        let conversationID: UUID
        let transcriptHash: Data
        let routingSeed: SymmetricKey

        func routeID(for role: DirectV5Bootstrap.Role) -> OpaqueReceiveRouteIDV2 {
            let key = HKDF<SHA384>.deriveKey(
                inputKeyMaterial: routingSeed, salt: transcriptHash,
                info: Data("nw.direct-v5.application-route/\(role.rawValue)".utf8), outputByteCount: 32
            )
            return OpaqueReceiveRouteIDV2(rawValue: key.dataRepresentation)
        }
    }

    struct GrantBody: Codable {
        let type: String
        let version: Int
        let profile: String
        let generation: Int
        let relationshipId: UUID
        let conversationId: UUID
        let transcriptHash: Data
        let sender: DirectV5Bootstrap.Role
        let route: OpaqueSendRouteV2
    }

    private struct Grant: Codable {
        let body: GrantBody
        let endpointSignature: Data
    }

    struct PreparedRoute: Codable, Equatable, @unchecked Sendable, CustomReflectable {
        let request: CreateOpaqueRouteRelayRequestV2
        let capabilities: OpaqueRouteClientCapabilityMaterialV2
        let payloadKey: OpaqueRoutePayloadKeyV2

        var customMirror: Mirror { Mirror(self, children: [:], displayStyle: .struct) }
    }

    private enum Phase {
        case register
        case create(PreparedRoute?)
        case append(LocalOpaqueReceiveRouteV2, AppendRendezvousTransportV2Request)
        case receive(LocalOpaqueReceiveRouteV2)
        case complete(Completion)
    }

    private let session: DirectV5MessageSession.State
    private let material: SessionMaterial
    private let client: RelayClient
    private let expiresAt: Date
    private let carrier: DirectV5RelayCarrier
    private let outboundStage: DirectV5RelayCarrier.RoutingStage
    private let inboundStage: DirectV5RelayCarrier.RoutingStage
    private let localRouteID: OpaqueReceiveRouteIDV2
    private let peerRouteID: OpaqueReceiveRouteIDV2
    private var phase: Phase = .register
    private var advancing = false

    public init(
        session: DirectV5MessageSession.State,
        expiresAt: UInt64,
        client: RelayClient,
        allowInsecureLoopback: Bool = false
    ) throws {
        guard try client.endpoint.isStructurallyValidRelationshipRouteEndpointV2Throwing,
              client.endpoint.useTLS
                || (allowInsecureLoopback && ["127.0.0.1", "::1"].contains(client.endpoint.host)) else {
            throw Failure.insecureRelay
        }
        let material = try session.routeExchangeMaterial()
        let outboundStage: DirectV5RelayCarrier.RoutingStage = session.role == .initiator ? .initiatorRoute : .responderRoute
        let inboundStage: DirectV5RelayCarrier.RoutingStage = session.role == .initiator ? .responderRoute : .initiatorRoute
        let localRouteID = material.routeID(for: outboundStage.sender)
        let peerRouteID = material.routeID(for: inboundStage.sender)
        guard localRouteID.isStructurallyValid, peerRouteID.isStructurallyValid,
              localRouteID != peerRouteID else { throw Failure.invalidSession }
        self.session = session
        self.material = material
        self.client = client
        self.expiresAt = Date(timeIntervalSince1970: TimeInterval(expiresAt))
        self.outboundStage = outboundStage
        self.inboundStage = inboundStage
        self.localRouteID = localRouteID
        self.peerRouteID = peerRouteID
        carrier = try DirectV5RelayCarrier(
            invitationDigest: material.invitationDigest, expiresAt: expiresAt,
            routingSeed: material.routingSeed, role: session.role
        )
    }

    public nonisolated var debugDescription: String { "DirectV5RelayRouteExchange(<redacted>)" }
    public nonisolated var customMirror: Mirror { Mirror(self, children: [:], displayStyle: .class) }

    /// Advances one relay operation. Poll again after `.waiting`.
    /// Installation in the protected client state is a separate local operation.
    public func advance() async throws -> Progress {
        guard !advancing else { throw Failure.advanceInProgress }
        if case .complete(let completion) = phase { return .authenticated(completion) }
        try requireUsable()
        advancing = true
        defer { advancing = false }

        switch phase {
        case .register:
            try await sendEmpty(.registerRendezvousTransportV2(carrier.registrationRequest))
            phase = .create(nil)
        case .create(let cached):
            let prepared = try cached ?? Self.prepareRoute(
                routeID: localRouteID, issuedAt: Date(timeIntervalSince1970: floor(Date().timeIntervalSince1970))
            )
            phase = .create(prepared)
            let body = try await send(.createOpaqueRouteV2(prepared.request))
            guard case .opaqueRoute(let route) = body else { throw Failure.invalidRelayResponse }
            let local = try Self.acceptCreatedRoute(route, prepared: prepared, relay: client.endpoint)
            var grant = try makeGrant(local)
            defer { grant.secureWipe() }
            let append = try carrier.seal(grant, routingStage: outboundStage)
            phase = .append(local, append)
        case .append(let local, let append):
            try await sendEmpty(.appendRendezvousTransportV2(append))
            phase = .receive(local)
        case .receive(let local):
            guard let peer = try await receiveGrant() else { return .waiting }
            guard Self.credentialsAreDisjoint(local: local, peer: peer) else { throw Failure.invalidGrant }
            let completion = Completion(material: material, role: session.role, localReceiveRoute: local, peerSendRoute: peer)
            phase = .complete(completion)
            return .authenticated(completion)
        case .complete(let completion):
            return .authenticated(completion)
        }
        return .advanced
    }

    static func credentialsAreDisjoint(local: LocalOpaqueReceiveRouteV2, peer: OpaqueSendRouteV2) -> Bool {
        let capabilities = local.clientCapabilities
        let values = [
            local.route.routeID.rawValue, capabilities.sendCapability.rawValue, capabilities.readCredential.rawValue,
            capabilities.renewCapability.rawValue, capabilities.teardownCapability.rawValue, local.payloadKey.rawValue,
            peer.routeID.rawValue, peer.sendCapability.rawValue, peer.payloadKey.rawValue
        ]
        return Set(values).count == values.count
    }

    static func prepareRoute(routeID: OpaqueReceiveRouteIDV2, issuedAt: Date) throws -> PreparedRoute {
        let lease = try OpaqueRouteLeaseV2(
            issuedAt: issuedAt, expiresAt: issuedAt.addingTimeInterval(Self.leaseDuration), policy: Self.policy
        )
        let capabilities = try OpaqueRouteClientCapabilityMaterialV2(routeID: routeID)
        let payloadKey = OpaqueRoutePayloadKeyV2.generate()
        let values = [
            routeID.rawValue, capabilities.sendCapability.rawValue, capabilities.readCredential.rawValue,
            capabilities.renewCapability.rawValue, capabilities.teardownCapability.rawValue, payloadKey.rawValue
        ]
        guard Set(values).count == values.count else { throw Failure.invalidSession }
        let request = try capabilities.makeCreateRequest(lease: lease, idempotencyKey: .generate())
        return PreparedRoute(
            request: CreateOpaqueRouteRelayRequestV2(request: request, renewCapability: capabilities.renewCapability),
            capabilities: capabilities, payloadKey: payloadKey
        )
    }

    static func acceptCreatedRoute(
        _ route: OpaqueReceiveRouteV2, prepared: PreparedRoute, relay: RelayEndpoint
    ) throws -> LocalOpaqueReceiveRouteV2 {
        let request = prepared.request.request
        guard let transitionDigest = request.transitionDigest,
              route.status == .active, route.routeID == request.routeID, route.lease == request.lease,
              route.creationIdempotencyKey == request.idempotencyKey,
              route.lastIdempotencyKey == request.idempotencyKey,
              route.creationDigest == transitionDigest, route.lastTransitionDigest == transitionDigest,
              route.matches(clientCapabilities: prepared.capabilities) else {
            throw Failure.invalidRelayResponse
        }
        return try LocalOpaqueReceiveRouteV2(
            relay: relay, route: route, clientCapabilities: prepared.capabilities, payloadKey: prepared.payloadKey
        )
    }

    static func sendGrant(for local: LocalOpaqueReceiveRouteV2) throws -> OpaqueSendRouteV2 {
        let lease = local.route.lease
        return try OpaqueSendRouteV2(
            routeID: local.route.routeID, relay: local.relay, sendCapability: local.clientCapabilities.sendCapability,
            payloadKey: local.payloadKey, routeRevision: lease.renewalSequence, policy: lease.policy,
            validFrom: lease.issuedAt, expiresAt: lease.expiresAt, state: .active, testedAt: lease.issuedAt
        )
    }

    private func makeGrant(_ local: LocalOpaqueReceiveRouteV2) throws -> Data {
        let route = try Self.sendGrant(for: local)
        let body = GrantBody(
            type: Self.grantType, version: Self.version, profile: DirectV5Bootstrap.profile,
            generation: DirectV5Bootstrap.generation, relationshipId: material.relationshipID,
            conversationId: material.conversationID, transcriptHash: material.transcriptHash,
            sender: session.role, route: route
        )
        return try NoctweaveCanonicalJSON.encode(Grant(body: body, endpointSignature: session.signRouteGrant(body)))
    }

    private func receiveGrant() async throws -> OpaqueSendRouteV2? {
        let request = try carrier.syncRequest(routingStage: inboundStage)
        let body = try await send(.syncRendezvousTransportV2(request))
        guard case .rendezvousSync(let batch) = body, !batch.hasMore else { throw Failure.invalidRelayResponse }
        if batch.frames.isEmpty {
            guard batch.nextSequence == 0, batch.highWatermark == 0 else { throw Failure.invalidRelayResponse }
            return nil
        }
        guard batch.frames.count == 1, let frame = batch.frames.first,
              batch.nextSequence == 1, batch.highWatermark == 1 else { throw Failure.invalidRelayResponse }
        var wire = try carrier.open(frame, routingStage: inboundStage)
        defer { wire.secureWipe() }
        guard let grant = try? NoctweaveCoder.decode(Grant.self, from: wire),
              (try? NoctweaveCanonicalJSON.encode(grant)) == wire,
              try session.verifyRouteGrant(grant.body, signature: grant.endpointSignature) else {
            throw Failure.invalidGrant
        }
        let route = grant.body.route
        let values = [route.routeID.rawValue, route.sendCapability.rawValue, route.payloadKey.rawValue]
        guard route.routeID == peerRouteID, route.relay == client.endpoint,
              route.routeRevision == 0, route.state == .active, route.policy == Self.policy,
              route.priority == 100, route.testedAt == route.validFrom,
              route.validFrom.timeIntervalSince1970.rounded(.down) == route.validFrom.timeIntervalSince1970,
              route.expiresAt.timeIntervalSince(route.validFrom) == Self.leaseDuration,
              route.isUsable(at: Date()), Set(values).count == values.count else {
            throw Failure.invalidGrant
        }
        return route
    }

    private func sendEmpty(_ request: RelayRequest) async throws {
        guard case .empty = try await send(request) else { throw Failure.invalidRelayResponse }
    }

    private func send(_ request: RelayRequest) async throws -> RelaySuccessBody {
        let remaining = expiresAt.timeIntervalSinceNow
        guard remaining >= 0.1 else { throw Failure.expired }
        let response = try await client.send(request, timeout: min(remaining, client.policy.timeout))
        try requireUsable()
        guard response.status == .success else {
            throw Failure.relayRejected(code: response.error?.code, retryable: response.error?.retryable == true)
        }
        guard let body = response.successBody else { throw Failure.invalidRelayResponse }
        return body
    }

    private func requireUsable() throws {
        try Task.checkCancellation()
        guard Date() < expiresAt else { throw Failure.expired }
    }
}
