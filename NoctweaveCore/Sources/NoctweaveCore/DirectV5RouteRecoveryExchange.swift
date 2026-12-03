import Foundation

/// Replaces the delivery route pair after expiry or an observed retention loss.
/// Share the exact invitation through a confidential channel and keep it out of logs.
public actor DirectV5RouteRecoveryExchange: CustomDebugStringConvertible, CustomReflectable {
    public enum Progress: Equatable, Sendable {
        case advanced
        case waitingForPeer
        case waitingForContinuation
        case abandonmentRequired
        case installed
        case replacementRequired
    }

    public enum Failure: Error, Equatable {
        case insecureRelay
        case invitationRequired
        case conflictingInvitation
        case expired
        case continuationUnavailable
        case invalidContinuation
        case abandonmentUnavailable
        case invalidAbandonment
        case advanceInProgress
        case invalidRelayResponse
        case relayRejected(code: RelayErrorCode?, retryable: Bool)
    }

    public static let maximumContinuationBytes = DirectV5RouteRecovery.maximumContinuationBytes
    public static let maximumAbandonmentBytes = DirectV5RouteRecovery.maximumAbandonmentBytes

    public let relationshipID: UUID
    private let client: RelayClient
    private let stateStore: ClientStateStore
    private let allowInsecureLoopback: Bool
    private var advancing = false

    public init(
        relationshipID: UUID, client: RelayClient, stateStore: ClientStateStore, allowInsecureLoopback: Bool = false
    ) throws {
        guard try client.endpoint.isStructurallyValidRelationshipRouteEndpointV2Throwing, client.endpoint.transport == .http,
              client.endpoint.useTLS || (allowInsecureLoopback && ["127.0.0.1", "::1"].contains(client.endpoint.host)) else {
            throw Failure.insecureRelay
        }
        self.relationshipID = relationshipID
        self.client = client
        self.stateStore = stateStore
        self.allowInsecureLoopback = allowInsecureLoopback
    }

    public nonisolated var debugDescription: String { "DirectV5RouteRecoveryExchange(<redacted>)" }
    public nonisolated var customMirror: Mirror { Mirror(self, children: [:], displayStyle: .class) }

    /// Reserves a five-minute attempt or returns the same reserved local invitation after a restart.
    public func makeInvitation() async throws -> Data {
        let material = try await stateStore.directV5RouteRecoveryMaterial(relationshipID: relationshipID, endpoint: client.endpoint)
        let now = try Self.currentUnixSecond()
        let invitation: DirectV5RouteRecovery.Invitation
        if let pending = try await stateStore.directV5RouteRecoveryReservation(relationshipID: relationshipID) {
            guard pending.invitationSender == material.session.role else { throw Failure.conflictingInvitation }
            guard now < pending.expiresAt else { throw Failure.expired }
            invitation = try reopenInvitation(pending.invitationWire, sender: material.session.role, material: material, now: now)
        } else {
            let cause: DirectV5RouteRecovery.Cause?
            switch material.eligibility {
            case .expiredRoutes: cause = nil
            case .retentionLoss: cause = .retentionLoss
            case .peerInvitationOnly: throw DirectV5RouteRecovery.Failure.invalidContext
            }
            invitation = try DirectV5RouteRecovery.createInvitation(
                session: material.session, context: material.context, issuedAt: now, expiresAt: now + 300,
                cause: cause, allowInsecureLoopback: allowInsecureLoopback
            )
        }
        _ = try await stateStore.reserveDirectV5RouteRecovery(invitation, relationshipID: relationshipID)
        return invitation.wire
    }

    /// Authenticates the other endpoint's invitation and durably reserves it for this relationship.
    public func acceptInvitation(_ wire: Data) async throws {
        let material = try await stateStore.directV5RouteRecoveryMaterial(relationshipID: relationshipID, endpoint: client.endpoint)
        let sender = Self.peer(of: material.session.role)
        let invitation = try reopenInvitation(wire, sender: sender, material: material, now: Self.currentUnixSecond())
        _ = try await stateStore.reserveDirectV5RouteRecovery(invitation, relationshipID: relationshipID)
    }

    /// Re-exports this endpoint's exact reserved invitation, even after expiry.
    public func exportReservedInvitation() async throws -> Data {
        let material = try await stateStore.directV5RouteRecoveryMaterial(relationshipID: relationshipID, endpoint: client.endpoint)
        guard let pending = try await stateStore.directV5RouteRecoveryReservation(relationshipID: relationshipID),
              pending.context == material.context else { throw Failure.invitationRequired }
        guard pending.invitationSender == material.session.role else { throw Failure.conflictingInvitation }
        return pending.invitationWire
    }

    /// Closes the exact expired attempt when this endpoint has no staged grant.
    /// Supply the peer's original invitation if it was never reserved here.
    /// Share the committed abandonment proof confidentially with the peer.
    public func abandonExpiredAttempt(invitationWire: Data? = nil) async throws -> Data {
        guard !advancing else { throw Failure.advanceInProgress }
        advancing = true
        defer { advancing = false }
        try Task.checkCancellation()
        do {
            return try await stateStore.abandonExpiredDirectV5RouteRecovery(
                relationshipID: relationshipID, endpoint: client.endpoint, invitationWire: invitationWire,
                allowInsecureLoopback: allowInsecureLoopback
            )
        } catch is DirectV5RouteRecovery.Failure {
            throw Failure.invalidAbandonment
        }
    }

    /// Re-exports this endpoint's last committed abandonment proof after restart.
    public func exportAbandonment() async throws -> Data {
        do {
            return try await stateStore.exportDirectV5RouteRecoveryAbandonment(relationshipID: relationshipID, endpoint: client.endpoint)
        } catch is DirectV5RouteRecovery.Failure {
            throw Failure.invalidAbandonment
        }
    }

    /// Closes the exact expired attempt named by the authenticated peer proof.
    public func acceptAbandonment(_ wire: Data) async throws {
        guard !advancing else { throw Failure.advanceInProgress }
        guard (1...Self.maximumAbandonmentBytes).contains(wire.count) else { throw Failure.invalidAbandonment }
        advancing = true
        defer { advancing = false }
        try Task.checkCancellation()
        do {
            try await stateStore.acceptDirectV5RouteRecoveryAbandonment(wire, relationshipID: relationshipID, endpoint: client.endpoint)
        } catch is DirectV5RouteRecovery.Failure {
            throw Failure.invalidAbandonment
        }
    }

    /// Exports the anchored proof for confidential transfer after the rendezvous expires.
    public func exportContinuation() async throws -> Data {
        try await exportContinuation(previousAttempt: false)
    }

    /// Use the previous attempt when the peer still needs proof for the last completed pair.
    public func exportContinuation(previousAttempt: Bool) async throws -> Data {
        guard !advancing else { throw Failure.advanceInProgress }
        advancing = true
        defer { advancing = false }
        let now = Date()
        let (material, anchored) = try await continuationMaterial(at: now, completedOnly: previousAttempt)
        let session = material.session
        _ = try DirectV5RouteRecovery.openAnchoredGrant(
            material.localGrantWire, session: session, anchored: anchored, expectedSender: session.role, at: now
        )
        var receiptWire = material.localReadyReceiptWire
        if let initiator = material.initiatorGrantWire, let responder = material.responderGrantWire,
           let localWire = material.localReadyWire {
            let pair = try Self.openAnchoredPair(initiator, responder, session: session, anchored: anchored, at: now)
            let localReady = try DirectV5RouteRecovery.openReady(localWire, session: session, pair: pair, expectedSender: session.role)
            if let peerWire = material.peerReadyWire {
                let peerReady = try DirectV5RouteRecovery.openReady(
                    peerWire, session: session, pair: pair, expectedSender: Self.peer(of: session.role)
                )
                let receipt = try Self.readyReceipt(material.localReadyReceiptWire, session: session, acknowledging: peerReady)
                if receiptWire == nil {
                    _ = try await stateStore.stageDirectV5RecoveryContinuation(
                        pair: pair, localReady: localReady, peerReady: peerReady, localReceipt: receipt, peerReceipt: nil,
                        invitation: anchored.invitation, relationshipID: relationshipID
                    )
                    receiptWire = receipt.wire
                }
            }
        }
        try Task.checkCancellation()
        return try DirectV5RouteRecovery.sealContinuation(
            .init(grant: material.localGrantWire, ready: material.localReadyWire, readyReceipt: receiptWire),
            anchored: anchored, sender: session.role
        )
    }

    /// Authenticates a peer's continuation and stages the next exact proofs before they can be exported.
    public func acceptContinuation(_ wire: Data) async throws -> Progress {
        guard !advancing else { throw Failure.advanceInProgress }
        guard (29...Self.maximumContinuationBytes).contains(wire.count) else { throw Failure.invalidContinuation }
        advancing = true
        defer { advancing = false }
        let now = Date()
        do {
            let (material, anchored, package) = try await openPeerContinuation(wire, at: now)
            return try await acceptContinuation(package, material: material, anchored: anchored, at: now)
        } catch is DirectV5RouteRecovery.Failure {
            throw Failure.invalidContinuation
        }
    }

    private func acceptContinuation(
        _ package: DirectV5RouteRecovery.ContinuationPackage, material: DirectV5MessagingActivationState.ContinuationMaterial,
        anchored: DirectV5RouteRecovery.AnchoredInvitation, at now: Date
    ) async throws -> Progress {
        let session = material.session
        let local = session.role
        let peer = Self.peer(of: local)
        let pair = try Self.openAnchoredPair(
            local == .initiator ? material.localGrantWire : package.grant,
            local == .responder ? material.localGrantWire : package.grant, session: session, anchored: anchored, at: now
        )
        let localReady: DirectV5RouteRecovery.Ready
        if let saved = material.localReadyWire {
            localReady = try DirectV5RouteRecovery.openReady(saved, session: session, pair: pair, expectedSender: local)
        } else {
            localReady = try DirectV5RouteRecovery.createReady(session: session, pair: pair)
        }
        let peerReady = try (package.ready ?? material.peerReadyWire).map {
            try DirectV5RouteRecovery.openReady($0, session: session, pair: pair, expectedSender: peer)
        }
        let peerReceipt = try package.readyReceipt.map {
            try DirectV5RouteRecovery.openReadyReceipt($0, session: session, acknowledging: localReady, expectedSender: peer)
        }
        let localReceipt = try peerReady.map {
            try Self.readyReceipt(material.localReadyReceiptWire, session: session, acknowledging: $0)
        }
        return try await stateStore.stageDirectV5RecoveryContinuation(
            pair: pair, localReady: localReady, peerReady: peerReady, localReceipt: localReceipt, peerReceipt: peerReceipt,
            invitation: anchored.invitation, relationshipID: relationshipID
        )
    }

    /// Runs one exchange stage. After restart, use the same store and relay.
    /// After installation, replay with DirectV5Delivery.replayRecoveredMessages().
    public func advance() async throws -> Progress {
        guard !advancing else { throw Failure.advanceInProgress }
        advancing = true
        defer { advancing = false }

        guard let pending = try await stateStore.directV5RouteRecoveryReservation(relationshipID: relationshipID) else {
            let entry = try await stateStore.directV5DeliveryEntry(relationshipID: relationshipID, endpoint: client.endpoint, requires: .neither)
            if entry.replacementRequired { return .replacementRequired }
            let now = Date()
            if !entry.hasAbandonedRecoveryPendingRetry, entry.completedRecovery != nil, let routing = entry.routing,
               routing.localReceiveRoute.route.lease.isActive(at: now), routing.peerSendRoute.isUsable(at: now) {
                return .installed
            }
            throw Failure.invitationRequired
        }
        let material = try await stateStore.directV5RouteRecoveryMaterial(relationshipID: relationshipID, endpoint: client.endpoint)
        let session = material.session
        let local = session.role
        let peer = Self.peer(of: local)
        let now = try Self.currentUnixSecond()
        if now >= pending.expiresAt {
            return pending.localGrant == nil ? .abandonmentRequired : .waitingForContinuation
        }
        let invitation = try reopenInvitation(
            pending.invitationWire, sender: pending.invitationSender, material: material, now: now
        )
        let carrier = try invitation.carrier(for: local)
        if !pending.carrierRegistered {
            let request = carrier.registrationRequest
            try await sendEmpty(.registerRendezvousTransportV2(request), invitation: invitation)
            try await stateStore.recordDirectV5RecoveryRegistration(request, invitation: invitation, relationshipID: relationshipID)
            return .advanced
        }
        guard let localGrant = pending.localGrant else {
            try await provisionLocalGrant(session: session, invitation: invitation, carrier: carrier, checkpoint: pending.localCheckpoint)
            return .advanced
        }
        if !localGrant.published {
            try await sendEmpty(.appendRendezvousTransportV2(localGrant.append), invitation: invitation)
            try await stateStore.recordDirectV5RecoveryGrantPublication(
                localGrant.append, invitation: invitation, relationshipID: relationshipID
            )
            return .advanced
        }
        if let readiness = pending.readiness {
            if !readiness.published {
                try await sendEmpty(.appendRendezvousTransportV2(readiness.append), invitation: invitation)
                try await stateStore.recordDirectV5RecoveryReadyPublication(
                    readiness.append, invitation: invitation, relationshipID: relationshipID
                )
                return .advanced
            }
            let pair = try Self.openPair(readiness.initiatorGrantWire, readiness.responderGrantWire, invitation: invitation, session: session)
            let wire: Data
            if let saved = readiness.peerReadyWire {
                wire = saved
            } else if let received = try await receive(Self.readyStage(for: peer), carrier: carrier, invitation: invitation) {
                wire = received
            } else {
                return .waitingForPeer
            }
            let ready = try DirectV5RouteRecovery.openReady(wire, session: session, pair: pair, expectedSender: peer)
            let installed = try await stateStore.installDirectV5RecoveredRouting(
                peerReady: ready, pair: pair, invitation: invitation, relationshipID: relationshipID
            )
            return installed ? .installed : .advanced
        }

        guard let peerWire = try await receive(Self.grantStage(for: peer), carrier: carrier, invitation: invitation) else {
            return .waitingForPeer
        }
        let pair = try Self.openPair(
            local == .initiator ? localGrant.wire : peerWire, local == .responder ? localGrant.wire : peerWire,
            invitation: invitation, session: session
        )
        let ready = try DirectV5RouteRecovery.createReady(session: session, pair: pair)
        let append = try carrier.seal(ready.wire, recoveryStage: Self.readyStage(for: local))
        try await stateStore.stageDirectV5RecoveryReadiness(
            pair: pair, localReady: ready, append: append, invitation: invitation, relationshipID: relationshipID
        )
        return .advanced
    }

    private func provisionLocalGrant(
        session: DirectV5MessageSession.State, invitation: DirectV5RouteRecovery.Invitation,
        carrier: DirectV5RelayCarrier, checkpoint: DirectV5DeliveryReceipt.Checkpoint?
    ) async throws {
        let intent = try await stateStore.prepareDirectV5RecoveryProvisioning(invitation: invitation, relationshipID: relationshipID)
        let body = try await send(.createOpaqueRouteV2(intent.request), invitation: invitation)
        guard case .opaqueRoute(let route) = body else { throw Failure.invalidRelayResponse }
        let localRoute = try DirectV5RelayRouteExchange.acceptCreatedRoute(route, prepared: intent, relay: client.endpoint)
        let grant = try DirectV5RouteRecovery.createGrant(
            session: session, invitation: invitation, route: DirectV5RelayRouteExchange.sendGrant(for: localRoute),
            checkpoint: checkpoint, at: Date()
        )
        let append = try carrier.seal(grant.wire, recoveryStage: Self.grantStage(for: session.role))
        try await stateStore.stageDirectV5RecoveryRoute(
            localRoute, grant: grant, append: append, invitation: invitation, relationshipID: relationshipID
        )
    }

    private func reopenInvitation(
        _ wire: Data, sender: DirectV5Bootstrap.Role,
        material: DirectV5RouteRecovery.Material, now: UInt64
    ) throws -> DirectV5RouteRecovery.Invitation {
        try DirectV5RouteRecovery.openInvitation(
            wire, session: material.session, expected: material.context, expectedSender: sender, now: now,
            allowInsecureLoopback: allowInsecureLoopback
        )
    }

    private static func openPair(
        _ initiatorWire: Data, _ responderWire: Data, invitation: DirectV5RouteRecovery.Invitation,
        session: DirectV5MessageSession.State
    ) throws -> DirectV5RouteRecovery.Pair {
        let now = Date()
        let initiator = try DirectV5RouteRecovery.openGrant(
            initiatorWire, session: session, invitation: invitation, expectedSender: .initiator, at: now
        )
        let responder = try DirectV5RouteRecovery.openGrant(
            responderWire, session: session, invitation: invitation, expectedSender: .responder, at: now
        )
        return try DirectV5RouteRecovery.preparePair(invitation: invitation, initiator: initiator, responder: responder)
    }

    private typealias OpenedContinuation = (
        DirectV5MessagingActivationState.ContinuationMaterial, DirectV5RouteRecovery.AnchoredInvitation,
        DirectV5RouteRecovery.ContinuationPackage
    )

    private func openPeerContinuation(_ wire: Data, at now: Date) async throws -> OpenedContinuation {
        do {
            return try await openPeerContinuation(wire, at: now, completedOnly: false)
        } catch Failure.continuationUnavailable {
            return try await openPeerContinuation(wire, at: now, completedOnly: true)
        } catch DirectV5RouteRecovery.Failure.continuationAuthenticationFailed {
            do {
                return try await openPeerContinuation(wire, at: now, completedOnly: true)
            } catch Failure.continuationUnavailable {
                throw Failure.invalidContinuation
            }
        }
    }

    private func openPeerContinuation(
        _ wire: Data, at now: Date, completedOnly: Bool
    ) async throws -> OpenedContinuation {
        let (material, anchored) = try await continuationMaterial(at: now, completedOnly: completedOnly)
        let package = try DirectV5RouteRecovery.openContinuation(
            wire, anchored: anchored, expectedSender: Self.peer(of: material.session.role)
        )
        return (material, anchored, package)
    }

    private func continuationMaterial(at now: Date, completedOnly: Bool) async throws -> (
        DirectV5MessagingActivationState.ContinuationMaterial, DirectV5RouteRecovery.AnchoredInvitation
    ) {
        do {
            let material = try await stateStore.directV5RecoveryContinuationMaterial(
                relationshipID: relationshipID, endpoint: client.endpoint, at: now, completedOnly: completedOnly
            )
            let anchored = try DirectV5RouteRecovery.openAnchoredInvitation(
                material.invitationWire, session: material.session, expected: material.context,
                expectedSender: material.invitationSender, expectedDigest: material.invitationDigest,
                expiresAt: material.expiresAt, at: now, allowInsecureLoopback: allowInsecureLoopback
            )
            return (material, anchored)
        } catch is DirectV5RouteRecovery.Failure {
            throw Failure.continuationUnavailable
        }
    }

    private static func openAnchoredPair(
        _ initiatorWire: Data, _ responderWire: Data, session: DirectV5MessageSession.State,
        anchored: DirectV5RouteRecovery.AnchoredInvitation, at now: Date
    ) throws -> DirectV5RouteRecovery.Pair {
        let initiator = try DirectV5RouteRecovery.openAnchoredGrant(
            initiatorWire, session: session, anchored: anchored, expectedSender: .initiator, at: now
        )
        let responder = try DirectV5RouteRecovery.openAnchoredGrant(
            responderWire, session: session, anchored: anchored, expectedSender: .responder, at: now
        )
        return try DirectV5RouteRecovery.preparePair(invitation: anchored.invitation, initiator: initiator, responder: responder)
    }

    private static func readyReceipt(
        _ previousWire: Data?, session: DirectV5MessageSession.State, acknowledging peerReady: DirectV5RouteRecovery.Ready
    ) throws -> DirectV5RouteRecovery.ReadyReceipt {
        if let previousWire {
            return try DirectV5RouteRecovery.openReadyReceipt(
                previousWire, session: session, acknowledging: peerReady, expectedSender: session.role
            )
        }
        return try DirectV5RouteRecovery.createReadyReceipt(session: session, peerReady: peerReady)
    }

    private func receive(
        _ stage: DirectV5RelayCarrier.RecoveryStage, carrier: DirectV5RelayCarrier, invitation: DirectV5RouteRecovery.Invitation
    ) async throws -> Data? {
        let request = try carrier.syncRequest(recoveryStage: stage)
        let result = try await send(.syncRendezvousTransportV2(request), invitation: invitation)
        guard case .rendezvousSync(let batch) = result,
              batch.highWatermark <= 2, batch.nextSequence == min(batch.highWatermark, stage.sequence),
              batch.hasMore == (batch.highWatermark > batch.nextSequence) else { throw Failure.invalidRelayResponse }
        if batch.frames.isEmpty {
            guard batch.highWatermark == stage.sequence - 1 else { throw Failure.invalidRelayResponse }
            return nil
        }
        guard batch.frames.count == 1, let frame = batch.frames.first,
              batch.nextSequence == stage.sequence else { throw Failure.invalidRelayResponse }
        return try carrier.open(frame, recoveryStage: stage)
    }

    private func sendEmpty(_ request: RelayRequest, invitation: DirectV5RouteRecovery.Invitation) async throws {
        guard case .empty = try await send(request, invitation: invitation) else { throw Failure.invalidRelayResponse }
    }

    private func send(_ request: RelayRequest, invitation: DirectV5RouteRecovery.Invitation) async throws -> RelaySuccessBody {
        try Task.checkCancellation()
        let expiry = Date(timeIntervalSince1970: Double(invitation.expiresAt))
        let remaining = expiry.timeIntervalSinceNow
        guard remaining >= 0.1 else { throw Failure.expired }
        let response = try await client.send(request, timeout: min(remaining, client.policy.timeout))
        try Task.checkCancellation()
        guard Date() < expiry else { throw Failure.expired }
        guard response.status == .success else {
            throw Failure.relayRejected(code: response.error?.code, retryable: response.error?.retryable == true)
        }
        guard let body = response.successBody else { throw Failure.invalidRelayResponse }
        return body
    }

    private static func currentUnixSecond() throws -> UInt64 {
        let now = Date().timeIntervalSince1970.rounded(.down)
        guard now >= 0, now <= 253_402_300_499 else { throw Failure.expired }
        return UInt64(now)
    }

    private static func peer(of role: DirectV5Bootstrap.Role) -> DirectV5Bootstrap.Role {
        role == .initiator ? .responder : .initiator
    }

    private static func grantStage(for role: DirectV5Bootstrap.Role) -> DirectV5RelayCarrier.RecoveryStage {
        role == .initiator ? .initiatorRecoveryGrant : .responderRecoveryGrant
    }

    private static func readyStage(for role: DirectV5Bootstrap.Role) -> DirectV5RelayCarrier.RecoveryStage {
        role == .initiator ? .initiatorRecoveryReady : .responderRecoveryReady
    }
}
