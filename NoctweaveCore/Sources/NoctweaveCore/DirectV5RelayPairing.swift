import Foundation

/// Drives one fresh Direct v5 bootstrap over the opaque rendezvous relay.
/// The optional message session commit preserves the bound endpoint signer
/// and directional chains. Route provisioning additionally commits two
/// authenticated application routes before reporting success.
public actor DirectV5RelayPairing {
    public enum Progress: Sendable {
        case advanced
        case waiting(DirectV5RelayCarrier.Stage)
        case waitingForDeliveryRoutes
        case authenticated(DirectV5Bootstrap.AuthenticatedResult)
    }

    public enum Failure: Error, Equatable {
        case insecureRelay
        case invalidLocalIdentity
        case routingRequiresMessageSession
        case expired
        case advanceInProgress
        case invalidRelayResponse
        case relayRejected(code: RelayErrorCode?, retryable: Bool)
    }

    private enum Inbound {
        case offer
        case answer(DirectV5Bootstrap.InitiatorAwaitingAnswer)
        case finish(DirectV5Bootstrap.ResponderAwaitingFinish)
        case confirmation(DirectV5Bootstrap.InitiatorAwaitingConfirmation)

        var stage: DirectV5RelayCarrier.Stage {
            switch self {
            case .offer: return .offer
            case .answer: return .answer
            case .finish: return .finish
            case .confirmation: return .confirmation
            }
        }
    }

    private struct Outbound {
        var wire: OutboundWire
        let next: AfterSend
        var accepted = false
    }

    private enum OutboundWire {
        case unsealed(DirectV5RelayCarrier.Stage, Data)
        case sealed(AppendRendezvousTransportV2Request)
    }

    private enum AfterSend {
        case receive(Inbound)
        case complete(DirectV5Bootstrap.AuthenticatedResult)
    }

    private enum Phase {
        case unreserved
        case prepareOffer
        case register(Outbound)
        case receive(Inbound)
        case send(Outbound)
        case record(DirectV5Bootstrap.AuthenticatedResult, AppendRendezvousTransportV2Request?)
        case routing(DirectV5Bootstrap.AuthenticatedResult, DirectV5RelayRouteExchange)
        case complete(DirectV5Bootstrap.AuthenticatedResult)
    }

    private let context: DirectV5Bootstrap.Context
    private let role: DirectV5Bootstrap.Role
    private let authority: MLDSAKeyPair
    private let endpoint: MLDSAKeyPair
    private let carrier: DirectV5RelayCarrier
    private let expiresAt: Date
    private let client: RelayClient
    private let stateStore: ClientStateStore
    private let persistMessageSession: Bool
    private let provisionDeliveryRoutes: Bool
    private let allowInsecureLoopback: Bool
    private var phase: Phase = .unreserved
    private var advancing = false

    public init(
        invitation: Data,
        expectedDigest: Data,
        initiatorAuthorityKey: Data,
        responderAuthorityKey: Data,
        carrierSecret: Data,
        role: DirectV5Bootstrap.Role,
        authority: MLDSAKeyPair,
        endpoint: MLDSAKeyPair,
        client: RelayClient,
        stateStore: ClientStateStore,
        allowInsecureLoopback: Bool = false,
        persistMessageSession: Bool = false,
        provisionDeliveryRoutes: Bool = false
    ) throws {
        guard !provisionDeliveryRoutes || persistMessageSession else { throw Failure.routingRequiresMessageSession }
        guard client.endpoint.useTLS || (allowInsecureLoopback && ["127.0.0.1", "::1"].contains(client.endpoint.host)) else {
            throw Failure.insecureRelay
        }
        if provisionDeliveryRoutes, !(try client.endpoint.isStructurallyValidRelationshipRouteEndpointV2Throwing) {
            throw Failure.insecureRelay
        }
        let localKey = role == .initiator ? initiatorAuthorityKey : responderAuthorityKey
        guard authority.algorithm == .mlDsa87, endpoint.algorithm == .mlDsa87,
              authority.publicKeyData == localKey,
              endpoint.publicKeyData != initiatorAuthorityKey,
              endpoint.publicKeyData != responderAuthorityKey else {
            throw Failure.invalidLocalIdentity
        }
        let now = Date().timeIntervalSince1970
        guard now >= 0 else { throw Failure.expired }
        let verified = try DirectV5Invitation.authenticateWithExpiry(
            invitation, expectedDigest: expectedDigest, initiatorAuthorityKey: initiatorAuthorityKey,
            responderAuthorityKey: responderAuthorityKey, now: UInt64(now)
        )
        carrier = try DirectV5RelayCarrier(
            invitationDigest: verified.context.invitationDigest, expiresAt: verified.expiresAt,
            secret: carrierSecret, role: role
        )
        expiresAt = Date(timeIntervalSince1970: TimeInterval(verified.expiresAt))
        context = verified.context
        self.role = role
        self.authority = authority
        self.endpoint = endpoint
        self.client = client
        self.stateStore = stateStore
        self.persistMessageSession = persistMessageSession
        self.provisionDeliveryRoutes = provisionDeliveryRoutes
        self.allowInsecureLoopback = allowInsecureLoopback
    }

    /// Advances one step. The caller controls polling and retry backoff.
    /// Keep this actor for retry of an ambiguous relay response. A stopped
    /// process cannot restore a partially exchanged invitation.
    public func advance() async throws -> Progress {
        guard !advancing else { throw Failure.advanceInProgress }
        if case .complete(let result) = phase { return .authenticated(result) }
        try requireUsable()
        advancing = true
        defer { advancing = false }
        switch phase {
        case .unreserved: break
        default:
            try await stateStore.requireLiveDirectV5Reservation(context.invitationDigest)
            try requireUsable()
        }

        switch phase {
        case .unreserved:
            // Validate and reserve the anchored state before any signing or relay work.
            _ = try await stateStore.reserveDirectV5Bootstrap(context: context, role: role)
            phase = role == .initiator ? .prepareOffer : .receive(.offer)
        case .prepareOffer:
            let offer = try DirectV5Bootstrap.createOffer(context: context, authority: authority, endpoint: endpoint)
            phase = .register(Outbound(wire: .unsealed(.offer, offer.offer), next: .receive(.answer(offer.state))))
        case .register(let offer):
            try await sendEmpty(.registerRendezvousTransportV2(carrier.registrationRequest))
            phase = .send(offer)
        case .send(var outbound):
            let request: AppendRendezvousTransportV2Request
            switch outbound.wire {
            case .unsealed(let stage, let bytes):
                request = try carrier.seal(bytes, stage: stage)
                outbound.wire = .sealed(request)
                phase = .send(outbound)
            case .sealed(let sealed):
                request = sealed
            }
            if !outbound.accepted {
                try await sendEmpty(.appendRendezvousTransportV2(request))
                outbound.accepted = true
                phase = .send(outbound)
            }
            switch outbound.next {
            case .receive(let inbound): phase = .receive(inbound)
            case .complete(let result):
                if persistMessageSession {
                    try await stateStore.activateDirectV5MessagingSession(result, acceptedAppend: request)
                    try requireUsable()
                }
                return try beginDeliverySetup(result)
            }
        case .receive(let inbound):
            guard let wire = try await receive(inbound.stage) else { return .waiting(inbound.stage) }
            try process(wire, inbound: inbound)
        case .record(let result, var confirmationAppend):
            let receipt: DirectV5BootstrapJournal.Receipt
            if persistMessageSession {
                if let confirmation = result.outboundConfirmation, confirmationAppend == nil {
                    confirmationAppend = try carrier.seal(confirmation, stage: .confirmation)
                    phase = .record(result, confirmationAppend)
                }
                receipt = try await stateStore.stageDirectV5MessagingSession(
                    result,
                    session: DirectV5MessageSession.start(result, localEndpoint: endpoint),
                    confirmationAppend: confirmationAppend
                )
            } else {
                receipt = try await stateStore.recordDirectV5Bootstrap(result)
            }
            try requireUsable()
            if let confirmation = receipt.outboundConfirmation {
                let wire = confirmationAppend.map(OutboundWire.sealed) ?? .unsealed(.confirmation, confirmation)
                phase = .send(Outbound(wire: wire, next: .complete(result)))
            } else {
                return try beginDeliverySetup(result)
            }
        case .routing(let result, let exchange):
            switch try await exchange.advance() {
            case .advanced: break
            case .waiting: return .waitingForDeliveryRoutes
            case .authenticated(let completion):
                try requireUsable()
                try await stateStore.installDirectV5Routing(completion)
                try requireUsable()
                phase = .complete(result)
                return .authenticated(result)
            }
        case .complete(let result):
            return .authenticated(result)
        }
        return .advanced
    }

    private func beginDeliverySetup(_ result: DirectV5Bootstrap.AuthenticatedResult) throws -> Progress {
        guard provisionDeliveryRoutes else {
            phase = .complete(result)
            return .authenticated(result)
        }
        let exchange = try DirectV5RelayRouteExchange(
            session: DirectV5MessageSession.start(result, localEndpoint: endpoint),
            expiresAt: UInt64(expiresAt.timeIntervalSince1970),
            client: client,
            allowInsecureLoopback: allowInsecureLoopback
        )
        phase = .routing(result, exchange)
        return .advanced
    }

    private func process(_ wire: Data, inbound: Inbound) throws {
        switch inbound {
        case .offer:
            let answer = try DirectV5Bootstrap.answerOffer(wire, context: context, authority: authority, endpoint: endpoint)
            phase = .send(Outbound(wire: .unsealed(.answer, answer.answer), next: .receive(.finish(answer.state))))
        case .answer(let pending):
            let finish = try pending.finishOffer(wire)
            phase = .send(Outbound(wire: .unsealed(.finish, finish.finish), next: .receive(.confirmation(finish.state))))
        case .finish(let pending):
            phase = .record(try pending.confirmFinish(wire).result, nil)
        case .confirmation(let pending):
            phase = .record(try pending.acceptConfirmation(wire), nil)
        }
    }

    private func sendEmpty(_ request: RelayRequest) async throws {
        let response = try await client.send(request, timeout: requestTimeout())
        try requireUsable()
        try validateSuccess(response)
        guard case .empty? = response.successBody else { throw Failure.invalidRelayResponse }
    }

    private func receive(_ stage: DirectV5RelayCarrier.Stage) async throws -> Data? {
        let request = try carrier.syncRequest(stage: stage)
        let response = try await client.send(.syncRendezvousTransportV2(request), timeout: requestTimeout())
        try requireUsable()
        if stage == .offer, response.status != .success, response.error?.code == .notFound { return nil }
        try validateSuccess(response)
        guard case .rendezvousSync(let batch)? = response.successBody, !batch.hasMore else {
            throw Failure.invalidRelayResponse
        }
        if batch.frames.isEmpty {
            guard batch.nextSequence == request.afterSequence, batch.highWatermark == request.afterSequence else {
                throw Failure.invalidRelayResponse
            }
            return nil
        }
        guard batch.frames.count == 1, let frame = batch.frames.first,
              batch.nextSequence == request.afterSequence + 1, batch.highWatermark == batch.nextSequence else {
            throw Failure.invalidRelayResponse
        }
        return try carrier.open(frame, stage: stage)
    }

    private func validateSuccess(_ response: RelayResponse) throws {
        guard response.status == .success else {
            throw Failure.relayRejected(code: response.error?.code, retryable: response.error?.retryable == true)
        }
    }

    private func requireUsable() throws {
        try Task.checkCancellation()
        guard Date() < expiresAt else { throw Failure.expired }
    }

    private func requestTimeout() throws -> TimeInterval {
        let remaining = expiresAt.timeIntervalSinceNow
        guard remaining >= 0.1 else { throw Failure.expired }
        return min(remaining, client.policy.timeout)
    }
}
