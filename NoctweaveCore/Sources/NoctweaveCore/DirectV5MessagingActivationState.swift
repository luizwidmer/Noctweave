import CryptoKit
import Foundation

public enum DirectV5MessagingActivationError: Error, Equatable, Sendable {
    case liveReservationRequired
    case invalidSnapshot
    case invalidConfirmationAppend
    case conflictingActivation
    case conflictingRouting
    case capacityExceeded
    case unauthorizedMutation
}

/// Local encrypted activation records, each tied to a receipt in the same anchored aggregate.
struct DirectV5MessagingActivationState: Codable, Equatable, Sendable, CustomDebugStringConvertible, CustomReflectable {
    private static let maximumSessions = DirectV5BootstrapJournal.maximumEntries
    private static let digestBytes = 48

    enum Status: String, Codable, Sendable {
        case awaitingConfirmationPublication
        case active
    }

    struct Entry: Codable, Equatable, Sendable {
        static let maximumAbandonedRecoveries = 32

        let invitationDigest: Data
        let confirmationAppendDigest: Data?
        var status: Status
        var snapshot: Snapshot
        var routing: Routing? = nil
        var ownerPersonaID: UUID? = nil
        var delivery: DirectV5DeliveryState? = nil
        var leaseMaintenance: DirectV5RouteLeaseMaintenance? = nil
        var recovery: RecoveryReservation? = nil
        var completedRecovery: CompletedRecovery? = nil
        var abandonedRecoveries: [AbandonedRecovery] = []

        fileprivate enum CodingKeys: String, CodingKey, CaseIterable {
            case invitationDigest, confirmationAppendDigest, status, snapshot, routing, ownerPersonaID, delivery, leaseMaintenance
            case recovery, completedRecovery, abandonedRecoveries
        }

        var isStructurallyValid: Bool {
            guard invitationDigest.count == digestBytes, snapshot.isStructurallyValid,
                  routing.map({ status == .active && $0.isStructurallyValid }) != false else { return false }
            if let leaseMaintenance {
                guard ownerPersonaID != nil, let routing,
                      leaseMaintenance.isValid(for: routing) else { return false }
            }
            if let delivery {
                guard ownerPersonaID != nil, let routing,
                      delivery.isStructurallyValid(snapshot: snapshot, routing: routing, replacementRequired: replacementRequired) else { return false }
            } else {
                guard snapshot.isInitial, routing?.isInitial != false else { return false }
            }
            if let completedRecovery {
                guard ownerPersonaID != nil, let routing, completedRecovery.isValid(for: routing),
                      !replacementRequired || (routing.isInitial && leaseMaintenance == nil) else { return false }
            }
            if let recovery {
                guard ownerPersonaID != nil, recovery.isValid(for: self) else { return false }
            }
            if !abandonedRecoveries.isEmpty {
                guard status == .active, ownerPersonaID != nil, routing != nil,
                      abandonedRecoveries.count <= Self.maximumAbandonedRecoveries else { return false }
                let nextGeneration = completedRecoveryGeneration + 1
                var digests = Set([invitationDigest, recovery?.invitationDigest, completedRecovery?.invitationDigest].compactMap { $0 })
                var previousGeneration: UInt64 = 0
                for abandoned in abandonedRecoveries {
                    guard abandoned.isStructurallyValid, abandoned.generation >= previousGeneration,
                          abandoned.generation <= nextGeneration,
                          digests.insert(abandoned.invitationDigest).inserted else { return false }
                    previousGeneration = abandoned.generation
                }
            }
            switch snapshot.role {
            case .initiator: return status == .active && confirmationAppendDigest == nil
            case .responder: return confirmationAppendDigest?.count == digestBytes
            }
        }

        func recoveryContext(relay: RelayEndpoint) throws -> DirectV5RouteRecovery.Context {
            guard let routing else { throw DirectV5Delivery.Failure.sessionUnavailable }
            guard relay == routing.localReceiveRoute.relay, relay == routing.peerSendRoute.relay else {
                throw DirectV5RouteRecovery.Failure.invalidContext
            }
            return try boundRecoveryContext(routing: routing, relay: relay)
        }

        func recoveryEligibility(at now: Date) -> DirectV5RouteRecovery.Eligibility {
            if hasRetentionLoss { return .retentionLoss }
            return bothRoutesHaveExpired(at: now) ? .expiredRoutes : .peerInvitationOnly
        }

        var replacementRequired: Bool { completedRecovery?.requiresReplacement == true }

        func bothRoutesHaveExpired(at now: Date) -> Bool {
            if replacementRequired { return true }
            guard let routing else { return false }
            return routing.localReceiveRoute.route.lease.expiresAt <= now && routing.peerSendRoute.expiresAt <= now
        }

        var hasRetentionLoss: Bool {
            guard let local = routing?.localReceiveRoute, let gap = local.gapState else { return false }
            return gap.reason == .retentionExpired && gap.expectedSequence == local.committedSequence
                && gap.observedSequence == gap.retentionFloorSequence
                && gap.retentionFloorSequence > local.committedSequence
        }

        // Historical preview reservations remain readable even if they named a different relay.
        fileprivate func boundRecoveryContext(routing: Routing, relay: RelayEndpoint) throws -> DirectV5RouteRecovery.Context {
            let generation = completedRecoveryGeneration
            guard generation < DirectV5MessageSession.maximumCounter + 1 else { throw DirectV5Delivery.Failure.capacityExceeded }
            let local = routing.localReceiveRoute.route.routeID
            let peer = routing.peerSendRoute.routeID
            return DirectV5RouteRecovery.Context(
                recoveryGeneration: generation + 1, relay: relay,
                initiatorPreviousRouteID: snapshot.role == .initiator ? local : peer,
                responderPreviousRouteID: snapshot.role == .responder ? local : peer
            )
        }

        private var completedRecoveryGeneration: UInt64 {
            completedRecovery?.context.recoveryGeneration ?? 0
        }

        var hasAbandonedRecoveryPendingRetry: Bool {
            (abandonedRecoveries.last?.generation ?? 0) > completedRecoveryGeneration
        }

        var usedRouteIDs: [OpaqueReceiveRouteIDV2] {
            (routing?.routeIDs ?? []) + (completedRecovery?.retiredRouteIDs ?? []) + (recovery?.freshRouteIDs ?? [])
                + abandonedRecoveries.flatMap(\.freshRouteIDs)
        }
    }

    struct AbandonedRecovery: Codable, Equatable, @unchecked Sendable, CustomReflectable {
        let generation: UInt64
        let invitationDigest: Data
        let freshRouteIDs: [OpaqueReceiveRouteIDV2]
        let localProof: Data?

        private enum CodingKeys: String, CodingKey, CaseIterable {
            case generation, invitationDigest, freshRouteIDs, localProof
        }

        init(reservation: RecoveryReservation, localProof: Data?) {
            generation = reservation.context.recoveryGeneration
            invitationDigest = reservation.invitationDigest
            freshRouteIDs = reservation.freshRouteIDs
            self.localProof = localProof
        }

        init(from decoder: Decoder) throws {
            let container = try strictClientStateContainer(
                decoder, keyedBy: CodingKeys.self, description: "Direct v5 abandoned recovery", optionalKeys: [.localProof]
            )
            generation = try container.decode(UInt64.self, forKey: .generation)
            invitationDigest = try container.decode(Data.self, forKey: .invitationDigest)
            freshRouteIDs = try container.decode([OpaqueReceiveRouteIDV2].self, forKey: .freshRouteIDs)
            localProof = container.contains(.localProof) ? try container.decode(Data.self, forKey: .localProof) : nil
            try requireValidClientStateDecoding(
                isStructurallyValid, key: .invitationDigest, container: container, description: "Invalid abandoned Direct v5 recovery"
            )
        }

        var isStructurallyValid: Bool {
            (1...(DirectV5MessageSession.maximumCounter + 1)).contains(generation)
                && invitationDigest.count == digestBytes && freshRouteIDs.count == 2
                && Set(freshRouteIDs).count == 2 && freshRouteIDs.allSatisfy(\.isStructurallyValid)
                && localProof.map(RecoveryReservation.validWire) != false
        }

        var customMirror: Mirror { Mirror(self, children: [:], displayStyle: .struct) }
    }

    struct RecoveryReservation: Codable, Equatable, @unchecked Sendable, CustomReflectable {
        struct LocalGrant: Codable, Equatable {
            let localRoute: LocalOpaqueReceiveRouteV2
            let wire: Data
            let append: AppendRendezvousTransportV2Request
            var published = false
        }

        struct Readiness: Codable, Equatable {
            let pairDigest: Data
            let initiatorGrantWire: Data
            let responderGrantWire: Data
            let localReadyWire: Data
            let append: AppendRendezvousTransportV2Request
            var published = false
            var peerReadyWire: Data?
        }

        struct Continuation: Codable, Equatable {
            let pairDigest: Data
            let initiatorGrantWire: Data
            let responderGrantWire: Data
            let localReadyWire: Data
            var peerReadyWire: Data?
            var localReadyReceiptWire: Data?
            var peerReadyReceiptWire: Data?
            var observedExpiredPair: Bool? = nil

            var isStructurallyValid: Bool {
                pairDigest.count == digestBytes
                    && [initiatorGrantWire, responderGrantWire, localReadyWire].allSatisfy(RecoveryReservation.validWire)
                    && initiatorGrantWire != responderGrantWire
                    && peerReadyWire.map { RecoveryReservation.validWire($0) && $0 != localReadyWire } != false
                    && localReadyReceiptWire.map { peerReadyWire != nil && RecoveryReservation.validWire($0) } != false
                    && peerReadyReceiptWire.map(RecoveryReservation.validWire) != false
                    && observedExpiredPair != false
            }
        }

        let context: DirectV5RouteRecovery.Context
        let invitationWire: Data
        let invitationDigest: Data
        let invitationSender: DirectV5Bootstrap.Role
        let expiresAt: UInt64
        let freshRouteIDs: [OpaqueReceiveRouteIDV2]
        let localCheckpoint: DirectV5DeliveryReceipt.Checkpoint?
        var carrierRegistered = false
        var provisioning: DirectV5RelayRouteExchange.PreparedRoute?
        var localGrant: LocalGrant?
        var readiness: Readiness?
        var continuation: Continuation?

        init(invitation: DirectV5RouteRecovery.Invitation, localCheckpoint: DirectV5DeliveryReceipt.Checkpoint?) {
            context = invitation.context
            invitationWire = invitation.wire
            invitationDigest = invitation.digest
            invitationSender = invitation.sender
            expiresAt = invitation.expiresAt
            freshRouteIDs = [invitation.routeID(for: .initiator), invitation.routeID(for: .responder)]
            self.localCheckpoint = localCheckpoint
        }

        func isValid(for entry: Entry) -> Bool {
            guard entry.status == .active, let routing = entry.routing,
                  (try? entry.boundRecoveryContext(routing: routing, relay: context.relay)) == context,
                  (try? context.validate(allowInsecureLoopback: true)) != nil,
                  Self.validWire(invitationWire), Data(SHA384.hash(data: invitationWire)) == invitationDigest,
                  expiresAt > 0, freshRouteIDs.count == 2, Set(freshRouteIDs).count == 2,
                  freshRouteIDs.allSatisfy(\.isStructurallyValid),
                  localCheckpoint?.isStructurallyValid != false,
                  entry.snapshot.receiveCounter == (localCheckpoint.map { $0.counter + 1 } ?? 0),
                  entry.delivery?.receipts.latestInbound == localCheckpoint else { return false }
            if let provisioning {
                let request = provisioning.request.request
                guard carrierRegistered, provisioning.request.isStructurallyValid,
                      request.routeID == freshRouteIDs[entry.snapshot.role == .initiator ? 0 : 1],
                      provisioning.capabilities.routeID == request.routeID,
                      provisioning.capabilities.renewCapability == provisioning.request.renewCapability,
                      provisioning.payloadKey.isStructurallyValid else { return false }
            }
            if let localGrant {
                guard let provisioning,
                      (try? DirectV5RelayRouteExchange.acceptCreatedRoute(
                          localGrant.localRoute.route, prepared: provisioning, relay: context.relay
                      )) == localGrant.localRoute,
                      Self.validWire(localGrant.wire), localGrant.append.isStructurallyValid,
                      localGrant.append.frame.sequence == 1 else { return false }
            }
            if let readiness {
                guard let localGrant, localGrant.published, readiness.pairDigest.count == digestBytes,
                      Self.validWire(readiness.initiatorGrantWire), Self.validWire(readiness.responderGrantWire),
                      (entry.snapshot.role == .initiator ? readiness.initiatorGrantWire : readiness.responderGrantWire) == localGrant.wire,
                      Self.validWire(readiness.localReadyWire), readiness.append.isStructurallyValid,
                      readiness.append.frame.sequence == 2,
                      readiness.peerReadyWire.map(Self.validWire) ?? true else { return false }
            }
            if let continuation {
                guard let localGrant, continuation.isStructurallyValid,
                      (entry.snapshot.role == .initiator ? continuation.initiatorGrantWire : continuation.responderGrantWire) == localGrant.wire else { return false }
                if let readiness {
                    guard readiness.pairDigest == continuation.pairDigest,
                          readiness.initiatorGrantWire == continuation.initiatorGrantWire,
                          readiness.responderGrantWire == continuation.responderGrantWire,
                          readiness.localReadyWire == continuation.localReadyWire,
                          readiness.peerReadyWire.map({ $0 == continuation.peerReadyWire }) != false else { return false }
                }
            }
            return true
        }

        static func validWire(_ wire: Data) -> Bool { (1...8_192).contains(wire.count) }
        var customMirror: Mirror { Mirror(self, children: [:], displayStyle: .struct) }
    }

    struct CompletedRecovery: Codable, Equatable, @unchecked Sendable, CustomReflectable {
        struct ContinuationProof: Codable, Equatable {
            let invitationWire: Data
            let invitationSender: DirectV5Bootstrap.Role
            let invitationExpiresAt: UInt64
            let initiatorGrantWire: Data
            let responderGrantWire: Data
            var localReadyReceiptWire: Data?
            var peerReadyReceiptWire: Data?

            func isValid(invitationDigest: Data) -> Bool {
                [invitationWire, initiatorGrantWire, responderGrantWire].allSatisfy(RecoveryReservation.validWire)
                    && Data(SHA384.hash(data: invitationWire)) == invitationDigest && invitationExpiresAt > 0
                    && initiatorGrantWire != responderGrantWire
                    && localReadyReceiptWire.map(RecoveryReservation.validWire) != false
                    && peerReadyReceiptWire.map { localReadyReceiptWire != nil && RecoveryReservation.validWire($0) } != false
            }
        }

        let context: DirectV5RouteRecovery.Context
        let invitationDigest: Data
        let pairDigest: Data
        let localReadyWire: Data
        let peerReadyWire: Data
        let retiredRouteIDs: [OpaqueReceiveRouteIDV2]
        var continuationProof: ContinuationProof? = nil
        var requiresReplacement: Bool? = nil

        func isValid(for routing: Routing) -> Bool {
            (try? context.validate(allowInsecureLoopback: true)) != nil && routing.localReceiveRoute.relay == context.relay
                && invitationDigest.count == digestBytes && pairDigest.count == digestBytes
                && RecoveryReservation.validWire(localReadyWire) && RecoveryReservation.validWire(peerReadyWire)
                && localReadyWire != peerReadyWire && retiredRouteIDs.count.isMultiple(of: 2)
                && UInt64(retiredRouteIDs.count / 2) == context.recoveryGeneration
                && retiredRouteIDs.allSatisfy(\.isStructurallyValid)
                && retiredRouteIDs.suffix(2).elementsEqual([context.initiatorPreviousRouteID, context.responderPreviousRouteID])
                && continuationProof.map { $0.isValid(invitationDigest: invitationDigest) } != false
                && (requiresReplacement == nil || (requiresReplacement == true
                    && continuationProof?.localReadyReceiptWire != nil && continuationProof?.peerReadyReceiptWire != nil))
        }

        var customMirror: Mirror { Mirror(self, children: [:], displayStyle: .struct) }
    }

    struct ContinuationMaterial: @unchecked Sendable, CustomReflectable {
        let session: DirectV5MessageSession.State
        let context: DirectV5RouteRecovery.Context
        let invitationWire: Data
        let invitationDigest: Data
        let invitationSender: DirectV5Bootstrap.Role
        let expiresAt: UInt64
        let localGrantWire: Data
        let initiatorGrantWire: Data?
        let responderGrantWire: Data?
        let localReadyWire: Data?
        let peerReadyWire: Data?
        let localReadyReceiptWire: Data?
        let isInstalled: Bool

        var customMirror: Mirror { Mirror(self, children: [:], displayStyle: .struct) }
    }

    // Both route descriptors are value types containing only value-semantic fields.
    struct Routing: Codable, Equatable, @unchecked Sendable, CustomReflectable {
        var localReceiveRoute: LocalOpaqueReceiveRouteV2
        var peerSendRoute: OpaqueSendRouteV2
        var peerLeaseControlDigest: Data? = nil

        private enum CodingKeys: String, CodingKey, CaseIterable {
            case localReceiveRoute, peerSendRoute, peerLeaseControlDigest
        }

        init(localReceiveRoute: LocalOpaqueReceiveRouteV2, peerSendRoute: OpaqueSendRouteV2) {
            self.localReceiveRoute = localReceiveRoute
            self.peerSendRoute = peerSendRoute
        }

        init(from decoder: Decoder) throws {
            let container = try strictClientStateContainer(
                decoder, keyedBy: CodingKeys.self, description: "Direct v5 routing", optionalKeys: [.peerLeaseControlDigest]
            )
            localReceiveRoute = try container.decode(LocalOpaqueReceiveRouteV2.self, forKey: .localReceiveRoute)
            peerSendRoute = try container.decode(OpaqueSendRouteV2.self, forKey: .peerSendRoute)
            if container.contains(.peerLeaseControlDigest) {
                peerLeaseControlDigest = try container.decode(Data.self, forKey: .peerLeaseControlDigest)
            }
        }

        var isStructurallyValid: Bool {
            localReceiveRoute.isStructurallyValid && peerSendRoute.isStructurallyValid
                && localReceiveRoute.relay == peerSendRoute.relay
                && DirectV5RelayRouteExchange.credentialsAreDisjoint(local: localReceiveRoute, peer: peerSendRoute)
                && localReceiveRoute.route.status == .active && peerSendRoute.state == .active
                && (peerSendRoute.routeRevision == 0 ? peerLeaseControlDigest == nil : peerLeaseControlDigest?.count == digestBytes)
        }

        var isInitial: Bool {
            localReceiveRoute.route.lease.renewalSequence == 0 && peerSendRoute.routeRevision == 0
                && localReceiveRoute.committedCursor == nil && localReceiveRoute.committedSequence == 0
                && localReceiveRoute.gapState == nil && localReceiveRoute.reassembler == .empty
        }

        var routeIDs: [OpaqueReceiveRouteIDV2] { [localReceiveRoute.route.routeID, peerSendRoute.routeID] }
        var customMirror: Mirror { Mirror(self, children: [:], displayStyle: .struct) }
    }

    struct Snapshot: Codable, Equatable, Sendable, CustomDebugStringConvertible, CustomReflectable {
        let version: Int
        let profile: String
        let generation: Int
        let role: DirectV5Bootstrap.Role
        let relationshipId: UUID
        let conversationId: UUID
        let transcriptHash: Data
        let initiatorEndpointKey: Data
        let responderEndpointKey: Data
        let localEndpointSecretKey: Data
        var sendChain: Data
        var receiveChain: Data
        var sendCounter: UInt64
        var receiveCounter: UInt64

        fileprivate enum CodingKeys: String, CodingKey, CaseIterable {
            case version, profile, generation, role, relationshipId, conversationId, transcriptHash
            case initiatorEndpointKey, responderEndpointKey, localEndpointSecretKey
            case sendChain, receiveChain, sendCounter, receiveCounter
        }

        var isStructurallyValid: Bool {
            version == 5
                && profile == DirectV5Bootstrap.profile
                && generation == DirectV5Bootstrap.generation
                && relationshipId != conversationId
                && transcriptHash.count == digestBytes
                && initiatorEndpointKey.count == 2592
                && responderEndpointKey.count == 2592
                && initiatorEndpointKey != responderEndpointKey
                && localEndpointSecretKey.count == 4896
                && sendChain.count == 48
                && receiveChain.count == 48
                && sendChain != receiveChain
                && sendCounter <= DirectV5MessageSession.maximumCounter + 1
                && receiveCounter <= DirectV5MessageSession.maximumCounter + 1
        }

        var isInitial: Bool { sendCounter == 0 && receiveCounter == 0 }

        func attachmentBinding(sender: DirectV5Bootstrap.Role) -> DirectV5Attachment.Binding {
            .init(relationshipId: relationshipId, conversationId: conversationId, transcriptHash: transcriptHash, sender: sender)
        }

        var debugDescription: String { "DirectV5MessagingActivationState.Snapshot(<redacted>)" }
        var customMirror: Mirror { Mirror(self, children: [:], displayStyle: .struct) }
    }

    private(set) var sessions: [Entry] = []
    var isEmpty: Bool { sessions.isEmpty }
    var debugDescription: String { "DirectV5MessagingActivationState(<redacted>)" }
    var customMirror: Mirror { Mirror(self, children: [:], displayStyle: .struct) }

    private enum CodingKeys: String, CodingKey, CaseIterable {
        case sessions
    }

    init() {}

    init(from decoder: Decoder) throws {
        let container = try strictClientStateContainer(decoder, keyedBy: CodingKeys.self, description: "Direct v5 messaging state")
        sessions = try container.decode([Entry].self, forKey: .sessions)
        try requireValidClientStateDecoding(
            sessions.count <= Self.maximumSessions,
            key: .sessions,
            container: container,
            description: "Invalid Direct v5 messaging session count"
        )
    }

    func isStructurallyValid(for journal: DirectV5BootstrapJournal, personaIDs: Set<UUID>) -> Bool {
        guard sessions.count <= Self.maximumSessions else { return false }
        var invitations = Set<Data>()
        var routeIDs = Set<OpaqueReceiveRouteIDV2>()
        for entry in sessions {
            let snapshot = entry.snapshot
            guard entry.isStructurallyValid,
                  entry.ownerPersonaID.map(personaIDs.contains) != false,
                  invitations.insert(entry.invitationDigest).inserted,
                  let recorded = journal.entries.first(where: { $0.reservation.invitationDigest == entry.invitationDigest }),
                  let receipt = recorded.receipt,
                  snapshot.role == recorded.reservation.role,
                  snapshot.relationshipId == recorded.reservation.relationshipID,
                  snapshot.conversationId == recorded.reservation.conversationID,
                  snapshot.transcriptHash == receipt.transcriptHash,
                  snapshot.profile == receipt.profile,
                  snapshot.generation == receipt.generation else { return false }
            if !entry.usedRouteIDs.allSatisfy({ routeIDs.insert($0).inserted }) {
                return false
            }
        }
        return true
    }

    mutating func stage(
        snapshot: Snapshot, invitationDigest: Data, confirmationAppendDigest: Data?, ownerPersonaID: UUID
    ) throws {
        let entry = Entry(
            invitationDigest: invitationDigest,
            confirmationAppendDigest: confirmationAppendDigest,
            status: snapshot.role == .initiator ? .active : .awaitingConfirmationPublication,
            snapshot: snapshot,
            ownerPersonaID: ownerPersonaID
        )
        guard snapshot.isInitial, entry.isStructurallyValid else { throw DirectV5MessagingActivationError.invalidSnapshot }
        if let existing = sessions.first(where: { $0.invitationDigest == invitationDigest }) {
            guard existing.snapshot == snapshot, existing.confirmationAppendDigest == confirmationAppendDigest,
                  existing.ownerPersonaID == ownerPersonaID else {
                throw DirectV5MessagingActivationError.conflictingActivation
            }
            return
        }
        guard sessions.count < Self.maximumSessions else { throw DirectV5MessagingActivationError.capacityExceeded }
        sessions.append(entry)
    }

    mutating func activate(invitationDigest: Data, confirmationAppendDigest: Data) throws {
        guard let index = sessions.firstIndex(where: { $0.invitationDigest == invitationDigest }),
              sessions[index].snapshot.role == .responder,
              sessions[index].confirmationAppendDigest == confirmationAppendDigest else {
            throw DirectV5MessagingActivationError.conflictingActivation
        }
        sessions[index].status = .active
    }

    mutating func installRouting(
        _ completion: DirectV5RelayRouteExchange.Completion,
        legacyRouteIDs: Set<OpaqueReceiveRouteIDV2>
    ) throws {
        guard let index = sessions.firstIndex(where: { $0.invitationDigest == completion.invitationDigest }),
              sessions[index].status == .active, sessions[index].ownerPersonaID != nil else {
            throw DirectV5MessagingActivationError.conflictingRouting
        }
        let snapshot = sessions[index].snapshot
        guard snapshot.role == completion.role, snapshot.relationshipId == completion.relationshipID,
              snapshot.conversationId == completion.conversationID, snapshot.transcriptHash == completion.transcriptHash else {
            throw DirectV5MessagingActivationError.conflictingRouting
        }
        let routing = Routing(localReceiveRoute: completion.localReceiveRoute, peerSendRoute: completion.peerSendRoute)
        guard routing.isStructurallyValid, routing.isInitial else { throw DirectV5MessagingActivationError.conflictingRouting }
        if let existing = sessions[index].routing {
            guard existing == routing else { throw DirectV5MessagingActivationError.conflictingRouting }
            return
        }
        let now = Date()
        let localLease = routing.localReceiveRoute.route.lease
        let installedRouteIDs = Set(sessions.flatMap(\.usedRouteIDs)).union(legacyRouteIDs)
        guard localLease.issuedAt <= now, now < localLease.expiresAt, routing.peerSendRoute.isUsable(at: now),
              installedRouteIDs.isDisjoint(with: routing.routeIDs) else {
            throw DirectV5MessagingActivationError.conflictingRouting
        }
        sessions[index].routing = routing
    }

    mutating func replaceDeliveryEntry(_ entry: Entry, at index: Int) {
        sessions[index] = entry
    }

    mutating func removeSessions(ownedBy personaID: UUID) {
        sessions.removeAll { $0.ownerPersonaID == personaID }
    }

    static func confirmationDigest(_ append: AppendRendezvousTransportV2Request) throws -> Data {
        guard append.isStructurallyValid,
              append.frame.sequence == DirectV5RelayCarrier.Stage.confirmation.sequence,
              append.frame.ciphertext.count == DirectV5RelayCarrier.ciphertextBytes else {
            throw DirectV5MessagingActivationError.invalidConfirmationAppend
        }
        return try Data(SHA384.hash(data: NoctweaveCanonicalJSON.encode(append)))
    }
}

extension DirectV5MessagingActivationState.Entry {
    init(from decoder: Decoder) throws {
        let container = try strictClientStateContainer(
            decoder, keyedBy: CodingKeys.self, description: "Direct v5 messaging entry",
            optionalKeys: [.routing, .ownerPersonaID, .delivery, .leaseMaintenance, .recovery, .completedRecovery, .abandonedRecoveries]
        )
        invitationDigest = try container.decode(Data.self, forKey: .invitationDigest)
        confirmationAppendDigest = try container.decodeIfPresent(Data.self, forKey: .confirmationAppendDigest)
        status = try container.decode(DirectV5MessagingActivationState.Status.self, forKey: .status)
        snapshot = try container.decode(DirectV5MessagingActivationState.Snapshot.self, forKey: .snapshot)
        if container.contains(.routing) {
            routing = try container.decode(DirectV5MessagingActivationState.Routing.self, forKey: .routing)
        }
        if container.contains(.ownerPersonaID) {
            ownerPersonaID = try container.decode(UUID.self, forKey: .ownerPersonaID)
        }
        if container.contains(.delivery) {
            delivery = try container.decode(DirectV5DeliveryState.self, forKey: .delivery)
        }
        if container.contains(.leaseMaintenance) {
            leaseMaintenance = try container.decode(DirectV5RouteLeaseMaintenance.self, forKey: .leaseMaintenance)
        }
        if container.contains(.recovery) {
            recovery = try container.decode(DirectV5MessagingActivationState.RecoveryReservation.self, forKey: .recovery)
        }
        if container.contains(.completedRecovery) {
            completedRecovery = try container.decode(DirectV5MessagingActivationState.CompletedRecovery.self, forKey: .completedRecovery)
        }
        if container.contains(.abandonedRecoveries) {
            abandonedRecoveries = try container.decode([DirectV5MessagingActivationState.AbandonedRecovery].self, forKey: .abandonedRecoveries)
        }
        try requireValidClientStateDecoding(
            isStructurallyValid, key: .snapshot, container: container, description: "Invalid Direct v5 messaging entry"
        )
    }

    func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(invitationDigest, forKey: .invitationDigest)
        try container.encode(confirmationAppendDigest, forKey: .confirmationAppendDigest)
        try container.encode(status, forKey: .status)
        try container.encode(snapshot, forKey: .snapshot)
        try container.encodeIfPresent(routing, forKey: .routing)
        try container.encodeIfPresent(ownerPersonaID, forKey: .ownerPersonaID)
        try container.encodeIfPresent(delivery, forKey: .delivery)
        try container.encodeIfPresent(leaseMaintenance, forKey: .leaseMaintenance)
        try container.encodeIfPresent(recovery, forKey: .recovery)
        try container.encodeIfPresent(completedRecovery, forKey: .completedRecovery)
        if !abandonedRecoveries.isEmpty {
            try container.encode(abandonedRecoveries, forKey: .abandonedRecoveries)
        }
    }
}

extension DirectV5MessagingActivationState.Snapshot {
    init(from decoder: Decoder) throws {
        let container = try strictClientStateContainer(decoder, keyedBy: CodingKeys.self, description: "Direct v5 session snapshot")
        version = try container.decode(Int.self, forKey: .version)
        profile = try container.decode(String.self, forKey: .profile)
        generation = try container.decode(Int.self, forKey: .generation)
        role = try container.decode(DirectV5Bootstrap.Role.self, forKey: .role)
        relationshipId = try container.decode(UUID.self, forKey: .relationshipId)
        conversationId = try container.decode(UUID.self, forKey: .conversationId)
        transcriptHash = try container.decode(Data.self, forKey: .transcriptHash)
        initiatorEndpointKey = try container.decode(Data.self, forKey: .initiatorEndpointKey)
        responderEndpointKey = try container.decode(Data.self, forKey: .responderEndpointKey)
        localEndpointSecretKey = try container.decode(Data.self, forKey: .localEndpointSecretKey)
        sendChain = try container.decode(Data.self, forKey: .sendChain)
        receiveChain = try container.decode(Data.self, forKey: .receiveChain)
        sendCounter = try container.decode(UInt64.self, forKey: .sendCounter)
        receiveCounter = try container.decode(UInt64.self, forKey: .receiveCounter)
        try requireValidClientStateDecoding(
            isStructurallyValid, key: .transcriptHash, container: container, description: "Invalid Direct v5 session snapshot"
        )
    }
}
