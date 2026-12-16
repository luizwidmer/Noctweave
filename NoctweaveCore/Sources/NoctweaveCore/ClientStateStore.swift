import Foundation
import CryptoKit
#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif

public enum ClientStateStoreError: Error, Equatable, Sendable {
    case encryptionFailed
    case insecureProtectionUnavailable
    case stateTooLarge
    case rollbackAnchorUnavailable
    case rollbackDetected
    case concurrentUpdate
    case storageUnavailable
}

public enum ClientStateStoreProtection: Equatable, Sendable {
    case encrypted
    case insecurePlaintextForTesting
}

/// Durable local client state with authenticated encryption and state-file
/// rollback detection under an independently durable anchor assumption.
///
/// The rollback anchor is local storage authority only. It is intentionally not
/// part of any persona, relationship, route, group, relay, or wire object. Apple
/// hosts use an independent, non-synchronizing Keychain record by default; it
/// is not represented as a hardware monotonic counter and a full Keychain or
/// system rollback is outside this guarantee. Other hosts must supply an
/// independently protected atomic anchor store; encrypted mode fails closed
/// when none is available.
public actor ClientStateStore {
    public static let maximumPlaintextBytes = 64 * 1024 * 1024
    public static let maximumStoredBytes = 96 * 1024 * 1024
    static let secureStorageService = "org.noctweave.securestorage"

    fileprivate static let envelopeVersion = 1
    private static let stateAADDomain = Data("noctweave.client-state.aad.v1\0".utf8)
    private static let stateDigestDomain = Data("noctweave.client-state.digest.v1\0".utf8)
    private static let erasedStateDigestDomain = Data(
        "noctweave.client-state.erased.v1\0".utf8
    )
    private static let stableScopeDomain = Data(
        "noctweave.client-state.scope.v2\0".utf8
    )
    private static let stableAnchorAccountDomain = Data(
        "noctweave.client-state.anchor.v2\0".utf8
    )
    private static let legacyAnchorAccountDomain = Data(
        "noctweave.client-state.anchor.v1\0".utf8
    )

    private let fileURL: URL
    private let pendingFileURL: URL
    private let lockFileURL: URL
    private let storeScopeDigest: Data
    private let protection: ClientStateStoreProtection
    private var suppliedEncryptionKey: SymmetricKey?
    private let usesSuppliedEncryptionKey: Bool
    private var encryptionMaterialDestroyed = false
    private var writesSuspended = false
    private var liveDirectV5Reservations: [Data: UUID] = [:]
    private let rollbackAnchorStore: (any ClientStateRollbackAnchorStore)?
    private let legacyStoreScopeDigest: Data?
    private let legacyRollbackAnchorStore: (any ClientStateRollbackAnchorStore)?
    private let usesDataProtectionKeychain: Bool
    private let encryptionKeyAccount: String
    private let keyProvider: SecureStorageKeyProvider

    /// Creates a durable client-state store.
    ///
    /// `storageScopeIdentifier` must be a stable, installation-independent ID
    /// for stores whose container path can move (for example during an Apple
    /// app update). Once deployed, never change it for that logical store. The
    /// optional legacy anchor lets non-Apple hosts migrate an older path-bound
    /// store; Apple hosts discover the matching legacy Keychain anchor
    /// automatically while it is still addressable.
    public init(
        fileURL: URL,
        protection: ClientStateStoreProtection = .encrypted,
        encryptionKey: SymmetricKey? = nil,
        rollbackAnchorStore: (any ClientStateRollbackAnchorStore)? = nil,
        storageScopeIdentifier: String? = nil,
        legacyRollbackAnchorStore: (any ClientStateRollbackAnchorStore)? = nil,
        usesDataProtectionKeychain: Bool = false,
        keyProvider: SecureStorageKeyProvider = .shared
    ) {
        // Resolve a legitimate symlinked parent (for example /var -> /private/var)
        // without resolving the final state-file component. Resolving the full
        // path here would turn a hostile state-file symlink into an approved
        // target before the no-follow descriptor checks run.
        let standardizedInput = fileURL.standardizedFileURL
        let standardizedURL = standardizedInput
            .deletingLastPathComponent()
            .resolvingSymlinksInPath()
            .appendingPathComponent(standardizedInput.lastPathComponent)
        let pathScopeDigest = Data(SHA256.hash(data: Data(standardizedURL.path.utf8)))
        self.fileURL = standardizedURL
        self.pendingFileURL = standardizedURL.appendingPathExtension("pending")
        self.lockFileURL = standardizedURL.appendingPathExtension("lock")
        if let storageScopeIdentifier {
            self.storeScopeDigest = Data(SHA256.hash(
                data: Self.stableScopeDomain + Data(storageScopeIdentifier.utf8)
            ))
            self.legacyStoreScopeDigest = pathScopeDigest
        } else {
            self.storeScopeDigest = pathScopeDigest
            self.legacyStoreScopeDigest = nil
        }
        self.protection = protection
        self.suppliedEncryptionKey = encryptionKey
        self.usesSuppliedEncryptionKey = encryptionKey != nil
        self.usesDataProtectionKeychain = usesDataProtectionKeychain
        self.keyProvider = keyProvider
        self.encryptionKeyAccount = storageScopeIdentifier == nil
            ? "vault-key-v1"
            : "vault-key-v3-\(self.storeScopeDigest.base64URLEncodedString())"

        if protection == .encrypted, let rollbackAnchorStore {
            self.rollbackAnchorStore = rollbackAnchorStore
            self.legacyRollbackAnchorStore = storageScopeIdentifier == nil
                ? nil
                : legacyRollbackAnchorStore
        } else if protection == .encrypted {
            #if canImport(Security)
            let accountDigest: Data
            if let storageScopeIdentifier {
                accountDigest = Data(SHA256.hash(
                    data: Self.stableAnchorAccountDomain + Data(storageScopeIdentifier.utf8)
                ))
            } else {
                accountDigest = Data(SHA256.hash(
                    data: Self.legacyAnchorAccountDomain + Data(standardizedURL.path.utf8)
                ))
            }
            self.rollbackAnchorStore = KeychainClientStateRollbackAnchorStore(
                service: Self.secureStorageService,
                account: "state-anchor-\(storageScopeIdentifier == nil ? "v1" : "v2")-\(accountDigest.base64URLEncodedString())",
                usesDataProtectionKeychain: usesDataProtectionKeychain
            )
            if storageScopeIdentifier != nil {
                let legacyAccountDigest = Data(SHA256.hash(
                    data: Self.legacyAnchorAccountDomain + Data(standardizedURL.path.utf8)
                ))
                self.legacyRollbackAnchorStore = KeychainClientStateRollbackAnchorStore(
                    service: Self.secureStorageService,
                    account: "state-anchor-v1-\(legacyAccountDigest.base64URLEncodedString())",
                    usesDataProtectionKeychain: usesDataProtectionKeychain
                )
            } else {
                self.legacyRollbackAnchorStore = nil
            }
            #else
            self.rollbackAnchorStore = nil
            self.legacyRollbackAnchorStore = nil
            #endif
        } else {
            self.rollbackAnchorStore = nil
            self.legacyRollbackAnchorStore = nil
        }
    }

    public func load() throws -> ClientState? {
        guard !encryptionMaterialDestroyed else { throw ClientStateStoreError.encryptionFailed }
        #if !DEBUG
        guard protection == .encrypted else {
            throw ClientStateStoreError.insecureProtectionUnavailable
        }
        #endif
        try ensurePrivateDirectory()
        return try withExclusiveFileLock {
            if protection == .insecurePlaintextForTesting {
                guard FileManager.default.fileExists(atPath: fileURL.path) else {
                    return nil
                }
                var payload = try readBoundedData(from: fileURL)
                defer { payload.secureWipe() }
                guard payload.count <= Self.maximumPlaintextBytes else {
                    throw ClientStateStoreError.stateTooLarge
                }
                return try NoctweaveCoder.decode(ClientState.self, from: payload)
            }

            guard let rollbackAnchorStore else {
                throw ClientStateStoreError.rollbackAnchorUnavailable
            }
            try migrateLegacyPathScopeIfNeeded(to: rollbackAnchorStore)
            let resolved = try resolveEncryptedState(
                using: rollbackAnchorStore,
                scopeDigest: storeScopeDigest
            )
            guard case .state(let envelope, _) = resolved else {
                return nil
            }
            var payload = try decrypt(envelope, scopeDigest: storeScopeDigest)
            defer { payload.secureWipe() }
            guard payload.count <= Self.maximumPlaintextBytes else {
                throw ClientStateStoreError.stateTooLarge
            }
            let decoded = try NoctweaveCoder.decode(ClientState.self, from: payload)
            return decoded
        }
    }

    /// Atomically replaces exactly `expectedState` with `state`.
    ///
    /// Callers must retain their own prior aggregate. A store-wide "last
    /// loaded" marker is insufficient because two clients can share this actor;
    /// one stale client must not overwrite a newer burn or relationship update.
    public func save(
        _ state: ClientState,
        replacing expectedState: ClientState?
    ) throws {
        let expectedJournal = expectedState?.directV5BootstrapJournal ?? DirectV5BootstrapJournal()
        guard state.directV5BootstrapJournal == expectedJournal else {
            throw DirectV5BootstrapJournalError.unauthorizedMutation
        }
        var expectedMessaging = expectedState?.directV5MessagingState ?? DirectV5MessagingActivationState()
        let removedPersonaIDs = Set(expectedState?.personas.map(\.id) ?? []).subtracting(state.personas.map(\.id))
        for personaID in removedPersonaIDs {
            expectedMessaging.removeSessions(ownedBy: personaID)
        }
        guard state.directV5MessagingState == expectedMessaging else {
            throw DirectV5MessagingActivationError.unauthorizedMutation
        }
        try saveAnchoredState(state, replacing: expectedState)
        if !removedPersonaIDs.isEmpty {
            liveDirectV5Reservations = liveDirectV5Reservations.filter { !removedPersonaIDs.contains($0.value) }
        }
    }

    /// Preserve legacy relationship and conversation IDs before removing legacy records.
    /// Supply additional IDs from trusted local legacy records held outside this aggregate.
    public func preserveDirectV5LegacyIdentifiers(additionalIdentifiers: Set<UUID> = []) throws {
        let current = try loadDirectV5BootstrapState()
        let candidate = try preservingLegacyIdentifiers(in: current, additionalIdentifiers: additionalIdentifiers)
        if candidate.directV5BootstrapJournal != current.directV5BootstrapJournal {
            try saveAnchoredState(candidate, replacing: current)
        }
    }

    /// Reserves an authenticated invitation before publishing any bootstrap
    /// frame. Reopening a reserved exchange does not grant another attempt.
    public func reserveDirectV5Bootstrap(
        context: DirectV5Bootstrap.Context,
        role: DirectV5Bootstrap.Role
    ) throws -> DirectV5BootstrapJournal.Reservation {
        let current = try loadDirectV5BootstrapState()
        var candidate = try preservingLegacyIdentifiers(in: current)
        let reservation = try candidate.directV5BootstrapJournal.reserve(context: context, role: role)
        try saveAnchoredState(candidate, replacing: current)
        liveDirectV5Reservations[reservation.invitationDigest] = current.activePersonaID
        return reservation
    }

    /// Consumes a reservation using a verified result before transmitting its
    /// responder confirmation. Identical commits return the stored receipt.
    public func recordDirectV5Bootstrap(
        _ result: DirectV5Bootstrap.AuthenticatedResult
    ) throws -> DirectV5BootstrapJournal.Receipt {
        let current = try loadDirectV5BootstrapState()
        var candidate = try preservingLegacyIdentifiers(in: current)
        let receipt = try candidate.directV5BootstrapJournal.record(result)
        if candidate.directV5BootstrapJournal != current.directV5BootstrapJournal {
            try saveAnchoredState(candidate, replacing: current)
        }
        return receipt
    }

    /// Commits the initial message chains and receipt against the same rollback anchor.
    func stageDirectV5MessagingSession(
        _ result: DirectV5Bootstrap.AuthenticatedResult,
        session: DirectV5MessageSession.State,
        confirmationAppend: AppendRendezvousTransportV2Request?
    ) throws -> DirectV5BootstrapJournal.Receipt {
        try requireLiveDirectV5Reservation(result.context.invitationDigest)
        guard (result.role == .initiator) == (confirmationAppend == nil) else {
            throw DirectV5MessagingActivationError.invalidConfirmationAppend
        }
        let snapshot = try session.activationSnapshot(for: result)
        let appendDigest = try confirmationAppend.map(DirectV5MessagingActivationState.confirmationDigest)

        let current = try loadDirectV5BootstrapState()
        var candidate = try preservingLegacyIdentifiers(in: current)
        let receipt = try candidate.directV5BootstrapJournal.record(result)
        try candidate.directV5MessagingState.stage(
            snapshot: snapshot,
            invitationDigest: result.context.invitationDigest,
            confirmationAppendDigest: appendDigest,
            ownerPersonaID: current.activePersonaID
        )
        if candidate.directV5BootstrapJournal != current.directV5BootstrapJournal
            || candidate.directV5MessagingState != current.directV5MessagingState {
            try saveAnchoredState(candidate, replacing: current)
        }
        return receipt
    }

    /// Called by the live pairing actor after the relay acknowledges its cached M4 append.
    func activateDirectV5MessagingSession(
        _ result: DirectV5Bootstrap.AuthenticatedResult,
        acceptedAppend: AppendRendezvousTransportV2Request
    ) throws {
        try requireLiveDirectV5Reservation(result.context.invitationDigest)
        guard result.role == .responder else { throw DirectV5MessagingActivationError.invalidConfirmationAppend }
        let appendDigest = try DirectV5MessagingActivationState.confirmationDigest(acceptedAppend)
        let current = try loadDirectV5BootstrapState()
        var candidate = current
        _ = try candidate.directV5BootstrapJournal.record(result)
        try candidate.directV5MessagingState.activate(
            invitationDigest: result.context.invitationDigest, confirmationAppendDigest: appendDigest
        )
        if candidate.directV5MessagingState != current.directV5MessagingState {
            try saveAnchoredState(candidate, replacing: current)
        }
    }

    /// Installs both relay routes under the same rollback anchor as the active v5 session.
    public func installDirectV5Routing(_ completion: DirectV5RelayRouteExchange.Completion) throws {
        try requireLiveDirectV5Reservation(completion.invitationDigest)
        let current = try loadDirectV5BootstrapState()
        var candidate = current
        try candidate.directV5MessagingState.installRouting(completion, legacyRouteIDs: Self.legacyOpaqueRouteIDs(in: current))
        if candidate.directV5MessagingState != current.directV5MessagingState {
            try saveAnchoredState(candidate, replacing: current)
        }
    }

    private static func legacyOpaqueRouteIDs(in current: ClientState) -> Set<OpaqueReceiveRouteIDV2> {
        Set(current.personas.flatMap(\.relationships).flatMap { relationship in
            relationship.localReceiveRoutes.map(\.route.routeID)
                + relationship.localAdvertisedRoutes.routes.map(\.routeID)
                + relationship.peerIdentity.sendRoutes.routes.map(\.routeID)
                + relationship.pendingRouteRollovers.map(\.clientCapabilities.routeID)
        })
    }

    func requireLiveDirectV5Reservation(_ invitationDigest: Data) throws {
        try Task.checkCancellation()
        guard !writesSuspended, !encryptionMaterialDestroyed,
              let owner = liveDirectV5Reservations[invitationDigest],
              try loadDirectV5BootstrapState().activePersonaID == owner else {
            throw DirectV5MessagingActivationError.liveReservationRequired
        }
    }

    private func loadDirectV5BootstrapState() throws -> ClientState {
        guard protection == .encrypted, let current = try load() else {
            throw DirectV5BootstrapJournalError.stateUnavailable
        }
        return current
    }

    enum DirectV5LiveRouteRequirement { case send, receive, neither }

    func directV5RouteRecoveryMaterial(
        relationshipID: UUID, endpoint: RelayEndpoint, at now: Date = Date()
    ) throws -> DirectV5RouteRecovery.Material {
        let current = try loadDirectV5BootstrapState()
        let entry = current.directV5MessagingState.sessions[try directV5RecoveryIndex(in: current, relationshipID: relationshipID)]
        let context = try entry.recoveryContext(relay: endpoint)
        guard entry.recovery.map({ $0.context == context }) != false else { throw DirectV5Delivery.Failure.recoveryInProgress }
        return .init(
            session: try DirectV5MessageSession.State(restoring: entry.snapshot, invitationDigest: entry.invitationDigest),
            context: context, eligibility: entry.recoveryEligibility(at: now)
        )
    }

    func directV5RouteRecoveryReservation(relationshipID: UUID) throws -> DirectV5MessagingActivationState.RecoveryReservation? {
        let current = try loadDirectV5BootstrapState()
        let index = try directV5RecoveryIndex(in: current, relationshipID: relationshipID)
        return current.directV5MessagingState.sessions[index].recovery
    }

    func abandonExpiredDirectV5RouteRecovery(
        relationshipID: UUID, endpoint: RelayEndpoint, invitationWire: Data? = nil, allowInsecureLoopback: Bool = false,
        at now: Date = Date()
    ) throws -> Data {
        let current = try loadDirectV5BootstrapState()
        let index = try directV5RecoveryIndex(in: current, relationshipID: relationshipID)
        let entry = current.directV5MessagingState.sessions[index]
        try Self.requireDirectV5AbandonmentEndpoint(endpoint, for: entry)
        let session = try DirectV5MessageSession.State(restoring: entry.snapshot, invitationDigest: entry.invitationDigest)
        let pending: DirectV5MessagingActivationState.RecoveryReservation
        if let reserved = entry.recovery {
            guard invitationWire.map({ $0 == reserved.invitationWire }) != false,
                  try entry.recoveryContext(relay: endpoint) == reserved.context else {
                throw DirectV5RouteRecovery.Failure.invalidAbandonment
            }
            guard reserved.localGrant == nil, now.timeIntervalSince1970 >= Double(reserved.expiresAt) else {
                throw DirectV5RouteRecoveryExchange.Failure.abandonmentUnavailable
            }
            pending = reserved
        } else if let invitationWire {
            guard DirectV5MessagingActivationState.RecoveryReservation.validWire(invitationWire) else {
                throw DirectV5RouteRecovery.Failure.invalidAbandonment
            }
            let digest = Data(SHA384.hash(data: invitationWire))
            if let abandoned = entry.abandonedRecoveries.first(where: { $0.invitationDigest == digest }) {
                guard let wire = abandoned.localProof else {
                    throw DirectV5RouteRecoveryExchange.Failure.abandonmentUnavailable
                }
                return wire
            }
            let peer: DirectV5Bootstrap.Role = session.role == .initiator ? .responder : .initiator
            let invitation = try DirectV5RouteRecovery.openExpiredInvitation(
                invitationWire, session: session, expected: entry.recoveryContext(relay: endpoint),
                expectedSender: peer, at: now, allowInsecureLoopback: allowInsecureLoopback
            )
            // This endpoint never reserved the expired invitation. Its signed
            // predecessor context still binds the new tombstone to this session.
            pending = .init(invitation: invitation, localCheckpoint: nil)
            guard Self.usedRouteIDs(in: current).isDisjoint(with: pending.freshRouteIDs) else {
                throw DirectV5RouteRecovery.Failure.invalidAbandonment
            }
        } else {
            guard entry.hasAbandonedRecoveryPendingRetry, let wire = entry.abandonedRecoveries.last?.localProof else {
                throw DirectV5RouteRecoveryExchange.Failure.abandonmentUnavailable
            }
            return wire
        }
        let proof = try DirectV5RouteRecovery.createAbandonment(session: session, invitationDigest: pending.invitationDigest)
        try recordDirectV5RecoveryAbandonment(pending, localProof: proof.wire, in: current, at: index)
        return proof.wire
    }

    func exportDirectV5RouteRecoveryAbandonment(relationshipID: UUID, endpoint: RelayEndpoint) throws -> Data {
        let current = try loadDirectV5BootstrapState()
        let index = try directV5RecoveryIndex(in: current, relationshipID: relationshipID)
        let entry = current.directV5MessagingState.sessions[index]
        try Self.requireDirectV5AbandonmentEndpoint(endpoint, for: entry)
        guard let wire = entry.abandonedRecoveries.last(where: { $0.localProof != nil })?.localProof else {
            throw DirectV5RouteRecoveryExchange.Failure.abandonmentUnavailable
        }
        return wire
    }

    func acceptDirectV5RouteRecoveryAbandonment(
        _ wire: Data, relationshipID: UUID, endpoint: RelayEndpoint, at now: Date = Date()
    ) throws {
        let current = try loadDirectV5BootstrapState()
        let index = try directV5RecoveryIndex(in: current, relationshipID: relationshipID)
        let entry = current.directV5MessagingState.sessions[index]
        try Self.requireDirectV5AbandonmentEndpoint(endpoint, for: entry)
        let session = try DirectV5MessageSession.State(restoring: entry.snapshot, invitationDigest: entry.invitationDigest)
        let peer: DirectV5Bootstrap.Role = session.role == .initiator ? .responder : .initiator
        let proof = try DirectV5RouteRecovery.openAbandonment(wire, session: session, expectedSender: peer)
        if entry.abandonedRecoveries.contains(where: { $0.invitationDigest == proof.invitationDigest }) {
            return
        }
        // Readiness and continuation both retain the peer's grant. Once either
        // exists, this endpoint could have issued its Ready for the original pair.
        guard let pending = entry.recovery, pending.invitationDigest == proof.invitationDigest,
              now.timeIntervalSince1970 >= Double(pending.expiresAt), pending.readiness == nil,
              pending.continuation == nil, try entry.recoveryContext(relay: endpoint) == pending.context else {
            throw DirectV5RouteRecovery.Failure.invalidAbandonment
        }
        try recordDirectV5RecoveryAbandonment(pending, localProof: nil, in: current, at: index)
    }

    private static func requireDirectV5AbandonmentEndpoint(
        _ endpoint: RelayEndpoint, for entry: DirectV5MessagingActivationState.Entry
    ) throws {
        guard let routing = entry.routing, routing.localReceiveRoute.relay == endpoint, routing.peerSendRoute.relay == endpoint else {
            throw DirectV5RouteRecovery.Failure.invalidAbandonment
        }
    }

    private static func usedRouteIDs(in current: ClientState) -> Set<OpaqueReceiveRouteIDV2> {
        Set(current.directV5MessagingState.sessions.flatMap(\.usedRouteIDs)).union(Self.legacyOpaqueRouteIDs(in: current))
    }

    private func recordDirectV5RecoveryAbandonment(
        _ pending: DirectV5MessagingActivationState.RecoveryReservation, localProof: Data?, in current: ClientState, at index: Int
    ) throws {
        var entry = current.directV5MessagingState.sessions[index]
        guard entry.abandonedRecoveries.count < DirectV5MessagingActivationState.Entry.maximumAbandonedRecoveries else {
            throw DirectV5Delivery.Failure.capacityExceeded
        }
        entry.abandonedRecoveries.append(.init(reservation: pending, localProof: localProof))
        entry.recovery = nil
        var candidate = current
        candidate.directV5MessagingState.replaceDeliveryEntry(entry, at: index)
        try saveAnchoredState(candidate, replacing: current)
    }

    func directV5RecoveryContinuationMaterial(
        relationshipID: UUID, endpoint: RelayEndpoint, at now: Date = Date(), completedOnly: Bool = false
    ) throws -> DirectV5MessagingActivationState.ContinuationMaterial {
        let current = try loadDirectV5BootstrapState()
        let index = try directV5RecoveryIndex(in: current, relationshipID: relationshipID)
        let entry = current.directV5MessagingState.sessions[index]
        let session = try DirectV5MessageSession.State(restoring: entry.snapshot, invitationDigest: entry.invitationDigest)
        if !completedOnly, let pending = entry.recovery {
            guard pending.context.relay == endpoint, now.timeIntervalSince1970 >= Double(pending.expiresAt),
                  try entry.recoveryContext(relay: endpoint) == pending.context,
                  let grant = pending.localGrant else {
                throw DirectV5RouteRecovery.Failure.invalidInvitation
            }
            let continuation = pending.continuation
            let readiness = pending.readiness
            return .init(
                session: session, context: pending.context, invitationWire: pending.invitationWire,
                invitationDigest: pending.invitationDigest, invitationSender: pending.invitationSender, expiresAt: pending.expiresAt,
                localGrantWire: grant.wire, initiatorGrantWire: continuation?.initiatorGrantWire ?? readiness?.initiatorGrantWire,
                responderGrantWire: continuation?.responderGrantWire ?? readiness?.responderGrantWire,
                localReadyWire: continuation?.localReadyWire ?? readiness?.localReadyWire,
                peerReadyWire: continuation?.peerReadyWire ?? readiness?.peerReadyWire,
                localReadyReceiptWire: continuation?.localReadyReceiptWire, isInstalled: false
            )
        }
        guard let completed = entry.completedRecovery, let proof = completed.continuationProof,
              completed.context.relay == endpoint, now.timeIntervalSince1970 >= Double(proof.invitationExpiresAt) else {
            throw DirectV5RouteRecovery.Failure.invalidInvitation
        }
        return .init(
            session: session, context: completed.context, invitationWire: proof.invitationWire,
            invitationDigest: completed.invitationDigest, invitationSender: proof.invitationSender, expiresAt: proof.invitationExpiresAt,
            localGrantWire: session.role == .initiator ? proof.initiatorGrantWire : proof.responderGrantWire,
            initiatorGrantWire: proof.initiatorGrantWire, responderGrantWire: proof.responderGrantWire,
            localReadyWire: completed.localReadyWire, peerReadyWire: completed.peerReadyWire,
            localReadyReceiptWire: proof.localReadyReceiptWire, isInstalled: true
        )
    }

    func reserveDirectV5RouteRecovery(
        _ invitation: DirectV5RouteRecovery.Invitation, relationshipID: UUID, at now: Date = Date()
    ) throws -> DirectV5MessagingActivationState.RecoveryReservation {
        let current = try loadDirectV5BootstrapState()
        let index = try directV5RecoveryIndex(in: current, relationshipID: relationshipID)
        var entry = current.directV5MessagingState.sessions[index]
        let session = try DirectV5MessageSession.State(restoring: entry.snapshot, invitationDigest: entry.invitationDigest)
        guard invitation.binding == session.recoveryBinding, now.timeIntervalSince1970 >= Double(invitation.issuedAt),
              now.timeIntervalSince1970 < Double(invitation.expiresAt),
              invitation.context == (try entry.recoveryContext(relay: invitation.context.relay)),
              !entry.abandonedRecoveries.contains(where: { $0.invitationDigest == invitation.digest }) else {
            throw DirectV5RouteRecovery.Failure.invalidContext
        }
        if let reserved = entry.recovery {
            guard reserved.invitationWire == invitation.wire else { throw DirectV5Delivery.Failure.recoveryInProgress }
            return reserved
        }
        switch invitation.cause {
        case nil:
            guard entry.bothRoutesHaveExpired(at: now) else { throw DirectV5RouteRecovery.Failure.invalidContext }
        case .retentionLoss:
            guard invitation.sender != session.role || entry.hasRetentionLoss else {
                throw DirectV5RouteRecovery.Failure.invalidContext
            }
        }
        let checkpoint = entry.delivery?.receipts.latestInbound
        guard entry.snapshot.receiveCounter == (checkpoint.map { $0.counter + 1 } ?? 0) else {
            throw DirectV5Delivery.Failure.missingRecoveryEnvelope
        }
        let reservation = DirectV5MessagingActivationState.RecoveryReservation(invitation: invitation, localCheckpoint: checkpoint)
        guard Self.usedRouteIDs(in: current).isDisjoint(with: reservation.freshRouteIDs) else {
            throw DirectV5RouteRecovery.Failure.invalidContext
        }
        entry.recovery = reservation
        var candidate = current
        candidate.directV5MessagingState.replaceDeliveryEntry(entry, at: index)
        try saveAnchoredState(candidate, replacing: current)
        return reservation
    }

    func recordDirectV5RecoveryRegistration(
        _ request: RegisterRendezvousTransportV2Request, invitation: DirectV5RouteRecovery.Invitation,
        relationshipID: UUID, at now: Date = Date()
    ) throws {
        try updateDirectV5Recovery(invitation, relationshipID: relationshipID, at: now) { entry, reservation in
            guard request == (try invitation.carrier(for: entry.snapshot.role, at: now).registrationRequest) else {
                throw DirectV5RouteRecovery.Failure.invalidContext
            }
            var reserved = reservation
            reserved.carrierRegistered = true
            entry.recovery = reserved
        }
    }

    func prepareDirectV5RecoveryProvisioning(
        invitation: DirectV5RouteRecovery.Invitation, relationshipID: UUID, at now: Date = Date()
    ) throws -> DirectV5RelayRouteExchange.PreparedRoute {
        try updateDirectV5Recovery(invitation, relationshipID: relationshipID, at: now) { entry, reservation in
            guard reservation.carrierRegistered else { throw DirectV5Delivery.Failure.staleOperation }
            if let provisioning = reservation.provisioning { return provisioning }
            let prepared = try DirectV5RelayRouteExchange.prepareRoute(
                routeID: invitation.routeID(for: entry.snapshot.role),
                issuedAt: Date(timeIntervalSince1970: floor(now.timeIntervalSince1970))
            )
            var reserved = reservation
            reserved.provisioning = prepared
            entry.recovery = reserved
            return prepared
        }
    }

    func stageDirectV5RecoveryRoute(
        _ localRoute: LocalOpaqueReceiveRouteV2, grant: DirectV5RouteRecovery.Grant,
        append: AppendRendezvousTransportV2Request, invitation: DirectV5RouteRecovery.Invitation,
        relationshipID: UUID, at now: Date = Date()
    ) throws {
        try updateDirectV5Recovery(invitation, relationshipID: relationshipID, at: now) { entry, reservation in
            let role = entry.snapshot.role
            guard let provisioning = reservation.provisioning,
                  localRoute == (try DirectV5RelayRouteExchange.acceptCreatedRoute(
                      localRoute.route, prepared: provisioning, relay: invitation.context.relay
                  )),
                  grant.binding == invitation.binding, grant.sender == role, grant.invitationDigest == invitation.digest,
                  grant.checkpoint == reservation.localCheckpoint,
                  grant.route == (try DirectV5RelayRouteExchange.sendGrant(for: localRoute)) else {
                throw DirectV5RouteRecovery.Failure.invalidGrant
            }
            let carrier = try invitation.carrier(for: role, at: now)
            try carrier.validateRecoveryAppend(append, wire: grant.wire, stage: role == .initiator ? .initiatorRecoveryGrant : .responderRecoveryGrant)
            if let staged = reservation.localGrant {
                guard staged.localRoute == localRoute, staged.wire == grant.wire, staged.append == append else {
                    throw DirectV5Delivery.Failure.staleOperation
                }
                return
            }
            var reserved = reservation
            reserved.localGrant = .init(localRoute: localRoute, wire: grant.wire, append: append)
            entry.recovery = reserved
        }
    }

    func recordDirectV5RecoveryGrantPublication(
        _ append: AppendRendezvousTransportV2Request, invitation: DirectV5RouteRecovery.Invitation,
        relationshipID: UUID, at now: Date = Date()
    ) throws {
        try updateDirectV5Recovery(invitation, relationshipID: relationshipID, at: now) { entry, reservation in
            guard var grant = reservation.localGrant, grant.append == append else { throw DirectV5Delivery.Failure.staleOperation }
            grant.published = true
            var reserved = reservation
            reserved.localGrant = grant
            entry.recovery = reserved
        }
    }

    func stageDirectV5RecoveryReadiness(
        pair: DirectV5RouteRecovery.Pair, localReady: DirectV5RouteRecovery.Ready,
        append: AppendRendezvousTransportV2Request, invitation: DirectV5RouteRecovery.Invitation,
        relationshipID: UUID, at now: Date = Date()
    ) throws {
        try updateDirectV5Recovery(invitation, relationshipID: relationshipID, at: now) { entry, reservation in
            let role = entry.snapshot.role
            let peer = role == .initiator ? pair.responder : pair.initiator
            guard reservation.localGrant?.published == true else { throw DirectV5RouteRecovery.Failure.invalidGrant }
            _ = try Self.replacementRouting(entry: entry, reservation: reservation, pair: pair, invitation: invitation, at: now)
            _ = try (entry.delivery ?? DirectV5DeliveryState()).applyingRecoveryCheckpoint(peer.checkpoint)
            guard localReady.binding == invitation.binding, localReady.sender == role,
                  localReady.invitationDigest == invitation.digest, localReady.pairDigest == pair.digest else {
                throw DirectV5RouteRecovery.Failure.invalidReady
            }
            let carrier = try invitation.carrier(for: role, at: now)
            try carrier.validateRecoveryAppend(append, wire: localReady.wire, stage: role == .initiator ? .initiatorRecoveryReady : .responderRecoveryReady)
            if let staged = reservation.readiness {
                guard staged.pairDigest == pair.digest, staged.initiatorGrantWire == pair.initiator.wire,
                      staged.responderGrantWire == pair.responder.wire, staged.localReadyWire == localReady.wire,
                      staged.append == append else { throw DirectV5Delivery.Failure.staleOperation }
                return
            }
            var reserved = reservation
            reserved.readiness = .init(
                pairDigest: pair.digest, initiatorGrantWire: pair.initiator.wire, responderGrantWire: pair.responder.wire,
                localReadyWire: localReady.wire, append: append
            )
            entry.recovery = reserved
        }
    }

    func recordDirectV5RecoveryReadyPublication(
        _ append: AppendRendezvousTransportV2Request, invitation: DirectV5RouteRecovery.Invitation,
        relationshipID: UUID, at now: Date = Date()
    ) throws {
        try updateDirectV5Recovery(invitation, relationshipID: relationshipID, at: now) { entry, reservation in
            guard var readiness = reservation.readiness, readiness.append == append else { throw DirectV5Delivery.Failure.staleOperation }
            readiness.published = true
            var reserved = reservation
            reserved.readiness = readiness
            entry.recovery = reserved
        }
    }

    func installDirectV5RecoveredRouting(
        peerReady: DirectV5RouteRecovery.Ready, pair: DirectV5RouteRecovery.Pair,
        invitation: DirectV5RouteRecovery.Invitation, relationshipID: UUID, at now: Date = Date()
    ) throws -> Bool {
        let current = try loadDirectV5BootstrapState()
        let index = try directV5RecoveryIndex(in: current, relationshipID: relationshipID)
        let entry = current.directV5MessagingState.sessions[index]
        if let completed = entry.completedRecovery, completed.invitationDigest == invitation.digest {
            guard completed.pairDigest == pair.digest, completed.peerReadyWire == peerReady.wire else {
                throw DirectV5RouteRecovery.Failure.invalidReady
            }
            return true
        }
        return try updateDirectV5Recovery(invitation, relationshipID: relationshipID, at: now) { entry, reservation in
            guard var readiness = reservation.readiness,
                  readiness.pairDigest == pair.digest, readiness.initiatorGrantWire == pair.initiator.wire,
                  readiness.responderGrantWire == pair.responder.wire,
                  peerReady.binding == invitation.binding, peerReady.sender != entry.snapshot.role,
                  peerReady.invitationDigest == invitation.digest, peerReady.pairDigest == pair.digest,
                  readiness.peerReadyWire.map({ $0 == peerReady.wire }) != false else {
                throw DirectV5RouteRecovery.Failure.invalidReady
            }
            let routing = try Self.replacementRouting(entry: entry, reservation: reservation, pair: pair, invitation: invitation, at: now)
            if !readiness.published {
                readiness.peerReadyWire = peerReady.wire
                var reserved = reservation
                reserved.readiness = readiness
                entry.recovery = reserved
                return false
            }
            try Self.installRecovery(
                in: &entry, routing: routing, invitation: invitation, pair: pair, localReadyWire: readiness.localReadyWire,
                peerReadyWire: peerReady.wire, localReceiptWire: nil, peerReceiptWire: nil, at: now
            )
            return true
        }
    }

    func stageDirectV5RecoveryContinuation(
        pair: DirectV5RouteRecovery.Pair, localReady: DirectV5RouteRecovery.Ready,
        peerReady: DirectV5RouteRecovery.Ready?, localReceipt: DirectV5RouteRecovery.ReadyReceipt?,
        peerReceipt: DirectV5RouteRecovery.ReadyReceipt?, invitation: DirectV5RouteRecovery.Invitation,
        relationshipID: UUID, at now: Date = Date()
    ) throws -> DirectV5RouteRecoveryExchange.Progress {
        let current = try loadDirectV5BootstrapState()
        let index = try directV5RecoveryIndex(in: current, relationshipID: relationshipID)
        let original = current.directV5MessagingState.sessions[index]
        var entry = original
        let local = entry.snapshot.role
        let peer: DirectV5Bootstrap.Role = local == .initiator ? .responder : .initiator
        let session = try DirectV5MessageSession.State(restoring: entry.snapshot, invitationDigest: entry.invitationDigest)
        let reservation = entry.recovery.flatMap { $0.invitationDigest == invitation.digest ? $0 : nil }
        let expiredPair = reservation?.continuation?.observedExpiredPair == true
            || (pair.initiator.route.expiresAt <= now && pair.responder.route.expiresAt <= now)
        guard now.timeIntervalSince1970 >= Double(invitation.expiresAt), invitation.binding == session.recoveryBinding,
              pair.binding == invitation.binding, pair.invitationDigest == invitation.digest,
              expiredPair || (pair.initiator.route.isUsable(at: now) && pair.responder.route.isUsable(at: now)),
              Self.matchesRecoveryReady(localReady, role: local, pair: pair),
              peerReady.map({ Self.matchesRecoveryReady($0, role: peer, pair: pair) }) != false else {
            throw DirectV5RouteRecovery.Failure.invalidReady
        }

        let progress: DirectV5RouteRecoveryExchange.Progress
        if var reservation {
            guard reservation.invitationWire == invitation.wire, reservation.context == invitation.context else {
                throw DirectV5RouteRecovery.Failure.invalidInvitation
            }
            let routing = try Self.replacementRouting(
                entry: entry, reservation: reservation, pair: pair, invitation: invitation, at: now, expiredPair: expiredPair
            )
            _ = try (entry.delivery ?? DirectV5DeliveryState()).applyingRecoveryCheckpoint(pair.grant(for: peer).checkpoint)
            let stage = reservation.readiness
            var continuation = reservation.continuation ?? .init(
                pairDigest: pair.digest, initiatorGrantWire: pair.initiator.wire, responderGrantWire: pair.responder.wire,
                localReadyWire: localReady.wire, peerReadyWire: stage?.peerReadyWire
            )
            guard continuation.pairDigest == pair.digest, continuation.initiatorGrantWire == pair.initiator.wire,
                  continuation.responderGrantWire == pair.responder.wire, continuation.localReadyWire == localReady.wire,
                  stage.map({ $0.pairDigest == pair.digest && $0.initiatorGrantWire == pair.initiator.wire
                      && $0.responderGrantWire == pair.responder.wire && $0.localReadyWire == localReady.wire }) != false else {
                throw DirectV5RouteRecovery.Failure.invalidReady
            }
            continuation.peerReadyWire = try Self.mergeRecoveryWire(peerReady?.wire, anchored: continuation.peerReadyWire)
            continuation.localReadyReceiptWire = try Self.acceptRecoveryReadyReceipt(
                localReceipt, anchored: continuation.localReadyReceiptWire, role: local,
                expectedReadyWire: continuation.peerReadyWire, pair: pair
            )
            continuation.peerReadyReceiptWire = try Self.acceptRecoveryReadyReceipt(
                peerReceipt, anchored: continuation.peerReadyReceiptWire, role: peer,
                expectedReadyWire: localReady.wire, pair: pair
            )
            if expiredPair { continuation.observedExpiredPair = true }
            if let peerWire = continuation.peerReadyWire, let ownReceipt = continuation.localReadyReceiptWire,
               let peerReceipt = continuation.peerReadyReceiptWire {
                try Self.installRecovery(
                    in: &entry, routing: routing, invitation: invitation, pair: pair, localReadyWire: localReady.wire,
                    peerReadyWire: peerWire, localReceiptWire: ownReceipt, peerReceiptWire: peerReceipt, at: now,
                    replacementRequired: expiredPair
                )
                progress = expiredPair ? .replacementRequired : .installed
            } else {
                reservation.continuation = continuation
                entry.recovery = reservation
                progress = .advanced
            }
        } else {
            guard var completed = entry.completedRecovery, var proof = completed.continuationProof,
                  proof.invitationWire == invitation.wire, completed.context == invitation.context,
                  completed.invitationDigest == invitation.digest, completed.pairDigest == pair.digest,
                  proof.initiatorGrantWire == pair.initiator.wire, proof.responderGrantWire == pair.responder.wire,
                  completed.localReadyWire == localReady.wire,
                  peerReady.map({ $0.wire == completed.peerReadyWire }) != false else {
                throw DirectV5RouteRecovery.Failure.invalidReady
            }
            proof.localReadyReceiptWire = try Self.acceptRecoveryReadyReceipt(
                localReceipt, anchored: proof.localReadyReceiptWire, role: local, expectedReadyWire: completed.peerReadyWire, pair: pair
            )
            if proof.localReadyReceiptWire != nil {
                proof.peerReadyReceiptWire = try Self.acceptRecoveryReadyReceipt(
                    peerReceipt, anchored: proof.peerReadyReceiptWire, role: peer, expectedReadyWire: localReady.wire, pair: pair
                )
            }
            completed.continuationProof = proof
            entry.completedRecovery = completed
            progress = entry.replacementRequired ? .replacementRequired : .installed
        }

        if entry != original {
            var candidate = current
            candidate.directV5MessagingState.replaceDeliveryEntry(entry, at: index)
            try saveAnchoredState(candidate, replacing: current)
        }
        return progress
    }

    private static func matchesRecoveryReady(
        _ ready: DirectV5RouteRecovery.Ready, role: DirectV5Bootstrap.Role, pair: DirectV5RouteRecovery.Pair
    ) -> Bool {
        ready.binding == pair.binding && ready.sender == role && ready.invitationDigest == pair.invitationDigest && ready.pairDigest == pair.digest
    }

    private static func mergeRecoveryWire(_ wire: Data?, anchored: Data?) throws -> Data? {
        if let wire, let anchored, wire != anchored { throw DirectV5RouteRecovery.Failure.invalidReady }
        return wire ?? anchored
    }

    private static func acceptRecoveryReadyReceipt(
        _ receipt: DirectV5RouteRecovery.ReadyReceipt?, anchored: Data?, role: DirectV5Bootstrap.Role,
        expectedReadyWire: Data?, pair: DirectV5RouteRecovery.Pair
    ) throws -> Data? {
        guard let receipt else { return anchored }
        guard let expectedReadyWire, receipt.binding == pair.binding, receipt.sender == role,
              receipt.invitationDigest == pair.invitationDigest, receipt.pairDigest == pair.digest,
              receipt.readyDigest == Data(SHA384.hash(data: expectedReadyWire)) else {
            throw DirectV5RouteRecovery.Failure.invalidReady
        }
        return try mergeRecoveryWire(receipt.wire, anchored: anchored)
    }

    private static func installRecovery(
        in entry: inout DirectV5MessagingActivationState.Entry, routing: DirectV5MessagingActivationState.Routing,
        invitation: DirectV5RouteRecovery.Invitation, pair: DirectV5RouteRecovery.Pair, localReadyWire: Data,
        peerReadyWire: Data, localReceiptWire: Data?, peerReceiptWire: Data?, at now: Date,
        replacementRequired: Bool = false
    ) throws {
        var delivery = entry.delivery ?? DirectV5DeliveryState()
        let peer = entry.snapshot.role == .initiator ? pair.responder : pair.initiator
        try delivery.installRecoveredRoute(
            routing, peerCheckpoint: peer.checkpoint, snapshot: entry.snapshot,
            authorizedAt: Date(timeIntervalSince1970: floor(now.timeIntervalSince1970)), replacementRequired: replacementRequired
        )
        let retired = (entry.completedRecovery?.retiredRouteIDs ?? [])
            + [invitation.context.initiatorPreviousRouteID, invitation.context.responderPreviousRouteID]
        entry.completedRecovery = .init(
            context: invitation.context, invitationDigest: invitation.digest, pairDigest: pair.digest,
            localReadyWire: localReadyWire, peerReadyWire: peerReadyWire, retiredRouteIDs: retired,
            continuationProof: .init(
                invitationWire: invitation.wire, invitationSender: invitation.sender, invitationExpiresAt: invitation.expiresAt,
                initiatorGrantWire: pair.initiator.wire, responderGrantWire: pair.responder.wire,
                localReadyReceiptWire: localReceiptWire, peerReadyReceiptWire: peerReceiptWire
            ), requiresReplacement: replacementRequired ? true : nil
        )
        entry.recovery = nil
        entry.routing = routing
        entry.leaseMaintenance = nil
        entry.delivery = delivery
    }

    private func directV5RecoveryIndex(in current: ClientState, relationshipID: UUID) throws -> Int {
        try Task.checkCancellation()
        guard !writesSuspended, !encryptionMaterialDestroyed,
              let index = current.directV5MessagingState.sessions.firstIndex(where: {
                  $0.snapshot.relationshipId == relationshipID && $0.status == .active && $0.ownerPersonaID == current.activePersonaID
                      && $0.routing != nil
              }) else { throw DirectV5Delivery.Failure.sessionUnavailable }
        return index
    }

    private func updateDirectV5Recovery<Result>(
        _ invitation: DirectV5RouteRecovery.Invitation, relationshipID: UUID, at now: Date,
        _ update: (inout DirectV5MessagingActivationState.Entry, DirectV5MessagingActivationState.RecoveryReservation) throws -> Result
    ) throws -> Result {
        let current = try loadDirectV5BootstrapState()
        let index = try directV5RecoveryIndex(in: current, relationshipID: relationshipID)
        let entry = current.directV5MessagingState.sessions[index]
        guard let reserved = entry.recovery, reserved.continuation == nil, reserved.invitationWire == invitation.wire,
              try entry.recoveryContext(relay: invitation.context.relay) == reserved.context,
              now.timeIntervalSince1970 >= Double(invitation.issuedAt), now.timeIntervalSince1970 < Double(reserved.expiresAt) else {
            throw DirectV5RouteRecovery.Failure.invalidInvitation
        }
        var updated = entry
        let result = try update(&updated, reserved)
        if updated != entry {
            var candidate = current
            candidate.directV5MessagingState.replaceDeliveryEntry(updated, at: index)
            try saveAnchoredState(candidate, replacing: current)
        }
        return result
    }

    private static func replacementRouting(
        entry: DirectV5MessagingActivationState.Entry, reservation: DirectV5MessagingActivationState.RecoveryReservation,
        pair: DirectV5RouteRecovery.Pair, invitation: DirectV5RouteRecovery.Invitation, at now: Date, expiredPair: Bool = false
    ) throws -> DirectV5MessagingActivationState.Routing {
        let role = entry.snapshot.role
        let peer = role == .initiator ? pair.responder : pair.initiator
        guard let previous = entry.routing, let local = reservation.localGrant,
              try entry.recoveryContext(relay: invitation.context.relay) == reservation.context,
              pair.binding == invitation.binding, pair.invitationDigest == invitation.digest,
              pair.grant(for: role).wire == local.wire else { throw DirectV5RouteRecovery.Failure.invalidGrant }
        let routing = DirectV5MessagingActivationState.Routing(localReceiveRoute: local.localRoute, peerSendRoute: peer.route)
        let priorRouteIDs = (entry.completedRecovery?.retiredRouteIDs ?? []) + entry.abandonedRecoveries.flatMap(\.freshRouteIDs)
        let priorCredentials = Set(routeCredentials(previous) + priorRouteIDs.map(\.rawValue))
        let localLease = routing.localReceiveRoute.route.lease
        let validTime = expiredPair || (localLease.isActive(at: now) && routing.peerSendRoute.isUsable(at: now))
        guard routing.isStructurallyValid, routing.isInitial, validTime,
              priorCredentials.isDisjoint(with: routeCredentials(routing)) else {
            throw DirectV5RouteRecovery.Failure.invalidGrant
        }
        return routing
    }

    private static func routeCredentials(_ routing: DirectV5MessagingActivationState.Routing) -> [Data] {
        let local = routing.localReceiveRoute
        let capabilities = local.clientCapabilities
        let peer = routing.peerSendRoute
        return [
            local.route.routeID.rawValue, capabilities.sendCapability.rawValue, capabilities.readCredential.rawValue,
            capabilities.renewCapability.rawValue, capabilities.teardownCapability.rawValue, local.payloadKey.rawValue,
            peer.routeID.rawValue, peer.sendCapability.rawValue, peer.payloadKey.rawValue
        ]
    }

    func directV5DeliveryEntry(
        relationshipID: UUID, endpoint: RelayEndpoint, requires: DirectV5LiveRouteRequirement = .send, at now: Date = Date()
    ) throws -> DirectV5MessagingActivationState.Entry {
        let current = try loadDirectV5BootstrapState()
        return current.directV5MessagingState.sessions[
            try directV5DeliveryIndex(
                in: current, relationshipID: relationshipID, endpoint: endpoint,
                at: now, requires: requires
            )
        ]
    }

    func enqueueDirectV5Delivery(
        _ plaintext: Data, transactionID: UUID, relationshipID: UUID, endpoint: RelayEndpoint
    ) throws -> DirectV5Delivery.Outbound {
        guard !plaintext.isEmpty, plaintext.count <= DirectV5MessageSession.maximumPlaintextBytes else {
            throw DirectV5MessageSession.Failure.invalidPayload
        }
        let digest = Data(SHA384.hash(data: plaintext))
        return try updateDirectV5Delivery(relationshipID: relationshipID, endpoint: endpoint) { entry, routing, now in
            var delivery = entry.delivery ?? DirectV5DeliveryState()
            if let sent = delivery.sent.first(where: { $0.transactionID == transactionID }) {
                guard sent.attachmentExpiresAt == nil, sent.plaintextDigest == digest else {
                    throw DirectV5Delivery.Failure.conflictingTransaction
                }
                return DirectV5Delivery.Outbound(sent, isPublished: true)
            }
            guard delivery.routeReplay == nil else { throw DirectV5Delivery.Failure.recoveryInProgress }
            if let pending = delivery.pending {
                guard pending.transaction.transactionID == transactionID else { throw DirectV5Delivery.Failure.sendPending }
                guard pending.transaction.attachmentExpiresAt == nil, pending.transaction.plaintextDigest == digest else {
                    throw DirectV5Delivery.Failure.conflictingTransaction
                }
                return DirectV5Delivery.Outbound(pending.transaction, isPublished: false)
            }
            if let upload = delivery.attachmentUpload {
                throw upload.transactionID == transactionID
                    ? DirectV5Delivery.Failure.conflictingTransaction : DirectV5Delivery.Failure.sendPending
            }
            guard delivery.sent.count < DirectV5DeliveryState.maximumSentTransactions,
                  delivery.receipts.unconfirmed.count < DirectV5DeliveryState.maximumUnconfirmedEnvelopes else {
                throw DirectV5Delivery.Failure.capacityExceeded
            }
            let session = try DirectV5MessageSession.State(restoring: entry.snapshot, invitationDigest: entry.invitationDigest)
            let sealed = try session.seal(plaintext)
            let transaction = DirectV5DeliveryState.Sent(
                transactionID: transactionID, counter: session.sendCounter, plaintextDigest: digest,
                envelopeDigest: Data(SHA384.hash(data: sealed.wire))
            )
            let envelope = DirectV5DeliveryState.RetainedEnvelope(counter: transaction.counter, wire: sealed.wire)
            let packets = try DirectV5DeliveryState.packetize(
                envelope, transaction: transaction, snapshot: entry.snapshot, route: routing.peerSendRoute, authorizedAt: now
            )
            delivery.pending = DirectV5DeliveryState.Pending(transaction: transaction, packets: packets)
            delivery.receipts.unconfirmed.append(envelope)
            entry.delivery = delivery
            sealed.state.copyDeliveryProgress(into: &entry.snapshot)
            return DirectV5Delivery.Outbound(transaction, isPublished: false)
        }
    }

    func stageDirectV5AttachmentUpload(
        _ bytes: Data, mimeType: String, ttlSeconds: Int, transactionID: UUID, relationshipID: UUID, endpoint: RelayEndpoint
    ) throws -> DirectV5Delivery.AttachmentUploadStart {
        guard (1...DirectV5Attachment.maximumBytes).contains(bytes.count), mimeType.utf8.count <= 128 else {
            throw DirectV5Attachment.Failure.invalidDescriptor
        }
        let digest = try DirectV5AttachmentUpload.transactionDigest(bytes: bytes, mimeType: mimeType, ttlSeconds: ttlSeconds)
        return try updateDirectV5Delivery(relationshipID: relationshipID, endpoint: endpoint) { entry, _, _ in
            var delivery = entry.delivery ?? DirectV5DeliveryState()
            if let existing = try delivery.preparedAttachment(transactionID: transactionID, digest: digest) {
                return .prepared(existing)
            }
            guard delivery.routeReplay == nil else { throw DirectV5Delivery.Failure.recoveryInProgress }
            guard delivery.pending == nil else { throw DirectV5Delivery.Failure.sendPending }
            if let upload = delivery.attachmentUpload {
                guard upload.transactionID == transactionID else { throw DirectV5Delivery.Failure.sendPending }
                guard try upload.transactionDigest() == digest else { throw DirectV5Delivery.Failure.conflictingTransaction }
                return .upload(.init(transactionID: transactionID, digest: digest, blobID: upload.descriptor.metadata.id))
            }
            guard delivery.sent.count < DirectV5DeliveryState.maximumSentTransactions,
                  delivery.receipts.unconfirmed.count < DirectV5DeliveryState.maximumUnconfirmedEnvelopes else {
                throw DirectV5Delivery.Failure.capacityExceeded
            }
            let upload = try DirectV5AttachmentUpload(
                transactionID: transactionID, bytes: bytes, mimeType: mimeType, ttlSeconds: ttlSeconds,
                binding: entry.snapshot.attachmentBinding(sender: entry.snapshot.role)
            )
            delivery.attachmentUpload = upload
            entry.delivery = delivery
            return .upload(.init(transactionID: transactionID, digest: digest, blobID: upload.descriptor.metadata.id))
        }
    }

    func resumeDirectV5AttachmentUpload(
        transactionID: UUID, relationshipID: UUID, endpoint: RelayEndpoint
    ) throws -> DirectV5Delivery.AttachmentUploadStart {
        let entry = try directV5DeliveryEntry(relationshipID: relationshipID, endpoint: endpoint)
        guard let delivery = entry.delivery else { throw DirectV5Delivery.Failure.staleOperation }
        if let upload = delivery.attachmentUpload, upload.transactionID == transactionID {
            return .upload(.init(
                transactionID: transactionID, digest: try upload.transactionDigest(), blobID: upload.descriptor.metadata.id
            ))
        }
        let transaction = delivery.sent.first { $0.transactionID == transactionID }
            ?? delivery.pending.map(\.transaction).flatMap { $0.transactionID == transactionID ? $0 : nil }
        guard let transaction, let result = try delivery.preparedAttachment(
            transactionID: transactionID, digest: transaction.plaintextDigest
        ) else { throw DirectV5Delivery.Failure.staleOperation }
        return .prepared(result)
    }

    func nextDirectV5AttachmentUploadStep(
        _ attempt: DirectV5Delivery.AttachmentUploadAttempt, relationshipID: UUID, endpoint: RelayEndpoint,
        limit: Int = 1
    ) throws -> DirectV5Delivery.AttachmentUploadStep {
        try updateDirectV5Delivery(relationshipID: relationshipID, endpoint: endpoint) { entry, routing, now in
            guard var delivery = entry.delivery else { throw DirectV5Delivery.Failure.staleOperation }
            if let existing = try delivery.preparedAttachment(
                transactionID: attempt.transactionID, digest: attempt.digest, expectedBlobID: attempt.blobID
            ) {
                return .prepared(existing)
            }
            guard delivery.routeReplay == nil else { throw DirectV5Delivery.Failure.recoveryInProgress }
            guard let upload = delivery.attachmentUpload, upload.transactionID == attempt.transactionID,
                  upload.descriptor.metadata.id == attempt.blobID,
                  try upload.transactionDigest() == attempt.digest else { throw DirectV5Delivery.Failure.staleOperation }
            let binding = entry.snapshot.attachmentBinding(sender: entry.snapshot.role)
            if upload.expiresAt == nil {
                return .request(.createMediaBlobV1(try upload.createRequest(binding: binding)))
            }
            let requests = try upload.nextUploadRequests(binding: binding, at: now, limit: limit)
            if let first = requests.first {
                if requests.count == 1 { return .request(.uploadMediaBlobV1(first)) }
                return .chunks(requests)
            }
            guard upload.isReady(at: now), let expiresAt = upload.expiresAt else {
                throw DirectV5Delivery.Failure.staleOperation
            }
            let session = try DirectV5MessageSession.State(restoring: entry.snapshot, invitationDigest: entry.invitationDigest)
            let sealed = try session.sealAttachment(upload.descriptor)
            let transaction = DirectV5DeliveryState.Sent(
                transactionID: attempt.transactionID, counter: session.sendCounter, plaintextDigest: attempt.digest,
                envelopeDigest: Data(SHA384.hash(data: sealed.wire)), attachmentID: attempt.blobID, attachmentExpiresAt: expiresAt
            )
            let envelope = DirectV5DeliveryState.RetainedEnvelope(counter: transaction.counter, wire: sealed.wire)
            let packets = try DirectV5DeliveryState.packetize(
                envelope, transaction: transaction, snapshot: entry.snapshot, route: routing.peerSendRoute, authorizedAt: now
            )
            delivery.pending = .init(transaction: transaction, packets: packets)
            delivery.receipts.unconfirmed.append(envelope)
            delivery.attachmentUpload = nil
            entry.delivery = delivery
            sealed.state.copyDeliveryProgress(into: &entry.snapshot)
            return .prepared(.init(transaction, isPublished: false))
        }
    }

    func recordDirectV5AttachmentUploadReceipt(
        _ receipt: DirectV5Delivery.AttachmentUploadReceipt, attempt: DirectV5Delivery.AttachmentUploadAttempt,
        relationshipID: UUID, endpoint: RelayEndpoint
    ) throws {
        try updateDirectV5Delivery(relationshipID: relationshipID, endpoint: endpoint) { entry, _, now in
            guard var delivery = entry.delivery else { throw DirectV5Delivery.Failure.staleOperation }
            if try delivery.preparedAttachment(
                transactionID: attempt.transactionID, digest: attempt.digest, expectedBlobID: attempt.blobID
            ) != nil { return }
            guard var upload = delivery.attachmentUpload, upload.transactionID == attempt.transactionID,
                  upload.descriptor.metadata.id == attempt.blobID,
                  try upload.transactionDigest() == attempt.digest else { throw DirectV5Delivery.Failure.staleOperation }
            switch receipt {
            case .created(let created):
                try upload.acceptCreate(created, binding: entry.snapshot.attachmentBinding(sender: entry.snapshot.role), at: now)
            case .uploaded(let chunk):
                try upload.acceptUpload(chunk, at: now)
            case .batch(let chunks):
                guard (1...DirectV5AttachmentUpload.checkpointChunks).contains(chunks.count) else {
                    throw DirectV5AttachmentUpload.Failure.invalidUploadReceipt
                }
                // Commit only after every receipt matches the anchored upload.
                for chunk in chunks { try upload.acceptUpload(chunk, at: now) }
            }
            delivery.attachmentUpload = upload
            entry.delivery = delivery
        }
    }

    func cancelDirectV5AttachmentUpload(transactionID: UUID, relationshipID: UUID, endpoint: RelayEndpoint) throws {
        try updateDirectV5Delivery(
            relationshipID: relationshipID, endpoint: endpoint, requires: .neither, allowsRecovery: true
        ) { entry, _, _ in
            guard var delivery = entry.delivery, delivery.attachmentUpload?.transactionID == transactionID else {
                throw DirectV5Delivery.Failure.staleOperation
            }
            delivery.attachmentUpload = nil
            entry.delivery = delivery
        }
    }

    func prepareDirectV5Publication(
        relationshipID: UUID, endpoint: RelayEndpoint, expectedTransactionID: UUID?
    ) throws -> DirectV5MessagingActivationState.Entry {
        try updateDirectV5Delivery(relationshipID: relationshipID, endpoint: endpoint) { entry, routing, now in
            if let expectedTransactionID {
                if entry.delivery?.sent.contains(where: { $0.transactionID == expectedTransactionID }) == true { return entry }
                guard entry.delivery?.pending?.transaction.transactionID == expectedTransactionID else {
                    throw DirectV5Delivery.Failure.staleOperation
                }
            }
            guard entry.delivery?.routeReplay == nil else { throw DirectV5Delivery.Failure.recoveryInProgress }
            if var delivery = entry.delivery, var pending = delivery.pending {
                guard let packets = pending.packets else { throw DirectV5Delivery.Failure.staleOperation }
                pending.packets = try packets.refreshingExpiredAuthorizations(
                    sendCapability: routing.peerSendRoute.sendCapability, at: now
                )
                delivery.pending = pending
                entry.delivery = delivery
            }
            return entry
        }
    }

    func completeDirectV5Publication(
        _ transaction: DirectV5DeliveryState.Sent, relationshipID: UUID, endpoint: RelayEndpoint
    ) throws -> DirectV5Delivery.Outbound {
        try updateDirectV5Delivery(relationshipID: relationshipID, endpoint: endpoint) { entry, _, _ in
            guard var delivery = entry.delivery else { throw DirectV5Delivery.Failure.staleOperation }
            if delivery.sent.contains(transaction) {
                return DirectV5Delivery.Outbound(transaction, isPublished: true)
            }
            guard delivery.routeReplay == nil else { throw DirectV5Delivery.Failure.recoveryInProgress }
            guard delivery.pending?.transaction == transaction else { throw DirectV5Delivery.Failure.staleOperation }
            delivery.pending = nil
            delivery.sent.append(transaction)
            entry.delivery = delivery
            return DirectV5Delivery.Outbound(transaction, isPublished: true)
        }
    }

    func nextDirectV5ReplayPacket(relationshipID: UUID, endpoint: RelayEndpoint) throws -> DirectV5Delivery.ReplayPacket? {
        try updateDirectV5Delivery(relationshipID: relationshipID, endpoint: endpoint, requires: .neither) {
            entry, routing, now in
            guard var delivery = entry.delivery, delivery.routeReplay != nil else { return nil }
            guard routing.peerSendRoute.isUsable(at: now) else { throw DirectV5Delivery.Failure.routeExpired }
            let authorizedAt = Date(timeIntervalSince1970: floor(now.timeIntervalSince1970))
            let packet = try delivery.stageNextReplayPacket(
                snapshot: entry.snapshot, route: routing.peerSendRoute, authorizedAt: authorizedAt
            )
            entry.delivery = delivery
            return packet
        }
    }

    func acknowledgeDirectV5ReplayPacket(
        _ packet: DirectV5Delivery.ReplayPacket, relationshipID: UUID, endpoint: RelayEndpoint
    ) throws {
        try updateDirectV5Delivery(relationshipID: relationshipID, endpoint: endpoint, requires: .neither) { entry, routing, _ in
            guard var delivery = entry.delivery else { throw DirectV5Delivery.Failure.staleOperation }
            try delivery.acknowledgeReplayPacket(packet, for: routing.peerSendRoute)
            entry.delivery = delivery
        }
    }

    func commitDirectV5ReceivePage(
        _ batch: OpaqueRouteSyncResponseV2, after expectedRoute: LocalOpaqueReceiveRouteV2,
        relationshipID: UUID, endpoint: RelayEndpoint
    ) throws -> [DirectV5Delivery.ReceivedMessage] {
        let messages: [DirectV5Delivery.ReceivedMessage]? = try updateDirectV5Delivery(
            relationshipID: relationshipID, endpoint: endpoint, requires: .receive
        ) { entry, routing, now in
            var routing = routing
            var route = routing.localReceiveRoute
            guard route == expectedRoute else { throw DirectV5Delivery.Failure.staleOperation }
            guard route.gapState == nil else { throw DirectV5Delivery.Failure.routeGap }
            var delivery = entry.delivery ?? DirectV5DeliveryState()
            if let gap = try delivery.validatedGap(in: batch, relativeTo: route, detectedAt: now) {
                try Self.recordDirectV5Gap(gap, in: routing, entry: &entry)
                entry.delivery = delivery
                return nil
            }
            guard !batch.packets.isEmpty else { return [] }
            var session = try DirectV5MessageSession.State(restoring: entry.snapshot, invitationDigest: entry.invitationDigest)
            var received: [DirectV5Delivery.ReceivedMessage] = []
            for record in batch.packets {
                let result = try delivery.consume(record, from: &route)
                guard case .complete(let bundle) = result else { continue }
                if DirectV5RouteLeaseControl.recognizes(bundle.payload) {
                    let accepted = try DirectV5RouteLeaseControl.accept(
                        bundle.payload, session: session, peerRoute: routing.peerSendRoute,
                        lastControlDigest: routing.peerLeaseControlDigest
                    )
                    routing.peerSendRoute = accepted.route
                    routing.peerLeaseControlDigest = accepted.digest
                    continue
                }
                if DirectV5DeliveryReceipt.recognizes(bundle.payload) {
                    let checkpoint = try DirectV5DeliveryReceipt.open(bundle.payload, session: session)
                    try delivery.acceptPeerReceipt(checkpoint)
                    continue
                }
                let wireDigest = Data(SHA384.hash(data: bundle.payload))
                switch try session.openTypedInbound(bundle.payload) {
                case .replay(let counter):
                    if let retained = delivery.inbox.first(where: { $0.counter == counter }), retained.wireDigest != wireDigest {
                        throw DirectV5Delivery.Failure.conflictingReplay
                    }
                case .message(let payload, let next):
                    guard delivery.inbox.count < DirectV5DeliveryState.maximumInboxMessages else {
                        throw DirectV5Delivery.Failure.capacityExceeded
                    }
                    let inbound: DirectV5DeliveryState.Inbound
                    switch payload {
                    case .application(let plaintext):
                        inbound = .init(counter: session.receiveCounter, wireDigest: wireDigest, plaintext: plaintext)
                    case .attachment(let descriptor):
                        inbound = .init(
                            counter: session.receiveCounter, wireDigest: wireDigest, plaintext: try descriptor.canonicalWire(), kind: .attachment
                        )
                    }
                    delivery.inbox.append(inbound)
                    delivery.receipts.latestInbound = .init(counter: inbound.counter, envelopeDigest: wireDigest)
                    received.append(DirectV5Delivery.ReceivedMessage(inbound))
                    session = next
                }
            }
            route.committedCursor = batch.nextCursor
            route.committedSequence = batch.nextSequence
            route.committedRecordDigest = batch.nextRecordDigest
            routing.localReceiveRoute = route
            entry.routing = routing
            entry.delivery = delivery
            session.copyDeliveryProgress(into: &entry.snapshot)
            return received
        }
        guard let messages else { throw DirectV5Delivery.Failure.routeGap }
        return messages
    }

    func recordDirectV5RetentionLoss(
        _ probe: OpaqueRouteSyncResponseV2, after expectedRoute: LocalOpaqueReceiveRouteV2,
        relationshipID: UUID, endpoint: RelayEndpoint
    ) throws -> Bool {
        try updateDirectV5Delivery(relationshipID: relationshipID, endpoint: endpoint, requires: .receive) { entry, routing, now in
            let route = routing.localReceiveRoute
            guard route == expectedRoute else { throw DirectV5Delivery.Failure.staleOperation }
            guard route.gapState == nil else { throw DirectV5Delivery.Failure.routeGap }
            guard probe.isStructurallyValid, probe.startsAfterSequence == probe.retentionFloorSequence,
                  probe.retentionFloorSequence > route.committedSequence else { return false }
            let delivery = entry.delivery ?? DirectV5DeliveryState()
            guard let gap = try delivery.validatedGap(in: probe, relativeTo: route, detectedAt: now),
                  gap.reason == .retentionExpired else { return false }
            try Self.recordDirectV5Gap(gap, in: routing, entry: &entry)
            return true
        }
    }

    private static func recordDirectV5Gap(
        _ gap: OpaqueRouteGapStateV2, in routing: DirectV5MessagingActivationState.Routing,
        entry: inout DirectV5MessagingActivationState.Entry
    ) throws {
        var routing = routing
        routing.localReceiveRoute.gapState = gap
        try routing.localReceiveRoute.updateReassembler { $0.discardPendingBundles() }
        entry.routing = routing
    }

    func nextDirectV5ReceiptPacket(relationshipID: UUID, endpoint: RelayEndpoint) throws -> DirectV5Delivery.ReceiptPacket? {
        try updateDirectV5Delivery(relationshipID: relationshipID, endpoint: endpoint, requires: .neither) {
            entry, routing, now in
            guard var delivery = entry.delivery, let latest = delivery.receipts.latestInbound,
                  delivery.receipts.publishedThrough != latest.counter else { return nil }
            let route = routing.peerSendRoute
            guard route.isUsable(at: now) else { throw DirectV5Delivery.Failure.routeExpired }
            // Authorization dates are stored and carried at whole-second precision.
            let authorizedAt = Date(timeIntervalSince1970: floor(now.timeIntervalSince1970))
            var publication: DirectV5DeliveryState.ReceiptPublication
            if let pending = delivery.receipts.publication {
                publication = pending
            } else {
                let session = try DirectV5MessageSession.State(restoring: entry.snapshot, invitationDigest: entry.invitationDigest)
                var wire = try DirectV5DeliveryReceipt.seal(latest, session: session)
                defer { wire.secureWipe() }
                let bundle = try OpaqueRouteSealedBundleV2.seal(
                    wire, to: route, routeRevision: DirectV5DeliveryState.packetEpoch, authorizedAt: authorizedAt
                )
                publication = .init(counter: latest.counter, packets: bundle.packets)
                guard publication.isStructurallyValid(for: route) else { throw DirectV5Delivery.Failure.capacityExceeded }
            }
            let index = publication.nextPacket
            var packet = publication.packets[index]
            if abs(now.timeIntervalSince(packet.authorization.authorizedAt)) > NoctweaveOpaqueRoutesV2.maximumAuthorizationClockSkew {
                packet = try packet.refreshingAuthorization(sendCapability: route.sendCapability, authorizedAt: authorizedAt)
                publication.packets[index] = packet
            }
            delivery.receipts.publication = publication
            entry.delivery = delivery
            return .init(counter: publication.counter, index: index, packet: packet, sendCapability: route.sendCapability)
        }
    }

    func acknowledgeDirectV5ReceiptPacket(
        _ published: DirectV5Delivery.ReceiptPacket, relationshipID: UUID, endpoint: RelayEndpoint
    ) throws -> Bool {
        try updateDirectV5Delivery(relationshipID: relationshipID, endpoint: endpoint, requires: .neither) {
            entry, _, _ in
            guard var delivery = entry.delivery else { throw DirectV5Delivery.Failure.staleOperation }
            if let confirmed = delivery.receipts.publishedThrough, confirmed >= published.counter { return true }
            guard var publication = delivery.receipts.publication, publication.counter == published.counter,
                  publication.packets.indices.contains(published.index), published.index <= publication.nextPacket,
                  publication.packets[published.index].packetID == published.packet.packetID,
                  publication.packets[published.index].sealedFrame == published.packet.sealedFrame else {
                throw DirectV5Delivery.Failure.staleOperation
            }
            guard published.index == publication.nextPacket else { return false }
            publication.nextPacket += 1
            let finished = publication.nextPacket == publication.packets.count
            if finished { delivery.receipts.publishedThrough = publication.counter }
            delivery.receipts.publication = finished ? nil : publication
            entry.delivery = delivery
            return finished
        }
    }

    func acknowledgeDirectV5Inbox(through counter: UInt64, relationshipID: UUID, endpoint: RelayEndpoint) throws {
        try updateDirectV5Delivery(
            relationshipID: relationshipID, endpoint: endpoint, requires: .neither, allowsRecovery: true
        ) { entry, _, _ in
            guard counter < entry.snapshot.receiveCounter else { throw DirectV5Delivery.Failure.invalidCounter }
            entry.delivery?.inbox.removeAll { $0.counter <= counter }
        }
    }

    private func directV5DeliveryIndex(
        in state: ClientState, relationshipID: UUID, endpoint: RelayEndpoint, at now: Date,
        requires: DirectV5LiveRouteRequirement
    ) throws -> Int {
        try Task.checkCancellation()
        guard !writesSuspended, !encryptionMaterialDestroyed,
              let index = state.directV5MessagingState.sessions.firstIndex(where: {
                  $0.snapshot.relationshipId == relationshipID && $0.status == .active && $0.ownerPersonaID == state.activePersonaID
              }),
              let routing = state.directV5MessagingState.sessions[index].routing else {
            throw DirectV5Delivery.Failure.sessionUnavailable
        }
        guard endpoint == routing.peerSendRoute.relay, endpoint == routing.localReceiveRoute.relay else {
            throw DirectV5Delivery.Failure.relayMismatch
        }
        switch requires {
        case .send:
            guard state.directV5MessagingState.sessions[index].recovery == nil else { throw DirectV5Delivery.Failure.recoveryInProgress }
            guard !state.directV5MessagingState.sessions[index].replacementRequired,
                  routing.peerSendRoute.isUsable(at: now) else { throw DirectV5Delivery.Failure.routeExpired }
        case .receive:
            guard state.directV5MessagingState.sessions[index].recovery == nil else { throw DirectV5Delivery.Failure.recoveryInProgress }
            guard !state.directV5MessagingState.sessions[index].replacementRequired,
                  routing.localReceiveRoute.route.lease.isActive(at: now) else { throw DirectV5Delivery.Failure.routeExpired }
        case .neither:
            break
        }
        return index
    }

    func updateDirectV5Delivery<Result>(
        relationshipID: UUID, endpoint: RelayEndpoint, requires: DirectV5LiveRouteRequirement = .send,
        allowsRecovery: Bool = false,
        _ update: (inout DirectV5MessagingActivationState.Entry, DirectV5MessagingActivationState.Routing, Date) throws -> Result
    ) throws -> Result {
        let current = try loadDirectV5BootstrapState()
        let now = Date()
        let index = try directV5DeliveryIndex(
            in: current, relationshipID: relationshipID, endpoint: endpoint,
            at: now, requires: requires
        )
        let entry = current.directV5MessagingState.sessions[index]
        guard allowsRecovery || entry.recovery == nil else { throw DirectV5Delivery.Failure.recoveryInProgress }
        guard allowsRecovery || !entry.replacementRequired else { throw DirectV5Delivery.Failure.routeExpired }
        guard let routing = entry.routing else { throw DirectV5Delivery.Failure.sessionUnavailable }
        var updated = entry
        let result = try update(&updated, routing, now)
        if updated != entry {
            var candidate = current
            candidate.directV5MessagingState.replaceDeliveryEntry(updated, at: index)
            try saveAnchoredState(candidate, replacing: current)
        }
        return result
    }

    private func preservingLegacyIdentifiers(
        in current: ClientState,
        additionalIdentifiers: Set<UUID> = []
    ) throws -> ClientState {
        var candidate = current
        try candidate.directV5BootstrapJournal.preserveLegacyIdentifiers(
            current.legacyPairwiseIdentifiers.union(additionalIdentifiers)
        )
        return candidate
    }

    private func saveAnchoredState(
        _ state: ClientState,
        replacing expectedState: ClientState?
    ) throws {
        guard !encryptionMaterialDestroyed, !writesSuspended else { throw ClientStateStoreError.encryptionFailed }
        #if !DEBUG
        guard protection == .encrypted else {
            throw ClientStateStoreError.insecureProtectionUnavailable
        }
        #endif
        guard try state.isStructurallyValidThrowing else {
            throw ClientStateError.invalidState
        }
        if let expectedState,
           !(try expectedState.isStructurallyValidThrowing) {
            throw ClientStateError.invalidState
        }
        try ensurePrivateDirectory()
        var payload = try NoctweaveCoder.encode(state, sortedKeys: true)
        defer { payload.secureWipe() }
        guard payload.count <= Self.maximumPlaintextBytes else {
            throw ClientStateStoreError.stateTooLarge
        }

        try withExclusiveFileLock {
            if protection == .insecurePlaintextForTesting {
                guard state.directV5BootstrapJournal.isEmpty, state.directV5MessagingState.isEmpty else {
                    throw DirectV5BootstrapJournalError.stateUnavailable
                }
                if FileManager.default.fileExists(atPath: fileURL.path) {
                    var currentPayload = try readBoundedData(from: fileURL)
                    defer { currentPayload.secureWipe() }
                    _ = try NoctweaveCoder.decode(
                        ClientState.self,
                        from: currentPayload
                    )
                    guard try expectedStateMatchesPayload(
                        expectedState,
                        payload: currentPayload
                    ) else {
                        throw ClientStateStoreError.concurrentUpdate
                    }
                } else {
                    // The plaintext mode is test-only and has no external
                    // rollback anchor. Preserve bootstrap compatibility for a
                    // caller-constructed baseline when no file exists.
                }
                try writePlaintextAtomically(payload)
                return
            }
            guard let rollbackAnchorStore else {
                throw ClientStateStoreError.rollbackAnchorUnavailable
            }

            try migrateLegacyPathScopeIfNeeded(to: rollbackAnchorStore)
            let prior = try resolveEncryptedState(
                using: rollbackAnchorStore,
                scopeDigest: storeScopeDigest
            )
            if case .empty = prior, !state.directV5BootstrapJournal.isEmpty || !state.directV5MessagingState.isEmpty {
                throw DirectV5BootstrapJournalError.unauthorizedMutation
            }
            try requireExpectedState(expectedState, matches: prior)
            let currentRecord = try rollbackAnchorStore.load()
            guard currentRecord?.pending == nil,
                  currentRecord?.current == prior.anchor else {
                throw ClientStateStoreError.concurrentUpdate
            }
            let current = prior.anchor
            guard current?.generation != ClientStateRollbackAnchor.maximumGeneration else {
                throw ClientStateStoreError.storageUnavailable
            }
            let generation = (current?.generation ?? 0) + 1
            let envelope = try encrypt(
                payload,
                generation: generation,
                previousStateDigest: current?.stateDigest,
                scopeDigest: storeScopeDigest
            )
            let next = try ClientStateRollbackAnchor(
                generation: generation,
                stateDigest: envelope.stateDigest
            )
            let stagedRecord = try ClientStateRollbackAnchorRecord(
                current: current,
                pending: next
            )
            let committedRecord = try ClientStateRollbackAnchorRecord(
                current: next,
                pending: nil
            )
            var encoded = try NoctweaveCoder.encode(envelope, sortedKeys: true)
            defer { encoded.secureWipe() }
            guard encoded.count <= Self.maximumStoredBytes else {
                throw ClientStateStoreError.stateTooLarge
            }

            try writePendingFile(encoded)
            do {
                try rollbackAnchorStore.compareAndSwap(
                    expected: currentRecord,
                    replacement: stagedRecord
                )
            } catch ClientStateRollbackAnchorError.compareAndSwapFailed {
                try? SecureLocalFileIO.unlinkIfPresent(at: pendingFileURL)
                throw ClientStateStoreError.concurrentUpdate
            }

            try replaceMainWithPendingFile()
            do {
                try rollbackAnchorStore.compareAndSwap(
                    expected: stagedRecord,
                    replacement: committedRecord
                )
            } catch ClientStateRollbackAnchorError.compareAndSwapFailed {
                // The new file and staged anchor are recoverable on the next
                // load. Never roll either one back here.
                throw ClientStateStoreError.concurrentUpdate
            }
        }
    }

    /// Atomically capture the latest persisted state and fence queued writers
    /// before staging a destructive replacement. This store cannot resume writes.
    public func suspendForLocalTransition() throws -> ClientState? {
        guard !writesSuspended else { throw ClientStateStoreError.concurrentUpdate }
        let snapshot = try load()
        writesSuspended = true
        liveDirectV5Reservations.removeAll()
        return snapshot
    }

    public func warmUpKeychain() throws {
        guard protection == .encrypted else { return }
        _ = try encryptionKey()
        guard let rollbackAnchorStore else {
            throw ClientStateStoreError.rollbackAnchorUnavailable
        }
        _ = try rollbackAnchorStore.load()
    }

    /// Adopts an authenticated encrypted state written by an older test host
    /// that used only a process-local rollback anchor.
    ///
    /// This SPI is deliberately unavailable to normal application storage: it
    /// requires both an explicitly supplied encryption key and a caller-owned
    /// anchor store. The ciphertext is fully authenticated and decoded before
    /// its existing generation and digest become the first durable anchor.
    @_spi(Testing)
    public func adoptUnanchoredEncryptedStateForTesting() throws {
        guard protection == .encrypted,
              suppliedEncryptionKey != nil,
              let rollbackAnchorStore else {
            throw ClientStateStoreError.rollbackAnchorUnavailable
        }

        try ensurePrivateDirectory()
        try withExclusiveFileLock {
            guard try rollbackAnchorStore.load() == nil else { return }
            guard !FileManager.default.fileExists(atPath: pendingFileURL.path)
            else {
                throw ClientStateStoreError.rollbackDetected
            }
            guard let envelope = try readEnvelopeIfPresent(from: fileURL) else {
                return
            }
            guard envelope.isStructurallyValid else {
                throw ClientStateStoreError.rollbackDetected
            }

            var payload = try decrypt(envelope, scopeDigest: storeScopeDigest)
            defer { payload.secureWipe() }
            let decoded = try NoctweaveCoder.decode(
                ClientState.self,
                from: payload
            )
            guard try decoded.isStructurallyValidThrowing else {
                throw ClientStateStoreError.rollbackDetected
            }

            let anchor = try ClientStateRollbackAnchor(
                generation: envelope.generation,
                stateDigest: envelope.stateDigest
            )
            let record = try ClientStateRollbackAnchorRecord(
                current: anchor,
                pending: nil
            )
            do {
                try rollbackAnchorStore.compareAndSwap(
                    expected: nil,
                    replacement: record
                )
            } catch ClientStateRollbackAnchorError.compareAndSwapFailed {
                throw ClientStateStoreError.concurrentUpdate
            }
        }
    }

    /// Intentionally erases this local database without treating unexplained
    /// file loss as a reset. The trusted anchor advances to an identity-free
    /// tombstone, so replaying an older encrypted file remains detectable and a
    /// later fresh database starts at the next local generation.
    public func eraseAllLocalState() throws {
        guard !encryptionMaterialDestroyed else { throw ClientStateStoreError.encryptionFailed }
        liveDirectV5Reservations.removeAll()
        try eraseLocalStateFiles(preservingCiphertext: false)
    }

    /// Distinguishes an intentional reset from unexplained file loss. This also
    /// finishes an interrupted, anchored erase before onboarding can continue.
    public func isAwaitingFreshState() throws -> Bool {
        guard !encryptionMaterialDestroyed else { throw ClientStateStoreError.encryptionFailed }
        guard protection == .encrypted, let rollbackAnchorStore else { return false }
        try ensurePrivateDirectory()
        return try withExclusiveFileLock {
            if case .empty(let anchor) = try resolveEncryptedState(using: rollbackAnchorStore, scopeDigest: storeScopeDigest) {
                return anchor?.kind == .erased
            }
            return false
        }
    }

    private func eraseLocalStateFiles(preservingCiphertext: Bool) throws {
        try ensurePrivateDirectory()
        try withExclusiveFileLock {
            let retiredDirectory = fileURL.appendingPathExtension("retired")
            if preservingCiphertext {
                for source in [fileURL, pendingFileURL] where FileManager.default.fileExists(atPath: source.path) {
                    let ciphertext = try readBoundedData(from: source)
                    try SecureLocalFileIO.ensurePrivateDirectory(at: retiredDirectory)
                    let destination = retiredDirectory.appendingPathComponent(UUID().uuidString + ".nwstate")
                    try SecureLocalFileIO.writeAtomicPrivateFile(ciphertext, to: destination,
                        maximumBytes: Self.maximumStoredBytes, excludedFromBackup: true)
                }
            } else if FileManager.default.fileExists(atPath: retiredDirectory.path) {
                try SecureLocalFileIO.ensurePrivateDirectory(at: retiredDirectory)
                try FileManager.default.removeItem(at: retiredDirectory)
            }
            if protection == .insecurePlaintextForTesting {
                try removeStateFilesAndSync()
                return
            }
            guard let rollbackAnchorStore else {
                throw ClientStateStoreError.rollbackAnchorUnavailable
            }
            let record = try rollbackAnchorStore.load()
            if let pending = record?.pending, pending.kind == .erased {
                guard constantTimeEqual(
                    pending.stateDigest,
                    erasedStateDigest(
                        generation: pending.generation,
                        previousStateDigest: record?.current?.stateDigest,
                        scopeDigest: storeScopeDigest
                    )
                ) else {
                    throw ClientStateStoreError.rollbackDetected
                }
                try removeStateFilesAndSync()
                let committed = try ClientStateRollbackAnchorRecord(
                    current: pending,
                    pending: nil
                )
                do {
                    try rollbackAnchorStore.compareAndSwap(
                        expected: record,
                        replacement: committed
                    )
                } catch ClientStateRollbackAnchorError.compareAndSwapFailed {
                    throw ClientStateStoreError.concurrentUpdate
                }
                return
            }
            if let current = record?.current,
               record?.pending == nil,
               current.kind == .erased {
                try removeStateFilesAndSync()
                return
            }

            let base = record?.pending ?? record?.current
            guard base?.generation != ClientStateRollbackAnchor.maximumGeneration else {
                throw ClientStateStoreError.storageUnavailable
            }
            let generation = (base?.generation ?? 0) + 1
            let tombstone = try ClientStateRollbackAnchor(
                generation: generation,
                stateDigest: erasedStateDigest(
                    generation: generation,
                    previousStateDigest: base?.stateDigest,
                    scopeDigest: storeScopeDigest
                ),
                kind: .erased
            )
            let staged = try ClientStateRollbackAnchorRecord(
                current: base,
                pending: tombstone
            )
            let committed = try ClientStateRollbackAnchorRecord(
                current: tombstone,
                pending: nil
            )
            do {
                try rollbackAnchorStore.compareAndSwap(
                    expected: record,
                    replacement: staged
                )
            } catch ClientStateRollbackAnchorError.compareAndSwapFailed {
                throw ClientStateStoreError.concurrentUpdate
            }
            try removeStateFilesAndSync()
            do {
                try rollbackAnchorStore.compareAndSwap(
                    expected: staged,
                    replacement: committed
                )
            } catch ClientStateRollbackAnchorError.compareAndSwapFailed {
                throw ClientStateStoreError.concurrentUpdate
            }
        }
    }

    /// Rebinds the legacy absolute-path-scoped database to a stable host scope.
    ///
    /// Apple may move an app's data container while preserving its contents
    /// during an update. Older Noctweave stores included that absolute path in
    /// both AEAD associated data and the Keychain anchor account. When the
    /// legacy anchor is still addressable, migrate in place before resolving
    /// the stable store. The staged anchor makes every interruption recoverable:
    /// either the legacy file remains authoritative or the stable pending file
    /// is promoted on the next open.
    private func migrateLegacyPathScopeIfNeeded(
        to stableAnchorStore: any ClientStateRollbackAnchorStore
    ) throws {
        guard let legacyStoreScopeDigest,
              let legacyRollbackAnchorStore,
              try stableAnchorStore.load() == nil,
              try legacyRollbackAnchorStore.load() != nil else {
            return
        }

        let legacy = try resolveEncryptedState(
            using: legacyRollbackAnchorStore,
            scopeDigest: legacyStoreScopeDigest
        )
        switch legacy {
        case .empty(let legacyAnchor):
            guard let legacyAnchor, legacyAnchor.kind == .erased else { return }
            let migrated = try ClientStateRollbackAnchor(
                generation: legacyAnchor.generation,
                stateDigest: erasedStateDigest(
                    generation: legacyAnchor.generation,
                    previousStateDigest: nil,
                    scopeDigest: storeScopeDigest
                ),
                kind: .erased
            )
            do {
                try stableAnchorStore.compareAndSwap(
                    expected: nil,
                    replacement: try ClientStateRollbackAnchorRecord(
                        current: migrated,
                        pending: nil
                    )
                )
            } catch ClientStateRollbackAnchorError.compareAndSwapFailed {
                throw ClientStateStoreError.concurrentUpdate
            }

        case .state(let legacyEnvelope, let legacyAnchor):
            guard legacyAnchor.kind == .state,
                  legacyAnchor.generation < ClientStateRollbackAnchor.maximumGeneration else {
                throw ClientStateStoreError.storageUnavailable
            }
            var payload = try decrypt(
                legacyEnvelope,
                scopeDigest: legacyStoreScopeDigest
            )
            defer { payload.secureWipe() }
            _ = try NoctweaveCoder.decode(ClientState.self, from: payload)

            let generation = legacyAnchor.generation + 1
            let migratedEnvelope = try encrypt(
                payload,
                generation: generation,
                previousStateDigest: legacyAnchor.stateDigest,
                scopeDigest: storeScopeDigest
            )
            let migratedAnchor = try ClientStateRollbackAnchor(
                generation: generation,
                stateDigest: migratedEnvelope.stateDigest
            )
            let staged = try ClientStateRollbackAnchorRecord(
                current: legacyAnchor,
                pending: migratedAnchor
            )
            let committed = try ClientStateRollbackAnchorRecord(
                current: migratedAnchor,
                pending: nil
            )
            var encoded = try NoctweaveCoder.encode(
                migratedEnvelope,
                sortedKeys: true
            )
            defer { encoded.secureWipe() }
            guard encoded.count <= Self.maximumStoredBytes else {
                throw ClientStateStoreError.stateTooLarge
            }

            try writePendingFile(encoded)
            do {
                try stableAnchorStore.compareAndSwap(
                    expected: nil,
                    replacement: staged
                )
            } catch ClientStateRollbackAnchorError.compareAndSwapFailed {
                try? removeFileIfPresent(at: pendingFileURL)
                throw ClientStateStoreError.concurrentUpdate
            } catch {
                try? removeFileIfPresent(at: pendingFileURL)
                throw error
            }
            try replaceMainWithPendingFile()
            try finalizeRecoveredAnchor(
                anchorStore: stableAnchorStore,
                expected: staged,
                committed: committed
            )
        }
    }

    private func requireExpectedState(
        _ expectedState: ClientState?,
        matches resolved: ResolvedEncryptedState
    ) throws {
        switch resolved {
        case .empty(let anchor):
            // A never-initialized store may accept a caller-constructed local
            // baseline. An erased anchored store may not: only an explicitly
            // fresh aggregate can advance beyond its tombstone.
            guard anchor == nil || expectedState == nil else {
                throw ClientStateStoreError.concurrentUpdate
            }
        case .state(let envelope, _):
            guard let expectedState else {
                throw ClientStateStoreError.concurrentUpdate
            }
            var payload = try decrypt(envelope, scopeDigest: storeScopeDigest)
            defer { payload.secureWipe() }
            _ = try NoctweaveCoder.decode(ClientState.self, from: payload)
            guard try expectedStateMatchesPayload(
                expectedState,
                payload: payload
            ) else {
                throw ClientStateStoreError.concurrentUpdate
            }
        }
    }

    /// `ClientState` contains `Date` values whose in-memory precision can be
    /// finer than the canonical wire representation. Compare the exact
    /// canonical bytes the caller previously observed instead of Swift value
    /// equality, while still requiring a structurally valid decoded file.
    private func expectedStateMatchesPayload(
        _ expectedState: ClientState?,
        payload: Data
    ) throws -> Bool {
        guard let expectedState else { return false }
        var expectedPayload = try NoctweaveCoder.encode(
            expectedState,
            sortedKeys: true
        )
        defer { expectedPayload.secureWipe() }
        return expectedPayload == payload
    }

    private func resolveEncryptedState(
        using anchorStore: any ClientStateRollbackAnchorStore,
        scopeDigest: Data
    ) throws -> ResolvedEncryptedState {
        let record = try anchorStore.load()
        let mainExists = FileManager.default.fileExists(atPath: fileURL.path)
        let pendingExists = FileManager.default.fileExists(atPath: pendingFileURL.path)

        guard let record else {
            if mainExists {
                throw ClientStateStoreError.rollbackDetected
            }
            if pendingExists {
                try removeFileIfPresent(at: pendingFileURL)
            }
            return .empty(anchor: nil)
        }
        guard record.isStructurallyValid else {
            throw ClientStateStoreError.rollbackDetected
        }

        if let pending = record.pending {
            if pending.kind == .erased {
                guard constantTimeEqual(
                    pending.stateDigest,
                    erasedStateDigest(
                        generation: pending.generation,
                        previousStateDigest: record.current?.stateDigest,
                        scopeDigest: scopeDigest
                    )
                ) else {
                    throw ClientStateStoreError.rollbackDetected
                }
                try removeStateFilesAndSync()
                let committed = try ClientStateRollbackAnchorRecord(
                    current: pending,
                    pending: nil
                )
                try finalizeRecoveredAnchor(
                    anchorStore: anchorStore,
                    expected: record,
                    committed: committed
                )
                return .empty(anchor: pending)
            }
            if let mainEnvelope = try readEnvelopeIfPresent(from: fileURL),
               envelope(mainEnvelope, matches: pending, scopeDigest: scopeDigest),
               pendingChainIsValid(mainEnvelope, record: record) {
                try SecureLocalFileIO.hardenAndSynchronizePrivateFile(
                    at: fileURL,
                    excludedFromBackup: true
                )
                try removeFileIfPresent(at: pendingFileURL)
                let committed = try ClientStateRollbackAnchorRecord(current: pending, pending: nil)
                try finalizeRecoveredAnchor(
                    anchorStore: anchorStore,
                    expected: record,
                    committed: committed
                )
                return .state(envelope: mainEnvelope, anchor: pending)
            }
            if let stagedEnvelope = try readEnvelopeIfPresent(from: pendingFileURL),
               envelope(stagedEnvelope, matches: pending, scopeDigest: scopeDigest),
               pendingChainIsValid(stagedEnvelope, record: record) {
                try replaceMainWithPendingFile()
                let committed = try ClientStateRollbackAnchorRecord(current: pending, pending: nil)
                try finalizeRecoveredAnchor(
                    anchorStore: anchorStore,
                    expected: record,
                    committed: committed
                )
                return .state(envelope: stagedEnvelope, anchor: pending)
            }
            throw ClientStateStoreError.rollbackDetected
        }

        guard let current = record.current else {
            throw ClientStateStoreError.rollbackDetected
        }
        if current.kind == .erased {
            guard !mainExists, !pendingExists else {
                throw ClientStateStoreError.rollbackDetected
            }
            return .empty(anchor: current)
        }
        guard
              let mainEnvelope = try readEnvelopeIfPresent(from: fileURL),
              envelope(mainEnvelope, matches: current, scopeDigest: scopeDigest) else {
            throw ClientStateStoreError.rollbackDetected
        }
        if pendingExists {
            try removeFileIfPresent(at: pendingFileURL)
        }
        return .state(envelope: mainEnvelope, anchor: current)
    }

    private func finalizeRecoveredAnchor(
        anchorStore: any ClientStateRollbackAnchorStore,
        expected: ClientStateRollbackAnchorRecord,
        committed: ClientStateRollbackAnchorRecord
    ) throws {
        do {
            try anchorStore.compareAndSwap(expected: expected, replacement: committed)
        } catch ClientStateRollbackAnchorError.compareAndSwapFailed {
            throw ClientStateStoreError.concurrentUpdate
        }
    }

    private func encrypt(
        _ payload: Data,
        generation: UInt64,
        previousStateDigest: Data?,
        scopeDigest: Data
    ) throws -> EncryptedStateEnvelope {
        let aad = stateAAD(
            generation: generation,
            previousStateDigest: previousStateDigest,
            scopeDigest: scopeDigest
        )
        let sealed = try AES.GCM.seal(payload, using: try encryptionKey(), authenticating: aad)
        guard var combined = sealed.combined else {
            throw ClientStateStoreError.encryptionFailed
        }
        defer { combined.secureWipe() }
        let digest = stateDigest(
            generation: generation,
            previousStateDigest: previousStateDigest,
            sealed: combined,
            scopeDigest: scopeDigest
        )
        return try EncryptedStateEnvelope(
            version: Self.envelopeVersion,
            generation: generation,
            previousStateDigest: previousStateDigest,
            stateDigest: digest,
            sealed: combined
        )
    }

    private func decrypt(
        _ envelope: EncryptedStateEnvelope,
        scopeDigest: Data
    ) throws -> Data {
        let expectedDigest = stateDigest(
            generation: envelope.generation,
            previousStateDigest: envelope.previousStateDigest,
            sealed: envelope.sealed,
            scopeDigest: scopeDigest
        )
        guard constantTimeEqual(expectedDigest, envelope.stateDigest) else {
            throw ClientStateStoreError.rollbackDetected
        }
        let sealed = try AES.GCM.SealedBox(combined: envelope.sealed)
        let aad = stateAAD(
            generation: envelope.generation,
            previousStateDigest: envelope.previousStateDigest,
            scopeDigest: scopeDigest
        )
        return try Self.openAuthenticatedState(
            sealed,
            authenticating: aad,
            keyProvider: encryptionKey
        )
    }

    static func openAuthenticatedState(
        _ sealed: AES.GCM.SealedBox,
        authenticating aad: Data,
        keyProvider: () throws -> SymmetricKey
    ) throws -> Data {
        // Resolve secure storage before entering the authentication-failure
        // boundary. A locked or temporarily unavailable Keychain is a
        // recoverable host condition, not evidence that the ciphertext or key
        // is corrupt.
        let key = try keyProvider()
        do {
            return try AES.GCM.open(sealed, using: key, authenticating: aad)
        } catch {
            throw ClientStateStoreError.encryptionFailed
        }
    }

    private func stateAAD(
        generation: UInt64,
        previousStateDigest: Data?,
        scopeDigest: Data
    ) -> Data {
        var material = Self.stateAADDomain
        material.append(scopeDigest)
        material.appendUInt64BigEndian(generation)
        if let previousStateDigest {
            material.append(1)
            material.append(previousStateDigest)
        } else {
            material.append(0)
        }
        return material
    }

    private func stateDigest(
        generation: UInt64,
        previousStateDigest: Data?,
        sealed: Data,
        scopeDigest: Data
    ) -> Data {
        var material = Self.stateDigestDomain
        material.append(stateAAD(
            generation: generation,
            previousStateDigest: previousStateDigest,
            scopeDigest: scopeDigest
        ))
        material.append(sealed)
        return Data(SHA256.hash(data: material))
    }

    private func envelope(
        _ envelope: EncryptedStateEnvelope,
        matches anchor: ClientStateRollbackAnchor,
        scopeDigest: Data
    ) -> Bool {
        anchor.kind == .state
            && envelope.generation == anchor.generation
            && constantTimeEqual(envelope.stateDigest, anchor.stateDigest)
            && constantTimeEqual(
                stateDigest(
                    generation: envelope.generation,
                    previousStateDigest: envelope.previousStateDigest,
                    sealed: envelope.sealed,
                    scopeDigest: scopeDigest
                ),
                envelope.stateDigest
            )
    }

    private func pendingChainIsValid(
        _ envelope: EncryptedStateEnvelope,
        record: ClientStateRollbackAnchorRecord
    ) -> Bool {
        guard let pending = record.pending,
              pending.kind == .state,
              envelope.generation == pending.generation else {
            return false
        }
        if let current = record.current {
            return envelope.previousStateDigest == current.stateDigest
                && pending.generation == current.generation + 1
        }
        return envelope.generation == 1 && envelope.previousStateDigest == nil
    }

    private func erasedStateDigest(
        generation: UInt64,
        previousStateDigest: Data?,
        scopeDigest: Data
    ) -> Data {
        var material = Self.erasedStateDigestDomain
        material.append(scopeDigest)
        material.appendUInt64BigEndian(generation)
        if let previousStateDigest {
            material.append(1)
            material.append(previousStateDigest)
        } else {
            material.append(0)
        }
        return Data(SHA256.hash(data: material))
    }

    private func readEnvelopeIfPresent(from url: URL) throws -> EncryptedStateEnvelope? {
        guard FileManager.default.fileExists(atPath: url.path) else { return nil }
        var data = try readBoundedData(from: url)
        defer { data.secureWipe() }
        do {
            return try NoctweaveCoder.decode(EncryptedStateEnvelope.self, from: data)
        } catch {
            throw ClientStateStoreError.rollbackDetected
        }
    }

    private func readBoundedData(from url: URL) throws -> Data {
        for attempt in 0..<3 {
            do {
                return try SecureLocalFileIO.readBoundedRegularFile(
                    at: url,
                    maximumBytes: Self.maximumStoredBytes
                )
            } catch SecureLocalFileIOError.changedDuringRead where attempt < 2 {
                // Discard the entire unstable read. Each retry still requires a
                // stable descriptor/version and then the normal AEAD/anchor checks.
                continue
            } catch SecureLocalFileIOError.tooLarge {
                throw ClientStateStoreError.stateTooLarge
            } catch {
                throw ClientStateStoreError.storageUnavailable
            }
        }
        throw ClientStateStoreError.storageUnavailable
    }

    private func writePlaintextAtomically(_ data: Data) throws {
        try SecureLocalFileIO.writeAtomicPrivateFile(
            data,
            to: fileURL,
            maximumBytes: Self.maximumStoredBytes,
            excludedFromBackup: true
        )
    }

    private func removeStateFilesAndSync() throws {
        try removeFileIfPresent(at: pendingFileURL)
        try removeFileIfPresent(at: fileURL)
    }

    private func removeFileIfPresent(at url: URL) throws {
        do {
            try SecureLocalFileIO.unlinkIfPresent(at: url)
        } catch {
            throw ClientStateStoreError.storageUnavailable
        }
    }

    private func writePendingFile(_ data: Data) throws {
        try SecureLocalFileIO.writeAtomicPrivateFile(
            data,
            to: pendingFileURL,
            maximumBytes: Self.maximumStoredBytes,
            excludedFromBackup: true
        )
        do {
            try SecureLocalFileIO.hardenAndSynchronizePrivateFile(
                at: pendingFileURL,
                excludedFromBackup: true
            )
        } catch {
            try? SecureLocalFileIO.unlinkIfPresent(at: pendingFileURL)
            throw error
        }
    }

    private func replaceMainWithPendingFile() throws {
        do {
            try SecureLocalFileIO.replaceFile(
                at: fileURL,
                with: pendingFileURL
            )
            try SecureLocalFileIO.hardenAndSynchronizePrivateFile(
                at: fileURL,
                excludedFromBackup: true
            )
        } catch {
            throw ClientStateStoreError.storageUnavailable
        }
    }

    /// Terminal for this store instance: queued writers cannot recreate destroyed state.
    /// Keeping ciphertext is meaningful only for encrypted stores.
    public func destroyLocalEncryptionMaterial(preservingCiphertext: Bool) throws {
        guard !encryptionMaterialDestroyed else { throw ClientStateStoreError.encryptionFailed }
        guard protection == .encrypted else { throw ClientStateStoreError.encryptionFailed }
        // Legacy unscoped stores share a Keychain item. Never destroy another
        // store's key as a side effect; those hosts must migrate to a stable scope.
        guard usesSuppliedEncryptionKey || encryptionKeyAccount != "vault-key-v1" else {
            throw ClientStateStoreError.storageUnavailable
        }
        encryptionMaterialDestroyed = true
        liveDirectV5Reservations.removeAll()
        suppliedEncryptionKey = nil
        var failure: Error?
        if !usesSuppliedEncryptionKey {
            do {
                try keyProvider.destroyKey(service: Self.secureStorageService,
                    account: encryptionKeyAccount, usesDataProtectionKeychain: usesDataProtectionKeychain)
            } catch { failure = error }
        }
        // Retained ciphertext is kept outside the active state slot. Its trusted
        // tombstone lets the next session start onboarding with independent keys.
        if failure == nil {
            do { try eraseLocalStateFiles(preservingCiphertext: preservingCiphertext) } catch { failure = error }
        } else if !preservingCiphertext {
            // Remove recoverable files even if Keychain deletion failed, but do
            // not advertise a completed reset or silently reuse that old key.
            do {
                try ensurePrivateDirectory()
                try withExclusiveFileLock { try removeStateFilesAndSync() }
            } catch { /* Preserve the original key-deletion failure. */ }
        }
        if let failure { throw failure }
    }

    private func encryptionKey() throws -> SymmetricKey {
        guard !encryptionMaterialDestroyed else { throw ClientStateStoreError.encryptionFailed }
        if let suppliedEncryptionKey {
            return suppliedEncryptionKey
        }
        return try keyProvider.loadOrCreateKey(
            service: Self.secureStorageService,
            account: encryptionKeyAccount,
            usesDataProtectionKeychain: usesDataProtectionKeychain
        )
    }

    private func ensurePrivateDirectory() throws {
        do {
            try SecureLocalFileIO.ensurePrivateDirectory(
                at: fileURL.deletingLastPathComponent()
            )
        } catch {
            throw ClientStateStoreError.storageUnavailable
        }
    }

    private func withExclusiveFileLock<T>(_ body: () throws -> T) throws -> T {
        let directory: Int32 = lockFileURL.deletingLastPathComponent()
            .withUnsafeFileSystemRepresentation { path in
                guard let path else { return -1 }
                return open(
                    path,
                    O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW
                )
            }
        guard directory >= 0 else {
            throw ClientStateStoreError.storageUnavailable
        }
        defer { _ = close(directory) }
        let name = lockFileURL.lastPathComponent
        guard !name.isEmpty, name != ".", name != "..", !name.contains("/") else {
            throw ClientStateStoreError.storageUnavailable
        }
        let descriptor: Int32 = name.withCString { filename in
            openat(
                directory,
                filename,
                O_CREAT | O_RDWR | O_CLOEXEC | O_NOFOLLOW,
                S_IRUSR | S_IWUSR
            )
        }
        guard descriptor >= 0 else {
            throw ClientStateStoreError.storageUnavailable
        }
        defer { _ = close(descriptor) }
        var status = stat()
        guard fstat(descriptor, &status) == 0,
              (status.st_mode & mode_t(S_IFMT)) == mode_t(S_IFREG),
              status.st_uid == geteuid(),
              fchmod(descriptor, mode_t(0o600)) == 0 else {
            throw ClientStateStoreError.storageUnavailable
        }
        guard flock(descriptor, LOCK_EX) == 0 else {
            throw ClientStateStoreError.storageUnavailable
        }
        defer { _ = flock(descriptor, LOCK_UN) }
        try? SecureLocalFileIO.hardenAndSynchronizePrivateFile(
            at: lockFileURL,
            excludedFromBackup: true
        )
        return try body()
    }
}

private enum ResolvedEncryptedState {
    case empty(anchor: ClientStateRollbackAnchor?)
    case state(envelope: EncryptedStateEnvelope, anchor: ClientStateRollbackAnchor)

    var anchor: ClientStateRollbackAnchor? {
        switch self {
        case .empty(let anchor):
            return anchor
        case .state(_, let anchor):
            return anchor
        }
    }
}

private struct EncryptedStateEnvelope: Codable {
    let version: Int
    let generation: UInt64
    let previousStateDigest: Data?
    let stateDigest: Data
    let sealed: Data

    private enum CodingKeys: String, CodingKey, CaseIterable {
        case version
        case generation
        case previousStateDigest
        case stateDigest
        case sealed
    }

    init(
        version: Int,
        generation: UInt64,
        previousStateDigest: Data?,
        stateDigest: Data,
        sealed: Data
    ) throws {
        self.version = version
        self.generation = generation
        self.previousStateDigest = previousStateDigest
        self.stateDigest = stateDigest
        self.sealed = sealed
        guard isStructurallyValid else {
            throw ClientStateStoreError.rollbackDetected
        }
    }

    init(from decoder: Decoder) throws {
        let strict = try decoder.container(keyedBy: EncryptedStateEnvelopeCodingKey.self)
        guard Set(strict.allKeys.map(\.stringValue))
                == Set(CodingKeys.allCases.map(\.rawValue)) else {
            throw DecodingError.dataCorrupted(
                .init(
                    codingPath: decoder.codingPath,
                    debugDescription: "Encrypted state fields must match the current schema exactly"
                )
            )
        }
        let values = try decoder.container(keyedBy: CodingKeys.self)
        version = try values.decode(Int.self, forKey: .version)
        generation = try values.decode(UInt64.self, forKey: .generation)
        previousStateDigest = try values.decodeIfPresent(Data.self, forKey: .previousStateDigest)
        stateDigest = try values.decode(Data.self, forKey: .stateDigest)
        sealed = try values.decode(Data.self, forKey: .sealed)
        guard isStructurallyValid else {
            throw DecodingError.dataCorruptedError(
                forKey: .sealed,
                in: values,
                debugDescription: "Invalid encrypted state envelope"
            )
        }
    }

    func encode(to encoder: Encoder) throws {
        guard isStructurallyValid else {
            throw EncodingError.invalidValue(
                self,
                .init(codingPath: encoder.codingPath, debugDescription: "Invalid encrypted state envelope")
            )
        }
        var values = encoder.container(keyedBy: CodingKeys.self)
        try values.encode(version, forKey: .version)
        try values.encode(generation, forKey: .generation)
        try values.encode(previousStateDigest, forKey: .previousStateDigest)
        try values.encode(stateDigest, forKey: .stateDigest)
        try values.encode(sealed, forKey: .sealed)
    }

    var isStructurallyValid: Bool {
        guard version == ClientStateStore.envelopeVersion,
              generation > 0,
              stateDigest.count == 32,
              sealed.count > 12 + 16,
              sealed.count <= ClientStateStore.maximumStoredBytes else {
            return false
        }
        if generation == 1 {
            return previousStateDigest == nil
        }
        return previousStateDigest?.count == 32
    }
}

private struct EncryptedStateEnvelopeCodingKey: CodingKey {
    let stringValue: String
    let intValue: Int?

    init?(stringValue: String) {
        self.stringValue = stringValue
        intValue = nil
    }

    init?(intValue: Int) {
        stringValue = String(intValue)
        self.intValue = intValue
    }
}

private extension Data {
    mutating func appendUInt64BigEndian(_ value: UInt64) {
        var bigEndian = value.bigEndian
        Swift.withUnsafeBytes(of: &bigEndian) { append(contentsOf: $0) }
    }

    func base64URLEncodedString() -> String {
        base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }
}

private func constantTimeEqual(_ lhs: Data, _ rhs: Data) -> Bool {
    guard lhs.count == rhs.count else { return false }
    var difference: UInt8 = 0
    for index in lhs.indices {
        difference |= lhs[index] ^ rhs[index]
    }
    return difference == 0
}
