import Foundation

public enum ClientStateError: Error, Equatable {
    case invalidState
    case personaNotFound
    case personaCapacityReached
    case activePersonaCannotBeArchived
    case activePersonaCannotBeRemoved
    case relayPreferenceNotFound
    case onboardingAcceptanceRequired
}

public enum RelayCertificatePinOrigin: String, Codable, Equatable {
    case automaticFirstUse
    case manual
}

/// A local transport-security preference. A certificate pin is never a persona,
/// relationship, route, or protocol identity.
public struct RelayCertificatePinRecord: Codable, Equatable, Identifiable {
    public var host: String
    public var port: UInt16
    public var useTLS: Bool
    public var transport: RelayEndpointTransport
    public var fingerprintSHA256: Data
    public var pinnedAt: Date
    public var origin: RelayCertificatePinOrigin

    private enum CodingKeys: String, CodingKey, CaseIterable {
        case host
        case port
        case useTLS
        case transport
        case fingerprintSHA256
        case pinnedAt
        case origin
    }

    public var id: String {
        "\(transport.rawValue):tls:\(host.lowercased()):\(port)"
    }

    public init(
        host: String,
        port: UInt16,
        useTLS: Bool,
        transport: RelayEndpointTransport,
        fingerprintSHA256: Data,
        pinnedAt: Date = Date(),
        origin: RelayCertificatePinOrigin
    ) {
        self.host = host
        self.port = port
        self.useTLS = useTLS
        self.transport = transport
        self.fingerprintSHA256 = fingerprintSHA256
        self.pinnedAt = pinnedAt
        self.origin = origin
    }

    public init(from decoder: Decoder) throws {
        let container = try strictClientStateContainer(
            decoder,
            keyedBy: CodingKeys.self,
            description: "Relay certificate pin"
        )
        self.init(
            host: try container.decode(String.self, forKey: .host),
            port: try container.decode(UInt16.self, forKey: .port),
            useTLS: try container.decode(Bool.self, forKey: .useTLS),
            transport: try container.decode(RelayEndpointTransport.self, forKey: .transport),
            fingerprintSHA256: try container.decode(Data.self, forKey: .fingerprintSHA256),
            pinnedAt: try container.decode(Date.self, forKey: .pinnedAt),
            origin: try container.decode(RelayCertificatePinOrigin.self, forKey: .origin)
        )
        try requireValidClientStateDecoding(
            isStructurallyValid,
            key: .fingerprintSHA256,
            container: container,
            description: "Invalid relay certificate pin"
        )
    }

    public func encode(to encoder: Encoder) throws {
        try requireValidClientStateEncoding(
            isStructurallyValid,
            value: self,
            encoder: encoder,
            description: "Invalid relay certificate pin"
        )
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(host, forKey: .host)
        try container.encode(port, forKey: .port)
        try container.encode(useTLS, forKey: .useTLS)
        try container.encode(transport, forKey: .transport)
        try container.encode(fingerprintSHA256, forKey: .fingerprintSHA256)
        try container.encode(pinnedAt, forKey: .pinnedAt)
        try container.encode(origin, forKey: .origin)
    }

    public var isStructurallyValid: Bool {
        let normalizedHost = host.trimmingCharacters(in: .whitespacesAndNewlines)
        return normalizedHost == host
            && !host.isEmpty
            && host.utf8.count <= 512
            && port > 0
            && useTLS
            && fingerprintSHA256.count == 32
            && pinnedAt.timeIntervalSince1970.isFinite
    }
}

public enum RelayPreferenceOrigin: String, Codable, Equatable {
    case manual
    case relaySource
}

/// Local relay selection metadata. It is neither advertised nor bound to a
/// persona, and it grants no protocol authority by itself.
public struct LocalRelayPreference: Codable, Equatable, Identifiable {
    public let id: UUID
    public var name: String
    public var endpoint: RelayEndpoint
    public var note: String?
    public var accessPassword: String?
    public var region: String?
    public var tags: [String]
    public var website: String?
    public var origin: RelayPreferenceOrigin
    public var sourceID: UUID?
    public var addedAt: Date

    private enum CodingKeys: String, CodingKey, CaseIterable {
        case id
        case name
        case endpoint
        case note
        case accessPassword
        case region
        case tags
        case website
        case origin
        case sourceID
        case addedAt
    }

    public init(
        id: UUID = UUID(),
        name: String,
        endpoint: RelayEndpoint,
        note: String? = nil,
        accessPassword: String? = nil,
        region: String? = nil,
        tags: [String] = [],
        website: String? = nil,
        origin: RelayPreferenceOrigin = .manual,
        sourceID: UUID? = nil,
        addedAt: Date = Date()
    ) {
        self.id = id
        self.name = name
        self.endpoint = endpoint
        self.note = note
        self.accessPassword = accessPassword
        self.region = region
        self.tags = tags
        self.website = website
        self.origin = origin
        self.sourceID = sourceID
        self.addedAt = addedAt
    }

    public init(from decoder: Decoder) throws {
        let container = try strictClientStateContainer(
            decoder,
            keyedBy: CodingKeys.self,
            description: "Local relay preference"
        )
        self.init(
            id: try container.decode(UUID.self, forKey: .id),
            name: try container.decode(String.self, forKey: .name),
            endpoint: try container.decode(RelayEndpoint.self, forKey: .endpoint),
            note: try container.decodeIfPresent(String.self, forKey: .note),
            accessPassword: try container.decodeIfPresent(String.self, forKey: .accessPassword),
            region: try container.decodeIfPresent(String.self, forKey: .region),
            tags: try container.decode([String].self, forKey: .tags),
            website: try container.decodeIfPresent(String.self, forKey: .website),
            origin: try container.decode(RelayPreferenceOrigin.self, forKey: .origin),
            sourceID: try container.decodeIfPresent(UUID.self, forKey: .sourceID),
            addedAt: try container.decode(Date.self, forKey: .addedAt)
        )
        try requireValidClientStateDecoding(
            isStructurallyValid,
            key: .endpoint,
            container: container,
            description: "Invalid local relay preference"
        )
    }

    public func encode(to encoder: Encoder) throws {
        try requireValidClientStateEncoding(
            isStructurallyValid,
            value: self,
            encoder: encoder,
            description: "Invalid local relay preference"
        )
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(id, forKey: .id)
        try container.encode(name, forKey: .name)
        try container.encode(endpoint, forKey: .endpoint)
        try container.encode(note, forKey: .note)
        try container.encode(accessPassword, forKey: .accessPassword)
        try container.encode(region, forKey: .region)
        try container.encode(tags, forKey: .tags)
        try container.encode(website, forKey: .website)
        try container.encode(origin, forKey: .origin)
        try container.encode(sourceID, forKey: .sourceID)
        try container.encode(addedAt, forKey: .addedAt)
    }

    public var isStructurallyValid: Bool {
        let normalizedName = name.trimmingCharacters(in: .whitespacesAndNewlines)
        let normalizedHost = endpoint.host.trimmingCharacters(in: .whitespacesAndNewlines)
        let sourceMatchesOrigin = (origin == .manual && sourceID == nil)
            || (origin == .relaySource && sourceID != nil)
        return normalizedName == name
            && !name.isEmpty
            && name.utf8.count <= 512
            && normalizedHost == endpoint.host
            && !endpoint.host.isEmpty
            && endpoint.host.utf8.count <= 512
            && endpoint.port > 0
            && (endpoint.tlsCertificateFingerprintSHA256.map { $0.count == 32 } ?? true)
            && (endpoint.directorySigningPublicKey.map { !$0.isEmpty } ?? true)
            && optionalLocalStringIsValid(note, maximumBytes: 4_096)
            && optionalOpaqueLocalStringIsValid(accessPassword, maximumBytes: 4_096)
            && optionalLocalStringIsValid(region, maximumBytes: 512)
            && tags.count <= 64
            && Set(tags).count == tags.count
            && tags.allSatisfy { localStringIsCanonical($0, maximumBytes: 256) }
            && optionalLocalStringIsValid(website, maximumBytes: 4_096)
            && sourceMatchesOrigin
            && addedAt.timeIntervalSince1970.isFinite
    }
}

public struct LocalRelaySourcePreference: Codable, Equatable, Identifiable {
    public let id: UUID
    public var name: String
    public var url: String
    public var isEnabled: Bool
    public var lastFetchedAt: Date?

    private enum CodingKeys: String, CodingKey, CaseIterable {
        case id
        case name
        case url
        case isEnabled
        case lastFetchedAt
    }

    public init(
        id: UUID = UUID(),
        name: String,
        url: String,
        isEnabled: Bool = true,
        lastFetchedAt: Date? = nil
    ) {
        self.id = id
        self.name = name
        self.url = url
        self.isEnabled = isEnabled
        self.lastFetchedAt = lastFetchedAt
    }

    public init(from decoder: Decoder) throws {
        let container = try strictClientStateContainer(
            decoder,
            keyedBy: CodingKeys.self,
            description: "Local relay-source preference"
        )
        self.init(
            id: try container.decode(UUID.self, forKey: .id),
            name: try container.decode(String.self, forKey: .name),
            url: try container.decode(String.self, forKey: .url),
            isEnabled: try container.decode(Bool.self, forKey: .isEnabled),
            lastFetchedAt: try container.decodeIfPresent(Date.self, forKey: .lastFetchedAt)
        )
        try requireValidClientStateDecoding(
            isStructurallyValid,
            key: .url,
            container: container,
            description: "Invalid local relay-source preference"
        )
    }

    public func encode(to encoder: Encoder) throws {
        try requireValidClientStateEncoding(
            isStructurallyValid,
            value: self,
            encoder: encoder,
            description: "Invalid local relay-source preference"
        )
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(id, forKey: .id)
        try container.encode(name, forKey: .name)
        try container.encode(url, forKey: .url)
        try container.encode(isEnabled, forKey: .isEnabled)
        try container.encode(lastFetchedAt, forKey: .lastFetchedAt)
    }

    public var isStructurallyValid: Bool {
        localStringIsCanonical(name, maximumBytes: 512)
            && localStringIsCanonical(url, maximumBytes: 4_096)
            && lastFetchedAt?.timeIntervalSince1970.isFinite != false
    }
}

/// The only current persisted application-state schema. A persona is local
/// presentation/storage organization; protocol keys live only inside its
/// independently scoped relationships and groups.
public struct ClientState: Codable, Equatable {
    public static let version = 1
    public static let maximumPersonas = 64
    public static let maximumRelayPreferences = 2_048
    public static let maximumRelaySources = 256
    public static let maximumCertificatePins = 2_048

    public let version: Int
    public internal(set) var personas: [PersonaProfileV1]
    public internal(set) var activePersonaID: UUID
    public var relayPreferences: [LocalRelayPreference]
    public var relaySourcePreferences: [LocalRelaySourcePreference]
    public var appearance: AppearanceSettings
    public var privacy: PrivacySettings
    public var appLock: AppLockSettings
    public var chatList: ChatListSettings
    public var relayCertificatePins: [RelayCertificatePinRecord]
    /// Local presentation/configuration only. This is intentionally separate
    /// from PersonaProfileV1 and is never projected into protocol models.
    public private(set) var preferredRelayPreferenceIDsByPersonaID: [UUID: UUID]
    /// Local presentation state only. Archived persona IDs remain inside the
    /// encrypted ClientState store and are never placed on the wire.
    public private(set) var archivedPersonaIDs: Set<UUID>
    public private(set) var hasCompletedOnboarding: Bool
    public private(set) var hasAcceptedPrivacyPolicy: Bool
    public private(set) var hasAcceptedTermsOfUse: Bool
    /// Local bootstrap authority carried by the encrypted store's rollback anchor.
    public internal(set) var directV5BootstrapJournal = DirectV5BootstrapJournal()
    var directV5MessagingState = DirectV5MessagingActivationState()

    private enum CodingKeys: String, CodingKey, CaseIterable {
        case version
        case personas
        case activePersonaID
        case relayPreferences
        case relaySourcePreferences
        case appearance
        case privacy
        case appLock
        case chatList
        case relayCertificatePins
        case preferredRelayPreferenceIDsByPersonaID
        case archivedPersonaIDs
        case hasCompletedOnboarding
        case hasAcceptedPrivacyPolicy
        case hasAcceptedTermsOfUse
        case directV5BootstrapJournal
        case directV5MessagingState
    }

    public init(
        displayName: String,
        relayPreferences: [LocalRelayPreference] = [],
        relaySourcePreferences: [LocalRelaySourcePreference] = [],
        appearance: AppearanceSettings = AppearanceSettings(),
        privacy: PrivacySettings = PrivacySettings(),
        appLock: AppLockSettings = AppLockSettings(),
        chatList: ChatListSettings = ChatListSettings(),
        relayCertificatePins: [RelayCertificatePinRecord] = [],
        preferredRelayPreferenceIDsByPersonaID: [UUID: UUID] = [:],
        archivedPersonaIDs: Set<UUID> = [],
        hasCompletedOnboarding: Bool = false,
        hasAcceptedPrivacyPolicy: Bool = false,
        hasAcceptedTermsOfUse: Bool = false,
        createdAt: Date = Date()
    ) throws {
        let persona = try PersonaProfileV1(displayName: displayName, createdAt: createdAt)
        version = Self.version
        personas = [persona]
        activePersonaID = persona.id
        self.relayPreferences = relayPreferences
        self.relaySourcePreferences = relaySourcePreferences
        self.appearance = appearance
        self.privacy = privacy
        self.appLock = appLock
        self.chatList = chatList
        self.relayCertificatePins = relayCertificatePins
        self.preferredRelayPreferenceIDsByPersonaID = preferredRelayPreferenceIDsByPersonaID
        self.archivedPersonaIDs = archivedPersonaIDs
        self.hasCompletedOnboarding = hasCompletedOnboarding
        self.hasAcceptedPrivacyPolicy = hasAcceptedPrivacyPolicy
        self.hasAcceptedTermsOfUse = hasAcceptedTermsOfUse
        guard try isStructurallyValidThrowing else { throw ClientStateError.invalidState }
    }

    public init(from decoder: Decoder) throws {
        let container = try strictClientStateContainer(
            decoder,
            keyedBy: CodingKeys.self,
            description: "Client state",
            optionalKeys: [.directV5BootstrapJournal, .directV5MessagingState]
        )
        version = try container.decode(Int.self, forKey: .version)
        personas = try container.decode([PersonaProfileV1].self, forKey: .personas)
        activePersonaID = try container.decode(UUID.self, forKey: .activePersonaID)
        relayPreferences = try container.decode(
            [LocalRelayPreference].self,
            forKey: .relayPreferences
        )
        relaySourcePreferences = try container.decode(
            [LocalRelaySourcePreference].self,
            forKey: .relaySourcePreferences
        )
        appearance = try container.decode(AppearanceSettings.self, forKey: .appearance)
        privacy = try container.decode(PrivacySettings.self, forKey: .privacy)
        appLock = try container.decode(AppLockSettings.self, forKey: .appLock)
        chatList = try container.decode(ChatListSettings.self, forKey: .chatList)
        relayCertificatePins = try container.decode(
            [RelayCertificatePinRecord].self,
            forKey: .relayCertificatePins
        )
        preferredRelayPreferenceIDsByPersonaID = try decodePreferredRelayPreferenceMap(
            from: container,
            forKey: .preferredRelayPreferenceIDsByPersonaID
        )
        let encodedArchivedPersonaIDs = try container.decode([UUID].self, forKey: .archivedPersonaIDs)
        guard Set(encodedArchivedPersonaIDs).count == encodedArchivedPersonaIDs.count else {
            throw ClientStateError.invalidState
        }
        archivedPersonaIDs = Set(encodedArchivedPersonaIDs)
        hasCompletedOnboarding = try container.decode(Bool.self, forKey: .hasCompletedOnboarding)
        hasAcceptedPrivacyPolicy = try container.decode(Bool.self, forKey: .hasAcceptedPrivacyPolicy)
        hasAcceptedTermsOfUse = try container.decode(Bool.self, forKey: .hasAcceptedTermsOfUse)
        if container.contains(.directV5BootstrapJournal) {
            directV5BootstrapJournal = try container.decode(
                DirectV5BootstrapJournal.self,
                forKey: .directV5BootstrapJournal
            )
            try requireValidClientStateDecoding(
                !directV5BootstrapJournal.isEmpty,
                key: .directV5BootstrapJournal,
                container: container,
                description: "An empty Direct v5 bootstrap journal must be omitted"
            )
        }
        if container.contains(.directV5MessagingState) {
            directV5MessagingState = try container.decode(DirectV5MessagingActivationState.self, forKey: .directV5MessagingState)
            try requireValidClientStateDecoding(
                !directV5MessagingState.isEmpty,
                key: .directV5MessagingState,
                container: container,
                description: "An empty Direct v5 messaging state must be omitted"
            )
        }
        // Persona decoders validate their nested authority and runtime
        // records; only cross-persona and local-setting rules remain here.
        try requireValidClientStateDecoding(
            hasValidAggregateStructureAfterPersonaPreflight,
            key: .personas,
            container: container,
            description: "Invalid client state"
        )
    }

    public func encode(to encoder: Encoder) throws {
        // Persona encoders validate each nested record during encoding.
        try requireValidClientStateEncoding(
            hasValidAggregateStructureAfterPersonaPreflight,
            value: self,
            encoder: encoder,
            description: "Invalid client state"
        )
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(version, forKey: .version)
        try container.encode(personas, forKey: .personas)
        try container.encode(activePersonaID, forKey: .activePersonaID)
        try container.encode(relayPreferences, forKey: .relayPreferences)
        try container.encode(relaySourcePreferences, forKey: .relaySourcePreferences)
        try container.encode(appearance, forKey: .appearance)
        try container.encode(privacy, forKey: .privacy)
        try container.encode(appLock, forKey: .appLock)
        try container.encode(chatList, forKey: .chatList)
        try container.encode(relayCertificatePins, forKey: .relayCertificatePins)
        try encodePreferredRelayPreferenceMap(
            preferredRelayPreferenceIDsByPersonaID,
            into: &container,
            forKey: .preferredRelayPreferenceIDsByPersonaID
        )
        try container.encode(
            archivedPersonaIDs.sorted { $0.uuidString < $1.uuidString },
            forKey: .archivedPersonaIDs
        )
        try container.encode(hasCompletedOnboarding, forKey: .hasCompletedOnboarding)
        try container.encode(hasAcceptedPrivacyPolicy, forKey: .hasAcceptedPrivacyPolicy)
        try container.encode(hasAcceptedTermsOfUse, forKey: .hasAcceptedTermsOfUse)
        if !directV5BootstrapJournal.isEmpty {
            try container.encode(directV5BootstrapJournal, forKey: .directV5BootstrapJournal)
        }
        if !directV5MessagingState.isEmpty {
            try container.encode(directV5MessagingState, forKey: .directV5MessagingState)
        }
    }

    public internal(set) var activePersona: PersonaProfileV1 {
        get {
            guard let persona = personas.first(where: { $0.id == activePersonaID }) else {
                preconditionFailure("Validated client state lost its active persona")
            }
            return persona
        }
        set {
            guard let index = personas.firstIndex(where: { $0.id == newValue.id }) else {
                preconditionFailure("Cannot replace an unknown persona")
            }
            var updated = personas
            updated[index] = newValue
            precondition(
                newValue.isStructurallyValid
                    && protocolScopesAreUnique(
                        relationships: updated.flatMap(\.relationships),
                        groupRuntimes: updated.flatMap(\.groupRuntimes),
                        pendingGroupAdmissions: updated.flatMap(\.pendingGroupAdmissions)
                    ),
                "Cannot install a persona that reuses relationship- or group-scoped authority"
            )
            personas = updated
        }
    }

    public var isStructurallyValidThrowing: Bool {
        get throws {
            for persona in personas {
                guard try persona.isStructurallyValidThrowing else { return false }
            }
            return hasValidAggregateStructureAfterPersonaPreflight
        }
    }

    private var hasValidAggregateStructureAfterPersonaPreflight: Bool {
        version == Self.version
            && !personas.isEmpty
            && personas.count <= Self.maximumPersonas
            && Set(personas.map(\.id)).count == personas.count
            && protocolScopesAreUnique(
                relationships: personas.flatMap(\.relationships),
                groupRuntimes: personas.flatMap(\.groupRuntimes),
                pendingGroupAdmissions: personas.flatMap(\.pendingGroupAdmissions)
            )
            && personas.contains(where: { $0.id == activePersonaID })
            && relayPreferences.count <= Self.maximumRelayPreferences
            && Set(relayPreferences.map(\.id)).count == relayPreferences.count
            && relayPreferences.allSatisfy(\.isStructurallyValid)
            && relaySourcePreferences.count <= Self.maximumRelaySources
            && Set(relaySourcePreferences.map(\.id)).count == relaySourcePreferences.count
            && relaySourcePreferences.allSatisfy(\.isStructurallyValid)
            && relayCertificatePins.count <= Self.maximumCertificatePins
            && Set(relayCertificatePins.map(\.id)).count == relayCertificatePins.count
            && relayCertificatePins.allSatisfy(\.isStructurallyValid)
            && preferredRelayPreferenceIDsByPersonaID.count <= Self.maximumRelayPreferences
            && preferredRelayPreferenceIDsByPersonaID.allSatisfy { personaID, relayID in
                personas.contains { $0.id == personaID }
                    && relayPreferences.contains { $0.id == relayID }
            }
            && archivedPersonaIDs.count <= Self.maximumPersonas
            && archivedPersonaIDs.allSatisfy { personaID in
                personas.contains { $0.id == personaID }
                    && personaID != activePersonaID
            }
            && (!hasCompletedOnboarding
                || (hasAcceptedPrivacyPolicy && hasAcceptedTermsOfUse))
            && appearance.isStructurallyValid
            && privacy.isStructurallyValid
            && appLock.isStructurallyValid
            && chatList.isStructurallyValid
            && directV5BootstrapJournal.isStructurallyValid
            && hasFreshDirectV5Identifiers
            && directV5MessagingState.isStructurallyValid(
                for: directV5BootstrapJournal, personaIDs: Set(personas.map(\.id))
            )
    }

    private var hasFreshDirectV5Identifiers: Bool {
        guard !directV5BootstrapJournal.entries.isEmpty else { return true }
        let legacyIdentifiers = legacyPairwiseIdentifiers
        return directV5BootstrapJournal.entries.allSatisfy {
            !legacyIdentifiers.contains($0.reservation.relationshipID)
                && !legacyIdentifiers.contains($0.reservation.conversationID)
        }
    }

    var legacyPairwiseIdentifiers: Set<UUID> {
        var identifiers = Set<UUID>()
        for persona in personas {
            for relationship in persona.relationships {
                identifiers.insert(relationship.id)
                if let conversationID = UUID(uuidString: relationship.conversationID) {
                    identifiers.insert(conversationID)
                }
            }
        }
        return identifiers
    }

    public var isStructurallyValid: Bool {
        (try? isStructurallyValidThrowing) == true
    }

    /// Builds only the state allowed to survive a duress action. The caller must
    /// durably stage this result, retire the old stores, and rotate storage keys.
    public func replacementAfterDuress(plan: AppLockDuressPlan, password: String, usesNumericPIN: Bool = false) throws -> ClientState {
        guard plan.isStructurallyValid, AppLockDuressPassword.matches(password, plan: plan) else {
            throw ClientStateError.invalidState
        }
        let passwordRecord = usesNumericPIN ? try AppLockPINV2.makeRecord(pin: password) : try AppLockPasswordV1.makeRecord(password: password)
        let protection = AppLockSettings(mode: .pinOnly, pinSalt: passwordRecord.salt,
            pinHash: passwordRecord.encodedHash, hasCompletedSetup: true)
        var replacement = try ClientState(displayName: plan.action == .decoy ? "Personal" : "Unnamed Persona",
            appLock: protection)
        guard plan.action == .decoy else { return replacement }

        let kept = personas.compactMap { persona -> PersonaProfileV1? in
            var filtered = persona
            filtered.relationships = persona.relationships.filter {
                plan.decoyChats.contains(.init(personaID: persona.id, kind: .relationship, chatID: $0.id))
            }
            filtered.groupRuntimes = persona.groupRuntimes.filter {
                plan.decoyChats.contains(.init(personaID: persona.id, kind: .group, chatID: $0.groupId))
            }
            filtered.pendingGroupAdmissions = []
            return filtered.relationships.isEmpty && filtered.groupRuntimes.isEmpty ? nil : filtered
        }
        if !kept.isEmpty {
            replacement.personas = kept
            replacement.activePersonaID = kept.contains { $0.id == activePersonaID } ? activePersonaID : kept[0].id
        }
        // Keep relay access only where it belongs to a retained chat or its
        // persona's chosen home relay. Drop notes, sources and unrelated hosts.
        var endpoints: [RelayEndpoint] = []
        for persona in kept {
            if let preferred = preferredRelayPreferenceID(forPersonaID: persona.id),
               let relay = relayPreferences.first(where: { $0.id == preferred }) {
                endpoints.append(relay.endpoint)
            }
            for relationship in persona.relationships {
                endpoints += relationship.localReceiveRoutes.map(\.relay)
                endpoints += relationship.localAdvertisedRoutes.routes.map(\.relay)
                endpoints += relationship.peerIdentity.sendRoutes.routes.map(\.relay)
                endpoints += relationship.pendingDeliveries.map(\.destinationRelay)
                endpoints += relationship.pendingRouteRollovers.map(\.relay)
                endpoints += relationship.pendingAttachmentUploads.map(\.relay)
                endpoints += relationship.pendingAttachmentDownloads.map(\.relay)
            }
            for group in persona.groupRuntimes {
                endpoints += group.inboundTransport.localRoutes.map { $0.localRoute.relay }
                if let pending = group.inboundTransport.pendingRoute { endpoints.append(pending.relay) }
                for entry in group.peerRouteCache.entries { endpoints += entry.announcement.routeSet.routes.map(\.relay) }
                for operation in group.outboundTransportOperations {
                    for destination in operation.destinationSnapshots { endpoints += destination.routeSet.routes.map(\.relay) }
                }
            }
        }
        replacement.relayPreferences = relayPreferences.filter { endpoints.contains($0.endpoint) }.map {
            LocalRelayPreference(id: $0.id, name: $0.endpoint.host, endpoint: $0.endpoint, accessPassword: $0.accessPassword)
        }
        for persona in kept {
            if let preferred = preferredRelayPreferenceID(forPersonaID: persona.id) {
                replacement.preferredRelayPreferenceIDsByPersonaID[persona.id] = preferred
            }
        }
        replacement.relayCertificatePins = relayCertificatePins.filter { pin in
            endpoints.contains { $0.host == pin.host && $0.port == pin.port && $0.useTLS == pin.useTLS && $0.transport == pin.transport }
        }
        replacement.hasCompletedOnboarding = hasCompletedOnboarding
        replacement.hasAcceptedPrivacyPolicy = hasAcceptedPrivacyPolicy
        replacement.hasAcceptedTermsOfUse = hasAcceptedTermsOfUse
        guard try replacement.isStructurallyValidThrowing else { throw ClientStateError.invalidState }
        return replacement
    }

    /// Attachment files are retained only when referenced by a surviving event.
    public var referencedLocalAttachmentIDs: Set<UUID> {
        var result = Set<UUID>()
        for persona in personas {
            for relationship in persona.relationships {
                for session in relationship.directSessions {
                    result.formUnion(session.messages.compactMap { $0.attachment?.descriptor.id })
                }
            }
            let contents = persona.relationships.flatMap { $0.events.map(\.content) }
                + persona.groupRuntimes.flatMap { $0.events.map(\.content) }
            for content in contents where content.type == .attachment {
                if let descriptor = try? NoctweaveCoder.decode(AttachmentDescriptor.self, from: content.payload) {
                    result.insert(descriptor.id)
                }
            }
        }
        return result
    }

    /// Builds a new local state aggregate with onboarding still incomplete.
    /// Native clients and the CLI can then explicitly call
    /// `completeOnboarding(privacyPolicyAccepted:termsOfUseAccepted:)`.
    public static func initialLocalState(
        displayName: String,
        relayPreferences: [LocalRelayPreference] = [],
        preferredRelayPreferenceID: UUID? = nil,
        relaySourcePreferences: [LocalRelaySourcePreference] = [],
        appearance: AppearanceSettings = AppearanceSettings(),
        privacy: PrivacySettings = PrivacySettings(),
        appLock: AppLockSettings = AppLockSettings(),
        chatList: ChatListSettings = ChatListSettings(),
        relayCertificatePins: [RelayCertificatePinRecord] = [],
        createdAt: Date = Date()
    ) throws -> ClientState {
        let state = try ClientState(
            displayName: displayName,
            relayPreferences: relayPreferences,
            relaySourcePreferences: relaySourcePreferences,
            appearance: appearance,
            privacy: privacy,
            appLock: appLock,
            chatList: chatList,
            relayCertificatePins: relayCertificatePins,
            preferredRelayPreferenceIDsByPersonaID: [:],
            archivedPersonaIDs: [],
            createdAt: createdAt
        )
        guard let preferredRelayPreferenceID else { return state }
        guard relayPreferences.contains(where: { $0.id == preferredRelayPreferenceID }) else {
            throw ClientStateError.relayPreferenceNotFound
        }
        var configured = state
        configured.preferredRelayPreferenceIDsByPersonaID = [
            configured.activePersonaID: preferredRelayPreferenceID
        ]
        guard try configured.isStructurallyValidThrowing else {
            throw ClientStateError.invalidState
        }
        return configured
    }

    /// Records the explicit privacy and terms acceptance required to finish
    /// local onboarding. Passing either flag as false fails closed.
    public mutating func completeOnboarding(
        privacyPolicyAccepted: Bool,
        termsOfUseAccepted: Bool
    ) throws {
        guard privacyPolicyAccepted, termsOfUseAccepted else {
            throw ClientStateError.onboardingAcceptanceRequired
        }
        hasAcceptedPrivacyPolicy = true
        hasAcceptedTermsOfUse = true
        hasCompletedOnboarding = true
        guard try isStructurallyValidThrowing else {
            throw ClientStateError.invalidState
        }
    }

    public func preferredRelayPreferenceID(forPersonaID personaID: UUID) -> UUID? {
        preferredRelayPreferenceIDsByPersonaID[personaID]
    }

    /// Stores a per-persona relay choice as local presentation/configuration
    /// only. The selected relay is not added to the persona or any wire model.
    public mutating func setPreferredRelayPreference(
        _ relayPreferenceID: UUID?,
        forPersonaID personaID: UUID
    ) throws {
        guard personas.contains(where: { $0.id == personaID }) else {
            throw ClientStateError.personaNotFound
        }
        if let relayPreferenceID {
            guard relayPreferences.contains(where: { $0.id == relayPreferenceID }) else {
                throw ClientStateError.relayPreferenceNotFound
            }
            preferredRelayPreferenceIDsByPersonaID[personaID] = relayPreferenceID
        } else {
            preferredRelayPreferenceIDsByPersonaID.removeValue(forKey: personaID)
        }
        guard try isStructurallyValidThrowing else {
            throw ClientStateError.invalidState
        }
    }

    /// Removes only the local saved relay entry and clears persona selections
    /// that referenced it. Relationship and group routes are independent and
    /// remain untouched.
    public mutating func removeRelayPreference(_ relayPreferenceID: UUID) throws {
        guard relayPreferences.contains(where: { $0.id == relayPreferenceID }) else {
            throw ClientStateError.relayPreferenceNotFound
        }
        relayPreferences.removeAll { $0.id == relayPreferenceID }
        preferredRelayPreferenceIDsByPersonaID =
            preferredRelayPreferenceIDsByPersonaID.filter { $0.value != relayPreferenceID }
        guard try isStructurallyValidThrowing else {
            throw ClientStateError.invalidState
        }
    }

    public mutating func addPersona(
        displayName: String,
        createdAt: Date = Date()
    ) throws -> PersonaProfileV1 {
        guard personas.count < Self.maximumPersonas else {
            throw ClientStateError.personaCapacityReached
        }
        let persona = try PersonaProfileV1(displayName: displayName, createdAt: createdAt)
        personas.append(persona)
        activePersonaID = persona.id
        return persona
    }

    public mutating func renamePersona(_ id: UUID, displayName: String) throws {
        let normalized = displayName.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !normalized.isEmpty,
              normalized.utf8.count <= 512,
              let index = personas.firstIndex(where: { $0.id == id }) else {
            throw ClientStateError.personaNotFound
        }
        personas[index].displayName = normalized
        guard try isStructurallyValidThrowing else {
            throw ClientStateError.invalidState
        }
    }

    /// Removes an inactive local persona without recreating any surviving
    /// persona or changing its relationship/group authorities and local IDs.
    /// This is a local deletion, not a protocol burn or a remote revocation.
    public mutating func removePersona(_ id: UUID) throws {
        guard personas.contains(where: { $0.id == id }) else {
            throw ClientStateError.personaNotFound
        }
        guard id != activePersonaID else {
            throw ClientStateError.activePersonaCannotBeRemoved
        }
        var candidate = self
        candidate.personas.removeAll { $0.id == id }
        candidate.directV5MessagingState.removeSessions(ownedBy: id)
        candidate.preferredRelayPreferenceIDsByPersonaID.removeValue(forKey: id)
        candidate.archivedPersonaIDs.remove(id)
        guard try candidate.isStructurallyValidThrowing else {
            throw ClientStateError.invalidState
        }
        self = candidate
    }

    public mutating func selectPersona(_ id: UUID) throws {
        guard personas.contains(where: { $0.id == id }) else {
            throw ClientStateError.personaNotFound
        }
        activePersonaID = id
        archivedPersonaIDs.remove(id)
    }

    /// Archives an inactive local persona for presentation purposes. This
    /// does not revoke or alter any relationship-scoped protocol authority.
    public mutating func archivePersona(_ id: UUID) throws {
        guard personas.contains(where: { $0.id == id }) else {
            throw ClientStateError.personaNotFound
        }
        guard id != activePersonaID else {
            throw ClientStateError.activePersonaCannotBeArchived
        }
        archivedPersonaIDs.insert(id)
        guard try isStructurallyValidThrowing else {
            throw ClientStateError.invalidState
        }
    }

    /// Removes the local archived presentation marker for a persona.
    public mutating func unarchivePersona(_ id: UUID) throws {
        guard personas.contains(where: { $0.id == id }) else {
            throw ClientStateError.personaNotFound
        }
        archivedPersonaIDs.remove(id)
        guard try isStructurallyValidThrowing else {
            throw ClientStateError.invalidState
        }
    }

    public func isPersonaArchived(_ id: UUID) -> Bool {
        archivedPersonaIDs.contains(id)
    }

    public mutating func updateActivePersona(
        _ body: (inout PersonaProfileV1) throws -> Void
    ) throws {
        guard let index = personas.firstIndex(where: { $0.id == activePersonaID }) else {
            throw ClientStateError.personaNotFound
        }
        var persona = personas[index]
        try body(&persona)
        guard try persona.isStructurallyValidThrowing else {
            throw ClientStateError.invalidState
        }
        var candidate = self
        candidate.personas[index] = persona
        guard try candidate.isStructurallyValidThrowing else {
            throw ClientStateError.invalidState
        }
        self = candidate
    }

}

public enum ThemePaletteFamily: String, Codable, Equatable {
    case glacier, sunset, forest, citrus, slate, aurora, ember, cobalt, orchid
    case dune, noir, prism, weave, abyss, pearl
}

public enum ThemePalette: String, Codable, CaseIterable, Identifiable {
    case glacier, glacierDark, sunset, sunsetDark, forest, forestDark
    case citrus, citrusDark, slate, slateDark, aurora, auroraDark
    case ember, emberDark, cobalt, cobaltDark, orchid, orchidDark
    case dune, duneDark, noir, noirBright, prism, prismDark
    case weave, weaveDark, abyss, abyssDark, pearl, pearlDark

    public var id: String { rawValue }

    public var family: ThemePaletteFamily {
        switch self {
        case .glacier, .glacierDark: .glacier
        case .sunset, .sunsetDark: .sunset
        case .forest, .forestDark: .forest
        case .citrus, .citrusDark: .citrus
        case .slate, .slateDark: .slate
        case .aurora, .auroraDark: .aurora
        case .ember, .emberDark: .ember
        case .cobalt, .cobaltDark: .cobalt
        case .orchid, .orchidDark: .orchid
        case .dune, .duneDark: .dune
        case .noir, .noirBright: .noir
        case .prism, .prismDark: .prism
        case .weave, .weaveDark: .weave
        case .abyss, .abyssDark: .abyss
        case .pearl, .pearlDark: .pearl
        }
    }

    public var basePalette: ThemePalette {
        switch self {
        case .glacier, .glacierDark: .glacier
        case .sunset, .sunsetDark: .sunset
        case .forest, .forestDark: .forest
        case .citrus, .citrusDark: .citrus
        case .slate, .slateDark: .slate
        case .aurora, .auroraDark: .aurora
        case .ember, .emberDark: .ember
        case .cobalt, .cobaltDark: .cobalt
        case .orchid, .orchidDark: .orchid
        case .dune, .duneDark: .dune
        case .noir, .noirBright: .noir
        case .prism, .prismDark: .prism
        case .weave, .weaveDark: .weave
        case .abyss, .abyssDark: .abyss
        case .pearl, .pearlDark: .pearl
        }
    }

    public var isDarkVariant: Bool {
        switch self {
        case .glacierDark, .sunsetDark, .forestDark, .citrusDark, .slateDark,
             .auroraDark, .emberDark, .cobaltDark, .orchidDark, .duneDark,
             .noir, .prismDark, .weaveDark, .abyssDark, .pearlDark:
            true
        default:
            false
        }
    }

    public var displayName: String {
        let spaced = rawValue
            .replacingOccurrences(of: "Dark", with: " Dark")
            .replacingOccurrences(of: "Bright", with: " Bright")
        return spaced.prefix(1).uppercased() + String(spaced.dropFirst())
    }
}

public struct AppearanceSettings: Codable, Equatable {
    public var theme: ThemePalette

    private enum CodingKeys: String, CodingKey, CaseIterable { case theme }

    public init(theme: ThemePalette = .noir) { self.theme = theme }

    public init(from decoder: Decoder) throws {
        let container = try strictClientStateContainer(
            decoder,
            keyedBy: CodingKeys.self,
            description: "Appearance settings"
        )
        theme = try container.decode(ThemePalette.self, forKey: .theme)
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(theme, forKey: .theme)
    }

    public var isStructurallyValid: Bool { true }
}

public enum ChatListSortMode: String, Codable, CaseIterable, Equatable {
    case unread
    case recent
    case alphabetical
}

public struct ChatListSettings: Codable, Equatable {
    public var sortMode: ChatListSortMode
    public var pinnedRelationshipIDs: [UUID]
    public var pinnedGroupIDs: [UUID]

    private enum CodingKeys: String, CodingKey, CaseIterable {
        case sortMode
        case pinnedRelationshipIDs
        case pinnedGroupIDs
    }

    public init(
        sortMode: ChatListSortMode = .unread,
        pinnedRelationshipIDs: [UUID] = [],
        pinnedGroupIDs: [UUID] = []
    ) {
        self.sortMode = sortMode
        self.pinnedRelationshipIDs = pinnedRelationshipIDs
        self.pinnedGroupIDs = pinnedGroupIDs
    }

    public init(from decoder: Decoder) throws {
        let container = try strictClientStateContainer(
            decoder,
            keyedBy: CodingKeys.self,
            description: "Chat-list settings"
        )
        sortMode = try container.decode(ChatListSortMode.self, forKey: .sortMode)
        pinnedRelationshipIDs = try container.decode([UUID].self, forKey: .pinnedRelationshipIDs)
        pinnedGroupIDs = try container.decode([UUID].self, forKey: .pinnedGroupIDs)
        try requireValidClientStateDecoding(
            isStructurallyValid,
            key: .pinnedRelationshipIDs,
            container: container,
            description: "Invalid chat-list settings"
        )
    }

    public func encode(to encoder: Encoder) throws {
        try requireValidClientStateEncoding(
            isStructurallyValid,
            value: self,
            encoder: encoder,
            description: "Invalid chat-list settings"
        )
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(sortMode, forKey: .sortMode)
        try container.encode(pinnedRelationshipIDs, forKey: .pinnedRelationshipIDs)
        try container.encode(pinnedGroupIDs, forKey: .pinnedGroupIDs)
    }

    public var isStructurallyValid: Bool {
        pinnedRelationshipIDs.count <= PersonaProfileV1.maximumRelationships
            && Set(pinnedRelationshipIDs).count == pinnedRelationshipIDs.count
            && pinnedGroupIDs.count <= PersonaProfileV1.maximumGroupRuntimes
            && Set(pinnedGroupIDs).count == pinnedGroupIDs.count
    }
}

public enum SecureTypingKeyboard: String, Codable, CaseIterable, Identifiable, Equatable {
    case noctweave
    case apple

    public var id: String { rawValue }
    public var displayName: String { self == .noctweave ? "Noctweave keyboard" : "Apple keyboard" }
    public var shortName: String { self == .noctweave ? "Noctweave" : "Apple" }
}

public struct PrivacySettings: Codable, Equatable {
    public var secureTypingEnabled: Bool
    public var secureTypingKeyboard: SecureTypingKeyboard
    public var useSecureCameraCapture: Bool
    public var autoDownloadAttachments: Bool
    public var hideSensitiveWhenUnfocused: Bool
    public var macBlockWindowCapture: Bool

    private enum CodingKeys: String, CodingKey, CaseIterable {
        case secureTypingEnabled
        case secureTypingKeyboard
        case useSecureCameraCapture
        case autoDownloadAttachments
        case hideSensitiveWhenUnfocused
        case macBlockWindowCapture
    }

    public init(
        secureTypingEnabled: Bool = true,
        secureTypingKeyboard: SecureTypingKeyboard = .noctweave,
        useSecureCameraCapture: Bool = true,
        autoDownloadAttachments: Bool = true,
        hideSensitiveWhenUnfocused: Bool = true,
        macBlockWindowCapture: Bool = true
    ) {
        self.secureTypingEnabled = secureTypingEnabled
        self.secureTypingKeyboard = secureTypingKeyboard
        self.useSecureCameraCapture = useSecureCameraCapture
        self.autoDownloadAttachments = autoDownloadAttachments
        self.hideSensitiveWhenUnfocused = hideSensitiveWhenUnfocused
        self.macBlockWindowCapture = macBlockWindowCapture
    }

    public init(from decoder: Decoder) throws {
        let container = try strictClientStateContainer(
            decoder,
            keyedBy: CodingKeys.self,
            description: "Privacy settings"
        )
        secureTypingEnabled = try container.decode(Bool.self, forKey: .secureTypingEnabled)
        secureTypingKeyboard = try container.decode(SecureTypingKeyboard.self, forKey: .secureTypingKeyboard)
        useSecureCameraCapture = try container.decode(Bool.self, forKey: .useSecureCameraCapture)
        autoDownloadAttachments = try container.decode(Bool.self, forKey: .autoDownloadAttachments)
        hideSensitiveWhenUnfocused = try container.decode(Bool.self, forKey: .hideSensitiveWhenUnfocused)
        macBlockWindowCapture = try container.decode(Bool.self, forKey: .macBlockWindowCapture)
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(secureTypingEnabled, forKey: .secureTypingEnabled)
        try container.encode(secureTypingKeyboard, forKey: .secureTypingKeyboard)
        try container.encode(useSecureCameraCapture, forKey: .useSecureCameraCapture)
        try container.encode(autoDownloadAttachments, forKey: .autoDownloadAttachments)
        try container.encode(hideSensitiveWhenUnfocused, forKey: .hideSensitiveWhenUnfocused)
        try container.encode(macBlockWindowCapture, forKey: .macBlockWindowCapture)
    }

    public var isStructurallyValid: Bool { true }
}

public enum AppLockFactor: String, Codable, CaseIterable, Hashable {
    case biometrics, pin, securityKey
}

public enum AppLockMode: String, Codable, CaseIterable, Identifiable, Equatable {
    case off
    case biometrics
    case pinOnly
    case biometricsAndPin
    case securityKey
    case securityKeyAndPin
    case biometricsAndSecurityKey
    case biometricsPinAndSecurityKey

    public var id: String { rawValue }

    public var requiredFactors: Set<AppLockFactor> {
        switch self {
        case .off: []
        case .biometrics: [.biometrics]
        case .pinOnly: [.pin]
        case .biometricsAndPin: [.biometrics, .pin]
        case .securityKey: [.securityKey]
        case .securityKeyAndPin: [.securityKey, .pin]
        case .biometricsAndSecurityKey: [.biometrics, .securityKey]
        case .biometricsPinAndSecurityKey: [.biometrics, .pin, .securityKey]
        }
    }

    public var requiresPIN: Bool { requiredFactors.contains(.pin) }
    public var requiresBiometrics: Bool { requiredFactors.contains(.biometrics) }
    public var requiresSecurityKey: Bool { requiredFactors.contains(.securityKey) }

    /// Ordinary unlocks always establish possession before biometrics, then the app PIN.
    public var orderedFactors: [AppLockFactor] {
        [.securityKey, .biometrics, .pin].filter { requiredFactors.contains($0) }
    }

    public func canAttempt(_ factor: AppLockFactor, completedFactors: Set<AppLockFactor>) -> Bool {
        guard let index = orderedFactors.firstIndex(of: factor) else { return false }
        return Set(orderedFactors.prefix(index)).isSubset(of: completedFactors)
    }

    /// AND semantics: every configured factor must have succeeded in the current unlock attempt.
    public func accepts(completedFactors: Set<AppLockFactor>) -> Bool {
        requiredFactors.isSubset(of: completedFactors)
    }

    public var displayName: String {
        switch self {
        case .off: "Off"
        case .biometrics: "Biometrics"
        case .pinOnly: "PIN Only"
        case .biometricsAndPin: "Biometrics + PIN"
        case .securityKey: "Security Key"
        case .securityKeyAndPin: "Security Key + PIN"
        case .biometricsAndSecurityKey: "Biometrics + Security Key"
        case .biometricsPinAndSecurityKey: "Biometrics + PIN + Security Key"
        }
    }
}

public enum AppLockPinAction: String, Codable, CaseIterable, Identifiable, Equatable {
    case burnPersona
    case clearChats

    public var id: String { rawValue }
    public var displayName: String { self == .burnPersona ? "Burn Persona" : "Clear Chats" }
}

public enum AppLockActionKind: String, Codable, CaseIterable, Identifiable, Equatable {
    case appReset
    case burnPersonas
    case deleteGroups
    case deletePersonas
    case appCorruption
    case throwAround
    case deleteChats
    case deleteRelationships
    case wipePhotos
    case wipeDocuments

    public var id: String { rawValue }

    public var displayName: String {
        switch self {
        case .appReset: "App Reset"
        case .burnPersonas: "Burn Personas"
        case .deleteGroups: "Delete Groups"
        case .deletePersonas: "Delete Personas"
        case .appCorruption: "App Corruption"
        case .throwAround: "Throw Around"
        case .deleteChats: "Delete Chats"
        case .deleteRelationships: "Delete Relationships"
        case .wipePhotos: "Wipe Photos"
        case .wipeDocuments: "Wipe Documents"
        }
    }

    public var targetHint: String {
        switch self {
        case .burnPersonas, .deletePersonas:
            "Select personas."
        case .deleteGroups:
            "Select groups."
        case .deleteRelationships:
            "Select relationships."
        case .deleteChats:
            "Select relationships and/or groups."
        default:
            "No target list required."
        }
    }
}

public struct AppLockActionOperation: Codable, Equatable, Identifiable {
    public var id: UUID
    public var kind: AppLockActionKind
    public var personaIDs: [UUID]
    public var groupIDs: [UUID]
    public var relationshipIDs: [UUID]
    public var chatRelationshipIDs: [UUID]

    private enum CodingKeys: String, CodingKey, CaseIterable {
        case id
        case kind
        case personaIDs
        case groupIDs
        case relationshipIDs
        case chatRelationshipIDs
    }

    public init(
        id: UUID = UUID(),
        kind: AppLockActionKind,
        personaIDs: [UUID] = [],
        groupIDs: [UUID] = [],
        relationshipIDs: [UUID] = [],
        chatRelationshipIDs: [UUID] = []
    ) {
        self.id = id
        self.kind = kind
        self.personaIDs = personaIDs
        self.groupIDs = groupIDs
        self.relationshipIDs = relationshipIDs
        self.chatRelationshipIDs = chatRelationshipIDs
    }

    public init(from decoder: Decoder) throws {
        let container = try strictClientStateContainer(
            decoder,
            keyedBy: CodingKeys.self,
            description: "App-lock operation"
        )
        self.init(
            id: try container.decode(UUID.self, forKey: .id),
            kind: try container.decode(AppLockActionKind.self, forKey: .kind),
            personaIDs: try container.decode([UUID].self, forKey: .personaIDs),
            groupIDs: try container.decode([UUID].self, forKey: .groupIDs),
            relationshipIDs: try container.decode([UUID].self, forKey: .relationshipIDs),
            chatRelationshipIDs: try container.decode([UUID].self, forKey: .chatRelationshipIDs)
        )
        try requireValidClientStateDecoding(
            isStructurallyValid,
            key: .kind,
            container: container,
            description: "Invalid app-lock operation"
        )
    }

    public func encode(to encoder: Encoder) throws {
        try requireValidClientStateEncoding(
            isStructurallyValid,
            value: self,
            encoder: encoder,
            description: "Invalid app-lock operation"
        )
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(id, forKey: .id)
        try container.encode(kind, forKey: .kind)
        try container.encode(personaIDs, forKey: .personaIDs)
        try container.encode(groupIDs, forKey: .groupIDs)
        try container.encode(relationshipIDs, forKey: .relationshipIDs)
        try container.encode(chatRelationshipIDs, forKey: .chatRelationshipIDs)
    }

    public var isStructurallyValid: Bool {
        let lists = [personaIDs, groupIDs, relationshipIDs, chatRelationshipIDs]
        guard lists.allSatisfy({ $0.count <= 4_096 && Set($0).count == $0.count }) else {
            return false
        }
        switch kind {
        case .burnPersonas, .deletePersonas:
            return !personaIDs.isEmpty
                && groupIDs.isEmpty
                && relationshipIDs.isEmpty
                && chatRelationshipIDs.isEmpty
        case .deleteGroups:
            return personaIDs.isEmpty
                && !groupIDs.isEmpty
                && relationshipIDs.isEmpty
                && chatRelationshipIDs.isEmpty
        case .deleteRelationships:
            return personaIDs.isEmpty
                && groupIDs.isEmpty
                && !relationshipIDs.isEmpty
                && chatRelationshipIDs.isEmpty
        case .deleteChats:
            return personaIDs.isEmpty
                && relationshipIDs.isEmpty
                && (!groupIDs.isEmpty || !chatRelationshipIDs.isEmpty)
        case .appReset, .appCorruption, .throwAround, .wipePhotos, .wipeDocuments:
            return lists.allSatisfy(\.isEmpty)
        }
    }
}

public struct AppLockActionPlan: Codable, Equatable, Identifiable {
    public var id: UUID
    public var label: String
    public var pinSalt: Data
    public var pinHash: Data
    public var operations: [AppLockActionOperation]
    public var createdAt: Date

    private enum CodingKeys: String, CodingKey, CaseIterable {
        case id
        case label
        case pinSalt
        case pinHash
        case operations
        case createdAt
    }

    public init(
        id: UUID = UUID(),
        label: String,
        pinSalt: Data,
        pinHash: Data,
        operations: [AppLockActionOperation],
        createdAt: Date = Date()
    ) {
        self.id = id
        self.label = label
        self.pinSalt = pinSalt
        self.pinHash = pinHash
        self.operations = operations
        self.createdAt = createdAt
    }

    public init(from decoder: Decoder) throws {
        let container = try strictClientStateContainer(
            decoder,
            keyedBy: CodingKeys.self,
            description: "App-lock action plan"
        )
        self.init(
            id: try container.decode(UUID.self, forKey: .id),
            label: try container.decode(String.self, forKey: .label),
            pinSalt: try container.decode(Data.self, forKey: .pinSalt),
            pinHash: try container.decode(Data.self, forKey: .pinHash),
            operations: try container.decode([AppLockActionOperation].self, forKey: .operations),
            createdAt: try container.decode(Date.self, forKey: .createdAt)
        )
        try requireValidClientStateDecoding(
            isStructurallyValid,
            key: .operations,
            container: container,
            description: "Invalid app-lock action plan"
        )
    }

    public func encode(to encoder: Encoder) throws {
        try requireValidClientStateEncoding(
            isStructurallyValid,
            value: self,
            encoder: encoder,
            description: "Invalid app-lock action plan"
        )
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(id, forKey: .id)
        try container.encode(label, forKey: .label)
        try container.encode(pinSalt, forKey: .pinSalt)
        try container.encode(pinHash, forKey: .pinHash)
        try container.encode(operations, forKey: .operations)
        try container.encode(createdAt, forKey: .createdAt)
    }

    public var isStructurallyValid: Bool {
        let normalizedLabel = label.trimmingCharacters(in: .whitespacesAndNewlines)
        return normalizedLabel == label
            && !label.isEmpty
            && label.utf8.count <= 512
            && (16...128).contains(pinSalt.count)
            && (16...128).contains(pinHash.count)
            && operations.count <= 64
            && Set(operations.map(\.id)).count == operations.count
            && operations.allSatisfy(\.isStructurallyValid)
            && createdAt.timeIntervalSince1970.isFinite
    }
}

/// Local app-access credential. Never used for messaging, personas, or peer identity.
public struct AppLockSecurityKeyRecordV1: Codable, Equatable, Identifiable {
    public static let nativeRelyingPartyID = "noctweave-app-lock.invalid"
    public static let localRelyingPartyID = "localhost"
    public var id: UUID
    public var name: String
    public var relyingPartyID: String
    public var credentialID: Data
    public var publicKey: Data
    public var signatureCounter: UInt32

    private enum CodingKeys: String, CodingKey, CaseIterable {
        case id, name, credentialID, publicKey, signatureCounter, relyingPartyID
    }

    public init(id: UUID = UUID(), name: String, credentialID: Data, publicKey: Data, signatureCounter: UInt32,
                relyingPartyID: String = Self.nativeRelyingPartyID) {
        self.id = id
        self.name = name
        self.relyingPartyID = relyingPartyID
        self.credentialID = credentialID
        self.publicKey = publicKey
        self.signatureCounter = signatureCounter
    }

    public var isStructurallyValid: Bool {
        !name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            && name.utf8.count <= 128 && (1...1_024).contains(credentialID.count)
            && publicKey.count == 65 && publicKey.first == 0x04
            && [Self.nativeRelyingPartyID, Self.localRelyingPartyID].contains(relyingPartyID)
    }

    public init(from decoder: Decoder) throws {
        let container = try strictClientStateContainer(decoder, keyedBy: CodingKeys.self, description: "App-lock security key",
                                                       optionalKeys: [.relyingPartyID])
        id = try container.decode(UUID.self, forKey: .id)
        name = try container.decode(String.self, forKey: .name)
        // Never re-scope existing credentials: a missing field is the original native RP.
        relyingPartyID = container.contains(.relyingPartyID)
            ? try container.decode(String.self, forKey: .relyingPartyID) : Self.nativeRelyingPartyID
        credentialID = try container.decode(Data.self, forKey: .credentialID)
        publicKey = try container.decode(Data.self, forKey: .publicKey)
        signatureCounter = try container.decode(UInt32.self, forKey: .signatureCounter)
        try requireValidClientStateDecoding(isStructurallyValid, key: .credentialID, container: container,
                                            description: "Invalid app-lock security key")
    }

    public func encode(to encoder: Encoder) throws {
        try requireValidClientStateEncoding(isStructurallyValid, value: self, encoder: encoder,
                                            description: "Invalid app-lock security key")
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(id, forKey: .id)
        try container.encode(name, forKey: .name)
        try container.encode(credentialID, forKey: .credentialID)
        try container.encode(publicKey, forKey: .publicKey)
        try container.encode(signatureCounter, forKey: .signatureCounter)
        // Preserve the exact representation of existing native registrations.
        if relyingPartyID != Self.nativeRelyingPartyID {
            try container.encode(relyingPartyID, forKey: .relyingPartyID)
        }
    }
}

public struct AppLockSettings: Codable, Equatable {
    public var mode: AppLockMode
    public var sessionTimeoutMinutes: Int
    public var lockScreenMessage: String
    public var pinSalt: Data?
    public var pinHash: Data?
    public var actionPlans: [AppLockActionPlan]
    public var securityKeys: [AppLockSecurityKeyRecordV1]
    public var requireSecurityKeyPresence: Bool
    public var hiddenUnlockFactors: Set<AppLockFactor>
    public var duressPlans: [AppLockDuressPlan]
    public var hasCompletedSetup: Bool

    private enum CodingKeys: String, CodingKey, CaseIterable {
        case mode
        case sessionTimeoutMinutes
        case lockScreenMessage
        case pinSalt
        case pinHash
        case actionPlans
        case securityKeys
        case requireSecurityKeyPresence
        case hiddenUnlockFactors
        case duressPlans
        case hasCompletedSetup
    }

    public init(
        mode: AppLockMode = .off,
        sessionTimeoutMinutes: Int = 5,
        lockScreenMessage: String = "",
        pinSalt: Data? = nil,
        pinHash: Data? = nil,
        actionPlans: [AppLockActionPlan] = [],
        securityKeys: [AppLockSecurityKeyRecordV1] = [],
        requireSecurityKeyPresence: Bool = false,
        hiddenUnlockFactors: Set<AppLockFactor> = [],
        duressPlans: [AppLockDuressPlan] = [],
        hasCompletedSetup: Bool = false
    ) {
        self.mode = mode
        self.sessionTimeoutMinutes = sessionTimeoutMinutes
        self.lockScreenMessage = lockScreenMessage
        self.pinSalt = pinSalt
        self.pinHash = pinHash
        self.actionPlans = actionPlans
        self.securityKeys = securityKeys
        self.requireSecurityKeyPresence = requireSecurityKeyPresence
        self.hiddenUnlockFactors = hiddenUnlockFactors
        self.duressPlans = duressPlans
        self.hasCompletedSetup = hasCompletedSetup
    }

    public init(from decoder: Decoder) throws {
        let container = try strictClientStateContainer(
            decoder,
            keyedBy: CodingKeys.self,
            description: "App-lock settings",
            optionalKeys: [.securityKeys, .requireSecurityKeyPresence, .hiddenUnlockFactors, .duressPlans, .hasCompletedSetup]
        )
        mode = try container.decode(AppLockMode.self, forKey: .mode)
        sessionTimeoutMinutes = try container.decode(Int.self, forKey: .sessionTimeoutMinutes)
        lockScreenMessage = try container.decode(String.self, forKey: .lockScreenMessage)
        pinSalt = try container.decodeIfPresent(Data.self, forKey: .pinSalt)
        pinHash = try container.decodeIfPresent(Data.self, forKey: .pinHash)
        actionPlans = try container.decode([AppLockActionPlan].self, forKey: .actionPlans)
        securityKeys = container.contains(.securityKeys)
            ? try container.decode([AppLockSecurityKeyRecordV1].self, forKey: .securityKeys) : []
        requireSecurityKeyPresence = container.contains(.requireSecurityKeyPresence)
            ? try container.decode(Bool.self, forKey: .requireSecurityKeyPresence) : false
        let hidden = container.contains(.hiddenUnlockFactors)
            ? try container.decode([AppLockFactor].self, forKey: .hiddenUnlockFactors) : []
        hiddenUnlockFactors = Set(hidden)
        duressPlans = container.contains(.duressPlans) ? try container.decode([AppLockDuressPlan].self, forKey: .duressPlans) : []
        hasCompletedSetup = container.contains(.hasCompletedSetup) ? try container.decode(Bool.self, forKey: .hasCompletedSetup) : false
        try requireValidClientStateDecoding(hidden.count == hiddenUnlockFactors.count,
            key: .hiddenUnlockFactors, container: container, description: "Duplicate hidden unlock factors")
        try requireValidClientStateDecoding(
            isStructurallyValid,
            key: .mode,
            container: container,
            description: "Invalid app-lock settings"
        )
    }

    public func encode(to encoder: Encoder) throws {
        try requireValidClientStateEncoding(
            isStructurallyValid,
            value: self,
            encoder: encoder,
            description: "Invalid app-lock settings"
        )
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(mode, forKey: .mode)
        try container.encode(sessionTimeoutMinutes, forKey: .sessionTimeoutMinutes)
        try container.encode(lockScreenMessage, forKey: .lockScreenMessage)
        try container.encode(pinSalt, forKey: .pinSalt)
        try container.encode(pinHash, forKey: .pinHash)
        try container.encode(actionPlans, forKey: .actionPlans)
        if !securityKeys.isEmpty { try container.encode(securityKeys, forKey: .securityKeys) }
        if requireSecurityKeyPresence { try container.encode(true, forKey: .requireSecurityKeyPresence) }
        if !hiddenUnlockFactors.isEmpty {
            try container.encode(hiddenUnlockFactors.sorted { $0.rawValue < $1.rawValue }, forKey: .hiddenUnlockFactors)
        }
        if !duressPlans.isEmpty { try container.encode(duressPlans, forKey: .duressPlans) }
        if hasCompletedSetup { try container.encode(true, forKey: .hasCompletedSetup) }
    }

    public var isPinConfigured: Bool { pinSalt != nil && pinHash != nil }
    /// Presentation only. Authentication always uses the complete mode.requiredFactors.
    public var visibleUnlockFactors: Set<AppLockFactor> {
        // Retain legacy saved PIN flags when decoding, but never conceal PIN entry.
        mode.requiredFactors.subtracting(hiddenUnlockFactors.subtracting([.pin]))
    }

    public var isStructurallyValid: Bool {
        let pinPairIsValid: Bool
        switch (pinSalt, pinHash) {
        case (nil, nil):
            pinPairIsValid = true
        case (.some(let salt), .some(let hash)):
            pinPairIsValid = (16...128).contains(salt.count) && (16...128).contains(hash.count)
        default:
            pinPairIsValid = false
        }
        let modeHasRequiredPIN = !mode.requiresPIN || isPinConfigured
        return (0...10_080).contains(sessionTimeoutMinutes)
            && lockScreenMessage.utf8.count <= 4_096
            && pinPairIsValid
            && modeHasRequiredPIN
            && (!requireSecurityKeyPresence || mode.requiresSecurityKey)
            && (!requireSecurityKeyPresence || securityKeys.allSatisfy { $0.relyingPartyID == AppLockSecurityKeyRecordV1.nativeRelyingPartyID })
            && hiddenUnlockFactors.isSubset(of: mode.requiredFactors)
            && duressPlans.count <= 4
            && Set(duressPlans.map(\.id)).count == duressPlans.count
            && duressPlans.allSatisfy(\.isStructurallyValid)
            && (duressPlans.isEmpty || mode != .off)
            && (!mode.requiresSecurityKey || !securityKeys.isEmpty)
            && securityKeys.count <= 8
            && Set(securityKeys.map(\.id)).count == securityKeys.count
            && Set(securityKeys.map(\.credentialID)).count == securityKeys.count
            && securityKeys.allSatisfy(\.isStructurallyValid)
            && actionPlans.count <= 64
            && Set(actionPlans.map(\.id)).count == actionPlans.count
            && actionPlans.allSatisfy(\.isStructurallyValid)
    }
}

private struct StrictClientStateCodingKey: CodingKey, Hashable {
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

func strictClientStateContainer<Key>(
    _ decoder: Decoder,
    keyedBy keyType: Key.Type,
    description: String,
    optionalKeys: [Key] = []
) throws -> KeyedDecodingContainer<Key>
where Key: CodingKey & CaseIterable, Key.AllCases.Element == Key {
    let strict = try decoder.container(keyedBy: StrictClientStateCodingKey.self)
    let actual = Set(strict.allKeys.map(\.stringValue))
    let expected = Set(Key.allCases.map(\.stringValue))
    guard actual.isSubset(of: expected), expected.subtracting(optionalKeys.map(\.stringValue)).isSubset(of: actual) else {
        throw DecodingError.dataCorrupted(
            DecodingError.Context(
                codingPath: decoder.codingPath,
                debugDescription: "\(description) fields must match the current schema exactly"
            )
        )
    }
    return try decoder.container(keyedBy: keyType)
}

func requireValidClientStateDecoding<Key>(
    _ isValid: Bool,
    key: Key,
    container: KeyedDecodingContainer<Key>,
    description: String
) throws where Key: CodingKey {
    guard isValid else {
        throw DecodingError.dataCorruptedError(
            forKey: key,
            in: container,
            debugDescription: description
        )
    }
}

func requireValidClientStateEncoding<Value>(
    _ isValid: Bool,
    value: Value,
    encoder: Encoder,
    description: String
) throws {
    guard isValid else {
        throw EncodingError.invalidValue(
            value,
            EncodingError.Context(codingPath: encoder.codingPath, debugDescription: description)
        )
    }
}

private func localStringIsCanonical(_ value: String, maximumBytes: Int) -> Bool {
    let normalized = value.trimmingCharacters(in: .whitespacesAndNewlines)
    return normalized == value && !value.isEmpty && value.utf8.count <= maximumBytes
}

private func optionalLocalStringIsValid(_ value: String?, maximumBytes: Int) -> Bool {
    guard let value else { return true }
    return localStringIsCanonical(value, maximumBytes: maximumBytes)
}

private func optionalOpaqueLocalStringIsValid(_ value: String?, maximumBytes: Int) -> Bool {
    guard let value else { return true }
    return !value.isEmpty && value.utf8.count <= maximumBytes
}

private func decodePreferredRelayPreferenceMap<Key: CodingKey>(
    from container: KeyedDecodingContainer<Key>,
    forKey key: Key
) throws -> [UUID: UUID] {
    let encoded = try container.decode([String: String].self, forKey: key)
    var result: [UUID: UUID] = [:]
    result.reserveCapacity(encoded.count)
    for (personaText, relayText) in encoded {
        guard let personaID = UUID(uuidString: personaText),
              let relayID = UUID(uuidString: relayText),
              personaText == personaID.uuidString.lowercased(),
              relayText == relayID.uuidString.lowercased() else {
            throw DecodingError.dataCorruptedError(
                forKey: key,
                in: container,
                debugDescription: "Preferred relay selection uses non-canonical UUID keys"
            )
        }
        result[personaID] = relayID
    }
    return result
}

private func encodePreferredRelayPreferenceMap<Key: CodingKey>(
    _ value: [UUID: UUID],
    into container: inout KeyedEncodingContainer<Key>,
    forKey key: Key
) throws {
    let encoded = Dictionary(uniqueKeysWithValues: value.map { personaID, relayID in
        (personaID.uuidString.lowercased(), relayID.uuidString.lowercased())
    })
    try container.encode(encoded, forKey: key)
}
