import Foundation
@preconcurrency import NIOConcurrencyHelpers

enum OperatorConfigurationError: LocalizedError, Equatable {
    case invalidField(String)
    case unsupportedTransition(String)
    case persistenceUnavailable

    var errorDescription: String? {
        switch self {
        case .invalidField(let field):
            return "Invalid operator configuration: \(field)."
        case .unsupportedTransition(let reason):
            return reason
        case .persistenceUnavailable:
            return "Operator configuration persistence is unavailable in memory-only mode."
        }
    }
}

struct OperatorEditableConfiguration: Codable, Equatable {
    static let maximumTextBytes = 1_024
    static let maximumEndpointCount = 256
    static let maximumAttachmentTTLSeconds = 2_592_000

    var relayName: String
    var operatorNote: String
    var advertisedEndpoint: String
    var trustedReverseProxyTLS: Bool
    var netHostEnabled: Bool?
    var noctwebDataEnabled: Bool?
    var noctwebDataDatabaseCreationEnabled: Bool?
    var noctwebRelaySuffix: String?
    var federationMode: String
    var federationName: String
    var federationDescription: String
    var federationAllowList: [String]
    var federationCoordinatorEndpoints: [String]
    var temporalBucketSeconds: Int
    var temporalBucketScheduleSeconds: [Int]
    var attachmentsEnabled: Bool
    var attachmentDefaultTTLSeconds: Int
    var attachmentMaxTTLSeconds: Int
    var attachmentStorageMode: String?
    var ipfsAPIEndpoint: String?
    var ipfsGatewayEndpoint: String?
    var ipfsTimeoutSeconds: Int?
    var hiddenRetrievalEnabled: Bool?
    var hiddenRetrievalMode: String?
    var hiddenRetrievalCoverSize: Int?
    var hiddenRetrievalMaxCoverSize: Int?
    var hiddenRetrievalReplicas: [String]?
    var onionTransportEnabled: Bool?
    var onionTransportMaxHops: Int?
    var onionTransportRequiresFixedSizePackets: Bool?
    var mixnetTransportEnabled: Bool?
    var mixnetBatchIntervalSeconds: Int?
    var mixnetMinBatchSize: Int?
    var mixnetCoverPacketsPerBatch: Int?
    var mixnetMaxDelaySeconds: Int?
    var wakeEnabled: Bool?
    var wakeMode: String?
    var wakeMinPollSeconds: Int?
    var wakeMaxPollSeconds: Int?
    var wakeJitterPermille: Int?
    var wakeLongPollTimeoutSeconds: Int?
    var realtimeRoutesEnabled: Bool?
    var sharedLogsEnabled: Bool?
    var ephemeralPresenceEnabled: Bool?
    var mediaBlobsEnabled: Bool?
    var pairingLobbyEnabled: Bool?
    var relayPeerExchangeLimit: Int
    var openFederationDHTSeeds: [String]?
    var openFederationDHTEnabled: Bool
    var openFederationDHTMaxRecords: Int?
    var openFederationDHTMaxRecordsPerHost: Int?
    var openFederationDHTMaxQueryRecords: Int?
    var coordinatorHeartbeatSeconds: Int?
    var coordinatorDirectoryMaxStalenessSeconds: Int?
    var curatedStrictPolicyEnabled: Bool?
    var curatedCoordinatorQuorum: Int?
    var curatedRequireSignedDirectory: Bool?
    var allowPrivateFederationEndpoints: Bool?
    var opaqueRouteRuntimeEnabled: Bool
    var rendezvousTransportEnabled: Bool
    var iceURLs: [String]?
    var turnRealm: String?
    var turnCredentialLifetimeSeconds: Int?
    var turnRelayOnlySupported: Bool?

    init(configuration: RelayConfiguration, serverConfiguration: ServerConfig? = nil) {
        relayName = configuration.relayName ?? ""
        operatorNote = configuration.operatorNote ?? ""
        advertisedEndpoint = configuration.advertisedEndpoint.map(operatorRelayEndpointString) ?? ""
        trustedReverseProxyTLS = configuration.trustedReverseProxyTLS
        netHostEnabled = configuration.isNetHostEnabled
        noctwebDataEnabled = configuration.isNoctwebDataEnabled
        noctwebDataDatabaseCreationEnabled =
            configuration.isNoctwebDataDatabaseCreationEnabled
        noctwebRelaySuffix = configuration.noctwebRelaySuffix?.rawValue
        federationMode = configuration.federation.mode.rawValue
        federationName = configuration.federation.name ?? ""
        federationDescription = configuration.federation.description ?? ""
        federationAllowList = configuration.federationAllowList.map(operatorRelayEndpointString)
        federationCoordinatorEndpoints = (configuration.federationCoordinatorEndpoints ?? []).map(operatorRelayEndpointString)
        temporalBucketSeconds = configuration.temporalBucketSeconds
        temporalBucketScheduleSeconds = configuration.temporalBucketScheduleSeconds ?? []
        attachmentsEnabled = configuration.attachmentsEnabled != false
        attachmentDefaultTTLSeconds = configuration.attachmentDefaultTTLSeconds
        attachmentMaxTTLSeconds = configuration.attachmentMaxTTLSeconds
        attachmentStorageMode = serverConfiguration?.attachmentStorageMode.rawValue
            ?? configuration.attachmentStorageBackend
            ?? AttachmentStorageMode.inline.rawValue
        ipfsAPIEndpoint = serverConfiguration?.ipfsAPIEndpoint?.absoluteString ?? "http://127.0.0.1:5001"
        ipfsGatewayEndpoint = serverConfiguration?.ipfsGatewayEndpoint?.absoluteString ?? ""
        ipfsTimeoutSeconds = serverConfiguration?.ipfsTimeoutSeconds ?? 10
        hiddenRetrievalEnabled = configuration.hiddenRetrieval != nil
        hiddenRetrievalMode = configuration.hiddenRetrieval?.mode.rawValue ?? HiddenRetrievalMode.coverQuery.rawValue
        hiddenRetrievalCoverSize = configuration.hiddenRetrieval?.defaultCoverSetSize ?? 8
        hiddenRetrievalMaxCoverSize = configuration.hiddenRetrieval?.maxCoverSetSize ?? 32
        hiddenRetrievalReplicas = (configuration.hiddenRetrieval?.replicatedXorPIRReplicas ?? []).map {
            "\($0.replicaId),\($0.operatorId),\(operatorRelayEndpointString($0.endpoint))"
        }
        onionTransportEnabled = configuration.onionTransport?.enabled ?? false
        onionTransportMaxHops = configuration.onionTransport?.maxHops ?? 3
        onionTransportRequiresFixedSizePackets = configuration.onionTransport?.requiresFixedSizePackets ?? true
        mixnetTransportEnabled = configuration.mixnetTransport?.enabled ?? false
        mixnetBatchIntervalSeconds = configuration.mixnetTransport?.batchIntervalSeconds ?? 30
        mixnetMinBatchSize = configuration.mixnetTransport?.minBatchSize ?? 8
        mixnetCoverPacketsPerBatch = configuration.mixnetTransport?.coverPacketsPerBatch ?? 2
        mixnetMaxDelaySeconds = configuration.mixnetTransport?.maxDelaySeconds ?? 120
        wakeEnabled = configuration.wakeSupport != nil
        wakeMode = configuration.wakeSupport?.mode.rawValue ?? DecentralizedWakeMode.pullOnly.rawValue
        wakeMinPollSeconds = configuration.wakeSupport?.minPollIntervalSeconds ?? 60
        wakeMaxPollSeconds = configuration.wakeSupport?.maxPollIntervalSeconds ?? 300
        wakeJitterPermille = configuration.wakeSupport?.jitterPermille ?? 250
        wakeLongPollTimeoutSeconds = configuration.wakeSupport?.longPollTimeoutSeconds ?? 60
        realtimeRoutesEnabled = configuration.areRealtimeRoutesEnabled
        sharedLogsEnabled = configuration.areSharedLogsEnabled
        ephemeralPresenceEnabled = configuration.isEphemeralPresenceEnabled
        mediaBlobsEnabled = configuration.areMediaBlobsEnabled
        pairingLobbyEnabled = configuration.isPairingLobbyEnabled
        relayPeerExchangeLimit = configuration.federation.mode == .open
            ? (configuration.relayPeerExchangeLimit ?? 0)
            : 0
        openFederationDHTSeeds = (configuration.openFederationDHTSeeds ?? []).map(operatorRelayEndpointString)
        openFederationDHTEnabled = configuration.federation.mode == .open
            && configuration.openFederationDHTEnabled
        openFederationDHTMaxRecords = configuration.openFederationDHTMaxRecords
        openFederationDHTMaxRecordsPerHost = configuration.openFederationDHTMaxRecordsPerHost
        openFederationDHTMaxQueryRecords = configuration.openFederationDHTMaxQueryRecords
        coordinatorHeartbeatSeconds = configuration.coordinatorHeartbeatSeconds ?? 45
        coordinatorDirectoryMaxStalenessSeconds = configuration.coordinatorDirectoryMaxStalenessSeconds ?? 300
        curatedStrictPolicyEnabled = configuration.curatedStrictPolicyEnabled
        curatedCoordinatorQuorum = configuration.curatedCoordinatorQuorum
        curatedRequireSignedDirectory = configuration.curatedRequireSignedDirectory
        allowPrivateFederationEndpoints = configuration.allowPrivateFederationEndpoints
        opaqueRouteRuntimeEnabled = configuration.isOpaqueRouteRuntimeEnabled
        rendezvousTransportEnabled = configuration.isRendezvousTransportEnabled
        iceURLs = configuration.iceService?.urls ?? []
        turnRealm = configuration.iceService?.realm ?? "noctweave"
        turnCredentialLifetimeSeconds = configuration.iceService?.credentialLifetimeSeconds ?? 600
        turnRelayOnlySupported = configuration.iceService?.relayOnlySupported ?? true
    }

    func validatedConfiguration(
        from current: RelayConfiguration,
        applyRestartControlledSettings: Bool = false
    ) throws -> RelayConfiguration {
        let normalizedName = try boundedText(relayName, field: "relayName", allowEmpty: true)
        let normalizedNote = try boundedText(operatorNote, field: "operatorNote", allowEmpty: true)
        let normalizedFederationName = try boundedText(federationName, field: "federationName", allowEmpty: true)
        let normalizedFederationDescription = try boundedText(
            federationDescription,
            field: "federationDescription",
            allowEmpty: true
        )
        guard let mode = FederationMode(rawValue: federationMode) else {
            throw OperatorConfigurationError.invalidField("federationMode")
        }
        let proposedNetHostEnabled = current.kind == .host
            || (netHostEnabled ?? current.isNetHostEnabled)
        let proposedNoctwebDataEnabled = noctwebDataEnabled
            ?? current.isNoctwebDataEnabled
        let proposedNoctwebDataDatabaseCreationEnabled =
            noctwebDataDatabaseCreationEnabled
                ?? current.isNoctwebDataDatabaseCreationEnabled
        if current.kind == .passthrough, proposedNetHostEnabled {
            throw OperatorConfigurationError.unsupportedTransition(
                "Passthrough relays cannot enable Noctweb hosting."
            )
        }
        if proposedNoctwebDataEnabled && !proposedNetHostEnabled {
            throw OperatorConfigurationError.unsupportedTransition(
                "Noctweb data storage requires Noctweb hosting."
            )
        }
        if proposedNoctwebDataDatabaseCreationEnabled {
            guard proposedNoctwebDataEnabled else {
                throw OperatorConfigurationError.unsupportedTransition(
                    "Noctweb database creation requires the site data service."
                )
            }
            let publisherPassword = current.publisherPassword?
                .trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
            let accessPassword = current.accessPassword?
                .trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
            guard !publisherPassword.isEmpty || !accessPassword.isEmpty else {
                throw OperatorConfigurationError.unsupportedTransition(
                    "Noctweb database creation requires an operator-supplied publisher or access password."
                )
            }
        }
        let proposedNoctwebSuffix = try validatedNoctwebSuffix(current: current)
        let activeNetHostEnabled = applyRestartControlledSettings
            ? proposedNetHostEnabled
            : current.isNetHostEnabled
        let activeNoctwebDataEnabled = applyRestartControlledSettings
            ? proposedNoctwebDataEnabled
            : current.isNoctwebDataEnabled
        // Provisioning is an incident-response gate, not service wiring. Apply
        // it live when the backing data service is already active; enabling the
        // service itself remains restart-controlled.
        let activeNoctwebDataDatabaseCreationEnabled =
            proposedNoctwebDataDatabaseCreationEnabled
                && activeNoctwebDataEnabled
        let activeNoctwebSuffix = applyRestartControlledSettings
            ? proposedNoctwebSuffix
            : current.noctwebRelaySuffix
        let activeFederationMode = !applyRestartControlledSettings
            && mode != .solo
            && activeNoctwebSuffix == nil
                ? current.federation.mode
                : mode
        if current.kind == .passthrough, mode != .solo {
            throw OperatorConfigurationError.unsupportedTransition(
                "Passthrough relays require solo federation mode."
            )
        }
        if mode != .solo, proposedNoctwebSuffix == nil {
            throw OperatorConfigurationError.unsupportedTransition(
                "Federated relays require a claimed Noctweb suffix."
            )
        }
        if mode == .curated,
           current.coordinatorRegistrationToken?.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty != false {
            throw OperatorConfigurationError.unsupportedTransition(
                "Curated federation requires a coordinator registration token supplied through the environment or command line."
            )
        }

        let endpoint = try optionalEndpoint(
            advertisedEndpoint,
            field: "advertisedEndpoint",
            current: current.advertisedEndpoint
        )
        let allowList = try endpointList(
            federationAllowList,
            field: "federationAllowList",
            maximum: Self.maximumEndpointCount,
            current: current.federationAllowList
        )
        let coordinators = try endpointList(
            federationCoordinatorEndpoints,
            field: "federationCoordinatorEndpoints",
            maximum: 16,
            current: current.federationCoordinatorEndpoints ?? []
        )
        if mode == .curated, coordinators.isEmpty {
            throw OperatorConfigurationError.unsupportedTransition(
                "Curated federation requires at least one coordinator endpoint."
            )
        }

        guard (0...86_400).contains(temporalBucketSeconds) else {
            throw OperatorConfigurationError.invalidField("temporalBucketSeconds")
        }
        let bucketSchedule = Array(
            Set(temporalBucketScheduleSeconds.filter { (1...86_400).contains($0) })
        ).sorted()
        guard bucketSchedule.count == temporalBucketScheduleSeconds.count,
              bucketSchedule.count <= 16 else {
            throw OperatorConfigurationError.invalidField("temporalBucketScheduleSeconds")
        }
        guard (60...Self.maximumAttachmentTTLSeconds).contains(attachmentDefaultTTLSeconds),
              (attachmentDefaultTTLSeconds...Self.maximumAttachmentTTLSeconds).contains(attachmentMaxTTLSeconds) else {
            throw OperatorConfigurationError.invalidField("attachment retention")
        }
        guard (0...128).contains(relayPeerExchangeLimit) else {
            throw OperatorConfigurationError.invalidField("relayPeerExchangeLimit")
        }
        if mode != .open, (openFederationDHTEnabled || relayPeerExchangeLimit > 0) {
            throw OperatorConfigurationError.unsupportedTransition(
                "DHT and peer exchange are available only in open federation mode."
            )
        }

        let hiddenRetrieval = try validatedHiddenRetrieval(current: current)
        let onionTransport = try validatedOnionTransport(current: current)
        let mixnetTransport = try validatedMixnetTransport(current: current, onionTransport: onionTransport)
        let wakeSupport = try validatedWakeSupport(current: current)
        let iceService = try validatedICEService(current: current)
        let currentSeeds = current.openFederationDHTSeeds ?? []
        let seeds = try endpointList(
            openFederationDHTSeeds ?? currentSeeds.map(operatorRelayEndpointString),
            field: "openFederationDHTSeeds", maximum: 8, current: currentSeeds
        )
        guard seeds.allSatisfy({ $0.useTLS && $0.transport == .http }) else {
            throw OperatorConfigurationError.invalidField("openFederationDHTSeeds")
        }
        if mode == .open && openFederationDHTEnabled {
            guard normalizedFederationName.lowercased().utf8.count <= 128 else {
                throw OperatorConfigurationError.invalidField("federationName")
            }
            if !seeds.isEmpty && (endpoint?.useTLS != true || endpoint?.transport != .http) {
                throw OperatorConfigurationError.unsupportedTransition(
                    "Set your public HTTPS relay address before joining through a DHT bootstrap."
                )
            }
        }
        let dhtMaxRecords = openFederationDHTMaxRecords ?? current.openFederationDHTMaxRecords
        let dhtMaxPerHost = openFederationDHTMaxRecordsPerHost ?? current.openFederationDHTMaxRecordsPerHost
        let dhtMaxQuery = openFederationDHTMaxQueryRecords ?? current.openFederationDHTMaxQueryRecords
        guard (1...256).contains(dhtMaxRecords),
              (1...16).contains(dhtMaxPerHost),
              (1...512).contains(dhtMaxQuery) else {
            throw OperatorConfigurationError.invalidField("open federation DHT bounds")
        }
        let heartbeat = coordinatorHeartbeatSeconds ?? current.coordinatorHeartbeatSeconds ?? 45
        let staleness = coordinatorDirectoryMaxStalenessSeconds ?? current.coordinatorDirectoryMaxStalenessSeconds ?? 300
        let quorum = curatedCoordinatorQuorum ?? current.curatedCoordinatorQuorum
        guard (15...3_600).contains(heartbeat),
              (30...86_400).contains(staleness),
              (1...16).contains(quorum) else {
            throw OperatorConfigurationError.invalidField("federation timing or quorum")
        }
        try validateRestartControlledSettings()

        return RelayConfiguration(
            kind: current.kind,
            netHostEnabled: activeNetHostEnabled,
            noctwebDataEnabled: activeNoctwebDataEnabled,
            noctwebDataDatabaseCreationEnabled:
                activeNoctwebDataDatabaseCreationEnabled,
            federation: FederationDescriptor(
                mode: activeFederationMode,
                name: normalizedFederationName.nilIfEmpty,
                description: normalizedFederationDescription.nilIfEmpty
            ),
            tlsEnabled: current.tlsEnabled,
            advertisedTLSEnabled: endpoint?.useTLS,
            trustedReverseProxyTLS: trustedReverseProxyTLS,
            transport: endpoint?.transport ?? current.transport,
            temporalBucketSeconds: temporalBucketSeconds,
            temporalBucketScheduleSeconds: bucketSchedule,
            attachmentDefaultTTLSeconds: attachmentDefaultTTLSeconds,
            attachmentMaxTTLSeconds: attachmentMaxTTLSeconds,
            attachmentsEnabled: attachmentsEnabled,
            attachmentStorageBackend: current.attachmentStorageBackend,
            hiddenRetrieval: hiddenRetrieval,
            onionTransport: onionTransport,
            mixnetTransport: mixnetTransport,
            wakeSupport: wakeSupport,
            iceService: iceService,
            realtimeRoutesEnabled: realtimeRoutesEnabled ?? current.areRealtimeRoutesEnabled,
            sharedLogsEnabled: sharedLogsEnabled ?? current.areSharedLogsEnabled,
            ephemeralPresenceEnabled: ephemeralPresenceEnabled ?? current.isEphemeralPresenceEnabled,
            mediaBlobsEnabled: mediaBlobsEnabled ?? current.areMediaBlobsEnabled,
            pairingLobbyEnabled: pairingLobbyEnabled ?? current.isPairingLobbyEnabled,
            relayName: normalizedName.nilIfEmpty,
            operatorNote: normalizedNote.nilIfEmpty,
            softwareVersion: current.softwareVersion,
            accessPassword: current.accessPassword,
            publisherPassword: current.publisherPassword,
            coordinatorRegistrationToken: current.coordinatorRegistrationToken,
            federationCoordinatorEndpoints: coordinators,
            coordinatorHeartbeatSeconds: heartbeat,
            coordinatorDirectoryMaxStalenessSeconds: staleness,
            relayPeerExchangeLimit: activeFederationMode == .open ? relayPeerExchangeLimit : 0,
            openFederationDHTSeeds: seeds,
            openFederationDHTEnabled: activeFederationMode == .open && openFederationDHTEnabled,
            openFederationDHTMaxRecords: dhtMaxRecords,
            openFederationDHTMaxRecordsPerHost: dhtMaxPerHost,
            openFederationDHTMaxQueryRecords: dhtMaxQuery,
            coordinatorDirectorySigningPrivateKey: current.coordinatorDirectorySigningPrivateKey,
            curatedStrictPolicyEnabled: curatedStrictPolicyEnabled ?? current.curatedStrictPolicyEnabled,
            curatedCoordinatorQuorum: quorum,
            curatedRequireSignedDirectory: curatedRequireSignedDirectory ?? current.curatedRequireSignedDirectory,
            advertisedEndpoint: endpoint,
            noctwebRelaySuffix: activeNoctwebSuffix,
            federationAllowList: activeFederationMode == .solo ? [] : allowList,
            allowPrivateFederationEndpoints: allowPrivateFederationEndpoints ?? current.allowPrivateFederationEndpoints,
            opaqueRouteRuntimeEnabled: opaqueRouteRuntimeEnabled,
            rendezvousTransportEnabled: rendezvousTransportEnabled
        )
    }

    func applyPersistedOverrides(to config: inout ServerConfig) throws {
        let current = RelayConfiguration(
            kind: config.relayKind,
            netHostEnabled: config.netHostEnabled,
            noctwebDataEnabled: config.noctwebDataEnabled,
            noctwebDataDatabaseCreationEnabled:
                config.noctwebDataDatabaseCreationEnabled,
            federation: FederationDescriptor(
                mode: config.federationMode,
                name: config.federationName,
                description: config.federationDescription
            ),
            tlsEnabled: false,
            advertisedTLSEnabled: config.advertisedEndpoint?.useTLS,
            trustedReverseProxyTLS: config.trustedReverseProxyTLS,
            transport: config.advertisedEndpoint?.transport ?? config.relayTransport,
            temporalBucketSeconds: config.temporalBucketSeconds,
            temporalBucketScheduleSeconds: config.temporalBucketScheduleSeconds,
            attachmentDefaultTTLSeconds: config.attachmentDefaultTTLSeconds,
            attachmentMaxTTLSeconds: config.attachmentMaxTTLSeconds,
            attachmentsEnabled: config.attachmentsEnabled,
            attachmentStorageBackend: config.attachmentStorageMode.rawValue,
            hiddenRetrieval: config.hiddenRetrieval,
            onionTransport: config.onionTransport,
            mixnetTransport: config.mixnetTransport,
            wakeSupport: config.wakeSupport,
            iceService: config.iceService,
            realtimeRoutesEnabled: config.realtimeRoutesEnabled,
            sharedLogsEnabled: config.sharedLogsEnabled,
            ephemeralPresenceEnabled: config.ephemeralPresenceEnabled,
            mediaBlobsEnabled: config.mediaBlobsEnabled,
            pairingLobbyEnabled: config.pairingLobbyEnabled,
            relayName: config.relayName,
            operatorNote: config.operatorNote,
            softwareVersion: ServerConfig.advertisedSoftwareVersion,
            accessPassword: config.accessPassword,
            publisherPassword: config.publisherPassword,
            coordinatorRegistrationToken: config.coordinatorRegistrationToken,
            federationCoordinatorEndpoints: config.federationCoordinatorEndpoints,
            coordinatorHeartbeatSeconds: config.coordinatorHeartbeatSeconds,
            coordinatorDirectoryMaxStalenessSeconds: config.coordinatorDirectoryMaxStalenessSeconds,
            relayPeerExchangeLimit: config.relayPeerExchangeLimit,
            openFederationDHTSeeds: config.openFederationDHTSeeds,
            openFederationDHTEnabled: config.openFederationDHTEnabled,
            openFederationDHTMaxRecords: config.openFederationDHTMaxRecords,
            openFederationDHTMaxRecordsPerHost: config.openFederationDHTMaxRecordsPerHost,
            openFederationDHTMaxQueryRecords: config.openFederationDHTMaxQueryRecords,
            coordinatorDirectorySigningPrivateKey: config.coordinatorDirectorySigningPrivateKey,
            curatedStrictPolicyEnabled: config.curatedStrictPolicyEnabled,
            curatedCoordinatorQuorum: config.curatedCoordinatorQuorum,
            curatedRequireSignedDirectory: config.curatedRequireSignedDirectory,
            advertisedEndpoint: config.advertisedEndpoint,
            noctwebRelaySuffix: config.noctwebRelaySuffix.flatMap {
                guard let label = try? NoctwebPublisherSurface.canonicalOperatorSuffix($0) else {
                    return nil
                }
                return NoctwebRelaySuffixV1(rawValue: ".\(label)")
            },
            federationAllowList: config.federationAllowList,
            allowPrivateFederationEndpoints: config.allowPrivateFederationEndpoints,
            opaqueRouteRuntimeEnabled: config.opaqueRouteRuntimeEnabled,
            rendezvousTransportEnabled: config.rendezvousTransportEnabled
        )
        let updated = try validatedConfiguration(
            from: current,
            applyRestartControlledSettings: true
        )
        config.federationMode = updated.federation.mode
        config.federationName = updated.federation.name
        config.federationDescription = updated.federation.description
        config.temporalBucketSeconds = updated.temporalBucketSeconds
        config.temporalBucketScheduleSeconds = updated.temporalBucketScheduleSeconds ?? []
        config.attachmentDefaultTTLSeconds = updated.attachmentDefaultTTLSeconds
        config.attachmentMaxTTLSeconds = updated.attachmentMaxTTLSeconds
        config.attachmentsEnabled = updated.attachmentsEnabled != false
        config.attachmentStorageMode = AttachmentStorageMode(rawValue: attachmentStorageMode ?? "") ?? config.attachmentStorageMode
        config.ipfsAPIEndpoint = URL(string: ipfsAPIEndpoint ?? "") ?? config.ipfsAPIEndpoint
        let gateway = (ipfsGatewayEndpoint ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        config.ipfsGatewayEndpoint = gateway.isEmpty ? nil : URL(string: gateway)
        config.ipfsTimeoutSeconds = ipfsTimeoutSeconds ?? config.ipfsTimeoutSeconds
        config.hiddenRetrieval = updated.hiddenRetrieval
        config.onionTransport = updated.onionTransport
        config.mixnetTransport = updated.mixnetTransport
        config.wakeSupport = updated.wakeSupport
        config.realtimeRoutesEnabled = updated.areRealtimeRoutesEnabled
        config.sharedLogsEnabled = updated.areSharedLogsEnabled
        config.ephemeralPresenceEnabled = updated.isEphemeralPresenceEnabled
        config.mediaBlobsEnabled = updated.areMediaBlobsEnabled
        config.pairingLobbyEnabled = updated.isPairingLobbyEnabled
        config.iceService = updated.iceService
        config.relayName = updated.relayName
        config.operatorNote = updated.operatorNote
        config.federationCoordinatorEndpoints = updated.federationCoordinatorEndpoints ?? []
        config.coordinatorHeartbeatSeconds = updated.coordinatorHeartbeatSeconds ?? config.coordinatorHeartbeatSeconds
        config.coordinatorDirectoryMaxStalenessSeconds = updated.coordinatorDirectoryMaxStalenessSeconds ?? config.coordinatorDirectoryMaxStalenessSeconds
        config.relayPeerExchangeLimit = updated.relayPeerExchangeLimit ?? 0
        config.openFederationDHTSeeds = updated.openFederationDHTSeeds ?? []
        config.openFederationDHTEnabled = updated.openFederationDHTEnabled
        config.openFederationDHTMaxRecords = updated.openFederationDHTMaxRecords
        config.openFederationDHTMaxRecordsPerHost = updated.openFederationDHTMaxRecordsPerHost
        config.openFederationDHTMaxQueryRecords = updated.openFederationDHTMaxQueryRecords
        config.curatedStrictPolicyEnabled = updated.curatedStrictPolicyEnabled
        config.curatedCoordinatorQuorum = updated.curatedCoordinatorQuorum
        config.curatedRequireSignedDirectory = updated.curatedRequireSignedDirectory
        config.advertisedEndpoint = updated.advertisedEndpoint
        config.netHostEnabled = updated.isNetHostEnabled
        config.noctwebDataEnabled = updated.isNoctwebDataEnabled
        config.noctwebDataDatabaseCreationEnabled =
            updated.isNoctwebDataDatabaseCreationEnabled
        config.noctwebRelaySuffix = updated.noctwebRelaySuffix?.rawValue
        config.federationAllowList = updated.federationAllowList
        config.allowPrivateFederationEndpoints = updated.allowPrivateFederationEndpoints
        config.opaqueRouteRuntimeEnabled = updated.isOpaqueRouteRuntimeEnabled
        config.rendezvousTransportEnabled = updated.isRendezvousTransportEnabled
        config.trustedReverseProxyTLS = updated.trustedReverseProxyTLS
    }

    var restartControlledSignature: String {
        [
            attachmentStorageMode ?? AttachmentStorageMode.inline.rawValue,
            ipfsAPIEndpoint ?? "",
            ipfsGatewayEndpoint ?? "",
            String(ipfsTimeoutSeconds ?? 10),
            String(netHostEnabled ?? false),
            String(noctwebDataEnabled ?? false),
            noctwebRelaySuffix ?? ""
        ].joined(separator: "|")
    }

    private func validateRestartControlledSettings() throws {
        guard let storageMode = AttachmentStorageMode(rawValue: attachmentStorageMode ?? AttachmentStorageMode.inline.rawValue) else {
            throw OperatorConfigurationError.invalidField("attachmentStorageMode")
        }
        guard (1...300).contains(ipfsTimeoutSeconds ?? 10) else {
            throw OperatorConfigurationError.invalidField("ipfsTimeoutSeconds")
        }
        if storageMode == .ipfs {
            guard let api = URL(string: ipfsAPIEndpoint ?? ""), IPFSAttachmentBlobStore.isValidEndpoint(api) else {
                throw OperatorConfigurationError.invalidField("ipfsAPIEndpoint")
            }
            let gateway = (ipfsGatewayEndpoint ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
            if !gateway.isEmpty {
                guard let url = URL(string: gateway), IPFSAttachmentBlobStore.isValidEndpoint(url) else {
                    throw OperatorConfigurationError.invalidField("ipfsGatewayEndpoint")
                }
            }
        }
    }

    private func validatedHiddenRetrieval(current: RelayConfiguration) throws -> HiddenRetrievalSupport? {
        guard hiddenRetrievalEnabled ?? (current.hiddenRetrieval != nil) else { return nil }
        guard let mode = HiddenRetrievalMode(rawValue: hiddenRetrievalMode ?? HiddenRetrievalMode.coverQuery.rawValue) else {
            throw OperatorConfigurationError.invalidField("hiddenRetrievalMode")
        }
        let cover = hiddenRetrievalCoverSize ?? current.hiddenRetrieval?.defaultCoverSetSize ?? 8
        let maximum = hiddenRetrievalMaxCoverSize ?? current.hiddenRetrieval?.maxCoverSetSize ?? 32
        guard (2...4_096).contains(cover), (cover...4_096).contains(maximum) else {
            throw OperatorConfigurationError.invalidField("hidden retrieval cover sizes")
        }
        let replicas = try (hiddenRetrievalReplicas ?? []).map { value -> HiddenRetrievalPIRReplica in
            let fields = value.split(separator: ",", maxSplits: 2).map { String($0).trimmingCharacters(in: .whitespacesAndNewlines) }
            guard fields.count == 3, !fields[0].isEmpty, !fields[1].isEmpty,
                  let parsedEndpoint = parseOperatorRelayEndpoint(fields[2]) else {
                throw OperatorConfigurationError.invalidField("hiddenRetrievalReplicas")
            }
            let endpoint = try preservingEndpointTrustAttributes(
                parsedEndpoint,
                from: current.hiddenRetrieval?.replicatedXorPIRReplicas?.map(\.endpoint) ?? [],
                field: "hiddenRetrievalReplicas"
            )
            return HiddenRetrievalPIRReplica(replicaId: fields[0], operatorId: fields[1], endpoint: endpoint)
        }
        let support = HiddenRetrievalSupport(
            mode: mode,
            defaultCoverSetSize: cover,
            maxCoverSetSize: maximum,
            replicatedXorPIRReplicas: replicas.isEmpty ? nil : replicas
        )
        if mode == .replicatedXorPIR, !HiddenRetrievalPIRReplicaSetValidator.isUsable(support) {
            throw OperatorConfigurationError.invalidField("replicated XOR-PIR replicas")
        }
        return support
    }

    private func validatedOnionTransport(current: RelayConfiguration) throws -> OnionTransportSupport? {
        guard onionTransportEnabled ?? (current.onionTransport?.enabled == true) else { return nil }
        let hops = onionTransportMaxHops ?? current.onionTransport?.maxHops ?? 3
        guard (2...8).contains(hops) else {
            throw OperatorConfigurationError.invalidField("onionTransportMaxHops")
        }
        return OnionTransportSupport(
            enabled: true,
            maxHops: hops,
            requiresFixedSizePackets: onionTransportRequiresFixedSizePackets ?? true
        )
    }

    private func validatedMixnetTransport(
        current: RelayConfiguration,
        onionTransport: OnionTransportSupport?
    ) throws -> MixnetTransportSupport? {
        guard mixnetTransportEnabled ?? (current.mixnetTransport?.enabled == true) else { return nil }
        let support = MixnetTransportSupport(
            enabled: true,
            batchIntervalSeconds: mixnetBatchIntervalSeconds ?? 30,
            minBatchSize: mixnetMinBatchSize ?? 8,
            coverPacketsPerBatch: mixnetCoverPacketsPerBatch ?? 2,
            maxDelaySeconds: mixnetMaxDelaySeconds ?? 120
        )
        guard MixnetRoutePolicyValidator.isUsable(
            mixnetSupport: support,
            onionSupport: onionTransport
        ) else {
            throw OperatorConfigurationError.invalidField("mixnet policy requires usable onion routing, fixed packets, batching, cover traffic, and delay")
        }
        return support
    }

    private func validatedWakeSupport(
        current: RelayConfiguration
    ) throws -> DecentralizedWakeSupport? {
        guard wakeEnabled ?? (current.wakeSupport != nil) else { return nil }
        guard let mode = DecentralizedWakeMode(
            rawValue: wakeMode ?? current.wakeSupport?.mode.rawValue ?? DecentralizedWakeMode.pullOnly.rawValue
        ) else {
            throw OperatorConfigurationError.invalidField("wakeMode")
        }
        let minimum = wakeMinPollSeconds ?? current.wakeSupport?.minPollIntervalSeconds ?? 60
        let maximum = wakeMaxPollSeconds ?? current.wakeSupport?.maxPollIntervalSeconds ?? 300
        let jitter = wakeJitterPermille ?? current.wakeSupport?.jitterPermille ?? 250
        let timeout = wakeLongPollTimeoutSeconds
            ?? current.wakeSupport?.longPollTimeoutSeconds
            ?? 60
        guard (5...DecentralizedWakeSupport.absoluteMaximumPollIntervalSeconds).contains(minimum),
              (minimum...DecentralizedWakeSupport.absoluteMaximumPollIntervalSeconds).contains(maximum),
              (0...1_000).contains(jitter),
              mode != .longPoll || (5...maximum).contains(timeout) else {
            throw OperatorConfigurationError.invalidField("wake policy")
        }
        return DecentralizedWakeSupport(
            mode: mode,
            minPollIntervalSeconds: minimum,
            maxPollIntervalSeconds: maximum,
            jitterPermille: jitter,
            longPollTimeoutSeconds: mode == .longPoll ? timeout : nil
        )
    }

    private func validatedNoctwebSuffix(
        current: RelayConfiguration
    ) throws -> NoctwebRelaySuffixV1? {
        guard let proposed = noctwebRelaySuffix else {
            return current.noctwebRelaySuffix
        }
        let trimmed = proposed.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        guard let label = try? NoctwebPublisherSurface.canonicalOperatorSuffix(trimmed) else {
            throw OperatorConfigurationError.invalidField("noctwebRelaySuffix")
        }
        return NoctwebRelaySuffixV1(rawValue: ".\(label)")
    }

    private func validatedICEService(
        current: RelayConfiguration
    ) throws -> RelayICEServiceDescriptorV1? {
        let proposedURLs = iceURLs ?? current.iceService?.urls ?? []
        guard !proposedURLs.isEmpty else { return nil }
        guard current.kind == .standard,
              let urls = RelayICEServiceV1.canonicalURLs(proposedURLs),
              urls == proposedURLs.sorted() else {
            throw OperatorConfigurationError.invalidField("iceURLs")
        }
        let hasTURN = urls.contains {
            $0.hasPrefix("turn:") || $0.hasPrefix("turns:")
        }
        if hasTURN, current.iceService?.credentialMode != .turnREST {
            throw OperatorConfigurationError.unsupportedTransition(
                "TURN URLs require a shared coturn secret supplied when the relay starts."
            )
        }
        let lifetime = turnCredentialLifetimeSeconds
            ?? current.iceService?.credentialLifetimeSeconds
            ?? 600
        let realm = (turnRealm ?? current.iceService?.realm ?? "noctweave")
            .trimmingCharacters(in: .whitespacesAndNewlines)
        let descriptor = RelayICEServiceDescriptorV1(
            urls: urls,
            credentialMode: hasTURN ? .turnREST : .none,
            credentialLifetimeSeconds: hasTURN ? lifetime : nil,
            realm: hasTURN ? realm : nil,
            relayOnlySupported: turnRelayOnlySupported
                ?? current.iceService?.relayOnlySupported
                ?? true
        )
        guard descriptor.isStructurallyValid else {
            throw OperatorConfigurationError.invalidField("ICE/TURN service")
        }
        return descriptor
    }

    private func boundedText(_ value: String, field: String, allowEmpty: Bool) throws -> String {
        let normalized = value.trimmingCharacters(in: .whitespacesAndNewlines)
        guard (allowEmpty || !normalized.isEmpty),
              normalized.utf8.count <= Self.maximumTextBytes,
              !normalized.unicodeScalars.contains(where: { CharacterSet.controlCharacters.contains($0) }) else {
            throw OperatorConfigurationError.invalidField(field)
        }
        return normalized
    }

    private func optionalEndpoint(
        _ value: String,
        field: String,
        current: RelayEndpoint?
    ) throws -> RelayEndpoint? {
        let normalized = value.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !normalized.isEmpty else { return nil }
        guard let endpoint = parseOperatorRelayEndpoint(normalized) else {
            throw OperatorConfigurationError.invalidField(field)
        }
        return try preservingEndpointTrustAttributes(
            endpoint,
            from: current.map { [$0] } ?? [],
            field: field
        )
    }

    private func endpointList(
        _ values: [String],
        field: String,
        maximum: Int,
        current: [RelayEndpoint]
    ) throws -> [RelayEndpoint] {
        guard values.count <= maximum else {
            throw OperatorConfigurationError.invalidField(field)
        }
        var seen = Set<String>()
        var endpoints: [RelayEndpoint] = []
        for value in values {
            guard let parsed = parseOperatorRelayEndpoint(value),
                  seen.insert(operatorRelayEndpointString(parsed).lowercased()).inserted else {
                throw OperatorConfigurationError.invalidField(field)
            }
            let endpoint = try preservingEndpointTrustAttributes(
                parsed,
                from: current,
                field: field
            )
            endpoints.append(endpoint)
        }
        return endpoints
    }

    private func preservingEndpointTrustAttributes(
        _ parsed: RelayEndpoint,
        from current: [RelayEndpoint],
        field: String
    ) throws -> RelayEndpoint {
        let matches = current.filter {
            $0.host.lowercased() == parsed.host.lowercased()
                && $0.port == parsed.port
                && $0.useTLS == parsed.useTLS
                && $0.transport == parsed.transport
        }
        guard let first = matches.first else { return parsed }
        guard matches.allSatisfy({ $0 == first }) else {
            throw OperatorConfigurationError.invalidField(field)
        }
        return RelayEndpoint(
            host: parsed.host,
            port: parsed.port,
            useTLS: parsed.useTLS,
            transport: parsed.transport,
            tlsCertificateFingerprintSHA256: first.tlsCertificateFingerprintSHA256,
            directorySigningPublicKey: first.directorySigningPublicKey
        )
    }
}

final class RelayConfigurationStore: @unchecked Sendable {
    private let lock = NIOLock()
    private var value: RelayConfiguration

    init(_ configuration: RelayConfiguration) {
        value = configuration
    }

    func snapshot() -> RelayConfiguration {
        lock.withLock { value }
    }

    func replace(with configuration: RelayConfiguration) {
        lock.withLock { value = configuration }
    }

    /// Serialize a policy-dependent ledger write with operator policy updates.
    /// The body must be synchronous and must not start network callbacks.
    func withUnchanged<T>(
        _ expected: RelayConfiguration,
        perform body: () throws -> T
    ) rethrows -> T? {
        try lock.withLock {
            guard value == expected else { return nil }
            return try body()
        }
    }
}

struct OperatorConfigurationPersistence {
    let fileURL: URL?

    var isAvailable: Bool { fileURL != nil }

    func load() throws -> OperatorEditableConfiguration? {
        guard let fileURL, FileManager.default.fileExists(atPath: fileURL.path) else {
            return nil
        }
        let data = try RelayServerSecureFileIO.read(
            from: fileURL,
            maximumBytes: 128 * 1_024
        )
        return try decodeOperatorJSON(OperatorEditableConfiguration.self, from: data)
    }

    func save(_ configuration: OperatorEditableConfiguration) throws {
        guard let fileURL else {
            throw OperatorConfigurationError.persistenceUnavailable
        }
        let data = try operatorJSONEncoder().encode(configuration)
        guard data.count <= 128 * 1_024 else {
            throw OperatorConfigurationError.invalidField("persisted operator configuration")
        }
        try RelayServerSecureFileIO.writePrivate(
            data,
            to: fileURL,
            maximumBytes: 128 * 1_024
        )
    }
}

func parseOperatorRelayEndpoint(_ value: String) -> RelayEndpoint? {
    let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines)
    guard !trimmed.isEmpty, trimmed.utf8.count <= 2_048 else { return nil }
    if let components = URLComponents(string: trimmed), let scheme = components.scheme, !scheme.isEmpty {
        guard let host = components.host,
              isValidOperatorRelayHost(host),
              components.user == nil,
              components.password == nil,
              components.query == nil,
              components.fragment == nil,
              components.percentEncodedPath.isEmpty || components.percentEncodedPath == "/" else {
            return nil
        }
        let lowered = scheme.lowercased()
        let defaultPort: Int
        switch lowered {
        case "https", "wss": defaultPort = 443
        case "http", "ws": defaultPort = 80
        case "tcp", "tls": defaultPort = 9339
        default: return nil
        }
        guard let port = UInt16(exactly: components.port ?? defaultPort), port > 0 else { return nil }
        switch lowered {
        case "http": return RelayEndpoint(host: host, port: port, useTLS: false, transport: .http)
        case "https": return RelayEndpoint(host: host, port: port, useTLS: true, transport: .http)
        case "ws": return RelayEndpoint(host: host, port: port, useTLS: false, transport: .websocket)
        case "wss": return RelayEndpoint(host: host, port: port, useTLS: true, transport: .websocket)
        case "tcp": return RelayEndpoint(host: host, port: port, useTLS: false, transport: .tcp)
        case "tls": return RelayEndpoint(host: host, port: port, useTLS: true, transport: .tcp)
        default: return nil
        }
    }
    let parts = trimmed.split(separator: ":", maxSplits: 1, omittingEmptySubsequences: false)
    guard parts.count == 2,
          isValidOperatorRelayHost(String(parts[0])),
          let port = UInt16(parts[1]), port > 0 else {
        return nil
    }
    return RelayEndpoint(host: String(parts[0]), port: port)
}

func operatorRelayEndpointString(_ endpoint: RelayEndpoint) -> String {
    let scheme: String
    switch (endpoint.transport, endpoint.useTLS) {
    case (.tcp, false): scheme = "tcp"
    case (.tcp, true): scheme = "tls"
    case (.http, false): scheme = "http"
    case (.http, true): scheme = "https"
    case (.websocket, false): scheme = "ws"
    case (.websocket, true): scheme = "wss"
    }
    let host = endpoint.host.contains(":") ? "[\(endpoint.host)]" : endpoint.host
    return "\(scheme)://\(host):\(endpoint.port)"
}

private func isValidOperatorRelayHost(_ host: String) -> Bool {
    let trimmed = host.trimmingCharacters(in: .whitespacesAndNewlines)
    return !trimmed.isEmpty
        && trimmed == host
        && !trimmed.unicodeScalars.contains(where: { CharacterSet.whitespacesAndNewlines.contains($0) })
        && !trimmed.contains("/")
        && !trimmed.contains("?")
        && !trimmed.contains("#")
        && !trimmed.contains("@")
}

private func operatorJSONEncoder() -> JSONEncoder {
    let encoder = JSONEncoder()
    encoder.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
    return encoder
}

func operatorJSONDecoder() -> JSONDecoder {
    let decoder = JSONDecoder()
    return decoder
}

func decodeOperatorJSON<T: Decodable>(_ type: T.Type, from data: Data) throws -> T {
    try RelayCodec.preflightJSON(data)
    return try operatorJSONDecoder().decode(type, from: data)
}

private extension String {
    var nilIfEmpty: String? { isEmpty ? nil : self }
}
