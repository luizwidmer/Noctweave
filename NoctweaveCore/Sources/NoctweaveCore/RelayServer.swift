import Foundation
import Network

public final class RelayServer {
    public enum Event {
        case started(port: UInt16)
        case stopped
        case error(String)
    }

    public var onEvent: ((Event) -> Void)?
    /// Optional host-owned durability hook. When configured, every successful
    /// opaque-route mutation is acknowledged only after the validated snapshot
    /// has been persisted by the host.
    public var onOpaqueRouteStateSnapshot: (@Sendable (OpaqueRouteRelayStateSnapshotV2) async throws -> Void)?
    /// Optional host-owned persistence hook for the public, signed Noctweb
    /// suffix ledger. The records contain no private key material.
    public var onNoctwebNamespaceStateSnapshot:
        (@Sendable ([NoctwebNamespaceRecordV2]) async -> Void)?

    private let workRegistry = RelayServerWorkRegistry()
    private let store: RelayStore
    private let opaqueRouteStore: OpaqueRouteRelayStoreV2
    private let noctwebHostStore: RelayNoctwebHostStore?
    private let noctwebDataStore: RelayNoctwebDataStore?
    private let noctwebNamespaceRuntime =
        NoctwebNamespaceRuntimeV2()
    private var listener: NWListener?
    private var localEndpoint: RelayEndpoint?
    private var coordinatorHeartbeatTask: Task<Void, Never>?
    private let coordinatorHeartbeatTaskLock = NSLock()
    private let coordinatorDirectorySigningPrivateKey: Data?
    private let coordinatorDirectoryPublicKey: Data?
    private let coordinatorDirectoryCacheLock = NSLock()
    private var coordinatorDirectoryCache: [FederationNodeRecord] = []
    private let relayIdentityKeyMaterial: RelayIdentityKeyMaterialV2?
    private let coturnCredentialIssuer: CoturnCredentialIssuerV1?
    private let relayIdentitySequenceLock = NSLock()
    private var relayIdentityClaimSequence = 0
    private var cachedRelayIdentity: SignedRelayIdentityClaimV2?
    private let requestRateLimiter = RelayRequestRateLimiter()
    private let namespaceAdmissionLock = NSLock()
    private var namespaceAdmissionsInFlight = 0
    private let configurationGate: NoctwebNamespacePolicyGate
    public var configuration: RelayConfiguration {
        get { configurationGate.snapshot() }
        set { configurationGate.replace(with: newValue) }
    }
    private let listenerQueue = DispatchQueue(label: "NoctweaveCore.RelayServer")

    public init(
        store: RelayStore,
        opaqueRouteStore: OpaqueRouteRelayStoreV2 = OpaqueRouteRelayStoreV2(),
        configuration: RelayConfiguration = RelayConfiguration(),
        relayIdentity: RelayIdentityKeyMaterialV2? = nil,
        noctwebHostStore: RelayNoctwebHostStore? = nil,
        noctwebDataStore: RelayNoctwebDataStore? = nil,
        coturnCredentialIssuer: CoturnCredentialIssuerV1? = nil
    ) {
        self.store = store
        self.opaqueRouteStore = opaqueRouteStore
        self.noctwebHostStore = noctwebHostStore
        self.noctwebDataStore = noctwebDataStore
        self.coturnCredentialIssuer = coturnCredentialIssuer
        self.configurationGate = NoctwebNamespacePolicyGate(configuration)
        self.relayIdentityKeyMaterial = relayIdentity
            ?? (try? RelayIdentityKeyMaterialV2.generate())
        let coordinatorKeyMaterial: (privateKey: Data, publicKey: Data)?
        if configuration.kind == .coordinator {
            do {
                let keyData = try FederationDirectorySignature.privateKeyDataThrowing(
                    from: configuration.coordinatorDirectorySigningPrivateKey
                )
                coordinatorKeyMaterial = (
                    keyData,
                    try FederationDirectorySignature.publicKeyDataThrowing(from: keyData)
                )
            } catch {
                coordinatorKeyMaterial = nil
            }
        } else {
            coordinatorKeyMaterial = nil
        }
        self.coordinatorDirectorySigningPrivateKey = coordinatorKeyMaterial?.privateKey
        self.coordinatorDirectoryPublicKey = coordinatorKeyMaterial?.publicKey
    }

    public func start(port: UInt16) throws {
        try start(host: "0.0.0.0", port: port)
    }

    /// Captures opaque-route runtime state for the host application's durable
    /// encrypted relay snapshot. Core does not persist this data itself.
    public func opaqueRouteStateSnapshot() async throws -> OpaqueRouteRelayStateSnapshotV2 {
        try await opaqueRouteStore.snapshot()
    }

    /// Restores opaque-route runtime state from an explicit validated snapshot.
    /// The host must load it from its encrypted persistence boundary.
    public func restoreOpaqueRouteState(
        from snapshot: OpaqueRouteRelayStateSnapshotV2
    ) async throws {
        try await opaqueRouteStore.restore(snapshot)
    }

    public func noctwebNamespaceRecords() async
        -> [NoctwebNamespaceRecordV2]
    {
        await noctwebNamespaceRuntime.records()
    }

    public func restoreNoctwebNamespaceRecords(
        _ records: [NoctwebNamespaceRecordV2]
    ) async throws {
        try await noctwebNamespaceRuntime.restore(records)
    }

    public func start(host: String, port: UInt16) throws {
        guard !workRegistry.isRetired else { throw RelayNetworkError.connectionFailed }
        guard listener == nil else {
            return
        }
        let configuration = configuration
        guard configuration.kind != .passthrough,
              !configuration.isNetHostEnabled
                || noctwebHostStore != nil,
              !configuration.isNoctwebDataEnabled
                || noctwebDataStore != nil else {
            // Passthrough requires the Linux forwarding runtime. Hosting
            // requires an explicitly supplied bounded native host store.
            throw RelayNetworkError.connectionFailed
        }
        localEndpoint = RelayEndpoint(
            host: host,
            port: port,
            useTLS: configuration.tlsEnabled,
            transport: configuration.transport
        )
        let parameters = try RelayNetworkTransport.listenerParameters(configuration: configuration)
        guard let endpointPort = NWEndpoint.Port(rawValue: port) else {
            throw RelayNetworkError.connectionFailed
        }
        let trimmedHost = host.trimmingCharacters(in: .whitespacesAndNewlines)
        let listener: NWListener
        if !trimmedHost.isEmpty, trimmedHost != "0.0.0.0" {
            let endpointHost = NWEndpoint.Host(trimmedHost)
            parameters.requiredLocalEndpoint = .hostPort(host: endpointHost, port: endpointPort)
            listener = try NWListener(using: parameters)
        } else {
            listener = try NWListener(using: parameters, on: endpointPort)
        }
        self.listener = listener
        listener.stateUpdateHandler = { [weak self] state in
            switch state {
            case .ready:
                // Port zero asks Network.framework for an available local port.
                // Report the actual bound port so callers can establish a
                // race-free ephemeral listener without probing a random port
                // before startup.
                let boundPort = self?.listener?.port?.rawValue ?? port
                self?.localEndpoint?.port = boundPort
                self?.onEvent?(.started(port: boundPort))
                if let self {
                    self.launchOperation { [self] in
                        await self.activateConfiguredNoctwebNamespace()
                    }
                }
            case .failed:
                self?.onEvent?(.error("Listener failed"))
            default:
                break
            }
        }
        listener.newConnectionHandler = { [weak self] connection in
            guard let self else { return }
            switch self.configuration.transport {
            case .tcp:
                self.handleTCP(connection: connection)
            case .http, .websocket:
                self.handleHTTP(connection: connection)
            }
        }
        listener.start(queue: listenerQueue)
        startCoordinatorHeartbeatLoopIfNeeded()
    }

    private func activateConfiguredNoctwebNamespace() async {
        let activationConfiguration = configuration
        guard activationConfiguration.noctwebRelaySuffix != nil else {
            return
        }
        do {
            let identity = try makeCurrentSignedRelayIdentity(
                configuration: activationConfiguration
            )
            guard let suffix = identity.claim.noctwebSuffix else {
                return
            }
            let previous = await noctwebNamespaceRuntime.record(
                for: suffix
            )
            let record = try await noctwebNamespaceRuntime.claim(
                identity,
                ifConfigurationUnchanged: activationConfiguration,
                gate: configurationGate
            )
            if previous != record {
                await publishNoctwebNamespaceState()
            }
            // Re-advertise even when the local record is unchanged. A peer
            // may have started after our original claim or recovered from a
            // state loss; duplicate claims are idempotent and are not
            // re-propagated by a peer that already retained the record.
            await propagateNoctwebNamespaceMutation(
                .claimNoctwebNamespaceV2(
                    NoctwebNamespaceClaimRequestV2(
                        identity: identity
                    )
                )
            )
        } catch is NoctwebNamespacePolicyChanged {
            return
        } catch {
            onEvent?(.error(
                "Configured Noctweb namespace could not be activated."
            ))
        }
    }

    /// Terminal shutdown for a host that is removing local data. Cancels accepted
    /// connections and waits for all request and maintenance work to finish,
    /// including host persistence callbacks. Create a new server after this call.
    public func retireAndDrain() async {
        let pending = workRegistry.retire()
        stop()
        for operation in pending { await operation.value }
    }

    @discardableResult
    private func launchOperation(connection: NWConnection? = nil,
                                 _ body: @escaping () async -> Void) -> Task<Void, Never> {
        workRegistry.launch(connection: connection, body)
    }

    public func stop() {
        coordinatorHeartbeatTaskLock.lock()
        coordinatorHeartbeatTask?.cancel()
        coordinatorHeartbeatTask = nil
        coordinatorHeartbeatTaskLock.unlock()
        listener?.cancel()
        listener = nil
        onEvent?(.stopped)
    }

    public func updateFederationAllowList(_ allowList: [RelayEndpoint]) {
        mutateConfiguration { configuration in
            configuration.federationAllowList = allowList
        }
        startCoordinatorHeartbeatLoopIfNeeded()
        launchOperation { [weak self] in
            await self?.activateConfiguredNoctwebNamespace()
        }
    }

    public func updateFederationRuntimeSettings(from updated: RelayConfiguration) {
        let isOpenFederation = updated.federation.mode == .open
        mutateConfiguration { configuration in
            configuration.federation = updated.federation
            configuration.federationAllowList = updated.federationAllowList
            configuration.federationCoordinatorEndpoints = updated.federationCoordinatorEndpoints
            configuration.coordinatorRegistrationToken = updated.coordinatorRegistrationToken
            configuration.coordinatorHeartbeatSeconds = updated.coordinatorHeartbeatSeconds
            configuration.coordinatorDirectoryMaxStalenessSeconds = updated.coordinatorDirectoryMaxStalenessSeconds
            configuration.relayPeerExchangeLimit = isOpenFederation ? updated.relayPeerExchangeLimit : 0
            configuration.openFederationDHTEnabled = isOpenFederation ? updated.openFederationDHTEnabled : false
            configuration.openFederationDHTMaxRecords = updated.openFederationDHTMaxRecords
            configuration.openFederationDHTMaxRecordsPerHost = updated.openFederationDHTMaxRecordsPerHost
            configuration.openFederationDHTMaxQueryRecords = updated.openFederationDHTMaxQueryRecords
            configuration.curatedStrictPolicyEnabled = updated.curatedStrictPolicyEnabled
            configuration.curatedCoordinatorQuorum = updated.curatedCoordinatorQuorum
            configuration.curatedRequireSignedDirectory = updated.curatedRequireSignedDirectory
            configuration.allowPrivateFederationEndpoints = updated.allowPrivateFederationEndpoints
            configuration.advertisedEndpoint = updated.advertisedEndpoint
        }
        startCoordinatorHeartbeatLoopIfNeeded()
        launchOperation { [weak self] in
            await self?.activateConfiguredNoctwebNamespace()
        }
    }

    private func mutateConfiguration(_ body: (inout RelayConfiguration) -> Void) {
        configurationGate.mutate(body)
    }

    private func handleTCP(connection: NWConnection) {
        launchOperation(connection: connection) { [self] in
            do {
                try await connection.awaitReady()
                let line = try await connection.receiveLine(maxLength: RelayClient.maxResponseBytes)
                let request: RelayRequest
                do {
                    request = try NoctweaveCoder.decode(RelayRequest.self, from: line)
                } catch is CryptoError {
                    onEvent?(.error("Relay cryptography unavailable while decoding request"))
                    connection.cancel()
                    return
                } catch {
                    onEvent?(.error("Invalid relay request"))
                    connection.cancel()
                    return
                }
                let response: RelayResponse
                do {
                    response = try await handle(
                        request: request,
                        sourceKey: endpointSourceKey(connection.endpoint)
                    )
                } catch {
                    response = .error(
                        "Relay processing failed",
                        code: .internalFailure,
                        retryable: true,
                        respondingTo: request
                    )
                }
                let responseData = try NoctweaveCoder.encode(response)
                try await connection.sendLine(responseData)
                connection.cancel()
            } catch is CryptoError {
                onEvent?(.error("Relay cryptography unavailable while encoding response"))
                connection.cancel()
            } catch {
                onEvent?(.error("Connection error"))
                connection.cancel()
            }
        }
    }

    private func handleHTTP(connection: NWConnection) {
        launchOperation(connection: connection) { [self] in
            do {
                try await connection.awaitReady()
                let request = try await receiveHTTPMessage(from: connection)
                let responseData = try await processHTTPRequest(
                    request,
                    sourceKey: endpointSourceKey(connection.endpoint)
                )
                try await sendRaw(responseData, on: connection)
            } catch is CryptoError {
                onEvent?(.error("Relay cryptography unavailable while processing HTTP request"))
                let errorResponse = httpResponse(
                    statusCode: 503,
                    reasonPhrase: "Service Unavailable",
                    body: Data("relay temporarily unavailable\n".utf8),
                    contentType: "text/plain; charset=utf-8"
                )
                try? await sendRaw(errorResponse, on: connection)
            } catch {
                onEvent?(.error("HTTP connection error"))
                let errorResponse = httpResponse(
                    statusCode: 400,
                    reasonPhrase: "Bad Request",
                    body: Data("bad request\n".utf8),
                    contentType: "text/plain; charset=utf-8"
                )
                try? await sendRaw(errorResponse, on: connection)
            }
            connection.cancel()
        }
    }

    private struct HTTPMessage {
        let method: String
        let path: String
        let body: Data
    }

    private func receiveHTTPMessage(from connection: NWConnection) async throws -> HTTPMessage {
        let maxHeaderBytes = 64 * 1024
        let maxBodyBytes = RelayClient.maxResponseBytes
        var buffer = Data()
        var headerEndIndex: Int?
        var contentLength = 0
        var method = ""
        var path = ""
        let separator = Data("\r\n\r\n".utf8)

        while true {
            if let headerEndIndex, buffer.count >= headerEndIndex + contentLength {
                break
            }
            if buffer.count > (maxHeaderBytes + maxBodyBytes) {
                throw RelayNetworkError.responseTooLarge
            }
            let chunk = try await receiveChunk(from: connection)
            buffer.append(chunk)
            if headerEndIndex == nil, let range = buffer.range(of: separator) {
                let headerData = buffer[..<range.lowerBound]
                guard headerData.count <= maxHeaderBytes else {
                    throw RelayNetworkError.responseTooLarge
                }
                guard let headerString = String(data: headerData, encoding: .utf8) else {
                    throw RelayNetworkError.invalidResponse
                }
                let lines = headerString.components(separatedBy: "\r\n")
                guard let requestLine = lines.first, !requestLine.isEmpty else {
                    throw RelayNetworkError.invalidResponse
                }
                let requestParts = requestLine.split(separator: " ", omittingEmptySubsequences: true)
                guard requestParts.count == 3,
                      requestParts[2] == "HTTP/1.1" || requestParts[2] == "HTTP/1.0" else {
                    throw RelayNetworkError.invalidResponse
                }
                method = String(requestParts[0]).uppercased()
                path = String(requestParts[1])
                guard path.hasPrefix("/"),
                      !path.unicodeScalars.contains(where: { CharacterSet.controlCharacters.contains($0) }) else {
                    throw RelayNetworkError.invalidResponse
                }
                if let queryStart = path.firstIndex(of: "?") {
                    path = String(path[..<queryStart])
                }
                var headers: [String: String] = [:]
                for line in lines.dropFirst() where !line.isEmpty {
                    guard !line.hasPrefix(" "), !line.hasPrefix("\t"),
                          let separator = line.firstIndex(of: ":") else {
                        throw RelayNetworkError.invalidResponse
                    }
                    let key = line[..<separator].trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
                    let value = line[line.index(after: separator)...].trimmingCharacters(in: .whitespacesAndNewlines)
                    guard !key.isEmpty, headers[key] == nil else {
                        throw RelayNetworkError.invalidResponse
                    }
                    headers[key] = value
                }
                if headers["transfer-encoding"] != nil {
                    throw RelayNetworkError.invalidResponse
                }
                let lengthHeader = headers["content-length"] ?? "0"
                guard let parsedLength = Int(lengthHeader), parsedLength >= 0 else {
                    throw RelayNetworkError.invalidResponse
                }
                guard parsedLength <= maxBodyBytes else {
                    throw RelayNetworkError.responseTooLarge
                }
                contentLength = parsedLength
                headerEndIndex = range.upperBound
            }
        }

        guard let headerEndIndex else {
            throw RelayNetworkError.invalidResponse
        }
        let bodyStart = headerEndIndex
        let bodyEnd = headerEndIndex + contentLength
        guard bodyEnd <= buffer.count else {
            throw RelayNetworkError.invalidResponse
        }
        let body = Data(buffer[bodyStart..<bodyEnd])
        return HTTPMessage(method: method, path: path, body: body)
    }

    private func processHTTPRequest(_ message: HTTPMessage, sourceKey: String?) async throws -> Data {
        switch (message.method, message.path) {
        case ("POST", "/relay"):
            guard !message.body.isEmpty else {
                return httpResponse(
                    statusCode: 400,
                    reasonPhrase: "Bad Request",
                    body: Data("missing request body\n".utf8),
                    contentType: "text/plain; charset=utf-8"
                )
            }
            let request: RelayRequest
            do {
                request = try NoctweaveCoder.decode(RelayRequest.self, from: message.body)
            } catch is CryptoError {
                return httpResponse(
                    statusCode: 503,
                    reasonPhrase: "Service Unavailable",
                    body: Data("relay temporarily unavailable\n".utf8),
                    contentType: "text/plain; charset=utf-8"
                )
            } catch {
                return httpResponse(
                    statusCode: 400,
                    reasonPhrase: "Bad Request",
                    body: Data("invalid relay request\n".utf8),
                    contentType: "text/plain; charset=utf-8"
                )
            }
            do {
                let response = try await handle(request: request, sourceKey: sourceKey)
                let body = try NoctweaveCoder.encode(response)
                return httpResponse(statusCode: 200, reasonPhrase: "OK", body: body)
            } catch {
                let body = try NoctweaveCoder.encode(RelayResponse.error(
                    "Relay processing failed",
                    code: .internalFailure,
                    retryable: true,
                    respondingTo: request
                ))
                return httpResponse(statusCode: 200, reasonPhrase: "OK", body: body)
            }
        case ("GET", "/relay"):
            return httpResponse(
                statusCode: 405,
                reasonPhrase: "Method Not Allowed",
                body: Data("method not allowed\n".utf8),
                contentType: "text/plain; charset=utf-8"
            )
        default:
            return httpResponse(
                statusCode: 404,
                reasonPhrase: "Not Found",
                body: Data("not found\n".utf8),
                contentType: "text/plain; charset=utf-8"
            )
        }
    }

    private func httpResponse(
        statusCode: Int,
        reasonPhrase: String,
        body: Data,
        contentType: String = "application/json"
    ) -> Data {
        var response = Data()
        var headerLines = [
            "HTTP/1.1 \(statusCode) \(reasonPhrase)",
            "Content-Type: \(contentType)",
            "Content-Length: \(body.count)",
            "Connection: close"
        ]
        RelayHTTPSecurityHeaders.append(to: &headerLines)
        let header = headerLines.joined(separator: "\r\n") + "\r\n\r\n"
        response.append(Data(header.utf8))
        response.append(body)
        return response
    }

    private func sendRaw(_ data: Data, on connection: NWConnection) async throws {
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            connection.send(content: data, completion: .contentProcessed { error in
                if let error {
                    continuation.resume(throwing: error)
                } else {
                    continuation.resume()
                }
            })
        }
    }

    private func receiveChunk(from connection: NWConnection) async throws -> Data {
        try await withCheckedThrowingContinuation { continuation in
            connection.receive(minimumIncompleteLength: 1, maximumLength: 65_536) { data, _, isComplete, error in
                if let error {
                    continuation.resume(throwing: error)
                    return
                }
                if isComplete && (data == nil || data?.isEmpty == true) {
                    continuation.resume(throwing: RelayNetworkError.invalidResponse)
                    return
                }
                continuation.resume(returning: data ?? Data())
            }
        }
    }

    private func handle(request: RelayRequest, sourceKey: String? = nil) async throws -> RelayResponse {
        if let sourceKey,
           await !requestRateLimiter.allow(sourceKey: sourceKey) {
            return .error(
                "Rate limit exceeded",
                code: .rateLimited,
                retryable: true,
                respondingTo: request
            )
        }
        if request.binding.module == .noctwebData,
           [.create, .register].contains(request.binding.method),
           !hasConfidentialRouteTransport(sourceKey) {
            // Never compare an operator password received over a plaintext
            // allocation channel. Besides exposing the credential in transit,
            // checking it first would create a correct-password oracle.
            return .error(
                "Noctweb allocation requires confidential transport.",
                code: .authenticationRequired,
                respondingTo: request
            )
        }
        if requiresAuthentication(for: request.binding),
           let authFailure = validateAuthentication(
               token: request.authToken,
               binding: request.binding
           ) {
            return .error(
                authFailure,
                code: .authenticationRequired,
                respondingTo: request
            )
        }
        if configuration.kind == .coordinator,
           !isCoordinatorDirectoryRequest(request.binding) {
            return .error(
                "Coordinator relays are directory-only and do not carry user traffic.",
                code: .unavailable,
                respondingTo: request
            )
        }
        switch request.body {
        case .acquireICECredentials(let credentialRequest):
            guard configuration.kind == .standard,
                  let iceService = configuration.iceService,
                  iceService.credentialMode == .turnREST,
                  let coturnCredentialIssuer else {
                return .error(
                    "TURN credential service is unavailable.",
                    code: .unavailable,
                    retryable: true,
                    respondingTo: request
                )
            }
            guard hasConfidentialRouteTransport(sourceKey) else {
                return .error(
                    "TURN credentials require TLS, a trusted reverse proxy, or literal loopback transport.",
                    code: .authenticationRequired,
                    respondingTo: request
                )
            }
            guard let credentials = coturnCredentialIssuer.issue(
                request: credentialRequest,
                descriptor: iceService
            ) else {
                return .error(
                    "TURN credential request is invalid.",
                    respondingTo: request
                )
            }
            return .success(
                .iceCredentials(credentials),
                respondingTo: request
            )
        case .getNoctwebNamespaceSnapshot(let snapshotRequest):
            guard snapshotRequest.isStructurallyValid,
                  snapshotRequest.federationMode
                    == configuration.federation.mode,
                  snapshotRequest.federationName
                    == configuration.federation.name else {
                return .error(
                    "Noctweb namespace snapshot trust domain mismatch.",
                    code: .authenticationRequired,
                    respondingTo: request
                )
            }
            do {
                let snapshot = try await makeNoctwebNamespaceSnapshot(
                    for: snapshotRequest
                )
                return .success(
                    .noctwebNamespaceSnapshot(snapshot),
                    respondingTo: request
                )
            } catch {
                return .error(
                    "Noctweb namespace snapshot is unavailable.",
                    code: .unavailable,
                    retryable: true,
                    respondingTo: request
                )
            }
        case .claimNoctwebNamespace(let claim):
            let claimConfiguration = configuration
            guard claim.identity.claim.federationMode
                    == claimConfiguration.federation.mode,
                  claim.identity.claim.federationName
                    == claimConfiguration.federation.name,
                  claim.identity.claim.noctwebSuffix != nil else {
                return .error(
                    "Noctweb namespace claim trust domain mismatch.",
                    code: .authenticationRequired,
                    respondingTo: request
                )
            }
            do {
                guard try await isAdmittedNoctwebNamespaceClaim(
                    claim.identity,
                    configuration: claimConfiguration
                ) else {
                    return .error(
                        "Noctweb namespace claimant is not an authenticated federation member.",
                        code: .authenticationRequired,
                        respondingTo: request
                    )
                }
                let suffix = claim.identity.claim.noctwebSuffix!
                let previous = await noctwebNamespaceRuntime.record(
                    for: suffix
                )
                guard configuration == claimConfiguration else {
                    return .error(
                        "Noctweb namespace policy changed during admission.",
                        code: .unavailable,
                        retryable: true,
                        respondingTo: request
                    )
                }
                let record = try await noctwebNamespaceRuntime.claim(
                    claim.identity,
                    ifConfigurationUnchanged: claimConfiguration,
                    gate: configurationGate
                )
                await publishNoctwebNamespaceState()
                if previous != record {
                    await propagateNoctwebNamespaceMutation(request)
                }
                return .success(
                    .noctwebNamespaceRecord(record),
                    respondingTo: request
                )
            } catch is NoctwebNamespacePolicyChanged {
                return .error(
                    "Noctweb namespace policy changed during admission.",
                    code: .unavailable,
                    retryable: true,
                    respondingTo: request
                )
            } catch NamespaceAdmissionError.busy {
                return .error(
                    "Noctweb namespace membership verification is busy.",
                    code: .rateLimited,
                    retryable: true,
                    respondingTo: request
                )
            } catch is NoctwebNamespaceLedgerErrorV2 {
                return .error(
                    "Noctweb namespace claim is invalid or conflicts with ownership.",
                    code: .conflict,
                    respondingTo: request
                )
            } catch {
                return .error(
                    "Noctweb namespace claim could not be verified.",
                    code: .unavailable,
                    retryable: true,
                    respondingTo: request
                )
            }
        case .rotateNoctwebNamespace(let rotationRequest):
            let rotationConfiguration = configuration
            guard rotationRequest.newIdentity.claim.federationMode
                    == rotationConfiguration.federation.mode,
                  rotationRequest.newIdentity.claim.federationName
                    == rotationConfiguration.federation.name,
                  rotationRequest.newIdentity.claim.noctwebSuffix
                    != nil else {
                return .error(
                    "Noctweb namespace rotation trust domain mismatch.",
                    code: .authenticationRequired,
                    respondingTo: request
                )
            }
            do {
                guard try await isAdmittedNoctwebNamespaceClaim(
                    rotationRequest.newIdentity,
                    configuration: rotationConfiguration
                ) else {
                    return .error(
                        "Noctweb namespace successor is not an authenticated federation member.",
                        code: .authenticationRequired,
                        respondingTo: request
                    )
                }
                guard configuration == rotationConfiguration else {
                    return .error(
                        "Noctweb namespace policy changed during rotation admission.",
                        code: .unavailable,
                        retryable: true,
                        respondingTo: request
                    )
                }
                let record = try await noctwebNamespaceRuntime.rotate(
                    rotationRequest.rotation,
                    to: rotationRequest.newIdentity,
                    ifConfigurationUnchanged: rotationConfiguration,
                    gate: configurationGate
                )
                await publishNoctwebNamespaceState()
                await propagateNoctwebNamespaceMutation(request)
                return .success(
                    .noctwebNamespaceRecord(record),
                    respondingTo: request
                )
            } catch is NoctwebNamespacePolicyChanged {
                return .error(
                    "Noctweb namespace policy changed during rotation admission.",
                    code: .unavailable,
                    retryable: true,
                    respondingTo: request
                )
            } catch NamespaceAdmissionError.busy {
                return .error(
                    "Noctweb namespace membership verification is busy.",
                    code: .rateLimited,
                    retryable: true,
                    respondingTo: request
                )
            } catch is NoctwebNamespaceLedgerErrorV2 {
                return .error(
                    "Noctweb namespace rotation proof is invalid.",
                    code: .authenticationRequired,
                    respondingTo: request
                )
            } catch {
                return .error(
                    "Noctweb namespace membership verification is unavailable.",
                    code: .unavailable,
                    retryable: true,
                    respondingTo: request
                )
            }
        case .releaseNoctwebNamespace(let release):
            do {
                let record = try await noctwebNamespaceRuntime.release(
                    release
                )
                await publishNoctwebNamespaceState()
                await propagateNoctwebNamespaceMutation(request)
                return .success(
                    .noctwebNamespaceRecord(record),
                    respondingTo: request
                )
            } catch {
                return .error(
                    "Noctweb namespace release proof is invalid.",
                    code: .authenticationRequired,
                    respondingTo: request
                )
            }
        case .createOpaqueRoute(let payload):
            guard payload.isStructurallyValid else {
                return .error("Invalid opaque route create request", respondingTo: request)
            }
            do {
                let result = try await opaqueRouteStore.create(
                    payload.request,
                    presentedCapability: payload.renewCapability,
                    confidentialTransport: hasConfidentialRouteTransport(sourceKey),
                    receivedAt: Date()
                )
                return try await durableOpaqueRouteResponse(.opaqueRoute(result), respondingTo: request)
            } catch {
                return opaqueRouteErrorResponse(error, respondingTo: request)
            }
        case .renewOpaqueRoute(let payload):
            guard payload.isStructurallyValid else {
                return .error("Invalid opaque route renewal request", respondingTo: request)
            }
            do {
                let result = try await opaqueRouteStore.renew(
                    payload.request,
                    presentedCapability: payload.renewCapability,
                    confidentialTransport: hasConfidentialRouteTransport(sourceKey),
                    receivedAt: Date()
                )
                return try await durableOpaqueRouteResponse(.opaqueRoute(result), respondingTo: request)
            } catch {
                return opaqueRouteErrorResponse(error, respondingTo: request)
            }
        case .teardownOpaqueRoute(let payload):
            guard payload.isStructurallyValid else {
                return .error("Invalid opaque route teardown request", respondingTo: request)
            }
            do {
                let result = try await opaqueRouteStore.teardown(
                    payload.request,
                    presentedCapability: payload.teardownCapability,
                    confidentialTransport: hasConfidentialRouteTransport(sourceKey),
                    receivedAt: Date()
                )
                return try await durableOpaqueRouteResponse(.opaqueRoute(result), respondingTo: request)
            } catch {
                return opaqueRouteErrorResponse(error, respondingTo: request)
            }
        case .appendOpaqueRoute(let payload):
            guard payload.isStructurallyValid else {
                return .error("Invalid opaque route append request", respondingTo: request)
            }
            do {
                let result = try await opaqueRouteStore.append(
                    payload.packet,
                    presentedCapability: payload.sendCapability,
                    confidentialTransport: hasConfidentialRouteTransport(sourceKey),
                    receivedAt: Date()
                )
                return try await durableOpaqueRouteResponse(.opaqueRouteAppend(result), respondingTo: request)
            } catch {
                return opaqueRouteErrorResponse(error, respondingTo: request)
            }
        case .forwardOpaqueRoute(let payload):
            let forwardingConfiguration = configuration
            guard forwardingConfiguration.kind == .standard,
                  forwardingConfiguration.federation.mode != .solo else {
                return .error(
                    "Federation forwarding is unavailable on this relay.",
                    code: .unavailable,
                    respondingTo: request
                )
            }
            guard hasConfidentialRouteTransport(sourceKey) else {
                return .error(
                    "Federation forwarding requires confidential client transport.",
                    respondingTo: request
                )
            }
            guard payload.isStructurallyValid else {
                return .error("Invalid federation forwarding request.", respondingTo: request)
            }
            do {
                let destinationPeer = try await authenticatedFederationPeer(
                    destination: payload.destination,
                    expectedRelayID: payload.destinationRelayID
                )
                guard configuration == forwardingConfiguration else {
                    return .error(
                        "Federation policy changed during forwarding.",
                        code: .unavailable,
                        retryable: true,
                        respondingTo: request
                    )
                }
                let sourceIdentity = try makeCurrentSignedRelayIdentity()
                let delivery = try FederatedOpaqueRouteDeliveryV2.signed(
                    sourceIdentity: sourceIdentity,
                    sourceKey: requiredRelayIdentityKeyMaterial(),
                    destinationRelayID: payload.destinationRelayID,
                    append: payload.append
                )
                let destinationResponse = try await RelayClient(
                    endpoint: destinationPeer.endpoint
                ).send(.deliverOpaqueRouteV1(delivery))
                if case .opaqueRouteAppend(let receipt)? = destinationResponse.successBody {
                    return .success(.opaqueRouteAppend(receipt), respondingTo: request)
                }
                return forwardedRelayErrorResponse(
                    destinationResponse,
                    respondingTo: request
                )
            } catch {
                return .error(
                    "Authenticated federation delivery failed.",
                    code: .unavailable,
                    retryable: true,
                    respondingTo: request
                )
            }
        case .deliverOpaqueRoute(let delivery):
            let deliveryConfiguration = configuration
            guard deliveryConfiguration.kind == .standard,
                  deliveryConfiguration.federation.mode != .solo else {
                return .error(
                    "Federation delivery is unavailable on this relay.",
                    code: .unavailable,
                    respondingTo: request
                )
            }
            do {
                let localRelayID = try requiredRelayIdentityKeyMaterial().relayID
                guard try delivery.verifyThrowing(
                    expectedDestinationRelayID: localRelayID,
                    federation: deliveryConfiguration.federation
                ),
                try await isAuthenticatedFederationMember(
                    delivery.sourceIdentity
                ) else {
                    return .error(
                        "Federation delivery identity or membership is invalid.",
                        code: .authenticationRequired,
                        respondingTo: request
                    )
                }
                guard configuration == deliveryConfiguration else {
                    return .error(
                        "Federation policy changed during delivery.",
                        code: .unavailable,
                        retryable: true,
                        respondingTo: request
                    )
                }
                let result = try await opaqueRouteStore.append(
                    delivery.append.packet,
                    presentedCapability: delivery.append.sendCapability,
                    confidentialTransport: true,
                    receivedAt: Date()
                )
                return try await durableOpaqueRouteResponse(
                    .opaqueRouteAppend(result),
                    respondingTo: request
                )
            } catch {
                return opaqueRouteErrorResponse(error, respondingTo: request)
            }
        case .syncOpaqueRoute(let payload):
            guard payload.isStructurallyValid else {
                return .error("Invalid opaque route sync request", respondingTo: request)
            }
            do {
                let result = try await opaqueRouteStore.sync(
                    payload.request,
                    presentedCredential: payload.readCredential,
                    confidentialTransport: hasConfidentialRouteTransport(sourceKey),
                    receivedAt: Date()
                )
                return try await durableOpaqueRouteResponse(.opaqueRouteSync(result), respondingTo: request)
            } catch {
                return opaqueRouteErrorResponse(error, respondingTo: request)
            }
        case .commitOpaqueRoute(let payload):
            guard payload.isStructurallyValid else {
                return .error("Invalid opaque route commit request", respondingTo: request)
            }
            do {
                let result = try await opaqueRouteStore.commit(
                    payload.request,
                    presentedCredential: payload.readCredential,
                    confidentialTransport: hasConfidentialRouteTransport(sourceKey),
                    receivedAt: Date()
                )
                return try await durableOpaqueRouteResponse(.opaqueRouteCommit(result), respondingTo: request)
            } catch {
                return opaqueRouteErrorResponse(error, respondingTo: request)
            }
        case .registerRendezvous(let registration):
            guard configuration.isRendezvousTransportEnabled else {
                return .error("Rendezvous transport is disabled", code: .unavailable, respondingTo: request)
            }
            guard hasConfidentialRouteTransport(sourceKey) else {
                return .error("Rendezvous transport requires confidential transport", respondingTo: request)
            }
            guard registration.isStructurallyValid() else {
                return .error("Invalid rendezvous transport request", respondingTo: request)
            }
            do {
                try await store.registerRendezvousTransportV2(registration)
                return .success(.empty, respondingTo: request)
            } catch let error as RelayStoreError {
                return relayStoreErrorResponse(error, respondingTo: request)
            } catch {
                return .error("Relay storage is unavailable", code: .unavailable, retryable: true, respondingTo: request)
            }
        case .appendRendezvous(let append):
            guard configuration.isRendezvousTransportEnabled else {
                return .error("Rendezvous transport is disabled", code: .unavailable, respondingTo: request)
            }
            guard hasConfidentialRouteTransport(sourceKey) else {
                return .error("Rendezvous transport requires confidential transport", respondingTo: request)
            }
            guard append.isStructurallyValid else {
                return .error("Invalid rendezvous transport request", respondingTo: request)
            }
            do {
                _ = try await store.appendRendezvousTransportV2(append)
                return .success(.empty, respondingTo: request)
            } catch let error as RelayStoreError {
                return relayStoreErrorResponse(error, respondingTo: request)
            } catch {
                return .error("Relay storage is unavailable", code: .unavailable, retryable: true, respondingTo: request)
            }
        case .syncRendezvous(let sync):
            guard configuration.isRendezvousTransportEnabled else {
                return .error("Rendezvous transport is disabled", code: .unavailable, respondingTo: request)
            }
            guard hasConfidentialRouteTransport(sourceKey) else {
                return .error("Rendezvous transport requires confidential transport", respondingTo: request)
            }
            guard sync.isStructurallyValid else {
                return .error("Invalid rendezvous transport request", respondingTo: request)
            }
            do {
                return .success(.rendezvousSync(try await store.syncRendezvousTransportV2(sync)), respondingTo: request)
            } catch let error as RelayStoreError {
                return relayStoreErrorResponse(error, respondingTo: request)
            } catch {
                return .error("Relay storage is unavailable", code: .unavailable, retryable: true, respondingTo: request)
            }
        case .deleteRendezvous(let deletion):
            guard configuration.isRendezvousTransportEnabled else {
                return .error("Rendezvous transport is disabled", code: .unavailable, respondingTo: request)
            }
            guard hasConfidentialRouteTransport(sourceKey) else {
                return .error("Rendezvous transport requires confidential transport", respondingTo: request)
            }
            guard deletion.isStructurallyValid else {
                return .error("Invalid rendezvous transport request", respondingTo: request)
            }
            do {
                try await store.deleteRendezvousTransportV2(deletion)
                return .success(.empty, respondingTo: request)
            } catch let error as RelayStoreError {
                return relayStoreErrorResponse(error, respondingTo: request)
            } catch {
                return .error("Relay storage is unavailable", code: .unavailable, retryable: true, respondingTo: request)
            }
        case .createRealtimeRoute(let payload):
            guard configuration.areRealtimeRoutesEnabled,
                  hasConfidentialRouteTransport(sourceKey) else {
                return .error("Realtime routes are disabled or require a standard relay and confidential transport.", code: .unavailable, respondingTo: request)
            }
            do { return .success(.realtimeRouteCreated(try await store.createRealtimeRouteV1(payload)), respondingTo: request) }
            catch { return realtimeRelayErrorResponse(error, respondingTo: request) }
        case .appendRealtimeRoute(let payload):
            guard configuration.areRealtimeRoutesEnabled,
                  hasConfidentialRouteTransport(sourceKey) else {
                return .error("Realtime routes are disabled or require a standard relay and confidential transport.", code: .unavailable, respondingTo: request)
            }
            do { return .success(.realtimeRouteAppend(try await store.appendRealtimeRouteV1(payload)), respondingTo: request) }
            catch { return realtimeRelayErrorResponse(error, respondingTo: request) }
        case .subscribeRealtimeRoute(let payload):
            guard configuration.areRealtimeRoutesEnabled,
                  hasConfidentialRouteTransport(sourceKey) else {
                return .error("Realtime routes are disabled or require a standard relay and confidential transport.", code: .unavailable, respondingTo: request)
            }
            do { return .success(.realtimeRouteSubscription(try await store.subscribeRealtimeRouteV1(payload)), respondingTo: request) }
            catch { return realtimeRelayErrorResponse(error, respondingTo: request) }
        case .syncRealtimeRoute(let payload):
            guard configuration.areRealtimeRoutesEnabled,
                  hasConfidentialRouteTransport(sourceKey) else {
                return .error("Realtime routes are disabled or require a standard relay and confidential transport.", code: .unavailable, respondingTo: request)
            }
            do { return .success(.realtimeRouteSync(try await store.syncRealtimeRouteV1(payload)), respondingTo: request) }
            catch { return realtimeRelayErrorResponse(error, respondingTo: request) }
        case .unsubscribeRealtimeRoute(let payload):
            guard configuration.areRealtimeRoutesEnabled,
                  hasConfidentialRouteTransport(sourceKey) else {
                return .error("Realtime routes are disabled or require a standard relay and confidential transport.", code: .unavailable, respondingTo: request)
            }
            do { try await store.unsubscribeRealtimeRouteV1(payload); return .success(.empty, respondingTo: request) }
            catch { return realtimeRelayErrorResponse(error, respondingTo: request) }
        case .createSharedLog(let payload):
            guard configuration.areSharedLogsEnabled,
                  hasConfidentialRouteTransport(sourceKey) else {
                return .error("Shared logs are disabled or require a standard relay and confidential transport.", code: .unavailable, respondingTo: request)
            }
            do { return .success(.sharedLogCreated(try await store.createSharedLogV1(payload)), respondingTo: request) }
            catch { return realtimeRelayErrorResponse(error, respondingTo: request) }
        case .appendSharedLog(let payload):
            guard configuration.areSharedLogsEnabled,
                  hasConfidentialRouteTransport(sourceKey) else {
                return .error("Shared logs are disabled or require a standard relay and confidential transport.", code: .unavailable, respondingTo: request)
            }
            do { return .success(.sharedLogAppend(try await store.appendSharedLogV1(payload)), respondingTo: request) }
            catch { return realtimeRelayErrorResponse(error, respondingTo: request) }
        case .syncSharedLog(let payload):
            guard configuration.areSharedLogsEnabled,
                  hasConfidentialRouteTransport(sourceKey) else {
                return .error("Shared logs are disabled or require a standard relay and confidential transport.", code: .unavailable, respondingTo: request)
            }
            do { return .success(.sharedLogSync(try await store.syncSharedLogV1(payload)), respondingTo: request) }
            catch { return realtimeRelayErrorResponse(error, respondingTo: request) }
        case .acquirePresence(let payload):
            guard configuration.isEphemeralPresenceEnabled,
                  hasConfidentialRouteTransport(sourceKey) else {
                return .error("Presence leases are disabled or require a standard relay and confidential transport.", code: .unavailable, respondingTo: request)
            }
            do { return .success(.presenceLease(try await store.acquirePresenceV1(payload)), respondingTo: request) }
            catch { return realtimeRelayErrorResponse(error, respondingTo: request) }
        case .renewPresence(let payload):
            guard configuration.isEphemeralPresenceEnabled,
                  hasConfidentialRouteTransport(sourceKey) else {
                return .error("Presence leases are disabled or require a standard relay and confidential transport.", code: .unavailable, respondingTo: request)
            }
            do { return .success(.presenceLease(try await store.renewPresenceV1(payload)), respondingTo: request) }
            catch { return realtimeRelayErrorResponse(error, respondingTo: request) }
        case .releasePresence(let payload):
            guard configuration.isEphemeralPresenceEnabled,
                  hasConfidentialRouteTransport(sourceKey) else {
                return .error("Presence leases are disabled or require a standard relay and confidential transport.", code: .unavailable, respondingTo: request)
            }
            do { try await store.releasePresenceV1(payload); return .success(.empty, respondingTo: request) }
            catch { return realtimeRelayErrorResponse(error, respondingTo: request) }
        case .listPresence(let payload):
            guard configuration.isEphemeralPresenceEnabled,
                  hasConfidentialRouteTransport(sourceKey) else {
                return .error("Presence leases are disabled or require a standard relay and confidential transport.", code: .unavailable, respondingTo: request)
            }
            do { return .success(.presenceLeases(try await store.listPresenceV1(payload)), respondingTo: request) }
            catch { return realtimeRelayErrorResponse(error, respondingTo: request) }
        case .acquirePairingLobby(let payload):
            guard configuration.isPairingLobbyEnabled,
                  hasConfidentialRouteTransport(sourceKey) else {
                return .error("The pairing lobby is disabled or requires a standard relay, realtime routes, and confidential transport.", code: .unavailable, respondingTo: request)
            }
            do { return .success(.pairingLobbyLease(try await store.acquirePairingLobbyV1(payload)), respondingTo: request) }
            catch { return realtimeRelayErrorResponse(error, respondingTo: request) }
        case .releasePairingLobby(let payload):
            guard configuration.isPairingLobbyEnabled,
                  hasConfidentialRouteTransport(sourceKey) else {
                return .error("The pairing lobby is disabled or requires a standard relay, realtime routes, and confidential transport.", code: .unavailable, respondingTo: request)
            }
            do { try await store.releasePairingLobbyV1(payload); return .success(.empty, respondingTo: request) }
            catch { return realtimeRelayErrorResponse(error, respondingTo: request) }
        case .listPairingLobby(let payload):
            guard configuration.isPairingLobbyEnabled,
                  hasConfidentialRouteTransport(sourceKey) else {
                return .error("The pairing lobby is disabled or requires a standard relay, realtime routes, and confidential transport.", code: .unavailable, respondingTo: request)
            }
            return .success(.pairingLobbyListings(await store.listPairingLobbyV1(payload)), respondingTo: request)
        case .createMediaBlob(let payload):
            guard configuration.areMediaBlobsEnabled,
                  hasConfidentialRouteTransport(sourceKey) else {
                return .error("Media blobs are disabled or require enabled attachments, a standard relay, and confidential transport.", code: .unavailable, respondingTo: request)
            }
            do { return .success(.mediaBlobCreated(try await store.createMediaBlobV1(payload)), respondingTo: request) }
            catch { return realtimeRelayErrorResponse(error, respondingTo: request) }
        case .uploadMediaBlob(let payload):
            guard configuration.areMediaBlobsEnabled,
                  hasConfidentialRouteTransport(sourceKey) else {
                return .error("Media blobs are disabled or require enabled attachments, a standard relay, and confidential transport.", code: .unavailable, respondingTo: request)
            }
            do { return .success(.mediaBlobChunk(try await store.uploadMediaBlobV1(payload)), respondingTo: request) }
            catch { return realtimeRelayErrorResponse(error, respondingTo: request) }
        case .fetchMediaBlob(let payload):
            guard configuration.areMediaBlobsEnabled,
                  hasConfidentialRouteTransport(sourceKey) else {
                return .error("Media blobs are disabled or require enabled attachments, a standard relay, and confidential transport.", code: .unavailable, respondingTo: request)
            }
            do { return .success(.mediaBlobChunk(try await store.fetchMediaBlobV1(payload)), respondingTo: request) }
            catch { return realtimeRelayErrorResponse(error, respondingTo: request) }
        case .releaseMediaBlob(let payload):
            guard configuration.areMediaBlobsEnabled,
                  hasConfidentialRouteTransport(sourceKey) else {
                return .error("Media blobs are disabled or require enabled attachments, a standard relay, and confidential transport.", code: .unavailable, respondingTo: request)
            }
            do { try await store.releaseMediaBlobV1(payload); return .success(.empty, respondingTo: request) }
            catch { return realtimeRelayErrorResponse(error, respondingTo: request) }
        case .empty:
            switch request.method {
            case .health:
                return .success(.empty, respondingTo: request)
            case .info:
                var info = configuration.makeInfo()
                if configuration.kind == .coordinator {
                    guard let coordinatorDirectoryPublicKey else {
                        return .error(
                            "Coordinator directory signing is unavailable.",
                            code: .unavailable,
                            retryable: true,
                            respondingTo: request
                        )
                    }
                    info.coordinatorReportedRelayCount = await store.listFederationNodes(
                        ListFederationNodesRequest(
                            mode: configuration.federation.mode,
                            federationName: configuration.federation.name,
                            onlyHealthy: true,
                            maxStalenessSeconds: configuration.coordinatorDirectoryMaxStalenessSeconds
                        )
                    ).count
                    info.federationDirectoryPublicKey = coordinatorDirectoryPublicKey
                } else {
                    let hints = await advertisedOpenPeers()
                    info.knownOpenPeers = hints.isEmpty ? nil : hints
                }
                guard !advertisedIdentityEndpoints(configuration: configuration).isEmpty else {
                    return .error(
                        "Relay identity requires an advertised endpoint.",
                        code: .unavailable,
                        respondingTo: request
                    )
                }
                do {
                    info = try makeCurrentSignedRelayInfo(base: info, at: info.advertisedAt)
                } catch {
                    return .error(
                        "Relay identity signing is unavailable.",
                        code: .unavailable,
                        retryable: true,
                        respondingTo: request
                    )
                }
                return .success(.relayInfo(info), respondingTo: request)
            default:
                return .error("Invalid empty relay request", respondingTo: request)
            }
        case .uploadAttachment(let upload):
            guard configuration.attachmentsEnabled != false else {
                return .error("Attachments are disabled on this relay", code: .unavailable, respondingTo: request)
            }
            let boundedTTL = boundedAttachmentTTL(requested: upload.ttlSeconds)
            do {
                let chunk = try await store.storeAttachment(
                    attachmentId: upload.attachmentId,
                    chunkIndex: upload.chunkIndex,
                    payload: upload.payload,
                    ttlSeconds: upload.ttlSeconds,
                    idempotencyKey: upload.idempotencyKey,
                    effectiveTTLSeconds: boundedTTL
                )
                return .success(.attachment(chunk), respondingTo: request)
            } catch RelayStoreError.invalidChunkIndex {
                return .error("Invalid chunk index", respondingTo: request)
            } catch RelayStoreError.invalidAttachmentPayload {
                return .error("Invalid attachment payload", respondingTo: request)
            } catch RelayStoreError.invalidAttachmentIdempotency {
                return .error("Invalid attachment idempotency key", respondingTo: request)
            } catch RelayStoreError.attachmentConflict {
                return .error(
                    "Attachment coordinate conflicts with stored state",
                    code: .conflict,
                    respondingTo: request
                )
            } catch {
                return .error("Attachment store error", code: .unavailable, retryable: true, respondingTo: request)
            }
        case .fetchAttachment(let fetch):
            guard configuration.attachmentsEnabled != false else {
                return .error("Attachments are disabled on this relay", code: .unavailable, respondingTo: request)
            }
            do {
                if let chunk = try await store.fetchAttachment(
                    attachmentId: fetch.attachmentId,
                    chunkIndex: fetch.chunkIndex
                ) {
                    return .success(.attachment(chunk), respondingTo: request)
                }
                return .error("Attachment not found", code: .notFound, respondingTo: request)
            } catch RelayStoreError.invalidChunkIndex {
                return .error("Invalid chunk index", respondingTo: request)
            } catch {
                return .error("Attachment store error", code: .unavailable, retryable: true, respondingTo: request)
            }
        case .registerFederationNode(let registration):
            guard configuration.federation.mode != .manual else {
                return .error(
                    "Manual federation does not accept relay registration; configure peers explicitly.",
                    code: .invalidRequest,
                    respondingTo: request
                )
            }
            guard configuration.kind == .coordinator else {
                return .error("This relay is not a coordinator node.", code: .unavailable, respondingTo: request)
            }
            if let authFailure = validateCoordinatorRegistrationAuthentication(token: request.authToken) {
                return .error(authFailure, code: .authenticationRequired, respondingTo: request)
            }
            if let identityFailure = validateFederationRegistrationIdentity(
                registration
            ) {
                return .error(
                    identityFailure,
                    code: .invalidRequest,
                    respondingTo: request
                )
            }
            let federationSource = normalizedFederationSourceKey(sourceKey)
            let allowed = await store.allowFederationRegistration(
                sourceKey: federationSource,
                endpoint: registration.endpoint
            )
            guard allowed else {
                return .error("Coordinator registration throttled. Retry later.", code: .rateLimited, retryable: true, respondingTo: request)
            }
            if let reachabilityFailure = try await validateFederationRegistrationReachability(registration) {
                return .error(reachabilityFailure, code: .invalidRequest, respondingTo: request)
            }
            do {
                let node = try await store.registerFederationNode(registration)
                return .success(.federationNodes(FederationNodesResponseBody(nodes: [node])), respondingTo: request)
            } catch {
                return .error("Coordinator registration failed", code: .unavailable, retryable: true, respondingTo: request)
            }
        case .listFederationNodes(let listRequest):
            if configuration.kind == .coordinator {
                let federationSource = normalizedFederationSourceKey(sourceKey)
                let allowed = await store.allowFederationDirectoryList(sourceKey: federationSource)
                guard allowed else {
                    return .error("Coordinator directory listing throttled. Retry later.", code: .rateLimited, retryable: true, respondingTo: request)
                }
                let nodes = await store.listFederationNodes(listRequest)
                let snapshot: FederationDirectorySnapshot?
                do {
                    snapshot = try makeCoordinatorDirectorySnapshot(
                        nodes: nodes,
                        request: listRequest
                    )
                } catch {
                    return .error(
                        "Coordinator snapshot signing is temporarily unavailable.",
                        code: .internalFailure,
                        retryable: true,
                        respondingTo: request
                    )
                }
                if listRequest.requireSignedSnapshot == true, snapshot == nil {
                    return .error(
                        "Coordinator snapshot signing is not available.",
                        code: .unavailable,
                        retryable: true,
                        respondingTo: request
                    )
                }
                return .success(.federationNodes(FederationNodesResponseBody(nodes: nodes, snapshot: snapshot)), respondingTo: request)
            }
            let remoteNodes = try await fetchCoordinatorNodeDirectory(request: listRequest)
            return .success(.federationNodes(FederationNodesResponseBody(nodes: remoteNodes)), respondingTo: request)
        case .publishDHTRecord(let publish):
            guard let dhtConfiguration = openFederationDHTConfiguration() else {
                return .error("Open-federation DHT is available only on DHT-enabled open non-coordinator relays.", code: .unavailable, respondingTo: request)
            }
            let expectedNamespace = OpenFederationDHTRecord.namespace(federationName: dhtConfiguration.federationName)
            guard publish.namespace == expectedNamespace else {
                return .error("Open-federation DHT namespace mismatch.", respondingTo: request)
            }
            let result = try await store.ingestOpenFederationDHTRecords(
                [publish.record],
                configuration: dhtConfiguration
            )
            guard !result.accepted.isEmpty else {
                let reason = result.rejected.first.map { "\($0.reason)" } ?? "record rejected"
                return .error("Open-federation DHT record rejected: \(reason)", respondingTo: request)
            }
            return .success(.empty, respondingTo: request)
        case .listDHTRecords(let list):
            guard let dhtConfiguration = openFederationDHTConfiguration() else {
                return .error("Open-federation DHT is available only on DHT-enabled open non-coordinator relays.", code: .unavailable, respondingTo: request)
            }
            let expectedNamespace = OpenFederationDHTRecord.namespace(federationName: dhtConfiguration.federationName)
            guard list.namespace == expectedNamespace else {
                return .error("Open-federation DHT namespace mismatch.", respondingTo: request)
            }
            let records = await store.listOpenFederationDHTRecords(
                configuration: dhtConfiguration,
                limit: list.limit
            )
            return .success(.dhtRecords(records), respondingTo: request)
        case .getFederatedNetHostObject(let read):
            guard configuration.kind == .standard,
                  configuration.federation.mode != .solo,
                  read.isStructurallyValid else {
                return .error(
                    "Federated Noctweb retrieval is unavailable.",
                    code: .unavailable,
                    respondingTo: request
                )
            }
            do {
                let destinationPeer = try await authenticatedFederationPeer(
                    destination: read.destination,
                    expectedRelayID: read.destinationRelayID,
                    requiredModule: "nw.net-host",
                    allowedKinds: [.standard, .host]
                )
                let destinationResponse = try await RelayClient(
                    endpoint: destinationPeer.endpoint
                ).send(.getNetHostObject(read.request))
                guard case .netHostObject(
                    let object
                )? = destinationResponse.successBody,
                let destinationIdentity =
                    destinationPeer.info.relayIdentity else {
                    return forwardedRelayErrorResponse(
                        destinationResponse,
                        respondingTo: request
                    )
                }
                let federated = FederatedNetHostObjectResponseV1(
                    destinationIdentity: destinationIdentity,
                    object: object
                )
                guard try federated.verifyThrowing(
                    expectedRelayID: read.destinationRelayID
                ) else {
                    return .error(
                        "Federated Noctweb object failed relay identity verification.",
                        code: .authenticationRequired,
                        respondingTo: request
                    )
                }
                return .success(
                    .federatedNetHostObject(federated),
                    respondingTo: request
                )
            } catch {
                return .error(
                    "Federated Noctweb destination is unavailable.",
                    code: .unavailable,
                    retryable: true,
                    respondingTo: request
                )
            }
        case .resolveFederatedNetHostName(let read):
            guard configuration.kind == .standard,
                  configuration.federation.mode != .solo,
                  read.isStructurallyValid else {
                return .error(
                    "Federated Noctweb name resolution is unavailable.",
                    code: .unavailable,
                    respondingTo: request
                )
            }
            do {
                let destinationPeer = try await authenticatedFederationPeer(
                    destination: read.destination,
                    expectedRelayID: read.destinationRelayID,
                    requiredModule: "nw.net-host",
                    allowedKinds: [.standard, .host]
                )
                let destinationResponse = try await RelayClient(
                    endpoint: destinationPeer.endpoint
                ).send(.resolveNetHostName(read.request))
                guard case .netHostNameResolution(
                    let resolution
                )? = destinationResponse.successBody,
                let destinationIdentity =
                    destinationPeer.info.relayIdentity else {
                    return forwardedRelayErrorResponse(
                        destinationResponse,
                        respondingTo: request
                    )
                }
                let federated = FederatedNetHostNameResponseV1(
                    destinationIdentity: destinationIdentity,
                    resolution: resolution
                )
                guard try federated.verifyThrowing(
                    expectedRelayID: read.destinationRelayID
                ) else {
                    return .error(
                        "Federated Noctweb name failed relay identity verification.",
                        code: .authenticationRequired,
                        respondingTo: request
                    )
                }
                return .success(
                    .federatedNetHostNameResolution(federated),
                    respondingTo: request
                )
            } catch {
                return .error(
                    "Federated Noctweb destination is unavailable.",
                    code: .unavailable,
                    retryable: true,
                    respondingTo: request
                )
            }
        case .netPassthrough:
            return .error(
                "Noctweave Net passthrough requires NoctweaveRelayServer.",
                code: .unavailable,
                respondingTo: request
            )
        case .putNetHostObject(let put):
            guard configuration.isNetHostEnabled,
                  let noctwebHostStore else {
                return .error(
                    "This relay does not provide Noctweave Net hosting.",
                    code: .unavailable,
                    respondingTo: request
                )
            }
            guard hasConfidentialRouteTransport(sourceKey) else {
                return .error(
                    "Noctweave Net hosting writes require confidential transport.",
                    respondingTo: request
                )
            }
            do {
                return .success(
                    .netHostReceipt(try noctwebHostStore.put(put)),
                    respondingTo: request
                )
            } catch RelayNoctwebHostStoreError.conflict {
                return .error(
                    "Host object conflicts with stored state.",
                    code: .conflict,
                    respondingTo: request
                )
            } catch RelayNoctwebHostStoreError.capacityExceeded {
                return .error(
                    "Host object capacity reached.",
                    code: .capacity,
                    respondingTo: request
                )
            } catch {
                return .error(
                    "Host object could not be stored.",
                    code: .internalFailure,
                    retryable: true,
                    respondingTo: request
                )
            }
        case .bindNetHostName(let binding):
            guard configuration.isNetHostEnabled,
                  let noctwebHostStore,
                  let configuredSuffix =
                    configuration.noctwebRelaySuffix,
                  binding.relaySuffix == configuredSuffix else {
                return .error(
                    "This relay does not own the requested Noctweb suffix.",
                    code: .unavailable,
                    respondingTo: request
                )
            }
            guard hasConfidentialRouteTransport(sourceKey) else {
                return .error(
                    "Noctweave Net name writes require confidential transport.",
                    respondingTo: request
                )
            }
            do {
                let now = Date()
                let stored = try noctwebHostStore.bindName(
                    binding,
                    now: now
                )
                let resolution =
                    try NoctweaveNetHostNameResolutionV3.signed(
                        binding: stored,
                        updatedAt: now,
                        signer:
                            requiredRelayIdentityKeyMaterial(),
                        at: now
                    )
                return .success(
                    .netHostNameResolution(resolution),
                    respondingTo: request
                )
            } catch RelayNoctwebHostStoreError.invalidRequest {
                return .error(
                    "Noctweb name publisher signature is invalid.",
                    code: .invalidRequest,
                    respondingTo: request
                )
            } catch RelayNoctwebHostStoreError.capacityExceeded {
                return .error(
                    "Host name capacity reached.",
                    code: .capacity,
                    respondingTo: request
                )
            } catch RelayNoctwebHostStoreError.conflict {
                return .error(
                    "Noctweb name conflicts with publisher continuity.",
                    code: .conflict,
                    respondingTo: request
                )
            } catch RelayNoctwebHostStoreError.objectUnavailable {
                return .error(
                    "The named host object is not available.",
                    code: .notFound,
                    respondingTo: request
                )
            } catch {
                return .error(
                    "Noctweb name could not be stored.",
                    code: .internalFailure,
                    retryable: true,
                    respondingTo: request
                )
            }
        case .getNetHostObject(let get):
            guard configuration.isNetHostEnabled,
                  let noctwebHostStore else {
                return .error(
                    "This relay does not provide Noctweave Net hosting.",
                    code: .unavailable,
                    respondingTo: request
                )
            }
            do {
                guard let object = try noctwebHostStore.fetch(get) else {
                    return .error(
                        "Host object not found.",
                        code: .notFound,
                        respondingTo: request
                    )
                }
                return .success(
                    .netHostObject(object),
                    respondingTo: request
                )
            } catch {
                return .error(
                    "Host object could not be read.",
                    code: .internalFailure,
                    retryable: true,
                    respondingTo: request
                )
            }
        case .resolveNetHostName(let name):
            guard configuration.isNetHostEnabled,
                  let noctwebHostStore,
                  let configuredSuffix =
                    configuration.noctwebRelaySuffix,
                  name.relaySuffix == configuredSuffix else {
                return .error(
                    "This relay does not own the requested Noctweb suffix.",
                    code: .notFound,
                    respondingTo: request
                )
            }
            do {
                let now = Date()
                guard let binding =
                    try noctwebHostStore.resolveName(
                        name,
                        now: now
                    ) else {
                    return .error(
                        "Noctweb name not found.",
                        code: .notFound,
                        respondingTo: request
                    )
                }
                let resolution =
                    try NoctweaveNetHostNameResolutionV3.signed(
                        binding: binding,
                        updatedAt: now,
                        signer:
                            requiredRelayIdentityKeyMaterial(),
                        at: now
                    )
                return .success(
                    .netHostNameResolution(resolution),
                    respondingTo: request
                )
            } catch {
                return .error(
                    "Noctweb name could not be resolved.",
                    code: .internalFailure,
                    retryable: true,
                    respondingTo: request
                )
            }
        case .hasNetHostObject(let has):
            guard configuration.isNetHostEnabled,
                  let noctwebHostStore else {
                return .error(
                    "This relay does not provide Noctweave Net hosting.",
                    code: .unavailable,
                    respondingTo: request
                )
            }
            do {
                return .success(
                    .netHostPresence(
                        try noctwebHostStore.presence(has)
                    ),
                    respondingTo: request
                )
            } catch {
                return .error(
                    "Host object presence could not be read.",
                    code: .internalFailure,
                    retryable: true,
                    respondingTo: request
                )
            }
        case .releaseNetHostObject(let release):
            guard configuration.isNetHostEnabled,
                  let noctwebHostStore else {
                return .error(
                    "This relay does not provide Noctweave Net hosting.",
                    code: .unavailable,
                    respondingTo: request
                )
            }
            guard hasConfidentialRouteTransport(sourceKey) else {
                return .error(
                    "Noctweave Net hosting releases require confidential transport.",
                    respondingTo: request
                )
            }
            do {
                return .success(
                    .netHostRelease(
                        try noctwebHostStore.release(release)
                    ),
                    respondingTo: request
                )
            } catch RelayNoctwebHostStoreError
                .unauthorizedRelease {
                return .error(
                    "Host release capability rejected.",
                    code: .authenticationRequired,
                    respondingTo: request
                )
            } catch {
                return .error(
                    "Host object could not be released.",
                    code: .internalFailure,
                    retryable: true,
                    respondingTo: request
                )
            }
        case .createNoctwebDatabase(let create):
            guard configuration.isNoctwebDataEnabled,
                  let noctwebDataStore else {
                return .error(
                    "This relay does not provide Noctweb site data.",
                    code: .unavailable,
                    respondingTo: request
                )
            }
            guard configuration.isNoctwebDataDatabaseCreationEnabled else {
                return .error(
                    "This relay does not allow remote Noctweb database creation.",
                    code: .unavailable,
                    respondingTo: request
                )
            }
            guard hasConfidentialRouteTransport(sourceKey) else {
                return .error(
                    "Noctweb site data requires confidential transport.",
                    code: .authenticationRequired,
                    respondingTo: request
                )
            }
            do {
                return .success(
                    .noctwebDatabase(try noctwebDataStore.createDatabase(create)),
                    respondingTo: request
                )
            } catch {
                return noctwebDataErrorResponse(error, respondingTo: request)
            }
        case .registerNoctwebAccount(let registration):
            guard configuration.isNoctwebDataEnabled,
                  let noctwebDataStore else {
                return .error(
                    "This relay does not provide Noctweb site data.",
                    code: .unavailable,
                    respondingTo: request
                )
            }
            guard hasConfidentialRouteTransport(sourceKey) else {
                return .error(
                    "Noctweb site data requires confidential transport.",
                    code: .authenticationRequired,
                    respondingTo: request
                )
            }
            do {
                return .success(
                    .noctwebAccount(try noctwebDataStore.registerAccount(registration)),
                    respondingTo: request
                )
            } catch {
                return noctwebDataErrorResponse(error, respondingTo: request)
            }
        case .putNoctwebRecord(let put):
            guard configuration.isNoctwebDataEnabled,
                  let noctwebDataStore else {
                return .error(
                    "This relay does not provide Noctweb site data.",
                    code: .unavailable,
                    respondingTo: request
                )
            }
            guard hasConfidentialRouteTransport(sourceKey) else {
                return .error(
                    "Noctweb site data requires confidential transport.",
                    code: .authenticationRequired,
                    respondingTo: request
                )
            }
            do {
                return .success(
                    .noctwebRecord(try noctwebDataStore.putRecord(put)),
                    respondingTo: request
                )
            } catch {
                return noctwebDataErrorResponse(error, respondingTo: request)
            }
        case .getNoctwebRecord(let get):
            guard configuration.isNoctwebDataEnabled,
                  let noctwebDataStore else {
                return .error(
                    "This relay does not provide Noctweb site data.",
                    code: .unavailable,
                    respondingTo: request
                )
            }
            guard hasConfidentialRouteTransport(sourceKey) else {
                return .error(
                    "Noctweb site data requires confidential transport.",
                    code: .authenticationRequired,
                    respondingTo: request
                )
            }
            do {
                return .success(
                    .noctwebRecord(try noctwebDataStore.getRecord(get)),
                    respondingTo: request
                )
            } catch {
                return noctwebDataErrorResponse(error, respondingTo: request)
            }
        case .listNoctwebRecords(let list):
            guard configuration.isNoctwebDataEnabled,
                  let noctwebDataStore else {
                return .error(
                    "This relay does not provide Noctweb site data.",
                    code: .unavailable,
                    respondingTo: request
                )
            }
            guard hasConfidentialRouteTransport(sourceKey) else {
                return .error(
                    "Noctweb site data requires confidential transport.",
                    code: .authenticationRequired,
                    respondingTo: request
                )
            }
            do {
                return .success(
                    .noctwebRecords(try noctwebDataStore.listRecords(list)),
                    respondingTo: request
                )
            } catch {
                return noctwebDataErrorResponse(error, respondingTo: request)
            }
        case .deleteNoctwebRecord(let deletion):
            guard configuration.isNoctwebDataEnabled,
                  let noctwebDataStore else {
                return .error(
                    "This relay does not provide Noctweb site data.",
                    code: .unavailable,
                    respondingTo: request
                )
            }
            guard hasConfidentialRouteTransport(sourceKey) else {
                return .error(
                    "Noctweb site data requires confidential transport.",
                    code: .authenticationRequired,
                    respondingTo: request
                )
            }
            do {
                return .success(
                    .noctwebDelete(try noctwebDataStore.deleteRecord(deletion)),
                    respondingTo: request
                )
            } catch {
                return noctwebDataErrorResponse(error, respondingTo: request)
            }
        }
    }

    private func noctwebDataErrorResponse(
        _ error: Error,
        respondingTo request: RelayRequest
    ) -> RelayResponse {
        guard let error = error as? RelayNoctwebDataStoreError else {
            return .error(
                "Noctweb site data storage failed.",
                code: .internalFailure,
                retryable: true,
                respondingTo: request
            )
        }
        switch error {
        case .invalidRequest:
            return .error("Invalid Noctweb site data request.", respondingTo: request)
        case .databaseUnavailable, .collectionUnavailable, .accountUnavailable:
            return .error(
                "Noctweb site data resource was not found.",
                code: .notFound,
                respondingTo: request
            )
        case .authenticationRequired, .unauthorized:
            return .error(
                "Noctweb site data authorization was rejected.",
                code: .authenticationRequired,
                respondingTo: request
            )
        case .conflict:
            return .error(
                "Noctweb site data revision or idempotency conflict.",
                code: .conflict,
                respondingTo: request
            )
        case .capacityExceeded:
            return .error(
                "Noctweb site data capacity reached.",
                code: .capacity,
                respondingTo: request
            )
        case .corruptPersistence:
            return .error(
                "Noctweb site data persistence is unavailable.",
                code: .unavailable,
                retryable: true,
                respondingTo: request
            )
        }
    }

    private func hasConfidentialRouteTransport(_ sourceKey: String?) -> Bool {
        configuration.effectiveTransportConfidentiality(
            isLiteralLoopbackSource: isLiteralLoopbackSource(sourceKey)
        ).permitsCapabilityTransport
    }

    private func requiredRelayIdentityKeyMaterial() throws -> RelayIdentityKeyMaterialV2 {
        guard let relayIdentityKeyMaterial else {
            throw RelayNetworkError.invalidResponse
        }
        return relayIdentityKeyMaterial
    }

    private func makeCurrentSignedRelayIdentity(
        at date: Date = Date(),
        configuration requestedConfiguration: RelayConfiguration? = nil
    ) throws -> SignedRelayIdentityClaimV2 {
        let wallClockTimestamp = floor(date.timeIntervalSince1970)
        guard wallClockTimestamp.isFinite,
              wallClockTimestamp >= 0,
              wallClockTimestamp <= Double(RelayIdentityV2.maximumSequence) else {
            throw RelayNetworkError.invalidResponse
        }
        let configuration = requestedConfiguration ?? self.configuration
        let endpoints = advertisedIdentityEndpoints(configuration: configuration)
        guard !endpoints.isEmpty,
              let capabilities = configuration.makeInfo(now: date).protocolCapabilities else {
            throw RelayNetworkError.invalidResponse
        }
        let keyMaterial = try requiredRelayIdentityKeyMaterial()
        let capabilityDigest = try RelayIdentityClaimV2.capabilityDigest(
            for: capabilities
        )
        relayIdentitySequenceLock.lock()
        defer { relayIdentitySequenceLock.unlock() }
        if let cachedRelayIdentity,
           cachedRelayIdentity.claim.expiresAt
            > date.addingTimeInterval(
                RelayIdentityV2.maximumClockSkew
            ),
           cachedRelayIdentity.claim.relayKind == configuration.kind,
           cachedRelayIdentity.claim.federationMode
            == configuration.federation.mode,
           cachedRelayIdentity.claim.federationName
            == configuration.federation.name,
           cachedRelayIdentity.claim.noctwebSuffix
            == configuration.noctwebRelaySuffix,
           cachedRelayIdentity.claim.hostSigningPublicKey
            == noctwebHostStore?.signingPublicKey,
           cachedRelayIdentity.claim.capabilityDigest == capabilityDigest,
           cachedRelayIdentity.claim.advertisedEndpoints
            .map(endpointKey)
            .sorted()
            == endpoints.map(endpointKey).sorted() {
            return cachedRelayIdentity
        }
        guard relayIdentityClaimSequence < RelayIdentityV2.maximumSequence else {
            throw RelayNetworkError.invalidResponse
        }
        let wallClock = Int(wallClockTimestamp)
        relayIdentityClaimSequence = max(wallClock, relayIdentityClaimSequence + 1)
        let identity = try keyMaterial.makeSignedClaim(
            sequence: relayIdentityClaimSequence,
            relayKind: configuration.kind,
            federation: configuration.federation,
            advertisedEndpoints: endpoints,
            noctwebSuffix: configuration.noctwebRelaySuffix,
            hostSigningPublicKey:
                noctwebHostStore?.signingPublicKey,
            capabilities: capabilities,
            issuedAt: date
        )
        cachedRelayIdentity = identity
        return identity
    }

    private func makeCurrentSignedRelayInfo(
        base: RelayInfo? = nil,
        at date: Date = Date()
    ) throws -> RelayInfo {
        let configuration = configuration
        let identity = try makeCurrentSignedRelayIdentity(at: date)
        return try (base ?? configuration.makeInfo(now: date)).authenticated(
            by: requiredRelayIdentityKeyMaterial(),
            sequence: identity.claim.sequence,
            advertisedEndpoints: advertisedIdentityEndpoints(
                configuration: configuration
            ),
            noctwebSuffix: configuration.noctwebRelaySuffix,
            hostSigningPublicKey:
                noctwebHostStore?.signingPublicKey,
            precomputedIdentity: identity
        )
    }

    private func reserveNamespaceAdmission() -> Bool {
        namespaceAdmissionLock.lock()
        defer { namespaceAdmissionLock.unlock() }
        guard namespaceAdmissionsInFlight < 8 else { return false }
        namespaceAdmissionsInFlight += 1
        return true
    }

    private func releaseNamespaceAdmission() {
        namespaceAdmissionLock.lock()
        namespaceAdmissionsInFlight -= 1
        namespaceAdmissionLock.unlock()
    }

    private func isAdmittedNoctwebNamespaceClaim(
        _ identity: SignedRelayIdentityClaimV2,
        configuration: RelayConfiguration
    ) async throws -> Bool {
        guard let suffix = identity.claim.noctwebSuffix,
              identity.claim.federationMode == configuration.federation.mode,
              identity.claim.federationName == configuration.federation.name,
              try identity.verifyThrowing(at: Date()) else {
            return false
        }
        if let localIdentity = relayIdentityKeyMaterial,
           identity.claim.relayID == localIdentity.relayID,
           identity.claim.signingPublicKey == localIdentity.signingPublicKey,
           suffix == configuration.noctwebRelaySuffix {
            return true
        }

        switch configuration.federation.mode {
        case .solo:
            return false
        case .open:
            return true
        case .manual, .curated:
            break
        }
        guard reserveNamespaceAdmission() else {
            throw NamespaceAdmissionError.busy
        }
        defer { releaseNamespaceAdmission() }

        switch configuration.federation.mode {
        case .manual:
            for endpoint in manualTrustedEndpoints(
                for: identity,
                configuration: configuration
            ) {
                if await liveFederationIdentityMatches(
                    identity,
                    at: endpoint,
                    configuration: configuration,
                    requireSuffix: true
                ) {
                    return true
                }
            }
            return false
        case .curated:
            let directories = await curatedAdmissionDirectories(
                configuration: configuration
            )
            let quorum = configuration.curatedCoordinatorQuorum
            for advertised in identity.claim.advertisedEndpoints {
                let endorsements = directories.compactMap { directory in
                    let records = directory.records.filter { record in
                        namespaceDirectoryRecord(
                            record,
                            admits: identity,
                            at: advertised,
                            federation: configuration.federation
                        )
                    }
                    return records.isEmpty ? nil : records
                }
                if endorsements.count >= quorum,
                   let selected = Self.endpointConstrainedByTrustedPins(
                    requested: advertised,
                    trusted: endorsements.flatMap { $0.map(\.endpoint) }
                   ),
                   await liveFederationIdentityMatches(
                    identity,
                    at: selected,
                    configuration: configuration,
                    requireSuffix: true
                   ) {
                    return true
                }
            }
            return false
        case .solo, .open:
            return false
        }
    }

    private func manualTrustedEndpoints(
        for identity: SignedRelayIdentityClaimV2,
        configuration: RelayConfiguration
    ) -> [RelayEndpoint] {
        var seen = Set<String>()
        let advertised = Set(
            identity.claim.advertisedEndpoints.map(endpointKey)
        )
        return configuration.federationAllowList.filter { configured in
            let key = endpointKey(configured)
            return advertised.contains(key) && seen.insert(key).inserted
        }
    }

    private func liveFederationIdentityMatches(
        _ identity: SignedRelayIdentityClaimV2,
        at endpoint: RelayEndpoint,
        configuration: RelayConfiguration,
        requireSuffix: Bool
    ) async -> Bool {
        guard permitsFederationTransport(
            endpoint,
            configuration: configuration
        ),
        let info = try? await fetchRelayInfo(endpoint: endpoint),
        info.isStructurallyValid,
        info.kind == identity.claim.relayKind,
        info.federation.mode == configuration.federation.mode,
        info.federation.name == configuration.federation.name,
        let live = info.relayIdentity,
        (try? live.verifyThrowing(at: Date())) == true,
        live.claim.relayID == identity.claim.relayID,
        live.claim.signingPublicKey == identity.claim.signingPublicKey,
        (!requireSuffix
            || live.claim.noctwebSuffix == identity.claim.noctwebSuffix),
        live.claim.advertisedEndpoints.contains(where: {
            endpointKey($0) == endpointKey(endpoint)
        }) else {
            return false
        }
        return true
    }

    private func namespaceDirectoryRecord(
        _ record: FederationNodeRecord,
        admits identity: SignedRelayIdentityClaimV2,
        at endpoint: RelayEndpoint,
        federation: FederationDescriptor
    ) -> Bool {
        guard let listed = validatedDirectoryIdentity(
            record,
            at: endpoint,
            federation: federation
        ) else {
            return false
        }
        return listed.claim.relayID == identity.claim.relayID
            && listed.claim.signingPublicKey == identity.claim.signingPublicKey
            && listed.claim.noctwebSuffix == identity.claim.noctwebSuffix
            && listed.claim.relayKind == identity.claim.relayKind
    }

    private func validatedDirectoryIdentity(
        _ record: FederationNodeRecord,
        at endpoint: RelayEndpoint,
        federation: FederationDescriptor
    ) -> SignedRelayIdentityClaimV2? {
        guard endpointKey(record.endpoint) == endpointKey(endpoint),
              record.expiresAt > Date(),
              record.relayInfo.isStructurallyValid,
              record.relayInfo.federation.mode == federation.mode,
              record.relayInfo.federation.name == federation.name,
              let listed = record.relayInfo.relayIdentity,
              (try? listed.verifyThrowing(at: Date())) == true,
              listed.claim.advertisedEndpoints.contains(where: {
                  endpointKey($0) == endpointKey(endpoint)
              }) else {
            return nil
        }
        return listed
    }

    private func curatedAdmissionDirectories(
        configuration: RelayConfiguration
    ) async -> [(signingKey: Data, records: [FederationNodeRecord])] {
        let request = ListFederationNodesRequest(
            mode: .curated,
            federationName: configuration.federation.name,
            onlyHealthy: true,
            maxStalenessSeconds:
                configuration.coordinatorDirectoryMaxStalenessSeconds,
            requireSignedSnapshot: true
        )
        var localDirectory: (
            signingKey: Data, records: [FederationNodeRecord]
        )?
        if configuration.kind == .coordinator {
            guard let signingKey = coordinatorDirectoryPublicKey else {
                return []
            }
            // The registration-authenticated local roster is this
            // coordinator's one endorsement, even when quorum is higher.
            localDirectory = (
                signingKey: signingKey,
                records: await store.listFederationNodes(request)
            )
        }
        var seenEndpoints = Set<String>()
        let coordinators = (configuration.federationCoordinatorEndpoints ?? [])
            .filter { endpoint in
                guard let key = endpoint.directorySigningPublicKey,
                      permitsFederationTransport(
                          endpoint,
                          configuration: configuration
                      ),
                      !key.isEmpty,
                      seenEndpoints.insert(endpointKey(endpoint)).inserted else {
                    return false
                }
                return true
            }
        var possibleSigners = Set(
            coordinators.compactMap(\.directorySigningPublicKey)
        )
        if let localDirectory {
            possibleSigners.insert(localDirectory.signingKey)
        }
        guard possibleSigners.count
            >= configuration.curatedCoordinatorQuorum else {
            return []
        }
        return await withTaskGroup(
            of: (signingKey: Data, records: [FederationNodeRecord])?.self
        ) { group in
            for coordinator in coordinators {
                group.addTask { [self] in
                    guard let signingKey = coordinator.directorySigningPublicKey,
                          let records = try? await fetchValidatedCoordinatorNodes(
                        from: coordinator,
                        request: request
                    ) else {
                        return nil
                    }
                    return (signingKey: signingKey, records: records)
                }
            }
            var fetched: [Data: [FederationNodeRecord]] = [:]
            if let localDirectory, !localDirectory.records.isEmpty {
                fetched[localDirectory.signingKey] = localDirectory.records
            }
            for await directory in group {
                guard let directory,
                      !directory.records.isEmpty else {
                    continue
                }
                fetched[directory.signingKey, default: []]
                    .append(contentsOf: directory.records)
            }
            return fetched.map { (signingKey: $0.key, records: $0.value) }
        }
    }

    private func makeNoctwebNamespaceSnapshot(
        for request: NoctwebNamespaceSnapshotRequestV2,
        at now: Date = Date()
    ) async throws -> NoctwebNamespaceSnapshotV2 {
        let configuration = configuration
        guard request.federationMode == configuration.federation.mode,
              request.federationName == configuration.federation.name else {
            throw RelayNetworkError.invalidResponse
        }

        // Snapshot reads must not bypass claim admission or mutate ownership.
        let ledger = try NoctwebNamespaceLedgerV2(
            records: await noctwebNamespaceRuntime.records()
        )
        let payload = try ledger.snapshotPayload(
            federation: configuration.federation,
            at: now
        )
        return try .signed(
            payload: payload,
            by: [requiredRelayIdentityKeyMaterial()]
        )
    }

    private func publishNoctwebNamespaceState() async {
        guard let onNoctwebNamespaceStateSnapshot else {
            return
        }
        await onNoctwebNamespaceStateSnapshot(
            await noctwebNamespaceRuntime.records()
        )
    }

    private func authenticatedFederationPeer(
        destination: RelayEndpoint,
        expectedRelayID: RelayIdentityIDV2,
        requiredModule: String = "nw.federation-forward",
        allowedKinds: Set<RelayKind> = [.standard]
    ) async throws -> (info: RelayInfo, endpoint: RelayEndpoint) {
        let policy = configuration
        let membership = try await federationMembershipRecord(
            destination: destination,
            expectedRelayID: expectedRelayID
        )
        let trustedEndpoint: RelayEndpoint
        if policy.federation.mode == .manual {
            guard let allowed = policy.federationAllowList.first(where: {
                endpointKey($0) == endpointKey(destination)
            }) else {
                throw RelayNetworkError.invalidResponse
            }
            trustedEndpoint = allowed
        } else {
            trustedEndpoint = membership?.endpoint ?? destination
        }
        guard let selectedEndpoint = Self.endpointConstrainedByTrustedPin(
            requested: destination,
            trusted: trustedEndpoint
        ),
        permitsFederationTransport(
            selectedEndpoint,
            configuration: policy
        ),
        let liveInfo = try await fetchRelayInfo(endpoint: selectedEndpoint),
              try isValidFederationPeerInfo(
                  liveInfo,
                  endpoint: selectedEndpoint,
                  expectedRelayID: expectedRelayID,
                  requiredModule: requiredModule,
                  allowedKinds: allowedKinds
              ) else {
            throw RelayNetworkError.invalidResponse
        }
        if let membership {
            guard let membershipIdentity = membership.relayInfo.relayIdentity,
                  try membershipIdentity.verifyThrowing(at: Date()),
                  membershipIdentity.claim.relayID == expectedRelayID,
                  membershipIdentity.claim.signingPublicKey
                    == liveInfo.relayIdentity?.claim.signingPublicKey else {
                throw RelayNetworkError.invalidResponse
            }
        }
        guard configuration == policy else {
            throw RelayNetworkError.invalidResponse
        }
        return (liveInfo, selectedEndpoint)
    }

    static func endpointConstrainedByTrustedPin(
        requested: RelayEndpoint,
        trusted: RelayEndpoint
    ) -> RelayEndpoint? {
        guard requested.host.lowercased() == trusted.host.lowercased(),
              requested.port == trusted.port,
              requested.useTLS == trusted.useTLS,
              requested.transport == trusted.transport else {
            return nil
        }
        if let requestedPin = requested.tlsCertificateFingerprintSHA256,
           let trustedPin = trusted.tlsCertificateFingerprintSHA256,
           requestedPin != trustedPin {
            return nil
        }
        var selected = trusted
        if selected.tlsCertificateFingerprintSHA256 == nil {
            selected.tlsCertificateFingerprintSHA256 =
                requested.tlsCertificateFingerprintSHA256
        }
        return selected
    }

    static func endpointConstrainedByTrustedPins(
        requested: RelayEndpoint,
        trusted: [RelayEndpoint]
    ) -> RelayEndpoint? {
        guard !trusted.isEmpty else { return nil }
        var selected = requested
        for endpoint in trusted {
            guard let next = endpointConstrainedByTrustedPin(
                requested: selected,
                trusted: endpoint
            ) else {
                return nil
            }
            selected = next
        }
        return selected
    }

    private func federationMembershipRecord(
        destination: RelayEndpoint,
        expectedRelayID: RelayIdentityIDV2
    ) async throws -> FederationNodeRecord? {
        let configuration = configuration
        guard configuration.federation.mode != .solo else {
            throw RelayNetworkError.invalidResponse
        }
        if configuration.federation.mode == .manual {
            guard configuration.federationAllowList.contains(where: {
                endpointKey($0) == endpointKey(destination)
            }) else {
                throw RelayNetworkError.invalidResponse
            }
            return nil
        }
        if configuration.federation.mode == .curated {
            let directories = await curatedAdmissionDirectories(
                configuration: configuration
            )
            var endorsements: [
                CuratedMemberIdentityKey: [Data: [FederationNodeRecord]]
            ] = [:]
            for directory in directories {
                for record in directory.records {
                    guard let listed = validatedDirectoryIdentity(
                        record,
                        at: destination,
                        federation: configuration.federation
                    ), listed.claim.relayID == expectedRelayID else {
                        continue
                    }
                    let key = CuratedMemberIdentityKey(
                        signingPublicKey: listed.claim.signingPublicKey,
                        suffix: listed.claim.noctwebSuffix,
                        kind: listed.claim.relayKind
                    )
                    endorsements[key, default: [:]][
                        directory.signingKey,
                        default: []
                    ].append(record)
                }
            }
            for recordsBySigner in endorsements.values {
                if recordsBySigner.count
                    >= configuration.curatedCoordinatorQuorum,
                   let candidate = recordsBySigner.values.first?.first,
                   let selected = Self.endpointConstrainedByTrustedPins(
                    requested: destination,
                    trusted: recordsBySigner.values.flatMap {
                        $0.map(\.endpoint)
                    }
                   ) {
                    guard self.configuration == configuration else {
                        throw RelayNetworkError.invalidResponse
                    }
                    return FederationNodeRecord(
                        endpoint: selected,
                        relayInfo: candidate.relayInfo,
                        lastHeartbeatAt: candidate.lastHeartbeatAt,
                        expiresAt: candidate.expiresAt
                    )
                }
            }
            throw RelayNetworkError.invalidResponse
        }
        let records = try await fetchCoordinatorNodeDirectory(
            request: ListFederationNodesRequest(
                mode: configuration.federation.mode,
                federationName: configuration.federation.name,
                onlyHealthy: true,
                maxStalenessSeconds: configuration.coordinatorDirectoryMaxStalenessSeconds,
                requireSignedSnapshot: true
            )
        )
        guard let record = records.first(where: {
            endpointKey($0.endpoint) == endpointKey(destination)
        }) else {
            throw RelayNetworkError.invalidResponse
        }
        return record
    }

    private func isAuthenticatedFederationMember(
        _ identity: SignedRelayIdentityClaimV2
    ) async throws -> Bool {
        let configuration = configuration
        guard try identity.verifyThrowing(at: Date()),
              identity.claim.relayKind == .standard,
              identity.claim.federationMode == configuration.federation.mode,
              identity.claim.federationName == configuration.federation.name else {
            return false
        }
        if configuration.federation.mode == .manual {
            for endpoint in manualTrustedEndpoints(
                for: identity,
                configuration: configuration
            ) {
                if await liveFederationIdentityMatches(
                    identity,
                    at: endpoint,
                    configuration: configuration,
                    requireSuffix: false
                ) {
                    return self.configuration == configuration
                }
            }
            return false
        }
        if configuration.federation.mode == .curated {
            let admitted = try await isAdmittedNoctwebNamespaceClaim(
                identity,
                configuration: configuration
            )
            return admitted && self.configuration == configuration
        }
        let records = try await fetchCoordinatorNodeDirectory(
            request: ListFederationNodesRequest(
                mode: configuration.federation.mode,
                federationName: configuration.federation.name,
                onlyHealthy: true,
                maxStalenessSeconds: configuration.coordinatorDirectoryMaxStalenessSeconds,
                requireSignedSnapshot: true
            )
        )
        return records.contains { record in
            guard let listedIdentity = record.relayInfo.relayIdentity else {
                return false
            }
            return listedIdentity.claim.relayID == identity.claim.relayID
                && listedIdentity.claim.signingPublicKey
                    == identity.claim.signingPublicKey
                && identity.claim.advertisedEndpoints.contains {
                    endpointKey($0) == endpointKey(record.endpoint)
                }
        }
    }

    private func isValidFederationPeerInfo(
        _ info: RelayInfo,
        endpoint: RelayEndpoint,
        expectedRelayID: RelayIdentityIDV2,
        requiredModule: String,
        allowedKinds: Set<RelayKind>
    ) throws -> Bool {
        let configuration = configuration
        guard allowedKinds.contains(info.kind),
              info.federation.mode == configuration.federation.mode,
              info.federation.name == configuration.federation.name,
              info.protocolCapabilities?.supports(
                  module: requiredModule,
                  version: 1
              ) == true,
              let identity = info.relayIdentity,
              try identity.verifyThrowing(at: Date()),
              identity.claim.relayID == expectedRelayID,
              identity.claim.advertisedEndpoints.contains(where: {
                  endpointKey($0) == endpointKey(endpoint)
              }) else {
            return false
        }
        return true
    }

    private func permitsFederationTransport(_ endpoint: RelayEndpoint) -> Bool {
        permitsFederationTransport(endpoint, configuration: configuration)
    }

    private func permitsFederationTransport(
        _ endpoint: RelayEndpoint,
        configuration: RelayConfiguration
    ) -> Bool {
        if endpoint.useTLS {
            return true
        }
        let host = endpoint.host
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .lowercased()
        if host == "127.0.0.1"
            || host == "::1"
            || host == "localhost" {
            return true
        }
        return configuration.allowPrivateFederationEndpoints
            && PublicRelayEndpointPolicy.permitsPrivate(endpoint)
    }

    private func forwardedRelayErrorResponse(
        _ response: RelayResponse,
        respondingTo request: RelayRequest
    ) -> RelayResponse {
        guard let error = response.error else {
            return .error(
                "Federation peer returned an invalid response.",
                code: .unavailable,
                retryable: true,
                respondingTo: request
            )
        }
        return .error(
            error.message,
            code: error.code,
            retryable: error.retryable,
            respondingTo: request
        )
    }

    private func advertisedIdentityEndpoints(
        configuration: RelayConfiguration
    ) -> [RelayEndpoint] {
        if let advertisedEndpoint = configuration.advertisedEndpoint {
            return [advertisedEndpoint]
        }
        guard var endpoint = localEndpoint else {
            return []
        }
        let host = endpoint.host.trimmingCharacters(in: .whitespacesAndNewlines)
        if host == "0.0.0.0" || host == "::" {
            endpoint.host = "127.0.0.1"
        }
        return [endpoint]
    }

    private func opaqueRouteErrorResponse(
        _ error: Error,
        respondingTo request: RelayRequest
    ) -> RelayResponse {
        if let error = error as? OpaqueRouteRelayStoreV2Error {
            switch error {
            case .routeNotFound:
                return .error("Opaque route is unavailable", code: .notFound, respondingTo: request)
            case .invalidRequest:
                return .error("Invalid opaque route request", respondingTo: request)
            case .invalidCursor:
                return .error("Invalid opaque route cursor", respondingTo: request)
            case .cursorExpired:
                return .error("Opaque route cursor expired", code: .conflict, respondingTo: request)
            case .cursorAheadOfRoute:
                return .error("Opaque route cursor is ahead of the route", code: .conflict, respondingTo: request)
            case .packetIdentifierConflict:
                return .error("Opaque route packet identifier conflict", code: .conflict, respondingTo: request)
            case .requestIdentifierConflict:
                return .error("Opaque route request identifier conflict", code: .conflict, respondingTo: request)
            case .routeQuotaExceeded:
                return .error("Opaque route quota reached", code: .capacity, respondingTo: request)
            case .routeCapacityExceeded:
                return .error("Opaque route capacity reached", code: .capacity, respondingTo: request)
            case .packetIdentifierLedgerExhausted:
                return .error("Opaque route packet ledger exhausted", code: .capacity, respondingTo: request)
            case .requestReceiptLedgerExhausted:
                return .error("Opaque route request ledger exhausted", code: .capacity, respondingTo: request)
            case .sequenceExhausted:
                return .error("Opaque route sequence exhausted", code: .capacity, respondingTo: request)
            case .invalidSnapshot:
                return .error("Invalid opaque route state snapshot", respondingTo: request)
            }
        }
        if let error = error as? OpaqueRouteV2Error {
            switch error {
            case .confidentialTransportRequired:
                return .error("Opaque routes require confidential transport", respondingTo: request)
            case .invalidAuthorization, .authorizationExpired, .authorizationReplay:
                return .error("Opaque route authorization failed", code: .authenticationRequired, respondingTo: request)
            case .routeExpired, .routeTornDown:
                return .error("Opaque route is unavailable", code: .notFound, respondingTo: request)
            case .routeAlreadyExists, .idempotencyConflict:
                return .error("Opaque route idempotency conflict", code: .conflict, respondingTo: request)
            case .staleTransition, .transitionOutOfOrder, .transitionFork:
                return .error("Opaque route transition rejected", code: .conflict, respondingTo: request)
            case .renewalSequenceExhausted:
                return .error("Opaque route renewal sequence exhausted", code: .capacity, respondingTo: request)
            case .authorizationLedgerExhausted:
                return .error("Opaque route authorization ledger exhausted", code: .capacity, respondingTo: request)
            case .invalidRouteIdentifier, .invalidCredential, .invalidIdempotencyKey,
                 .invalidPolicy, .invalidLease, .invalidRequest, .routeMismatch:
                return .error("Invalid opaque route request", respondingTo: request)
            }
        }
        return .error("Opaque route storage is unavailable", code: .unavailable, retryable: true, respondingTo: request)
    }

    private func durableOpaqueRouteResponse(
        _ body: RelaySuccessBody,
        respondingTo request: RelayRequest
    ) async throws -> RelayResponse {
        if let onOpaqueRouteStateSnapshot {
            try await onOpaqueRouteStateSnapshot(try await opaqueRouteStore.snapshot())
        }
        return .success(body, respondingTo: request)
    }

    private func relayStoreErrorResponse(
        _ error: RelayStoreError,
        respondingTo request: RelayRequest
    ) -> RelayResponse {
        switch error {
        case .invalidRendezvousRoute:
            return .error("Invalid rendezvous transport request", respondingTo: request)
        case .rendezvousRouteUnavailable:
            return .error("Rendezvous route is unavailable", code: .notFound, respondingTo: request)
        case .rendezvousRegistrationConflict:
            return .error("Rendezvous route registration conflicts with stored state", code: .conflict, respondingTo: request)
        case .rendezvousCapacityReached:
            return .error("Rendezvous transport capacity reached", code: .capacity, respondingTo: request)
        case .rendezvousFrameConflict:
            return .error("Rendezvous frame conflicts with stored state", code: .conflict, respondingTo: request)
        case .rendezvousSequenceGap:
            return .error("Rendezvous lane sequence is not contiguous", code: .conflict, respondingTo: request)
        case .rendezvousQuotaReached:
            return .error("Rendezvous lane quota reached", code: .capacity, respondingTo: request)
        case .relayCapacityExceeded:
            return .error("Relay storage capacity reached", code: .capacity, respondingTo: request)
        case .invalidChunkIndex:
            return .error("Invalid chunk index", respondingTo: request)
        case .invalidAttachmentPayload:
            return .error("Invalid attachment payload", respondingTo: request)
        case .invalidAttachmentIdempotency:
            return .error("Invalid attachment idempotency key", respondingTo: request)
        case .attachmentConflict:
            return .error(
                "Attachment coordinate conflicts with stored state",
                code: .conflict,
                respondingTo: request
            )
        }
    }

    private func realtimeRelayErrorResponse(
        _ error: Error,
        respondingTo request: RelayRequest
    ) -> RelayResponse {
        guard let error = error as? RealtimeRelayRuntimeError else {
            return .error("Realtime relay storage is unavailable", code: .unavailable, retryable: true, respondingTo: request)
        }
        switch error {
        case .invalidRequest, .invalidCursor:
            return .error("Invalid realtime relay request", respondingTo: request)
        case .unauthorized:
            return .error("Realtime relay capability rejected", code: .authenticationRequired, respondingTo: request)
        case .unavailable, .expired:
            return .error("Realtime relay resource is unavailable", code: .notFound, respondingTo: request)
        case .conflict:
            return .error("Realtime relay idempotency conflict", code: .conflict, respondingTo: request)
        case .capacity:
            return .error("Realtime relay capacity reached", code: .capacity, respondingTo: request)
        }
    }

    private func requiresAuthentication(for binding: RelayOperationBinding) -> Bool {
        if binding.module == .noctwebData {
            return binding.method == .create || binding.method == .register
        }
        if binding.module == .core
            || (binding.module == .federation
                && [
                    .register,
                    .list,
                    .namespace,
                    .claim,
                    .rotate,
                    .release
                ].contains(binding.method)) {
            return false
        }
        // Relay-to-relay delivery is authenticated by a short-lived signed
        // source claim plus federation membership, not by a shared operator
        // password. Client-originated `.forward` remains password protected.
        if binding.module == .federationForward,
           binding.method == .deliver {
            return false
        }
        return true
    }

    private func isCoordinatorDirectoryRequest(_ binding: RelayOperationBinding) -> Bool {
        binding.module == .core
            || (binding.module == .federation
                && [
                    .register,
                    .list,
                    .namespace,
                    .claim,
                    .rotate,
                    .release
                ].contains(binding.method))
    }

    private func validateAuthentication(
        token: String?,
        binding: RelayOperationBinding
    ) -> String? {
        let expected = configuration.accessPassword?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        guard !expected.isEmpty else {
            return binding.module == .noctwebData
                ? "Noctweb allocation is disabled until an operator password is configured."
                : nil
        }
        guard expected.utf8.count <= 4_096,
              let token,
              token.utf8.count <= 4_096 else {
            return "Unauthorized: relay password is required."
        }
        let provided = token.trimmingCharacters(in: .whitespacesAndNewlines)
        guard secureCompare(provided, expected) else {
            return "Unauthorized: relay password is required."
        }
        return nil
    }

    private func validateCoordinatorRegistrationAuthentication(token: String?) -> String? {
        let expected = configuration.coordinatorRegistrationToken?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        if expected.isEmpty, configuration.federation.mode == .curated {
            return "Coordinator configuration error: curated registration requires a token."
        }
        guard !expected.isEmpty else {
            return nil
        }
        guard expected.utf8.count <= 4_096,
              let token,
              token.utf8.count <= 4_096 else {
            return "Unauthorized: coordinator registration token is required."
        }
        let provided = token.trimmingCharacters(in: .whitespacesAndNewlines)
        guard secureCompare(provided, expected) else {
            return "Unauthorized: coordinator registration token is required."
        }
        return nil
    }

    private func normalizedFederationSourceKey(_ value: String?) -> String {
        let trimmed = value?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() ?? ""
        return trimmed.isEmpty ? "unknown" : trimmed
    }

    private func endpointSourceKey(_ endpoint: NWEndpoint?) -> String? {
        guard let endpoint else { return nil }
        switch endpoint {
        case .hostPort(let host, _):
            return String(describing: host).lowercased()
        case .service(let name, let type, let domain, _):
            return "service:\(name.lowercased()):\(type.lowercased()):\(domain.lowercased())"
        case .unix(let path):
            return "unix:\(path)"
        default:
            return String(describing: endpoint).lowercased()
        }
    }

    private func isLiteralLoopbackSource(_ source: String?) -> Bool {
        source == "127.0.0.1" || source == "::1" || source == "0:0:0:0:0:0:0:1"
    }

    private func validateFederationRegistrationReachability(
        _ registration: FederationNodeRegistrationRequest
    ) async throws -> String? {
        guard registration.relayInfo.federation.mode == configuration.federation.mode else {
            return "Coordinator registration rejected: node federation mode differs from coordinator policy."
        }
        if configuration.federation.mode == .manual {
            return "Manual federation does not accept relay registration; configure peers explicitly."
        }
        if let coordinatorName = configuration.federation.name?.trimmingCharacters(in: .whitespacesAndNewlines),
           !coordinatorName.isEmpty,
           registration.relayInfo.federation.name != coordinatorName {
            return "Coordinator registration rejected: node federation name differs from coordinator policy."
        }
        if configuration.federation.mode == .open,
           !configuration.allowPrivateFederationEndpoints,
           (!registration.endpoint.useTLS || !PublicRelayEndpointPolicy.permits(registration.endpoint)) {
            return "Coordinator registration rejected: open-federation endpoint must use TLS and be publicly routable."
        }
        guard let registrationIdentity = registration.relayInfo.relayIdentity else {
            return "Coordinator registration rejected: relay identity is missing."
        }
        guard let info = try await fetchRelayInfo(endpoint: registration.endpoint) else {
            return "Coordinator registration rejected: endpoint is unreachable or did not return relay info."
        }
        guard info.federation.mode == registration.relayInfo.federation.mode else {
            return "Coordinator registration rejected: federation mode mismatch."
        }
        if let expectedName = registration.relayInfo.federation.name?.trimmingCharacters(in: .whitespacesAndNewlines),
           !expectedName.isEmpty,
           info.federation.name != expectedName {
            return "Coordinator registration rejected: federation name mismatch."
        }
        guard let liveIdentity = info.relayIdentity,
              try liveIdentity.verifyThrowing(at: info.advertisedAt),
              liveIdentity.claim.relayID == registrationIdentity.claim.relayID,
              liveIdentity.claim.signingPublicKey
                == registrationIdentity.claim.signingPublicKey,
              liveIdentity.claim.advertisedEndpoints.contains(where: {
                  endpointKey($0) == endpointKey(registration.endpoint)
              }) else {
            return "Coordinator registration rejected: live relay identity differs from the submitted identity."
        }
        return nil
    }

    private func validateFederationRegistrationIdentity(
        _ registration: FederationNodeRegistrationRequest
    ) -> String? {
        guard let identity = registration.relayInfo.relayIdentity,
              (try? identity.verifyThrowing(
                  at: registration.relayInfo.advertisedAt
              )) == true,
              identity.claim.advertisedEndpoints.contains(where: {
                  endpointKey($0) == endpointKey(registration.endpoint)
              }) else {
            return "Coordinator registration rejected: relay identity is missing, invalid, or does not bind the advertised endpoint."
        }
        guard identity.claim.noctwebSuffix != nil else {
            return "Coordinator registration rejected: federated relays must advertise an authenticated Noctweb suffix."
        }
        return nil
    }

    private func secureCompare(_ lhs: String, _ rhs: String) -> Bool {
        let lhsBytes = Array(lhs.utf8)
        let rhsBytes = Array(rhs.utf8)
        var difference = lhsBytes.count ^ rhsBytes.count
        for index in 0..<max(lhsBytes.count, rhsBytes.count) {
            let left = index < lhsBytes.count ? lhsBytes[index] : 0
            let right = index < rhsBytes.count ? rhsBytes[index] : 0
            difference |= Int(left ^ right)
        }
        return difference == 0
    }

    private func coordinatorEndpoints() -> [RelayEndpoint] {
        let endpoints = configuration.federation.mode == .manual
            ? configuration.federationAllowList
            : configuration.federationCoordinatorEndpoints ?? []
        var seen = Set<String>()
        return endpoints.filter { endpoint in
            !endpoint.host.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                && seen.insert(endpointKey(endpoint)).inserted
        }
    }

    private func coordinatorHeartbeatInterval() -> TimeInterval {
        let configured = configuration.coordinatorHeartbeatSeconds ?? 45
        return TimeInterval(max(15, configured))
    }

    private func effectiveAdvertisedEndpoint() -> RelayEndpoint? {
        if let explicit = configuration.advertisedEndpoint {
            return explicit
        }
        guard let local = localEndpoint else {
            return nil
        }
        let host = local.host.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if host.isEmpty || host == "0.0.0.0" || host == "::" {
            return nil
        }
        return local
    }

    private func startCoordinatorHeartbeatLoopIfNeeded() {
        guard listener != nil else {
            return
        }
        coordinatorHeartbeatTaskLock.lock()
        defer { coordinatorHeartbeatTaskLock.unlock() }
        coordinatorHeartbeatTask?.cancel()
        coordinatorHeartbeatTask = nil
        guard configuration.kind != .coordinator else {
            return
        }
        guard !coordinatorEndpoints().isEmpty else {
            return
        }
        coordinatorHeartbeatTask = launchOperation { [weak self] in
            guard let self else { return }
            while !Task.isCancelled {
                await self.activateConfiguredNoctwebNamespace()
                do {
                    let mode = self.configuration.federation.mode
                    if mode == .manual {
                        _ = try await self.fetchCoordinatorNodeDirectory(
                            request: ListFederationNodesRequest(
                                mode: mode,
                                federationName: self.configuration.federation.name,
                                onlyHealthy: true,
                                maxStalenessSeconds: self.configuration.coordinatorDirectoryMaxStalenessSeconds,
                                requireSignedSnapshot: false
                            )
                        )
                    } else {
                        try await self.sendCoordinatorHeartbeat()
                    }
                    if mode == .open {
                        _ = try? await self.fetchCoordinatorNodeDirectory(
                            request: ListFederationNodesRequest(
                                mode: mode,
                                federationName: self.configuration.federation.name,
                                onlyHealthy: true,
                                maxStalenessSeconds: self.configuration.coordinatorDirectoryMaxStalenessSeconds,
                                requireSignedSnapshot: true
                            )
                        )
                    }
                } catch {
                    self.onEvent?(.error("Coordinator heartbeat failed"))
                }
                let waitNanos = UInt64(self.coordinatorHeartbeatInterval() * 1_000_000_000)
                try? await Task.sleep(nanoseconds: waitNanos)
            }
        }
    }

    private func sendCoordinatorHeartbeat() async throws {
        guard let advertisedEndpoint = effectiveAdvertisedEndpoint() else {
            onEvent?(.error("Coordinator heartbeat skipped: advertised endpoint is not configured."))
            return
        }
        let interval = coordinatorHeartbeatInterval()
        let ttl = max(Int(interval * 3), 60)
        var info = try makeCurrentSignedRelayInfo(at: Date())
        let hints = await advertisedOpenPeers()
        info.knownOpenPeers = hints.isEmpty ? nil : hints
        let request = RelayRequest.registerFederationNode(
            FederationNodeRegistrationRequest(
                endpoint: advertisedEndpoint,
                relayInfo: info,
                ttlSeconds: ttl
            )
        ).withAuthToken(configuration.coordinatorRegistrationToken)
        for coordinator in coordinatorEndpoints() {
            let client = RelayClient(endpoint: coordinator)
            _ = try await client.send(request)
        }
    }

    private func fetchCoordinatorNodeDirectory(request: ListFederationNodesRequest) async throws -> [FederationNodeRecord] {
        let coordinators = coordinatorEndpoints()
        guard !coordinators.isEmpty else {
            return []
        }
        var merged: [String: FederationNodeRecord] = [:]
        var firstError: Error?
        let maxStaleness = max(30, request.maxStalenessSeconds ?? configuration.coordinatorDirectoryMaxStalenessSeconds ?? 300)
        let effectiveRequest = ListFederationNodesRequest(
            mode: request.mode ?? configuration.federation.mode,
            federationName: request.federationName ?? configuration.federation.name,
            onlyHealthy: request.onlyHealthy ?? true,
            maxStalenessSeconds: maxStaleness,
            requireSignedSnapshot: request.requireSignedSnapshot ?? configuration.curatedRequireSignedDirectory
        )
        for coordinator in coordinators {
            do {
                let nodes = try await fetchValidatedCoordinatorNodes(
                    from: coordinator,
                    request: effectiveRequest
                )
                for node in nodes {
                    let key = endpointKey(node.endpoint)
                    if let existing = merged[key] {
                        if node.lastHeartbeatAt > existing.lastHeartbeatAt {
                            merged[key] = node
                        }
                    } else {
                        merged[key] = node
                    }
                }
            } catch {
                if firstError == nil {
                    firstError = error
                }
            }
        }
        let sorted = merged.values.sorted { lhs, rhs in
            if lhs.lastHeartbeatAt != rhs.lastHeartbeatAt {
                return lhs.lastHeartbeatAt > rhs.lastHeartbeatAt
            }
            return lhs.endpoint.host < rhs.endpoint.host
        }
        if sorted.isEmpty, let firstError {
            throw firstError
        }
        setCoordinatorDirectoryCache(sorted)
        return sorted
    }

    private func fetchValidatedCoordinatorNodes(
        from coordinator: RelayEndpoint,
        request: ListFederationNodesRequest
    ) async throws -> [FederationNodeRecord] {
        let client = RelayClient(endpoint: coordinator)
        let infoResponse = try await client.send(.info())
        guard case .relayInfo(let relayInfo)? = infoResponse.successBody else {
            return []
        }
        let advertisedPublicKey = relayInfo.federationDirectoryPublicKey
        let trustedPublicKey = coordinator.directorySigningPublicKey
        if let trustedPublicKey, let advertisedPublicKey, trustedPublicKey != advertisedPublicKey {
            throw RelayNetworkError.invalidResponse
        }
        if request.mode == .manual {
            guard relayInfo.kind == .standard,
                  relayInfo.federation.mode == .manual else {
                throw RelayNetworkError.invalidResponse
            }
            if let expectedName = request.federationName?
                .trimmingCharacters(in: .whitespacesAndNewlines),
               !expectedName.isEmpty,
               relayInfo.federation.name != expectedName {
                throw RelayNetworkError.invalidResponse
            }
            let now = Date()
            let lifetime = min(
                900,
                max(
                    60,
                    request.maxStalenessSeconds
                        ?? configuration.coordinatorDirectoryMaxStalenessSeconds
                        ?? 300
                )
            )
            return [
                FederationNodeRecord(
                    endpoint: coordinator,
                    relayInfo: relayInfo,
                    lastHeartbeatAt: now,
                    expiresAt: now.addingTimeInterval(TimeInterval(lifetime))
                )
            ]
        }
        let response = try await client.send(.listFederationNodes(request))
        guard case .federationNodes(let directory)? = response.successBody else {
            return []
        }
        if request.requireSignedSnapshot == true, trustedPublicKey == nil {
            throw RelayNetworkError.invalidResponse
        }
        return try validatedCoordinatorNodes(
            directory: directory,
            request: request,
            trustedPublicKey: trustedPublicKey
        )
    }

    private func makeCoordinatorDirectorySnapshot(
        nodes: [FederationNodeRecord],
        request: ListFederationNodesRequest
    ) throws -> FederationDirectorySnapshot? {
        guard configuration.kind == .coordinator,
              let privateKey = coordinatorDirectorySigningPrivateKey else {
            return nil
        }
        let issuedAt = Date()
        let maxStaleness = max(30, request.maxStalenessSeconds ?? configuration.coordinatorDirectoryMaxStalenessSeconds ?? 300)
        let validFor = max(30, min(maxStaleness, max(Int(coordinatorHeartbeatInterval() * 2), 60)))
        let unsigned = FederationDirectorySnapshot(
            mode: request.mode ?? configuration.federation.mode,
            federationName: request.federationName ?? configuration.federation.name,
            issuedAt: issuedAt,
            validUntil: issuedAt.addingTimeInterval(TimeInterval(validFor)),
            maxStalenessSeconds: maxStaleness,
            nodes: nodes
        )
        return try FederationDirectorySignature.signedSnapshot(
            from: unsigned,
            privateKeyData: privateKey
        )
    }

    private func validatedCoordinatorNodes(
        directory: FederationNodesResponseBody,
        request: ListFederationNodesRequest,
        trustedPublicKey: Data?
    ) throws -> [FederationNodeRecord] {
        if let snapshot = directory.snapshot {
            if let mode = request.mode, snapshot.mode != mode {
                throw RelayNetworkError.invalidResponse
            }
            if let expectedName = request.federationName?.trimmingCharacters(in: .whitespacesAndNewlines),
               !expectedName.isEmpty,
               snapshot.federationName != expectedName {
                throw RelayNetworkError.invalidResponse
            }
            guard snapshot.validUntil > Date() else {
                throw RelayNetworkError.invalidResponse
            }
            if request.requireSignedSnapshot == true {
                guard let trustedPublicKey,
                      try FederationDirectorySignature.verifyThrowing(
                          snapshot: snapshot,
                          trustedPublicKey: trustedPublicKey
                      ) else {
                    throw RelayNetworkError.invalidResponse
                }
            } else if let trustedPublicKey, snapshot.signature != nil {
                guard try FederationDirectorySignature.verifyThrowing(
                    snapshot: snapshot,
                    trustedPublicKey: trustedPublicKey
                ) else {
                    throw RelayNetworkError.invalidResponse
                }
            }
            return applyFreshnessPolicy(nodes: snapshot.nodes, request: request)
        }
        if request.requireSignedSnapshot == true {
            throw RelayNetworkError.invalidResponse
        }
        return applyFreshnessPolicy(nodes: directory.nodes, request: request)
    }

    private func applyFreshnessPolicy(
        nodes: [FederationNodeRecord],
        request: ListFederationNodesRequest
    ) -> [FederationNodeRecord] {
        let now = Date()
        var filtered = nodes
        if request.onlyHealthy == true {
            filtered = filtered.filter { $0.expiresAt > now }
        }
        if let maxStaleness = request.maxStalenessSeconds, maxStaleness > 0 {
            let cutoff = now.addingTimeInterval(-TimeInterval(maxStaleness))
            filtered = filtered.filter { $0.lastHeartbeatAt >= cutoff }
        }
        return filtered
    }

    private func endpointKey(_ endpoint: RelayEndpoint) -> String {
        "\(endpoint.host.lowercased()):\(endpoint.port):\(endpoint.useTLS ? 1 : 0):\(endpoint.transport.rawValue)"
    }

    // DHT entries are discovery hints only. Never add them to forwarding
    // authorizations or to the list of namespace mutation recipients.
    func advertisedOpenPeers() async -> [RelayEndpoint] {
        var peers = knownOpenFederationPeers()
        let limit = min(256, configuration.relayPeerExchangeLimit ?? 12)
        guard let policy = openFederationDHTConfiguration(), policy.requirePublicEndpoint,
              peers.count < limit else { return peers }
        let records = await store.listOpenFederationDHTRecords(configuration: policy, limit: nil)
        guard policy == openFederationDHTConfiguration() else { return [] }
        let local = effectiveAdvertisedEndpoint()
        for record in records where record.endpoint != local && !peers.contains(record.endpoint) {
            guard record.endpoint.useTLS,
                  record.relaySigningPublicKey != relayIdentityKeyMaterial?.signingPublicKey else { continue }
            peers.append(record.endpoint)
            if peers.count >= limit { break }
        }
        return peers
    }

    /// Announce to a shared bootstrap and a bounded sample of verified peers.
    /// No operator credentials are forwarded. Call periodically while running.
    public func refreshOpenDiscovery(bootstrap: RelayEndpoint?) async throws -> Int {
        try await refreshOpenDiscovery(bootstrap: bootstrap) { endpoint, request in
            try await RelayClient(endpoint: endpoint).send(request, timeout: 5)
        }
    }

    func refreshOpenDiscovery(
        bootstrap: RelayEndpoint?,
        query: (RelayEndpoint, RelayRequest) async throws -> RelayResponse
    ) async throws -> Int {
        guard let policy = openFederationDHTConfiguration(), policy.requirePublicEndpoint,
              configuration.kind == .standard, let local = effectiveAdvertisedEndpoint(),
              local.useTLS, PublicRelayEndpointPolicy.permits(local) else {
            throw OpenFederationDHTDiscoveryError.disabled
        }
        func checkActive() throws {
            try Task.checkCancellation()
            guard !workRegistry.isRetired, policy == openFederationDHTConfiguration(),
                  local == effectiveAdvertisedEndpoint() else { throw CancellationError() }
        }
        try checkActive()
        let identity = try requiredRelayIdentityKeyMaterial()
        let key = try RelayIdentityV2.signingAlgorithm.importKeyPair(
            privateKeyData: identity.signingPrivateKey, publicKeyData: identity.signingPublicKey
        )
        let record = try OpenFederationDHTRecord.signed(
            endpoint: local, federationName: policy.federationName, signingKey: key,
            issuedAt: Date(timeIntervalSince1970: Date().timeIntervalSince1970.rounded(.down))
        )
        let cached = await store.listOpenFederationDHTRecords(configuration: policy, limit: nil)
        let candidates = [bootstrap].compactMap { $0 } + cached.shuffled().compactMap {
            $0.relayIdentityDigest == record.relayIdentityDigest ? nil : $0.endpoint
        }
        let limit = min(12, policy.maxQueryRecords)
        var visited = Set<String>()
        var completed = 0
        for peer in candidates {
            try checkActive()
            guard visited.count < 4 else { break }
            guard peer != local, peer.useTLS, peer.transport == .http,
                  visited.insert(endpointKey(peer)).inserted, PublicRelayEndpointPolicy.permits(peer) else { continue }
            let publish = RelayRequest.publishOpenFederationDHTRecord(.init(namespace: record.namespace, record: record))
            let list = RelayRequest.listOpenFederationDHTRecords(.init(namespace: record.namespace, limit: limit))
            do {
                try checkActive()
                let response = try await query(peer, publish)
                guard response.isResponse(to: publish), case .empty? = response.successBody else { continue }
                try checkActive()
                let reply = try await query(peer, list)
                guard reply.isResponse(to: list), case .dhtRecords(let records)? = reply.successBody,
                      records.count <= limit else { continue }
                try checkActive()
                _ = try await store.ingestOpenFederationDHTRecords(records.filter {
                    $0.relayIdentityDigest != record.relayIdentityDigest && $0.endpoint.useTLS
                }, configuration: policy)
                completed += 1
            } catch { try checkActive() }
        }
        try checkActive()
        guard completed > 0 else { throw OpenFederationDHTDiscoveryError.transportUnavailable }
        return completed
    }

    private func knownOpenFederationPeers() -> [RelayEndpoint] {
        guard configuration.federation.mode == .open,
              configuration.kind != .coordinator else {
            return []
        }
        let limit = max(0, configuration.relayPeerExchangeLimit ?? 12)
        guard limit > 0 else {
            return []
        }
        let selfEndpoint = effectiveAdvertisedEndpoint()
        var seen = Set<String>()
        var peers: [RelayEndpoint] = []
        for node in coordinatorDirectoryCacheSnapshot() {
            guard node.relayInfo.federation.mode == .open,
                  node.relayInfo.kind != .coordinator else {
                continue
            }
            if let selfEndpoint, node.endpoint == selfEndpoint {
                continue
            }
            let key = endpointKey(node.endpoint)
            if seen.contains(key) {
                continue
            }
            seen.insert(key)
            peers.append(node.endpoint)
            if peers.count >= limit {
                break
            }
        }
        return peers
    }

    private func propagateNoctwebNamespaceMutation(
        _ request: RelayRequest
    ) async {
        guard configuration.federation.mode != .solo else {
            return
        }
        var candidates = configuration.federationAllowList
        candidates.append(
            contentsOf: configuration.federationCoordinatorEndpoints ?? []
        )
        candidates.append(contentsOf: knownOpenFederationPeers())
        candidates.append(
            contentsOf: coordinatorDirectoryCacheSnapshot().map(\.endpoint)
        )

        let localKey = effectiveAdvertisedEndpoint().map(endpointKey)
        var seen = Set<String>()
        let endpoints = candidates.filter { endpoint in
            guard permitsFederationTransport(endpoint) else {
                return false
            }
            let key = endpointKey(endpoint)
            return key != localKey && seen.insert(key).inserted
        }
        .prefix(64)

        guard !endpoints.isEmpty else {
            return
        }
        let policy =
            (try? RelayClientPolicy(timeout: 3))
                ?? RelayClientPolicy.default
        await withTaskGroup(of: Void.self) { group in
            for endpoint in endpoints {
                group.addTask {
                    _ = try? await RelayClient(
                        endpoint: endpoint,
                        policy: policy
                    ).send(request)
                }
            }
        }
    }

    private func openFederationDHTConfiguration() -> OpenFederationDHTDiscoveryConfiguration? {
        guard configuration.federation.mode == .open,
              configuration.kind != .coordinator,
              configuration.openFederationDHTEnabled else {
            return nil
        }
        return OpenFederationDHTDiscoveryConfiguration(
            isEnabled: true,
            federationName: configuration.federation.name,
            requirePublicEndpoint: !configuration.allowPrivateFederationEndpoints,
            maxRecords: configuration.openFederationDHTMaxRecords,
            maxRecordsPerHost: configuration.openFederationDHTMaxRecordsPerHost,
            maxQueryRecords: configuration.openFederationDHTMaxQueryRecords
        )
    }

    private func boundedAttachmentTTL(requested: Int?) -> Int {
        let defaultTTL = max(60, configuration.attachmentDefaultTTLSeconds)
        let maxTTL = max(defaultTTL, configuration.attachmentMaxTTLSeconds)
        guard let requested else {
            return defaultTTL
        }
        return min(max(60, requested), maxTTL)
    }

    private func isDestinationAllowedByCoordinator(_ destination: RelayEndpoint) async throws -> Bool {
        let coordinators = coordinatorEndpoints()
        guard !coordinators.isEmpty else {
            return false
        }
        let nodes = try await fetchCoordinatorNodeDirectory(
            request: ListFederationNodesRequest(
                mode: configuration.federation.mode,
                federationName: configuration.federation.name,
                onlyHealthy: true,
                maxStalenessSeconds: configuration.coordinatorDirectoryMaxStalenessSeconds,
                requireSignedSnapshot: configuration.curatedRequireSignedDirectory
            )
        )
        return nodes.contains(where: { $0.endpoint == destination })
    }

    private func destinationSeenByCoordinatorCount(
        _ destination: RelayEndpoint,
        request: ListFederationNodesRequest
    ) async throws -> Int {
        let coordinators = coordinatorEndpoints()
        guard !coordinators.isEmpty else {
            return 0
        }
        var count = 0
        var firstError: Error?
        for coordinator in coordinators {
            do {
                let nodes = try await fetchValidatedCoordinatorNodes(from: coordinator, request: request)
                if nodes.contains(where: { $0.endpoint == destination }) {
                    count += 1
                }
            } catch {
                if firstError == nil {
                    firstError = error
                }
            }
        }
        if count == 0, let firstError {
            throw firstError
        }
        return count
    }

    private func fetchRelayInfo(endpoint: RelayEndpoint) async throws -> RelayInfo? {
        let client = RelayClient(endpoint: endpoint)
        let response = try await client.send(.info())
        guard case .relayInfo(let info)? = response.successBody else {
            return nil
        }
        return info
    }

    private func setCoordinatorDirectoryCache(_ nodes: [FederationNodeRecord]) {
        coordinatorDirectoryCacheLock.lock()
        coordinatorDirectoryCache = nodes
        coordinatorDirectoryCacheLock.unlock()
    }

    private func coordinatorDirectoryCacheSnapshot() -> [FederationNodeRecord] {
        coordinatorDirectoryCacheLock.lock()
        defer { coordinatorDirectoryCacheLock.unlock() }
        return coordinatorDirectoryCache
    }
}

private enum NamespaceAdmissionError: Error {
    case busy
}

struct NoctwebNamespacePolicyChanged: Error {}

final class NoctwebNamespacePolicyGate: @unchecked Sendable {
    private let lock = NSLock()
    private var value: RelayConfiguration

    init(_ configuration: RelayConfiguration) {
        value = configuration
    }

    func snapshot() -> RelayConfiguration {
        lock.lock()
        defer { lock.unlock() }
        return value
    }

    func replace(with configuration: RelayConfiguration) {
        lock.lock()
        value = configuration
        lock.unlock()
    }

    func mutate(_ body: (inout RelayConfiguration) -> Void) {
        lock.lock()
        defer { lock.unlock() }
        body(&value)
    }

    /// Hold the policy lock only across a synchronous ledger mutation.
    /// A public configuration update then linearizes before or after the write.
    func withUnchanged<T>(
        _ expected: RelayConfiguration,
        perform body: () throws -> T
    ) throws -> T {
        lock.lock()
        defer { lock.unlock() }
        guard value == expected else {
            throw NoctwebNamespacePolicyChanged()
        }
        return try body()
    }
}

private struct CuratedMemberIdentityKey: Hashable {
    let signingPublicKey: Data
    let suffix: NoctwebRelaySuffixV1?
    let kind: RelayKind
}

private actor NoctwebNamespaceRuntimeV2 {
    private var ledger: NoctwebNamespaceLedgerV2

    init() {
        ledger = NoctwebNamespaceLedgerV2()
    }

    func claim(
        _ identity: SignedRelayIdentityClaimV2,
        now: Date = Date()
    ) throws -> NoctwebNamespaceRecordV2 {
        try ledger.claim(identity, now: now)
        guard let suffix = identity.claim.noctwebSuffix,
              let record = ledger.record(for: suffix) else {
            throw NoctwebNamespaceLedgerErrorV2.invalidClaim
        }
        return record
    }

    func claim(
        _ identity: SignedRelayIdentityClaimV2,
        ifConfigurationUnchanged configuration: RelayConfiguration,
        gate: NoctwebNamespacePolicyGate,
        now: Date = Date()
    ) throws -> NoctwebNamespaceRecordV2 {
        try gate.withUnchanged(configuration) {
            try claim(identity, now: now)
        }
    }

    func rotate(
        _ rotation: RelayIdentityRotationV2,
        to newIdentity: SignedRelayIdentityClaimV2,
        now: Date = Date()
    ) throws -> NoctwebNamespaceRecordV2 {
        try ledger.rotate(rotation, to: newIdentity, now: now)
        guard let suffix = newIdentity.claim.noctwebSuffix,
              let record = ledger.record(for: suffix) else {
            throw NoctwebNamespaceLedgerErrorV2.invalidRotation
        }
        return record
    }

    func rotate(
        _ rotation: RelayIdentityRotationV2,
        to newIdentity: SignedRelayIdentityClaimV2,
        ifConfigurationUnchanged configuration: RelayConfiguration,
        gate: NoctwebNamespacePolicyGate,
        now: Date = Date()
    ) throws -> NoctwebNamespaceRecordV2 {
        try gate.withUnchanged(configuration) {
            try rotate(rotation, to: newIdentity, now: now)
        }
    }

    func release(
        _ release: NoctwebNamespaceReleaseV2,
        now: Date = Date()
    ) throws -> NoctwebNamespaceRecordV2 {
        try ledger.release(release, now: now)
        guard let record = ledger.record(for: release.suffix) else {
            throw NoctwebNamespaceLedgerErrorV2.invalidRelease
        }
        return record
    }

    func records() -> [NoctwebNamespaceRecordV2] {
        ledger.records
    }

    func record(
        for suffix: NoctwebRelaySuffixV1
    ) -> NoctwebNamespaceRecordV2? {
        ledger.record(for: suffix)
    }

    func restore(_ records: [NoctwebNamespaceRecordV2]) throws {
        ledger = try NoctwebNamespaceLedgerV2(records: records)
    }
}

enum RelayHTTPSecurityHeaders {
    static let fields: [(name: String, value: String)] = [
        ("Cache-Control", "no-store"),
        ("Pragma", "no-cache"),
        ("X-Content-Type-Options", "nosniff"),
        ("X-Frame-Options", "DENY"),
        ("Referrer-Policy", "no-referrer"),
        ("Cross-Origin-Resource-Policy", "same-origin"),
        ("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; base-uri 'none'"),
        ("Permissions-Policy", "camera=(), microphone=(), geolocation=(), interest-cohort=()")
    ]

    static func append(to lines: inout [String]) {
        for field in fields {
            lines.append("\(field.name): \(field.value)")
        }
    }
}

actor RelayRequestRateLimiter {
    private let maxRequests: Int
    private let windowSeconds: TimeInterval
    private let maxSources: Int
    private var attemptsBySource: [String: [Date]] = [:]

    init(maxRequests: Int = 240, windowSeconds: TimeInterval = 60, maxSources: Int = 10_000) {
        self.maxRequests = max(1, maxRequests)
        self.windowSeconds = max(1, windowSeconds)
        self.maxSources = max(1, maxSources)
    }

    func allow(sourceKey: String, now: Date = Date()) -> Bool {
        let source = normalized(sourceKey)
        let cutoff = now.addingTimeInterval(-windowSeconds)
        attemptsBySource = attemptsBySource.compactMapValues { attempts in
            let filtered = attempts.filter { $0 >= cutoff }
            return filtered.isEmpty ? nil : filtered
        }

        var attempts = attemptsBySource[source, default: []]
        guard attempts.count < maxRequests else {
            attemptsBySource[source] = attempts
            return false
        }
        if attemptsBySource[source] == nil,
           attemptsBySource.count >= maxSources,
           let oldestSource = attemptsBySource.min(by: {
               ($0.value.first ?? now) < ($1.value.first ?? now)
           })?.key {
            attemptsBySource.removeValue(forKey: oldestSource)
        }
        attempts.append(now)
        attemptsBySource[source] = attempts
        return true
    }

    private func normalized(_ value: String) -> String {
        let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return trimmed.isEmpty ? "unknown" : trimmed
    }
}

/// Registration and retirement share one lock: a racing accept either belongs
/// to the drain set or is canceled before its operation can run.
final class RelayServerWorkRegistry: @unchecked Sendable {
    private let lock = NSLock()
    private var retired = false
    private var work: [UUID: (Task<Void, Never>, NWConnection?)] = [:]

    var isRetired: Bool { lock.lock(); defer { lock.unlock() }; return retired }

    func launch(connection: NWConnection?, _ body: @escaping () async -> Void) -> Task<Void, Never> {
        lock.lock()
        defer { lock.unlock() }
        guard !retired else {
            connection?.cancel()
            return Task {}
        }
        let id = UUID()
        let task = Task { [self] in
            defer { remove(id) }
            guard !Task.isCancelled else { return }
            await body()
        }
        work[id] = (task, connection)
        return task
    }

    private func remove(_ id: UUID) { lock.lock(); defer { lock.unlock() }; work[id] = nil }

    func retire() -> [Task<Void, Never>] {
        lock.lock()
        retired = true
        let pending = Array(work.values)
        lock.unlock()
        for (task, connection) in pending { task.cancel(); connection?.cancel() }
        return pending.map { $0.0 }
    }
}
