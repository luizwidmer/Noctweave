import Foundation
@preconcurrency import NIOCore
import NIOPosix
@preconcurrency import NIOHTTP1
@preconcurrency import NIOWebSocket
@preconcurrency import NIOFoundationCompat
@preconcurrency import NIOConcurrencyHelpers

private let defaultRelayRequestLimit = 512 * 1024
private let absoluteRelayRequestLimit = 8 * 1024 * 1024

private func boundedRelayRequestLimit(_ configured: Int?) -> Int {
    min(max(1_024, configured ?? defaultRelayRequestLimit), absoluteRelayRequestLimit)
}

func makeHTTPRelayBridgeBootstrap(
    group: EventLoopGroup,
    forwarder: LocalRelayForwarder,
    store: RelayStore,
    maxMessageBytes: Int?,
    publisherSurface: NoctwebPublisherSurface? = nil,
    relayConfigurationStore: RelayConfigurationStore? = nil,
    trustedLocalContainerBridge: Bool = false
) -> ServerBootstrap {
    ServerBootstrap(group: group)
        .serverChannelOption(ChannelOptions.backlog, value: 256)
        .serverChannelOption(ChannelOptions.socketOption(.so_reuseaddr), value: 1)
        .childChannelInitializer { channel in
            let upgrader = NIOWebSocketServerUpgrader(
                maxFrameSize: boundedRelayRequestLimit(maxMessageBytes),
                shouldUpgrade: { channel, head in
                    guard head.method == .GET else {
                        return channel.eventLoop.makeFailedFuture(NIOWebSocketUpgradeError.invalidUpgradeHeader)
                    }
                    let path = head.uri.split(separator: "?", maxSplits: 1).first.map(String.init) ?? head.uri
                    guard path == "/relay" else {
                        return channel.eventLoop.makeFailedFuture(NIOWebSocketUpgradeError.invalidUpgradeHeader)
                    }
                    let configuration = relayConfigurationStore?.snapshot()
                    guard relayBrowserOriginIsPermitted(
                        headers: head.headers,
                        directSource: channel.remoteAddress?.ipAddress ?? "",
                        trustedReverseProxyTLS: configuration?.trustedReverseProxyTLS == true,
                        trustedLocalContainerBridge: trustedLocalContainerBridge
                    ) else {
                        return channel.eventLoop.makeFailedFuture(NIOWebSocketUpgradeError.invalidUpgradeHeader)
                    }
                    return channel.eventLoop.makeSucceededFuture([:])
                },
                upgradePipelineHandler: { channel, head in
                    channel.pipeline.addHandler(
                        WebSocketRelayHandler(
                            forwarder: forwarder,
                            store: store,
                            sourceKey: relayHTTPSourceKey(
                                address: channel.remoteAddress,
                                headers: head.headers,
                                trustForwardedHeaders: relayConfigurationStore?
                                    .snapshot().trustedReverseProxyTLS == true
                            ),
                            maxMessageBytes: maxMessageBytes,
                            directSource: channel.remoteAddress?.ipAddress ?? "",
                            relayConfigurationStore: relayConfigurationStore,
                            trustedLocalContainerBridge: trustedLocalContainerBridge
                        )
                    )
                }
            )

            let httpHandler = HTTPRelayHandler(
                forwarder: forwarder,
                store: store,
                maxMessageBytes: maxMessageBytes,
                publisherSurface: publisherSurface,
                relayConfigurationStore: relayConfigurationStore,
                trustedLocalContainerBridge: trustedLocalContainerBridge
            )
            let upgradeConfig = NIOHTTPServerUpgradeConfiguration(
                upgraders: [upgrader],
                completionHandler: { context in
                    context.pipeline.removeHandler(httpHandler, promise: nil)
                }
            )
            return channel.pipeline.configureHTTPServerPipeline(withServerUpgrade: upgradeConfig).flatMap {
                channel.pipeline.addHandler(httpHandler)
            }
        }
        .childChannelOption(ChannelOptions.socketOption(.so_reuseaddr), value: 1)
        .childChannelOption(ChannelOptions.maxMessagesPerRead, value: 16)
        .childChannelOption(ChannelOptions.recvAllocator, value: AdaptiveRecvByteBufferAllocator())
}

final class LocalRelayForwarder {
    private let relayHost: String
    private let relayPort: Int
    private let maxLineBytes: Int?
    private let requestTimeoutSeconds: Int

    init(relayHost: String, relayPort: Int, maxLineBytes: Int?, requestTimeoutSeconds: Int) {
        self.relayHost = relayHost
        self.relayPort = relayPort
        self.maxLineBytes = maxLineBytes
        self.requestTimeoutSeconds = max(1, requestTimeoutSeconds)
    }

    func forward(_ payload: Data, on eventLoop: EventLoop) -> EventLoopFuture<Data> {
        let promise = eventLoop.makePromise(of: Data.self)
        let completion = ForwardDataCompletion()
        let timeoutTask = eventLoop.scheduleTask(in: .seconds(Int64(requestTimeoutSeconds))) {
            completion.resolve(promise, .failure(RelayBridgeTimeoutError()))
        }
        promise.futureResult.whenComplete { _ in
            timeoutTask.cancel()
        }

        let bootstrap = ClientBootstrap(group: eventLoop)
            .connectTimeout(.seconds(Int64(requestTimeoutSeconds)))
            .channelInitializer { channel in
                channel.pipeline.addHandler(LineFrameHandler(maxLength: self.maxLineBytes)).flatMap {
                    channel.pipeline.addHandler(
                        RelayBridgeForwardingHandler(
                            requestData: payload,
                            promise: promise,
                            completion: completion
                        )
                    )
                }
            }
        bootstrap.connect(host: relayHost, port: relayPort).whenComplete { result in
            switch result {
            case .success(let channel):
                promise.futureResult.whenComplete { _ in
                    channel.close(promise: nil)
                }
            case .failure(let error):
                completion.resolve(promise, .failure(error))
            }
        }
        return promise.futureResult
    }
}

private struct RelayBridgeTimeoutError: LocalizedError {
    var errorDescription: String? { "Relay bridge request timed out." }
}

private func encodedRelayError(
    for request: RelayRequest,
    message: String,
    code: RelayErrorCode,
    retryable: Bool
) -> Data {
    (try? RelayCodec.encoder().encode(
        RelayResponse.error(message, code: code, retryable: retryable, respondingTo: request)
    )) ?? Data()
}

private final class HTTPRelayHandler: ChannelInboundHandler, RemovableChannelHandler, @unchecked Sendable {
    typealias InboundIn = HTTPServerRequestPart
    typealias OutboundOut = HTTPServerResponsePart

    private let forwarder: LocalRelayForwarder
    private let store: RelayStore
    private let maxMessageBytes: Int
    private let publisherSurface: NoctwebPublisherSurface?
    private let relayConfigurationStore: RelayConfigurationStore?
    private let trustedLocalContainerBridge: Bool
    private var requestHead: HTTPRequestHead?
    private var requestBody = ByteBuffer()
    private var isRejected = false

    init(
        forwarder: LocalRelayForwarder,
        store: RelayStore,
        maxMessageBytes: Int?,
        publisherSurface: NoctwebPublisherSurface?,
        relayConfigurationStore: RelayConfigurationStore?,
        trustedLocalContainerBridge: Bool
    ) {
        self.forwarder = forwarder
        self.store = store
        self.maxMessageBytes = boundedRelayRequestLimit(maxMessageBytes)
        self.publisherSurface = publisherSurface
        self.relayConfigurationStore = relayConfigurationStore
        self.trustedLocalContainerBridge = trustedLocalContainerBridge
    }

    func channelRead(context: ChannelHandlerContext, data: NIOAny) {
        switch unwrapInboundIn(data) {
        case .head(let head):
            requestHead = head
            requestBody.clear()
            isRejected = false
            let declaredLengths = head.headers["Content-Length"]
            if declaredLengths.count > 1 || declaredLengths.contains(where: { value in
                guard let parsed = Int(value), parsed >= 0 else { return true }
                return parsed > maxMessageBytes
            }) {
                isRejected = true
                sendHTTPResponse(
                    status: declaredLengths.count > 1 ? .badRequest : .payloadTooLarge,
                    body: Data(#"{"error":"Invalid or oversized payload"}"#.utf8),
                    context: context
                )
            }
        case .body(var body):
            guard !isRejected else { return }
            requestBody.writeBuffer(&body)
            if requestBody.readableBytes > maxMessageBytes {
                isRejected = true
                sendHTTPResponse(
                    status: .payloadTooLarge,
                    body: Data(#"{"error":"Payload too large"}"#.utf8),
                    context: context
                )
            }
        case .end:
            guard !isRejected else { return }
            guard let head = requestHead else {
                sendHTTPResponse(status: .badRequest, body: Data(), context: context)
                return
            }
            handleRequest(head: head, context: context)
        }
    }

    private func handleRequest(head: HTTPRequestHead, context: ChannelHandlerContext) {
        let path = head.uri.split(separator: "?", maxSplits: 1).first.map(String.init) ?? head.uri
        let confidentialTransport = noctwebPublisherTransportIsPermitted(
            directSource: context.channel.remoteAddress?.ipAddress ?? "",
            trustedReverseProxyTLS: relayConfigurationStore?.snapshot().trustedReverseProxyTLS == true,
            trustedLocalContainerBridge: trustedLocalContainerBridge
        )
        if publisherSurface != nil, path == "/noctweb" || path.hasPrefix("/noctweb/") {
            guard confidentialTransport else {
                sendHTTPResponse(
                    status: .forbidden,
                    body: Data(#"{"error":"Noctweb Publisher requires loopback, a trusted local container bridge, or trusted reverse-proxy TLS"}"#.utf8),
                    context: context
                )
                return
            }
            guard let publisherResponse = publisherSurface?.response(
                method: head.method.rawValue,
                uri: head.uri
            ) else {
                sendHTTPResponse(
                    status: .notFound,
                    body: Data(#"{"error":"Not found"}"#.utf8),
                    context: context
                )
                return
            }
            sendPublisherResponse(
                publisherResponse,
                includeBody: head.method != .HEAD,
                context: context
            )
            return
        }
        guard head.method == .POST, path == "/relay" else {
            sendHTTPResponse(status: .notFound, body: Data(#"{"error":"Not found"}"#.utf8), context: context)
            return
        }
        guard relayBrowserOriginIsPermitted(
            headers: head.headers,
            directSource: context.channel.remoteAddress?.ipAddress ?? "",
            trustedReverseProxyTLS: relayConfigurationStore?.snapshot().trustedReverseProxyTLS == true,
            trustedLocalContainerBridge: trustedLocalContainerBridge
        ) else {
            sendHTTPResponse(
                status: .forbidden,
                body: Data(#"{"error":"Cross-origin relay requests are not permitted"}"#.utf8),
                context: context
            )
            return
        }
        guard relayRequestHasJSONContentType(head.headers) else {
            sendHTTPResponse(
                status: .unsupportedMediaType,
                body: Data(#"{"error":"Content-Type must be application/json"}"#.utf8),
                context: context
            )
            return
        }

        let payload = requestBody.readData(length: requestBody.readableBytes) ?? Data()
        let request: RelayRequest
        do {
            request = try RelayCodec.decodeWire(RelayRequest.self, from: payload)
        } catch is RetryableRelayLocalError {
            sendHTTPResponse(
                status: .serviceUnavailable,
                body: Data(#"{"error":"Relay temporarily unavailable","retryable":true}"#.utf8),
                context: context
            )
            return
        } catch {
            print("[relay] malformed HTTP request: \(relayRequestDecodeFailureSummary(error))")
            sendHTTPResponse(
                status: .badRequest,
                body: Data(#"{"error":"Malformed relay request"}"#.utf8),
                context: context
            )
            return
        }
        if !relayRequestIsPermittedOverBridge(
            request,
            directSource: context.channel.remoteAddress?.ipAddress ?? "",
            trustedReverseProxyTLS: relayConfigurationStore?.snapshot().trustedReverseProxyTLS == true,
            trustedLocalContainerBridge: trustedLocalContainerBridge
        ) {
            sendHTTPResponse(
                status: .ok,
                body: encodedRelayError(
                    for: request,
                    message: "Relay capability operations require loopback, a trusted local container bridge, or trusted reverse-proxy TLS",
                    code: .invalidRequest,
                    retryable: false
                ),
                context: context
            )
            return
        }
        let sourceKey = relayHTTPSourceKey(
            address: context.channel.remoteAddress,
            headers: head.headers,
            trustForwardedHeaders: relayConfigurationStore?
                .snapshot().trustedReverseProxyTLS == true
        )
        guard store.allowRelayRequest(sourceKey: sourceKey) else {
            sendHTTPResponse(
                status: .ok,
                body: encodedRelayError(
                    for: request,
                    message: "Rate limit exceeded",
                    code: .rateLimited,
                    retryable: true
                ),
                context: context
            )
            return
        }
        let responseContext = NIOContextBox(context)
        forwarder.forward(payload, on: context.eventLoop).whenComplete { result in
            switch result {
            case .success(let responseData):
                self.sendHTTPResponse(status: .ok, body: responseData, context: responseContext.context)
            case .failure:
                let body = encodedRelayError(
                    for: request,
                    message: "Relay forwarding unavailable",
                    code: .unavailable,
                    retryable: true
                )
                self.sendHTTPResponse(status: .ok, body: body, context: responseContext.context)
                print("[relay] http bridge forward failure")
            }
        }
    }

    private func sendHTTPResponse(status: HTTPResponseStatus, body: Data, context: ChannelHandlerContext) {
        var headers = HTTPHeaders()
        headers.add(name: "Content-Type", value: "application/json")
        headers.add(name: "Content-Length", value: "\(body.count)")
        headers.add(name: "Connection", value: "close")
        HTTPRelaySecurityHeaders.apply(to: &headers)
        let responseHead = HTTPResponseHead(version: .http1_1, status: status, headers: headers)
        context.write(wrapOutboundOut(.head(responseHead)), promise: nil)
        var buffer = context.channel.allocator.buffer(capacity: body.count)
        buffer.writeBytes(body)
        context.write(wrapOutboundOut(.body(.byteBuffer(buffer))), promise: nil)
        let responseContext = NIOContextBox(context)
        context.writeAndFlush(wrapOutboundOut(.end(nil))).whenComplete { _ in
            responseContext.context.close(promise: nil)
        }
    }

    private func sendPublisherResponse(
        _ response: NoctwebPublisherResponse,
        includeBody: Bool,
        context: ChannelHandlerContext
    ) {
        var headers = HTTPHeaders()
        headers.add(name: "Content-Type", value: response.contentType)
        headers.add(name: "Content-Length", value: "\(response.body.count)")
        headers.add(name: "Connection", value: "close")
        HTTPRelaySecurityHeaders.apply(to: &headers)
        for (name, value) in response.headers {
            headers.replaceOrAdd(name: name, value: value)
        }
        let responseHead = HTTPResponseHead(
            version: .http1_1,
            status: HTTPResponseStatus(statusCode: response.statusCode),
            headers: headers
        )
        context.write(wrapOutboundOut(.head(responseHead)), promise: nil)
        if includeBody, !response.body.isEmpty {
            var buffer = context.channel.allocator.buffer(capacity: response.body.count)
            buffer.writeBytes(response.body)
            context.write(wrapOutboundOut(.body(.byteBuffer(buffer))), promise: nil)
        }
        let responseContext = NIOContextBox(context)
        context.writeAndFlush(wrapOutboundOut(.end(nil))).whenComplete { _ in
            responseContext.context.close(promise: nil)
        }
    }

    func errorCaught(context: ChannelHandlerContext, error: Error) {
        context.close(promise: nil)
    }
}

func noctwebPublisherTransportIsPermitted(
    directSource: String,
    trustedReverseProxyTLS: Bool,
    trustedLocalContainerBridge: Bool = false
) -> Bool {
    trustedReverseProxyTLS || trustedLocalContainerBridge || isLoopbackRelaySource(
        directSource.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
    )
}

func relayRequestHasJSONContentType(_ headers: HTTPHeaders) -> Bool {
    let values = headers["Content-Type"]
    guard values.count == 1 else { return false }
    let mediaType = values[0]
        .split(separator: ";", maxSplits: 1, omittingEmptySubsequences: false)[0]
        .trimmingCharacters(in: .whitespacesAndNewlines)
        .lowercased()
    return mediaType == "application/json"
}

func relayBrowserOriginIsPermitted(
    headers: HTTPHeaders,
    directSource: String,
    trustedReverseProxyTLS: Bool,
    trustedLocalContainerBridge: Bool = false
) -> Bool {
    let origins = headers["Origin"]
    if origins.isEmpty {
        let fetchSites = headers["Sec-Fetch-Site"]
        return fetchSites.count <= 1
            && fetchSites.first?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() != "cross-site"
    }
    guard origins.count == 1,
          let origin = normalizedBrowserAuthority(origins[0]),
          origin.scheme == "http" || origin.scheme == "https",
          origin.path.isEmpty,
          origin.query == nil,
          origin.fragment == nil,
          origin.user == nil,
          origin.password == nil,
          let originHost = origin.host?.lowercased(),
          let originPort = effectiveBrowserPort(origin),
          let defaultPort = defaultBrowserPort(origin.scheme),
          headers["Host"].count == 1,
          let host = normalizedHostAuthority(headers["Host"][0], defaultPort: defaultPort),
          host.host == originHost,
          host.port == originPort else {
        return false
    }

    if trustedReverseProxyTLS, origin.scheme != "https" {
        return false
    }
    let direct = directSource.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
    if !trustedReverseProxyTLS,
       trustedLocalContainerBridge || isLoopbackRelaySource(direct) {
        return isLoopbackBrowserHost(originHost)
    }
    return true
}

private func normalizedBrowserAuthority(_ value: String) -> URLComponents? {
    let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines)
    guard trimmed.utf8.count <= 2_048,
          trimmed.lowercased() != "null",
          let components = URLComponents(string: trimmed),
          components.string == trimmed,
          components.host?.isEmpty == false else {
        return nil
    }
    return components
}

private func normalizedHostAuthority(
    _ value: String,
    defaultPort: Int
) -> (host: String, port: Int)? {
    let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines)
    guard !trimmed.isEmpty,
          trimmed.utf8.count <= 512,
          let components = URLComponents(string: "http://\(trimmed)"),
          components.user == nil,
          components.password == nil,
          components.query == nil,
          components.fragment == nil,
          components.path.isEmpty,
          let host = components.host?.lowercased(),
          !host.isEmpty else {
        return nil
    }
    return (host, components.port ?? defaultPort)
}

private func effectiveBrowserPort(_ components: URLComponents) -> Int? {
    if let port = components.port { return port }
    return defaultBrowserPort(components.scheme)
}

private func defaultBrowserPort(_ scheme: String?) -> Int? {
    switch scheme?.lowercased() {
    case "http": return 80
    case "https": return 443
    default: return nil
    }
}

private func isLoopbackBrowserHost(_ host: String) -> Bool {
    host == "localhost"
        || host.hasSuffix(".localhost")
        || isLoopbackRelaySource(host)
}

func requestRequiresConfidentialHTTPBridge(_ request: RelayRequest) -> Bool {
    if request.authToken != nil {
        return true
    }
    switch request.module {
    case .opaqueRoute, .rendezvousTransport, .federationForward, .netPassthrough,
         .realtimeRoute, .sharedLog, .ephemeralPresence, .mediaBlobs, .pairingLobby,
         .iceService,
         .noctwebData:
        return true
    case .netHost:
        return request.method == .put || request.method == .release
    case .core, .blobs, .federation, .openDiscovery:
        return false
    }
}

func relayRequestIsPermittedOverBridge(
    _ request: RelayRequest,
    directSource: String,
    trustedReverseProxyTLS: Bool,
    trustedLocalContainerBridge: Bool = false
) -> Bool {
    !requestRequiresConfidentialHTTPBridge(request)
        || noctwebPublisherTransportIsPermitted(
            directSource: directSource,
            trustedReverseProxyTLS: trustedReverseProxyTLS,
            trustedLocalContainerBridge: trustedLocalContainerBridge
        )
}

private func relayRequestDecodeFailureSummary(_ error: Error) -> String {
    func path(_ context: DecodingError.Context) -> String {
        let value = context.codingPath.map(\.stringValue).joined(separator: ".")
        return value.isEmpty ? "<root>" : value
    }

    switch error {
    case DecodingError.dataCorrupted(let context):
        return "data corrupted at \(path(context))"
    case DecodingError.keyNotFound(let key, let context):
        return "missing key \(key.stringValue) at \(path(context))"
    case DecodingError.typeMismatch(_, let context):
        return "type mismatch at \(path(context))"
    case DecodingError.valueNotFound(_, let context):
        return "missing value at \(path(context))"
    default:
        return "unsupported request envelope"
    }
}

enum HTTPRelaySecurityHeaders {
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

    static func apply(to headers: inout HTTPHeaders) {
        for field in fields {
            headers.replaceOrAdd(name: field.name, value: field.value)
        }
    }
}

private final class WebSocketRelayHandler: ChannelInboundHandler, @unchecked Sendable {
    typealias InboundIn = WebSocketFrame
    typealias OutboundOut = WebSocketFrame

    private let forwarder: LocalRelayForwarder
    private let store: RelayStore
    private let sourceKey: String
    private let maxMessageBytes: Int
    private let directSource: String
    private let relayConfigurationStore: RelayConfigurationStore?
    private let trustedLocalContainerBridge: Bool
    private var isForwarding = false

    init(
        forwarder: LocalRelayForwarder,
        store: RelayStore,
        sourceKey: String,
        maxMessageBytes: Int?,
        directSource: String,
        relayConfigurationStore: RelayConfigurationStore?,
        trustedLocalContainerBridge: Bool
    ) {
        self.forwarder = forwarder
        self.store = store
        self.sourceKey = sourceKey
        self.maxMessageBytes = boundedRelayRequestLimit(maxMessageBytes)
        self.directSource = directSource
        self.relayConfigurationStore = relayConfigurationStore
        self.trustedLocalContainerBridge = trustedLocalContainerBridge
    }

    func channelRead(context: ChannelHandlerContext, data: NIOAny) {
        let frame = unwrapInboundIn(data)
        switch frame.opcode {
        case .connectionClose:
            context.close(promise: nil)
        case .ping:
            let pongData = frame.unmaskedData
            let pong = WebSocketFrame(fin: true, opcode: .pong, data: pongData)
            context.writeAndFlush(wrapOutboundOut(pong), promise: nil)
        case .text, .binary:
            guard frame.fin else {
                context.close(promise: nil)
                return
            }
            var payloadBuffer = frame.unmaskedData
            guard let payload = payloadBuffer.readData(length: payloadBuffer.readableBytes) else {
                context.close(promise: nil)
                return
            }
            if payload.count > maxMessageBytes {
                context.close(promise: nil)
                return
            }
            let request: RelayRequest
            do {
                request = try RelayCodec.decodeWire(RelayRequest.self, from: payload)
            } catch is RetryableRelayLocalError {
                print("[relay] local cryptography unavailable while decoding WebSocket request")
                context.close(promise: nil)
                return
            } catch {
                context.close(promise: nil)
                return
            }
            if !relayRequestIsPermittedOverBridge(
                request,
                directSource: directSource,
                trustedReverseProxyTLS: relayConfigurationStore?.snapshot().trustedReverseProxyTLS == true,
                trustedLocalContainerBridge: trustedLocalContainerBridge
            ) {
                send(
                    frameType: frame.opcode,
                    payload: encodedRelayError(
                        for: request,
                        message: "Relay capability operations require loopback, a trusted local container bridge, or trusted reverse-proxy TLS",
                        code: .invalidRequest,
                        retryable: false
                    ),
                    context: context
                )
                return
            }
            guard store.allowRelayRequest(sourceKey: sourceKey) else {
                send(
                    frameType: frame.opcode,
                    payload: encodedRelayError(
                        for: request,
                        message: "Rate limit exceeded",
                        code: .rateLimited,
                        retryable: true
                    ),
                    context: context
                )
                return
            }
            guard !isForwarding else {
                send(
                    frameType: frame.opcode,
                    payload: encodedRelayError(
                        for: request,
                        message: "Request already in progress",
                        code: .conflict,
                        retryable: true
                    ),
                    context: context
                )
                return
            }
            isForwarding = true
            let responseContext = NIOContextBox(context)
            forwarder.forward(payload, on: context.eventLoop).whenComplete { result in
                self.isForwarding = false
                switch result {
                case .success(let responseData):
                    self.send(frameType: frame.opcode, payload: responseData, context: responseContext.context)
                case .failure:
                    let response = encodedRelayError(
                        for: request,
                        message: "Relay forwarding unavailable",
                        code: .unavailable,
                        retryable: true
                    )
                    self.send(frameType: frame.opcode, payload: response, context: responseContext.context)
                    print("[relay] websocket bridge forward failure")
                }
            }
        default:
            break
        }
    }

    private func send(frameType: WebSocketOpcode, payload: Data, context: ChannelHandlerContext) {
        switch frameType {
        case .text:
            if let text = String(data: payload, encoding: .utf8) {
                var textBuffer = context.channel.allocator.buffer(capacity: text.utf8.count)
                textBuffer.writeString(text)
                let frame = WebSocketFrame(fin: true, opcode: .text, data: textBuffer)
                context.writeAndFlush(wrapOutboundOut(frame), promise: nil)
                return
            }
            fallthrough
        default:
            var binaryBuffer = context.channel.allocator.buffer(capacity: payload.count)
            binaryBuffer.writeBytes(payload)
            let frame = WebSocketFrame(fin: true, opcode: .binary, data: binaryBuffer)
            context.writeAndFlush(wrapOutboundOut(frame), promise: nil)
        }
    }

    func errorCaught(context: ChannelHandlerContext, error: Error) {
        context.close(promise: nil)
    }
}

func relayHTTPSourceKey(
    address: SocketAddress?,
    headers: HTTPHeaders,
    trustForwardedHeaders: Bool = false
) -> String {
    let direct = address?.ipAddress?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() ?? ""
    if trustForwardedHeaders,
       let forwarded = unambiguousForwardedSource(headers) {
        return forwarded
    }
    if !direct.isEmpty {
        return direct
    }
    let fallback = address?.description.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() ?? ""
    return fallback.isEmpty ? "unknown" : fallback
}

private func unambiguousForwardedSource(_ headers: HTTPHeaders) -> String? {
    let connectingValues = headers["CF-Connecting-IP"]
    let forwardedValues = headers["X-Forwarded-For"]
    guard connectingValues.count <= 1, forwardedValues.count <= 1 else {
        return nil
    }

    let connecting = connectingValues.first.flatMap(normalizedForwardedAddress)
    let forwarded = forwardedValues.first.flatMap { value -> String? in
        let chain = value.split(separator: ",", omittingEmptySubsequences: false)
        guard !chain.isEmpty, chain.count <= 32 else { return nil }
        return normalizedForwardedAddress(String(chain[0]))
    }
    guard connectingValues.isEmpty || connecting != nil,
          forwardedValues.isEmpty || forwarded != nil else {
        return nil
    }
    if let connecting, let forwarded, connecting != forwarded {
        return nil
    }
    return connecting ?? forwarded
}

private func normalizedForwardedAddress(_ value: String?) -> String? {
    guard let value else { return nil }
    let candidate = value.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
    guard !candidate.isEmpty,
          candidate.count <= 64,
          !candidate.unicodeScalars.contains(where: { CharacterSet.whitespacesAndNewlines.contains($0) }),
          (try? SocketAddress(ipAddress: candidate, port: 0)) != nil else {
        return nil
    }
    return candidate
}

private func isLoopbackRelaySource(_ source: String) -> Bool {
    source == "127.0.0.1" || source == "::1" || source == "0:0:0:0:0:0:0:1"
}

private final class RelayBridgeForwardingHandler: ChannelInboundHandler {
    typealias InboundIn = ByteBuffer
    typealias OutboundOut = ByteBuffer

    private let requestData: Data
    private let promise: EventLoopPromise<Data>
    private let completion: ForwardDataCompletion

    init(requestData: Data, promise: EventLoopPromise<Data>, completion: ForwardDataCompletion) {
        self.requestData = requestData
        self.promise = promise
        self.completion = completion
    }

    func channelActive(context: ChannelHandlerContext) {
        var buffer = context.channel.allocator.buffer(capacity: requestData.count + 1)
        LineEncoder.wrap(requestData, into: &buffer)
        context.writeAndFlush(wrapOutboundOut(buffer), promise: nil)
    }

    func channelRead(context: ChannelHandlerContext, data: NIOAny) {
        var buffer = unwrapInboundIn(data)
        guard let payload = buffer.readData(length: buffer.readableBytes) else {
            completion.resolve(promise, .failure(ChannelError.inputClosed))
            context.close(promise: nil)
            return
        }
        completion.resolve(promise, .success(payload))
        context.close(promise: nil)
    }

    func errorCaught(context: ChannelHandlerContext, error: Error) {
        completion.resolve(promise, .failure(error))
        context.close(promise: nil)
    }
}

private final class ForwardDataCompletion: @unchecked Sendable {
    private let lock = NIOLock()
    private var completed = false

    func resolve(_ promise: EventLoopPromise<Data>, _ result: Result<Data, Error>) {
        lock.lock()
        defer { lock.unlock() }
        guard !completed else { return }
        completed = true
        switch result {
        case .success(let value):
            promise.succeed(value)
        case .failure(let error):
            promise.fail(error)
        }
    }
}
