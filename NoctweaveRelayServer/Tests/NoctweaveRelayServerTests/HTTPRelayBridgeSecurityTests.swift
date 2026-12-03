import XCTest
@preconcurrency import NIOCore
@preconcurrency import NIOHTTP1
import NIOPosix
@preconcurrency import NIOWebSocket
@testable import NoctweaveRelayServer

final class HTTPRelayBridgeSecurityTests: XCTestCase {
    func testRelayRequiresExactlyOneJSONContentType() {
        XCTAssertTrue(relayRequestHasJSONContentType(headers([
            ("Content-Type", "application/json; charset=utf-8")
        ])))
        XCTAssertFalse(relayRequestHasJSONContentType(headers([])))
        XCTAssertFalse(relayRequestHasJSONContentType(headers([
            ("Content-Type", "text/plain")
        ])))
        XCTAssertFalse(relayRequestHasJSONContentType(headers([
            ("Content-Type", "application/json"),
            ("Content-Type", "text/plain")
        ])))
    }

    func testLoopbackBrowserRequestsMustBeSameOriginAndLoopbackNamed() {
        XCTAssertTrue(relayBrowserOriginIsPermitted(
            headers: headers([
                ("Host", "127.0.0.1:9340"),
                ("Origin", "http://127.0.0.1:9340")
            ]),
            directSource: "127.0.0.1",
            trustedReverseProxyTLS: false
        ))
        XCTAssertFalse(relayBrowserOriginIsPermitted(
            headers: headers([
                ("Host", "127.0.0.1:9340"),
                ("Origin", "https://attacker.example")
            ]),
            directSource: "127.0.0.1",
            trustedReverseProxyTLS: false
        ))
        XCTAssertFalse(relayBrowserOriginIsPermitted(
            headers: headers([
                ("Host", "rebound.attacker.example:9340"),
                ("Origin", "http://rebound.attacker.example:9340")
            ]),
            directSource: "127.0.0.1",
            trustedReverseProxyTLS: false
        ))
        XCTAssertFalse(relayBrowserOriginIsPermitted(
            headers: headers([
                ("Host", "127.0.0.1:9340"),
                ("Origin", "null")
            ]),
            directSource: "127.0.0.1",
            trustedReverseProxyTLS: false
        ))
    }

    func testTrustedTLSProxyRequiresHTTPSSameOrigin() {
        XCTAssertTrue(relayBrowserOriginIsPermitted(
            headers: headers([
                ("Host", "relay.example"),
                ("Origin", "https://relay.example")
            ]),
            directSource: "172.17.0.1",
            trustedReverseProxyTLS: true
        ))
        XCTAssertFalse(relayBrowserOriginIsPermitted(
            headers: headers([
                ("Host", "relay.example"),
                ("Origin", "http://relay.example")
            ]),
            directSource: "172.17.0.1",
            trustedReverseProxyTLS: true
        ))
    }

    func testNonBrowserClientsRemainSupportedButCrossSiteMetadataFailsClosed() {
        XCTAssertTrue(relayBrowserOriginIsPermitted(
            headers: headers([("Host", "127.0.0.1:9340")]),
            directSource: "127.0.0.1",
            trustedReverseProxyTLS: false
        ))
        XCTAssertFalse(relayBrowserOriginIsPermitted(
            headers: headers([
                ("Host", "127.0.0.1:9340"),
                ("Sec-Fetch-Site", "cross-site")
            ]),
            directSource: "127.0.0.1",
            trustedReverseProxyTLS: false
        ))
    }

    func testForwardedSourceHeadersRequireExplicitTrustAndNoAmbiguity() throws {
        let loopback = try SocketAddress(ipAddress: "127.0.0.1", port: 9_340)
        let containerProxy = try SocketAddress(ipAddress: "172.17.0.2", port: 9_340)
        let spoofed = headers([
            ("CF-Connecting-IP", "203.0.113.7"),
            ("X-Forwarded-For", "203.0.113.7, 127.0.0.1")
        ])
        XCTAssertEqual(
            relayHTTPSourceKey(address: loopback, headers: spoofed),
            "127.0.0.1"
        )
        XCTAssertEqual(
            relayHTTPSourceKey(
                address: loopback,
                headers: spoofed,
                trustForwardedHeaders: true
            ),
            "203.0.113.7"
        )
        XCTAssertEqual(
            relayHTTPSourceKey(address: containerProxy, headers: spoofed),
            "172.17.0.2"
        )
        XCTAssertEqual(
            relayHTTPSourceKey(
                address: containerProxy,
                headers: spoofed,
                trustForwardedHeaders: true
            ),
            "203.0.113.7"
        )

        XCTAssertEqual(
            relayHTTPSourceKey(
                address: loopback,
                headers: headers([
                    ("CF-Connecting-IP", "203.0.113.7"),
                    ("X-Forwarded-For", "198.51.100.9")
                ]),
                trustForwardedHeaders: true
            ),
            "127.0.0.1"
        )
        XCTAssertEqual(
            relayHTTPSourceKey(
                address: loopback,
                headers: headers([
                    ("CF-Connecting-IP", "203.0.113.7"),
                    ("CF-Connecting-IP", "198.51.100.9")
                ]),
                trustForwardedHeaders: true
            ),
            "127.0.0.1"
        )
        XCTAssertEqual(
            relayHTTPSourceKey(
                address: containerProxy,
                headers: headers([
                    ("X-Forwarded-For", "203.0.113.7"),
                    ("X-Forwarded-For", "198.51.100.9")
                ]),
                trustForwardedHeaders: true
            ),
            "172.17.0.2"
        )
    }

    func testWebSocketIngressEnforcesConfiguredRequestCeiling() throws {
        let group = MultiThreadedEventLoopGroup(numberOfThreads: 1)
        defer { try? group.syncShutdownGracefully() }
        let maximumRequestBytes = 64 * 1_024
        let listener = try makeHTTPRelayBridgeBootstrap(
            group: group,
            forwarder: LocalRelayForwarder(
                relayHost: "127.0.0.1", relayPort: 0, maxLineBytes: nil, requestTimeoutSeconds: 1
            ),
            store: RelayStore(fileURL: nil, temporalBucketSeconds: 0),
            maxMessageBytes: maximumRequestBytes
        ).bind(host: "127.0.0.1", port: 0).wait()
        defer { try? listener.close().wait() }
        let address = try XCTUnwrap(listener.localAddress)
        let request = RelayRequest.uploadMediaBlobV1(MediaBlobUploadRequestV1(
            blobID: UUID(),
            blobCapability: Data(repeating: 1, count: 32),
            chunkIndex: 0,
            payload: Data(repeating: 2, count: 32 * 1_024),
            idempotencyKey: Data(repeating: 3, count: 32)
        ))
        var requestFrame = ByteBuffer(bytes: try RelayCodec.encoder().encode(request))
        requestFrame.writeRepeatingByte(0x20, count: maximumRequestBytes - requestFrame.readableBytes)

        // The forwarder has no upstream listener. A correlated error proves that ingress
        // accepted and decoded a frame above SwiftNIO's default 16 KiB limit.
        let response = try XCTUnwrap(sendWebSocketFrames(
            [WebSocketFrame(fin: true, opcode: .text, data: requestFrame)], to: address, group: group
        ))
        XCTAssertTrue(response.isResponse(to: request))
        XCTAssertEqual(response.error?.code, .unavailable)

        requestFrame.writeInteger(UInt8(0x20))
        XCTAssertNil(try sendWebSocketFrames(
            [WebSocketFrame(fin: true, opcode: .text, data: requestFrame)], to: address, group: group
        ))
        let firstHalf = try XCTUnwrap(requestFrame.readSlice(length: requestFrame.readableBytes / 2))
        XCTAssertNil(try sendWebSocketFrames([
            WebSocketFrame(fin: false, opcode: .text, data: firstHalf),
            WebSocketFrame(fin: true, opcode: .continuation, data: requestFrame)
        ], to: address, group: group))
    }

    private func headers(_ fields: [(String, String)]) -> HTTPHeaders {
        var headers = HTTPHeaders()
        for (name, value) in fields {
            headers.add(name: name, value: value)
        }
        return headers
    }
}

private func sendWebSocketFrames(
    _ frames: [WebSocketFrame], to address: SocketAddress, group: EventLoopGroup
) throws -> RelayResponse? {
    let eventLoop = group.next()
    let response = WebSocketBridgeTestResponse(eventLoop: eventLoop)
    let upgrader = NIOWebSocketClientUpgrader { channel, _ in
        channel.pipeline.addHandler(response).map {
            for var frame in frames {
                frame.maskKey = .random()
                channel.write(frame, promise: nil)
            }
            channel.flush()
        }
    }
    let upgrade: NIOHTTPClientUpgradeSendableConfiguration = (upgraders: [upgrader], completionHandler: { _ in })
    let client = try ClientBootstrap(group: eventLoop)
        .connectTimeout(.seconds(2))
        .channelInitializer { $0.pipeline.addHTTPClientHandlers(withClientUpgrade: upgrade) }
        .connect(to: address).wait()
    defer { try? client.close().wait() }
    let timeout = eventLoop.scheduleTask(in: .seconds(3)) {
        response.finish(.failure(WebSocketBridgeTestError.timeout))
    }
    defer { timeout.cancel() }
    let head = HTTPRequestHead(version: .http1_1, method: .GET, uri: "/relay", headers: [
        "Host": "127.0.0.1:\(address.port ?? 0)"
    ])
    client.write(HTTPClientRequestPart.head(head), promise: nil)
    try client.writeAndFlush(HTTPClientRequestPart.end(nil)).wait()
    return try response.result.futureResult.wait()
}

private enum WebSocketBridgeTestError: Error {
    case timeout
}

private final class WebSocketBridgeTestResponse: ChannelInboundHandler, @unchecked Sendable {
    typealias InboundIn = WebSocketFrame

    let result: EventLoopPromise<RelayResponse?>
    private var completed = false

    init(eventLoop: EventLoop) {
        result = eventLoop.makePromise(of: RelayResponse?.self)
    }

    func channelRead(context: ChannelHandlerContext, data: NIOAny) {
        let frame = unwrapInboundIn(data)
        switch frame.opcode {
        case .text, .binary:
            finish(Result { try RelayCodec.decodeWire(RelayResponse.self, from: Data(frame.unmaskedData.readableBytesView)) })
        case .connectionClose:
            finish(.success(nil))
        default:
            break
        }
    }

    func channelInactive(context: ChannelHandlerContext) {
        finish(.success(nil))
        context.fireChannelInactive()
    }

    func finish(_ response: Result<RelayResponse?, Error>) {
        guard !completed else { return }
        completed = true
        result.completeWith(response)
    }
}
