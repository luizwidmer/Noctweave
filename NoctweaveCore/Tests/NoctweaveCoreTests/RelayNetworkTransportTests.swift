import Foundation
import Network
import Security
import XCTest
@testable import NoctweaveCore

final class RelayNetworkTransportTests: XCTestCase {
    func testNativeRelayClientRequiresTLS13() throws {
        let endpoint = RelayEndpoint(host: "relay.example", port: 9_339, useTLS: true)
        let parameters = RelayNetworkTransport.clientParameters(for: endpoint)
        let options = try XCTUnwrap(
            parameters.defaultProtocolStack.applicationProtocols.first as? NWProtocolTLS.Options
        )
        let expected = NWProtocolTLS.Options()
        sec_protocol_options_set_min_tls_protocol_version(expected.securityProtocolOptions, .TLSv13)

        XCTAssertTrue(
            sec_protocol_options_are_equal(options.securityProtocolOptions, expected.securityProtocolOptions)
        )
    }

    func testWebSocketRedirectStaysAtConfiguredRelay() async throws {
        let unexpectedConnection = expectation(description: "redirect destination received a connection")
        unexpectedConnection.isInverted = true
        let destination = try await startListener { connection in
            unexpectedConnection.fulfill()
            connection.cancel()
        }
        defer { destination.cancel() }
        let destinationPort = try XCTUnwrap(destination.port?.rawValue)
        let redirectSent = expectation(description: "configured relay sent a WebSocket redirect")
        let redirect = Data((
            "HTTP/1.1 307 Temporary Redirect\r\n"
                + "Location: //127.0.0.1:\(destinationPort)/relay\r\n"
                + "Content-Length: 0\r\nConnection: close\r\n\r\n"
        ).utf8)
        let source = try await startListener { connection in
            connection.start(queue: DispatchQueue(label: "NoctweaveTests.webSocketRedirect"))
            Self.reply(redirect, to: connection, sent: redirectSent)
        }
        defer { source.cancel() }
        let client = RelayClient(endpoint: RelayEndpoint(
            host: "127.0.0.1", port: try XCTUnwrap(source.port?.rawValue), transport: .websocket
        ))

        do {
            _ = try await client.send(.health(), timeout: 2)
            XCTFail("A WebSocket handshake redirect should fail the relay request")
        } catch {
            await fulfillment(of: [redirectSent], timeout: 2)
            await fulfillment(of: [unexpectedConnection], timeout: 0.2)
        }
    }

    private func startListener(
        onConnection: @escaping @Sendable (NWConnection) -> Void
    ) async throws -> NWListener {
        let parameters = NWParameters.tcp
        parameters.requiredLocalEndpoint = .hostPort(host: "127.0.0.1", port: .any)
        let listener = try NWListener(using: parameters)
        let started = expectation(description: "loopback listener started")
        listener.stateUpdateHandler = { state in
            if case .ready = state { started.fulfill() }
        }
        listener.newConnectionHandler = onConnection
        listener.start(queue: DispatchQueue(label: "NoctweaveTests.webSocketRedirectListener"))
        await fulfillment(of: [started], timeout: 2)
        return listener
    }

    private static func reply(
        _ response: Data,
        to connection: NWConnection,
        sent: XCTestExpectation,
        received: Data = Data()
    ) {
        connection.receive(minimumIncompleteLength: 1, maximumLength: 4096) { bytes, _, complete, error in
            guard let bytes, error == nil else {
                connection.cancel()
                return
            }
            let request = received + bytes
            if request.range(of: Data("\r\n\r\n".utf8)) != nil {
                connection.send(content: response, completion: .contentProcessed { error in
                    if error == nil { sent.fulfill() }
                    connection.cancel()
                })
            } else if !complete, request.count < 4096 {
                reply(response, to: connection, sent: sent, received: request)
            } else {
                connection.cancel()
            }
        }
    }
}
