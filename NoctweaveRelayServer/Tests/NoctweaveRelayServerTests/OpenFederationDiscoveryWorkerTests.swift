import Foundation
import NIO
import NIOEmbedded
import NIOFoundationCompat
import XCTest
@testable import NoctweaveRelayServer

final class OpenFederationDiscoveryWorkerTests: XCTestCase {
    private final class Network: OpenFederationDHTRelayQueryClient {
        var nodes: [RelayEndpoint: OpenFederationDiscoveryWorker] = [:]
        var contacted = Set<RelayEndpoint>()

        func send(_ request: RelayRequest, to endpoint: RelayEndpoint) async throws -> RelayResponse {
            contacted.insert(endpoint)
            guard let node = nodes[endpoint] else { throw URLError(.cannotConnectToHost) }
            let channel = EmbeddedChannel(handler: RelayHandler(
                store: node.store, maxMessageBytes: nil, maxLineBytes: nil,
                localEndpoint: endpoint, relayConfiguration: node.configurations.snapshot(),
                relayIdentityRuntime: RelayIdentityRuntime(keyMaterial: node.keys),
                forwardingRequestTimeoutSeconds: 2
            ))
            defer { _ = try? channel.finish() }
            var input = channel.allocator.buffer(capacity: 1024)
            input.writeBytes(try RelayCodec.encoder().encode(request))
            try channel.writeInbound(input)
            var output: ByteBuffer = try XCTUnwrap(channel.readOutbound())
            let bytes = try XCTUnwrap(output.readData(length: output.readableBytes))
            let response = try RelayCodec.decodeWire(RelayResponse.self, from: Data(bytes.dropLast()))
            XCTAssertTrue(response.isResponse(to: request))
            return response
        }
    }

    func testDiscoveryAcrossSharedBootstrapAndNamespaceChange() async throws {
        guard OQSSignatureVerifier.shared.isAvailable(for: .mlDSA87) else {
            throw XCTSkip("ML-DSA-87 unavailable")
        }
        let network = Network()
        let endpoints = ["8.8.8.8", "1.1.1.1", "9.9.9.9"].map {
            RelayEndpoint(host: $0, port: 443, useTLS: true, transport: .http)
        }
        let seed = endpoints[0], a = endpoints[1], b = endpoints[2]
        for endpoint in endpoints {
            let config = RelayConfiguration(
                kind: .standard, federation: .init(mode: .open, name: "community"),
                transport: .http, openFederationDHTSeeds: endpoint == seed ? [] : [seed],
                openFederationDHTEnabled: true, advertisedEndpoint: endpoint
            )
            let worker = OpenFederationDiscoveryWorker(
                configurations: RelayConfigurationStore(config), store: RelayStore(fileURL: nil),
                keys: try .generate()
            )
            network.nodes[endpoint] = worker
            try await worker.refresh(config, client: network)
        }
        let response = try await network.send(.info(), to: b)
        guard case .relayInfo(let info)? = response.successBody else { return XCTFail("Missing info") }
        XCTAssertEqual(Set(info.knownOpenPeers ?? []), [seed, a])

        let worker = try XCTUnwrap(network.nodes[b])
        var config = worker.configurations.snapshot()
        network.contacted.removeAll()
        network.nodes[seed] = nil
        config.openFederationDHTSeeds = []
        worker.configurations.replace(with: config)
        try await worker.refresh(config, client: network)
        XCTAssertTrue(network.contacted.contains(a))
        config.federation = .init(mode: .open, name: "separate")
        worker.configurations.replace(with: config)
        network.contacted.removeAll()
        try await worker.refresh(config, client: network)
        XCTAssertTrue(network.contacted.isEmpty)
        XCTAssertEqual(worker.store.listOpenFederationDHTRecords(
            configuration: try XCTUnwrap(config.activeDHT), limit: nil
        ).map(\.endpoint), [b])
    }

    func testOpenOnlyAndBootstrapParsing() {
        let parsed = ServerConfig.parse(
            arguments: ["--open-federation-dht-seed", "https://8.8.8.8:9443"],
            environment: ["NOCTWEAVE_OPEN_FEDERATION_DHT_SEEDS": "https://1.1.1.1"]
        )
        XCTAssertEqual(parsed.openFederationDHTSeeds.map(\.port), [443, 9443])
        var config = RelayConfiguration(kind: .standard, federation: .init(mode: .open))
        XCTAssertNil(config.activeDHT)
        config.openFederationDHTEnabled = true
        config.allowPrivateFederationEndpoints = true
        XCTAssertEqual(config.activeDHT?.requirePublicEndpoint, true)
        config.kind = .coordinator
        XCTAssertNil(config.activeDHT)
        config.kind = .standard
        for mode in [FederationMode.manual, .solo, .curated] {
            config.federation = .init(mode: mode)
            XCTAssertNil(config.activeDHT)
        }
    }
}
