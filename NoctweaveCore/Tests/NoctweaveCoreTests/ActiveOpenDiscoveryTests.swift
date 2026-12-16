import XCTest
@testable import NoctweaveCore

final class ActiveOpenDiscoveryTests: XCTestCase {
    func testSharedBootstrapLearnsPeerAndIsolatesModes() async throws {
        // All transport is stubbed. Public IP literals exercise the endpoint policy without DNS.
        func address(_ host: String) -> RelayEndpoint {
            RelayEndpoint(host: host, port: 443, useTLS: true, transport: .http)
        }
        var config = RelayConfiguration(kind: .standard)
        config.advertisedEndpoint = address("1.1.1.1")
        config.federation = .init(mode: .open, name: "one")
        config.openFederationDHTEnabled = true
        config.relayPeerExchangeLimit = 4
        let server = RelayServer(store: RelayStore(), configuration: config)
        defer { server.stop() }
        let bootstrap = address("8.8.8.8")
        let peer = address("9.9.9.9")
        let key = try MLDSAAlgorithm.mlDsa87.generateKeyPair()
        let signed = try OpenFederationDHTRecord.signed(endpoint: peer, federationName: "one", signingKey: key)
        var calls: [RelayEndpoint] = []
        func query(_ endpoint: RelayEndpoint, _ request: RelayRequest) throws -> RelayResponse {
            calls.append(endpoint)
            switch request.body {
            case .publishDHTRecord(let publication):
                XCTAssertEqual(publication.record.endpoint, config.advertisedEndpoint)
                return .success(.empty, respondingTo: request)
            case .listDHTRecords:
                return .success(.dhtRecords([signed]), respondingTo: request)
            default: throw RelayNetworkError.invalidResponse
            }
        }
        _ = try await server.refreshOpenDiscovery(bootstrap: bootstrap, query: query)
        let hints = await server.advertisedOpenPeers()
        XCTAssertEqual(hints, [peer])
        _ = try await server.refreshOpenDiscovery(bootstrap: nil, query: query)
        XCTAssertEqual(calls, [bootstrap, bootstrap, peer, peer])
        config.federation.name = "two"
        server.updateFederationRuntimeSettings(from: config)
        let changed = await server.advertisedOpenPeers()
        XCTAssertTrue(changed.isEmpty)
        for invalid in [address("127.0.0.1"), RelayEndpoint(host: "1.0.0.1", port: 80, useTLS: false, transport: .http)] {
            do {
                _ = try await server.refreshOpenDiscovery(bootstrap: invalid, query: query)
                XCTFail("Unsafe bootstrap reached transport")
            } catch OpenFederationDHTDiscoveryError.transportUnavailable {}
        }
        for mode in [FederationMode.solo, .manual, .curated] {
            config.federation.mode = mode
            server.updateFederationRuntimeSettings(from: config)
            do {
                _ = try await server.refreshOpenDiscovery(bootstrap: bootstrap, query: query)
                XCTFail("Unexpected discovery")
            } catch OpenFederationDHTDiscoveryError.disabled {}
        }
        XCTAssertEqual(calls.count, 4)
    }

    func testRetirementBetweenPublishAndLookupCancelsCycle() async throws {
        var config = RelayConfiguration(kind: .standard)
        config.advertisedEndpoint = RelayEndpoint(host: "1.1.1.1", port: 443, useTLS: true, transport: .http)
        config.federation = .init(mode: .open, name: "one")
        config.openFederationDHTEnabled = true
        let server = RelayServer(store: RelayStore(), configuration: config)
        let seed = RelayEndpoint(host: "8.8.8.8", port: 443, useTLS: true, transport: .http)
        var count = 0
        do {
            _ = try await server.refreshOpenDiscovery(bootstrap: seed) { _, request in
                count += 1
                await server.retireAndDrain()
                return .success(.empty, respondingTo: request)
            }
            XCTFail("Expected discovery to stop")
        } catch is CancellationError {}
        XCTAssertEqual(count, 1)
    }
}
