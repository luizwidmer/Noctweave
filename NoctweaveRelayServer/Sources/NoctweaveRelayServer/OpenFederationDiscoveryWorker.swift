import Foundation

extension RelayConfiguration {
    var activeDHT: OpenFederationDHTDiscoveryConfiguration? {
        guard federation.mode == .open, kind != .coordinator, kind != .passthrough, kind != .host,
              openFederationDHTEnabled else { return nil }
        return .init(
            isEnabled: true, federationName: federation.name,
            requirePublicEndpoint: true,
            maxRecords: openFederationDHTMaxRecords,
            maxRecordsPerHost: openFederationDHTMaxRecordsPerHost,
            maxQueryRecords: openFederationDHTMaxQueryRecords
        )
    }
}

/// One sequential loop per process. Only validated, unexpired records become
/// additional contacts. A bootstrap endpoint has no admission authority.
struct OpenFederationDiscoveryWorker {
    let configurations: RelayConfigurationStore
    let store: RelayStore
    let keys: RelayIdentityKeyMaterialV2

    func run() async {
        let client = OpenFederationDHTHTTPRelayQueryClient(timeout: 4)
        var last: RelayConfiguration?
        var nextRefresh = Date.distantPast
        while !Task.isCancelled {
            let current = configurations.snapshot()
            if current != last || Date() >= nextRefresh {
                last = current
                do {
                    try await refresh(current, client: client)
                    nextRefresh = Date().addingTimeInterval(120)
                } catch {
                    if !Task.isCancelled {
                        print("[relay] Open discovery unavailable. Check public HTTPS, federation name and bootstrap settings. Retrying in 30 seconds.")
                    }
                    nextRefresh = Date().addingTimeInterval(30)
                }
            }
            try? await Task.sleep(nanoseconds: 5_000_000_000)
        }
    }

    func refresh(_ current: RelayConfiguration, client: OpenFederationDHTRelayQueryClient) async throws {
        guard let policy = current.activeDHT else { return }
        guard let local = current.advertisedEndpoint,
              OpenFederationDHTNativeOverlayTransport.isPermittedEndpoint(local) else {
            throw OpenFederationDHTNativeOverlayTransportError.unsafeEndpoint
        }
        // RelayCodec uses whole-second ISO 8601 timestamps on the wire.
        let record = try OpenFederationDHTRecord.signed(
            endpoint: local, federationName: policy.federationName,
            privateKey: keys.signingPrivateKey, publicKey: keys.signingPublicKey,
            issuedAt: Date(timeIntervalSince1970: Date().timeIntervalSince1970.rounded(.down))
        )
        guard configurations.snapshot() == current else { return }
        // Take the contact sample before adding our own newest record so even
        // a one-record query limit can find another relay.
        let learned = store.listOpenFederationDHTRecords(configuration: policy, limit: nil)
            .filter { $0.relayIdentityDigest != record.relayIdentityDigest }
            .map(\.endpoint)
            .filter { $0.transport == .http }
        _ = try store.ingestOpenFederationDHTRecords([record], configuration: policy)
        let seeds = current.openFederationDHTSeeds ?? []
        var seen = Set([operatorRelayEndpointString(local).lowercased()])
        let contacts = (seeds.shuffled().prefix(3) + learned.shuffled().prefix(3))
            .filter { seen.insert(operatorRelayEndpointString($0).lowercased()).inserted }
        guard !contacts.isEmpty else { return }

        var reached = false
        for endpoint in contacts {
            guard !Task.isCancelled, configurations.snapshot() == current else { return }
            let overlay = OpenFederationDHTNativeOverlayTransport(
                seedEndpoints: [endpoint], client: client,
                maxVisitedEndpoints: 1, maxPeerHintsPerEndpoint: 0
            )
            // Read before publishing so a small response budget isn't spent on our own update.
            if let records = try? await overlay.query(
                namespace: record.namespace, limit: min(12, policy.maxQueryRecords)
            ) {
                guard !Task.isCancelled, configurations.snapshot() == current else { return }
                _ = try store.ingestOpenFederationDHTRecords(
                    records.filter { $0.relayIdentityDigest != record.relayIdentityDigest },
                    configuration: policy
                )
            }
            guard !Task.isCancelled, configurations.snapshot() == current else { return }
            do {
                try await overlay.publish(record, namespace: record.namespace)
                reached = true
            } catch { continue }
        }
        if !reached { throw OpenFederationDHTNativeOverlayTransportError.noUsableEndpoint }
    }
}
