import CryptoKit
import Foundation

/// Endpoint-signed lease changes carried inside the existing encrypted v5 delivery route.
enum DirectV5RouteLeaseControl {
    static let type = "nw.direct-v5.route-lease"
    static let duration: TimeInterval = 86_400
    private static let prefix = Data("\0nw.direct-v5.route-lease\0".utf8)
    private static let maximumWireBytes = 8_192
    private static let maximumSerial = DirectV5MessageSession.maximumCounter + 1

    enum Failure: Error, Equatable {
        case invalidControl
        case invalidTransition
    }

    struct Body: Codable {
        let type: String
        let version: Int
        let profile: String
        let generation: Int
        let relationshipId: UUID
        let conversationId: UUID
        let transcriptHash: Data
        let sender: DirectV5Bootstrap.Role
        let routeID: OpaqueReceiveRouteIDV2
        let previousRouteDigest: Data
        let renewalSequence: UInt64
        let renewedAt: UInt64
    }

    struct EndpointInput: Encodable {
        let purpose = "nw.direct-v5.route-lease.endpoint"
        let body: Body
    }

    private struct Signed: Codable {
        let body: Body
        let endpointSignature: Data
    }

    static func recognizes(_ wire: Data) -> Bool { wire.starts(with: prefix) }

    static func seal(
        session: DirectV5MessageSession.State, current: LocalOpaqueReceiveRouteV2, renewed: OpaqueReceiveRouteV2
    ) throws -> Data {
        let old = current.route
        let newLease = renewed.lease
        let renewedAt = newLease.lastRenewedAt.timeIntervalSince1970
        guard old.status == .active, renewed.status == .active, renewed.routeID == old.routeID,
              renewed.matches(clientCapabilities: current.clientCapabilities),
              old.lease.renewalSequence < maximumSerial,
              newLease.renewalSequence == old.lease.renewalSequence + 1,
              old.lease.issuedAt == newLease.issuedAt, old.lease.policy == newLease.policy,
              renewedAt >= 0, renewedAt < Double(maximumSerial), renewedAt.rounded(.down) == renewedAt,
              newLease.lastRenewedAt >= old.lease.lastRenewedAt, newLease.lastRenewedAt < old.lease.expiresAt,
              newLease.expiresAt > old.lease.expiresAt,
              newLease.expiresAt.timeIntervalSince(newLease.lastRenewedAt) == duration else {
            throw Failure.invalidTransition
        }
        let previous = try OpaqueSendRouteV2(
            routeID: old.routeID, relay: current.relay, sendCapability: current.clientCapabilities.sendCapability,
            payloadKey: current.payloadKey, routeRevision: old.lease.renewalSequence, policy: old.lease.policy,
            validFrom: old.lease.issuedAt, expiresAt: old.lease.expiresAt, state: .active, testedAt: old.lease.issuedAt
        )
        let body = session.routeLeaseControlBody(
            routeID: old.routeID, previousRouteDigest: try routeDigest(previous),
            renewalSequence: newLease.renewalSequence, renewedAt: UInt64(renewedAt)
        )
        return try prefix + NoctweaveCanonicalJSON.encode(Signed(
            body: body, endpointSignature: session.signRouteLeaseControl(body)
        ))
    }

    static func accept(
        _ wire: Data, session: DirectV5MessageSession.State, peerRoute: OpaqueSendRouteV2,
        lastControlDigest: Data?
    ) throws -> (route: OpaqueSendRouteV2, digest: Data?) {
        guard recognizes(wire), wire.count <= maximumWireBytes else { throw Failure.invalidControl }
        let encoded = Data(wire.dropFirst(prefix.count))
        guard let control = try? NoctweaveCoder.decode(Signed.self, from: encoded),
              try NoctweaveCanonicalJSON.encode(control) == encoded,
              control.body.routeID == peerRoute.routeID, control.body.previousRouteDigest.count == 48,
              (1...maximumSerial).contains(control.body.renewalSequence),
              control.body.renewedAt < maximumSerial,
              try session.verifyRouteLeaseControl(control.body, signature: control.endpointSignature) else {
            throw Failure.invalidControl
        }
        let body = control.body
        let renewedAt = Date(timeIntervalSince1970: TimeInterval(body.renewedAt))
        let expiry = renewedAt.addingTimeInterval(duration)
        guard renewedAt >= peerRoute.validFrom,
              renewedAt.timeIntervalSinceNow <= NoctweaveOpaqueRoutesV2.maximumAuthorizationClockSkew else {
            throw Failure.invalidTransition
        }
        let digest = Data(SHA384.hash(data: try NoctweaveCanonicalJSON.encode(body)))
        if body.renewalSequence < peerRoute.routeRevision {
            guard expiry < peerRoute.expiresAt else { throw Failure.invalidTransition }
            return (peerRoute, lastControlDigest)
        }
        if body.renewalSequence == peerRoute.routeRevision {
            guard expiry == peerRoute.expiresAt, digest == lastControlDigest else { throw Failure.invalidTransition }
            return (peerRoute, lastControlDigest)
        }
        guard body.renewalSequence == peerRoute.routeRevision + 1,
              renewedAt < peerRoute.expiresAt, expiry > peerRoute.expiresAt,
              try routeDigest(peerRoute) == body.previousRouteDigest else { throw Failure.invalidTransition }
        let successor = try OpaqueSendRouteV2(
            routeID: peerRoute.routeID, relay: peerRoute.relay, sendCapability: peerRoute.sendCapability,
            payloadKey: peerRoute.payloadKey, routeRevision: body.renewalSequence, policy: peerRoute.policy,
            validFrom: peerRoute.validFrom, expiresAt: expiry, priority: peerRoute.priority,
            state: peerRoute.state, testedAt: peerRoute.testedAt
        )
        return (successor, digest)
    }

    private static func routeDigest(_ route: OpaqueSendRouteV2) throws -> Data {
        var encoded = try NoctweaveCanonicalJSON.encode(route)
        defer { encoded.secureWipe() }
        return Data(SHA384.hash(data: encoded))
    }
}
