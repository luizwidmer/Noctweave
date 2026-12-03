import Foundation

/// One anchored receive-lease transition, followed by its exact outbound control packets.
enum DirectV5RouteLeaseMaintenance: Codable, Equatable, @unchecked Sendable {
    static let renewalWindow: TimeInterval = 6 * 3_600

    case staged(OpaqueRouteRenewRequestV2)
    case announcing(Announcement)

    struct Announcement: Codable, Equatable {
        // A padded, endpoint-signed control fits well within this fixed bound.
        static let maximumPackets = 4

        let renewalSequence: UInt64
        var packets: [OpaqueRoutePacketV2]
        var nextPacket: Int = 0

        fileprivate enum CodingKeys: String, CodingKey, CaseIterable {
            case renewalSequence, packets, nextPacket
        }

        var isStructurallyValid: Bool {
            renewalSequence > 0 && (1...Self.maximumPackets).contains(packets.count)
                && packets.indices.contains(nextPacket)
                && Set(packets.map(\.packetID)).count == packets.count
                && packets.allSatisfy(\.isStructurallyValid)
        }
    }

    private enum CodingKeys: String, CodingKey, CaseIterable { case staged, announcing }

    init(from decoder: Decoder) throws {
        let values = try strictClientStateContainer(
            decoder, keyedBy: CodingKeys.self, description: "Direct v5 lease maintenance",
            optionalKeys: [.staged, .announcing]
        )
        switch (values.contains(.staged), values.contains(.announcing)) {
        case (true, false): self = .staged(try values.decode(OpaqueRouteRenewRequestV2.self, forKey: .staged))
        case (false, true): self = .announcing(try values.decode(Announcement.self, forKey: .announcing))
        default:
            throw DecodingError.dataCorrupted(.init(
                codingPath: decoder.codingPath, debugDescription: "Expected one Direct v5 lease maintenance phase"
            ))
        }
    }

    func encode(to encoder: Encoder) throws {
        var values = encoder.container(keyedBy: CodingKeys.self)
        switch self {
        case .staged(let request): try values.encode(request, forKey: .staged)
        case .announcing(let announcement): try values.encode(announcement, forKey: .announcing)
        }
    }

    func isValid(for routing: DirectV5MessagingActivationState.Routing) -> Bool {
        switch self {
        case .staged(let request):
            return (try? Self.expectedRoute(for: request, current: routing.localReceiveRoute)) != nil
        case .announcing(let announcement):
            return announcement.isStructurallyValid
                && announcement.renewalSequence == routing.localReceiveRoute.route.lease.renewalSequence
                && announcement.packets.allSatisfy {
                    $0.routeID == routing.peerSendRoute.routeID
                        && $0.paddingBucket == routing.peerSendRoute.policy.paddingBucket
                }
        }
    }

    static func stage(
        _ route: LocalOpaqueReceiveRouteV2, at now: Date, allowEarlyRenewal: Bool
    ) throws -> OpaqueRouteRenewRequestV2? {
        let lease = route.route.lease
        guard lease.isActive(at: now) else { throw DirectV5Delivery.Failure.routeExpired }
        guard route.gapState == nil else { throw DirectV5Delivery.Failure.routeGap }
        guard allowEarlyRenewal || lease.expiresAt.timeIntervalSince(now) <= renewalWindow else { return nil }
        let authorizedAt = Date(timeIntervalSince1970: floor(now.timeIntervalSince1970))
        let expiry = authorizedAt.addingTimeInterval(DirectV5RouteLeaseControl.duration)
        guard expiry > lease.expiresAt else { return nil }
        let request = try route.clientCapabilities.makeRenewRequest(
            current: route.route, newExpiry: expiry, authorizedAt: authorizedAt, idempotencyKey: .generate()
        )
        _ = try expectedRoute(for: request, current: route)
        return request
    }

    static func expectedRoute(
        for request: OpaqueRouteRenewRequestV2, current: LocalOpaqueReceiveRouteV2
    ) throws -> OpaqueReceiveRouteV2 {
        guard request.authorizedAt.timeIntervalSince1970.rounded(.down) == request.authorizedAt.timeIntervalSince1970,
              request.newExpiry.timeIntervalSince(request.authorizedAt) == DirectV5RouteLeaseControl.duration,
              request.renewalSequence == current.route.lease.renewalSequence + 1 else {
            throw DirectV5Delivery.Failure.staleOperation
        }
        return try current.route.applyingRenewal(
            request, presentedCapability: current.clientCapabilities.renewCapability,
            confidentialTransport: true, receivedAt: request.authorizedAt
        )
    }

    struct RenewalAttempt: @unchecked Sendable {
        let submission: RenewOpaqueRouteRelayRequestV2
    }

    struct PacketAttempt: @unchecked Sendable {
        let renewalSequence: UInt64
        let index: Int
        let packet: OpaqueRoutePacketV2
        let sendCapability: RouteSendCapabilityV2
    }

    enum NextAnnouncement: Sendable {
        case idle
        case waitingForPeerRoute
        case packet(PacketAttempt)
    }
}

extension DirectV5RouteLeaseMaintenance.Announcement {
    init(from decoder: Decoder) throws {
        let values = try strictClientStateContainer(
            decoder, keyedBy: CodingKeys.self, description: "Direct v5 lease announcement"
        )
        renewalSequence = try values.decode(UInt64.self, forKey: .renewalSequence)
        packets = try values.decode([OpaqueRoutePacketV2].self, forKey: .packets)
        nextPacket = try values.decode(Int.self, forKey: .nextPacket)
        try requireValidClientStateDecoding(
            isStructurallyValid, key: .packets, container: values, description: "Invalid Direct v5 lease announcement"
        )
    }
}

extension ClientStateStore {
    func stageDirectV5ReceiveRenewal(
        relationshipID: UUID, endpoint: RelayEndpoint, allowEarlyRenewal: Bool
    ) throws -> DirectV5RouteLeaseMaintenance.RenewalAttempt? {
        try updateDirectV5Delivery(relationshipID: relationshipID, endpoint: endpoint, requires: .neither) {
            entry, routing, now in
            let route = routing.localReceiveRoute
            let request: OpaqueRouteRenewRequestV2
            switch entry.leaseMaintenance {
            case .staged(let staged):
                guard staged.authorizedAt <= now, now < staged.newExpiry else {
                    throw DirectV5Delivery.Failure.routeExpired
                }
                request = staged
            case .announcing:
                return nil
            case nil:
                guard let staged = try DirectV5RouteLeaseMaintenance.stage(route, at: now, allowEarlyRenewal: allowEarlyRenewal) else {
                    return nil
                }
                request = staged
                entry.leaseMaintenance = .staged(staged)
            }
            return .init(submission: RenewOpaqueRouteRelayRequestV2(
                request: request, renewCapability: route.clientCapabilities.renewCapability
            ))
        }
    }

    func acceptDirectV5ReceiveRenewal(
        _ response: OpaqueReceiveRouteV2, for request: OpaqueRouteRenewRequestV2,
        relationshipID: UUID, endpoint: RelayEndpoint
    ) throws {
        try updateDirectV5Delivery(relationshipID: relationshipID, endpoint: endpoint, requires: .neither) {
            entry, routing, now in
            let current = routing.localReceiveRoute
            guard case .staged(let staged) = entry.leaseMaintenance else {
                guard current.route == response, response.lastIdempotencyKey == request.idempotencyKey,
                      response.lastTransitionDigest == request.transitionDigest else {
                    throw DirectV5Delivery.Failure.staleOperation
                }
                return
            }
            guard staged == request else { throw DirectV5Delivery.Failure.staleOperation }
            let expected = try DirectV5RouteLeaseMaintenance.expectedRoute(for: staged, current: current)
            guard response == expected else { throw DirectV5Delivery.Failure.invalidRelayResponse }
            guard response.lease.isActive(at: now) else { throw DirectV5Delivery.Failure.routeExpired }

            let session = try DirectV5MessageSession.State(restoring: entry.snapshot, invitationDigest: entry.invitationDigest)
            var wire = try DirectV5RouteLeaseControl.seal(session: session, current: current, renewed: expected)
            defer { wire.secureWipe() }
            let peer = routing.peerSendRoute
            // If the peer lease has elapsed, prepare the ciphertext now. Publication
            // waits for a live peer lease and persists a fresh send proof before I/O.
            let authorizingAt = peer.isUsable(at: now) ? now : peer.validFrom
            let bundle = try OpaqueRouteSealedBundleV2.seal(
                wire, to: peer, routeRevision: DirectV5DeliveryState.packetEpoch, authorizedAt: authorizingAt
            )
            let announcement = DirectV5RouteLeaseMaintenance.Announcement(
                renewalSequence: expected.lease.renewalSequence, packets: bundle.packets
            )
            guard announcement.isStructurallyValid else { throw DirectV5Delivery.Failure.capacityExceeded }
            var updatedRouting = routing
            updatedRouting.localReceiveRoute = try LocalOpaqueReceiveRouteV2(
                relay: current.relay, route: expected, clientCapabilities: current.clientCapabilities,
                payloadKey: current.payloadKey, committedCursor: current.committedCursor,
                committedSequence: current.committedSequence, committedRecordDigest: current.committedRecordDigest,
                gapState: current.gapState, reassembler: current.reassembler
            )
            entry.routing = updatedRouting
            if entry.delivery == nil { entry.delivery = DirectV5DeliveryState() }
            entry.leaseMaintenance = .announcing(announcement)
        }
    }

    func nextDirectV5LeaseAnnouncement(
        relationshipID: UUID, endpoint: RelayEndpoint
    ) throws -> DirectV5RouteLeaseMaintenance.NextAnnouncement {
        try updateDirectV5Delivery(relationshipID: relationshipID, endpoint: endpoint, requires: .neither) {
            entry, routing, now in
            guard case .announcing(var candidate) = entry.leaseMaintenance else { return .idle }
            guard routing.localReceiveRoute.route.lease.isActive(at: now) else {
                throw DirectV5Delivery.Failure.routeExpired
            }
            let peer = routing.peerSendRoute
            guard peer.isUsable(at: now) else { return .waitingForPeerRoute }
            let index = candidate.nextPacket
            var packet = candidate.packets[index]
            let authorizationAge = abs(now.timeIntervalSince(packet.authorization.authorizedAt))
            if authorizationAge > NoctweaveOpaqueRoutesV2.maximumAuthorizationClockSkew {
                packet = try packet.refreshingAuthorization(sendCapability: peer.sendCapability, authorizedAt: now)
                candidate.packets[index] = packet
                entry.leaseMaintenance = .announcing(candidate)
            }
            return .packet(.init(
                renewalSequence: candidate.renewalSequence, index: index, packet: packet, sendCapability: peer.sendCapability
            ))
        }
    }

    func acknowledgeDirectV5LeaseAnnouncement(
        _ attempt: DirectV5RouteLeaseMaintenance.PacketAttempt, relationshipID: UUID, endpoint: RelayEndpoint
    ) throws {
        try updateDirectV5Delivery(relationshipID: relationshipID, endpoint: endpoint, requires: .neither) {
            entry, routing, _ in
            guard routing.localReceiveRoute.route.lease.renewalSequence == attempt.renewalSequence else {
                throw DirectV5Delivery.Failure.staleOperation
            }
            guard case .announcing(var candidate) = entry.leaseMaintenance else {
                guard entry.leaseMaintenance == nil else { throw DirectV5Delivery.Failure.staleOperation }
                return
            }
            guard candidate.renewalSequence == attempt.renewalSequence,
                  candidate.packets.indices.contains(attempt.index), attempt.index <= candidate.nextPacket,
                  candidate.packets[attempt.index].packetID == attempt.packet.packetID,
                  candidate.packets[attempt.index].sealedFrame == attempt.packet.sealedFrame else {
                throw DirectV5Delivery.Failure.staleOperation
            }
            guard attempt.index == candidate.nextPacket else { return }
            candidate.nextPacket += 1
            entry.leaseMaintenance = candidate.nextPacket == candidate.packets.count ? nil : .announcing(candidate)
        }
    }
}
