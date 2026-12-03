import CryptoKit
import Foundation

/// Carries Direct v5 bootstrap, route exchange, and recovery frames as opaque rendezvous relay ciphertext.
public struct DirectV5RelayCarrier: CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable {
    public static let ciphertextBytes = 65_536
    public static let maximumPayloadBytes = ciphertextBytes - 12 - 16 - 4

    private static let lengthBytes = 4
    private static let plaintextBytes = maximumPayloadBytes + lengthBytes
    private static let maximumSafeUnixSecond: UInt64 = 9_007_199_254_740_991
    private static let version = 5

    public enum Stage: String, CaseIterable, Sendable {
        case offer
        case answer
        case finish
        case confirmation

        public var sender: DirectV5Bootstrap.Role {
            switch self {
            case .offer, .finish: return .initiator
            case .answer, .confirmation: return .responder
            }
        }

        public var sequence: UInt64 {
            switch self {
            case .offer, .answer: return 1
            case .finish, .confirmation: return 2
            }
        }

        fileprivate var carrierStage: CarrierStage {
            CarrierStage(
                label: rawValue, sender: sender, sequence: sequence,
                type: self == .confirmation ? "nw.direct-v5.confirm" : "nw.direct-v5.\(rawValue)",
                hasBody: self != .confirmation
            )
        }
    }

    enum RoutingStage: String, CaseIterable {
        case initiatorRoute = "initiator-route"
        case responderRoute = "responder-route"

        var sender: DirectV5Bootstrap.Role {
            self == .initiatorRoute ? .initiator : .responder
        }

        fileprivate var carrierStage: CarrierStage {
            CarrierStage(label: rawValue, sender: sender, sequence: 1, type: "nw.direct-v5.route-grant", hasBody: true)
        }
    }

    enum RecoveryStage: String, CaseIterable, Sendable {
        case initiatorRecoveryGrant = "initiator-recovery-grant"
        case responderRecoveryGrant = "responder-recovery-grant"
        case initiatorRecoveryReady = "initiator-recovery-ready"
        case responderRecoveryReady = "responder-recovery-ready"

        var sender: DirectV5Bootstrap.Role {
            switch self {
            case .initiatorRecoveryGrant, .initiatorRecoveryReady: return .initiator
            case .responderRecoveryGrant, .responderRecoveryReady: return .responder
            }
        }

        var sequence: UInt64 {
            switch self {
            case .initiatorRecoveryGrant, .responderRecoveryGrant: return 1
            case .initiatorRecoveryReady, .responderRecoveryReady: return 2
            }
        }

        fileprivate var carrierStage: CarrierStage {
            CarrierStage(
                label: rawValue, sender: sender, sequence: sequence,
                type: sequence == 1 ? "nw.direct-v5.route-recovery-grant" : "nw.direct-v5.route-recovery-ready",
                hasBody: true
            )
        }
    }

    public enum Failure: Error, Equatable {
        case invalidMaterial
        case invalidRegistration
        case invalidDirection
        case invalidPayload
        case invalidFrame
        case decryptionFailed
    }

    public let role: DirectV5Bootstrap.Role
    public let registrationRequest: RegisterRendezvousTransportV2Request

    private let invitationDigest: Data
    private let purpose: String
    private let stages: [String: StageMaterial]

    public init(invitationDigest: Data, expiresAt: UInt64, secret: Data, role: DirectV5Bootstrap.Role) throws {
        guard RendezvousRelayTransportV2.isValidOpaqueValue(secret, byteCount: 32) else {
            throw Failure.invalidMaterial
        }
        try self.init(
            invitationDigest: invitationDigest, expiresAt: expiresAt, seed: SymmetricKey(data: secret), role: role,
            domain: "nw.direct-v5.relay", allowedStages: Stage.allCases.map(\.carrierStage)
        )
    }

    init(invitationDigest: Data, expiresAt: UInt64, routingSeed: SymmetricKey, role: DirectV5Bootstrap.Role) throws {
        guard routingSeed.bitCount == 256, routingSeed.withUnsafeBytes({ $0.contains { $0 != 0 } }) else {
            throw Failure.invalidMaterial
        }
        try self.init(
            invitationDigest: invitationDigest, expiresAt: expiresAt, seed: routingSeed, role: role,
            domain: "nw.direct-v5.relay-route", allowedStages: RoutingStage.allCases.map(\.carrierStage)
        )
    }

    init(invitationDigest: Data, expiresAt: UInt64, recoverySecret: Data, role: DirectV5Bootstrap.Role, at now: Date = Date()) throws {
        guard RendezvousRelayTransportV2.isValidOpaqueValue(recoverySecret, byteCount: 32) else {
            throw Failure.invalidMaterial
        }
        try self.init(
            invitationDigest: invitationDigest, expiresAt: expiresAt, seed: SymmetricKey(data: recoverySecret), role: role,
            domain: "nw.direct-v5.relay-recovery", allowedStages: RecoveryStage.allCases.map(\.carrierStage), at: now
        )
    }

    private init(
        invitationDigest: Data,
        expiresAt: UInt64,
        seed: SymmetricKey,
        role: DirectV5Bootstrap.Role,
        domain: String,
        allowedStages: [CarrierStage], at now: Date = Date()
    ) throws {
        guard invitationDigest.count == 48 else { throw Failure.invalidMaterial }
        guard expiresAt <= Self.maximumSafeUnixSecond else { throw Failure.invalidRegistration }
        func derive(_ label: String, bytes: Int) -> SymmetricKey {
            HKDF<SHA384>.deriveKey(
                inputKeyMaterial: seed,
                salt: invitationDigest,
                info: Data("\(domain)/\(label)".utf8),
                outputByteCount: bytes
            )
        }
        func material(_ label: String) -> Data {
            derive(label, bytes: 32).dataRepresentation
        }
        let lanes = [DirectV5Bootstrap.Role.initiator, .responder].map { sender in
            RendezvousRelayLaneRegistrationV2(
                laneId: .init(rawValue: material("\(sender.rawValue)/lane")),
                publishCapability: .init(rawValue: material("\(sender.rawValue)/publish")),
                readCapability: .init(rawValue: material("\(sender.rawValue)/read")),
                deleteCapability: .init(rawValue: material("\(sender.rawValue)/delete"))
            )
        }
        let registration = RegisterRendezvousTransportV2Request(
            routeCapability: .init(rawValue: material("route")),
            expiresAt: Date(timeIntervalSince1970: TimeInterval(expiresAt)),
            lanes: lanes
        )
        guard registration.isStructurallyValid(at: now) else { throw Failure.invalidRegistration }

        let stages = Dictionary(uniqueKeysWithValues: allowedStages.map { stage in
            let frameId = derive("\(stage.label)/id", bytes: RendezvousRelayTransportV2.frameIDBytes)
            let material = StageMaterial(
                key: derive("\(stage.label)/key", bytes: 32),
                frameId: .init(rawValue: frameId.dataRepresentation)
            )
            return (stage.label, material)
        })
        let frameIds = stages.values.map(\.frameId)
        guard frameIds.allSatisfy(\.isStructurallyValid), Set(frameIds).count == stages.count else {
            throw Failure.invalidMaterial
        }

        self.role = role
        self.invitationDigest = invitationDigest
        self.purpose = domain + ".frame"
        self.registrationRequest = registration
        self.stages = stages
    }

    /// Seal a local bootstrap frame. Persist the returned request and replay it unchanged on retry.
    public func seal(_ frame: Data, stage: Stage) throws -> AppendRendezvousTransportV2Request {
        try seal(frame, carrierStage: stage.carrierStage)
    }

    func seal(_ frame: Data, routingStage: RoutingStage) throws -> AppendRendezvousTransportV2Request {
        try seal(frame, carrierStage: routingStage.carrierStage)
    }

    func seal(_ frame: Data, recoveryStage: RecoveryStage) throws -> AppendRendezvousTransportV2Request {
        try seal(frame, carrierStage: recoveryStage.carrierStage)
    }

    /// Authenticates an already sealed local recovery append before storage or retry.
    func validateRecoveryAppend(_ append: AppendRendezvousTransportV2Request, wire: Data, stage: RecoveryStage) throws {
        guard stage.sender == role else { throw Failure.invalidDirection }
        let lane = lane(for: role)
        guard append.isStructurallyValid,
              append.routeCapability == registrationRequest.routeCapability,
              append.laneId == lane.laneId, append.publishCapability == lane.publishCapability else {
            throw Failure.invalidFrame
        }
        var opened = try openAuthenticated(append.frame, carrierStage: stage.carrierStage)
        defer { opened.secureWipe() }
        guard opened == wire else { throw Failure.invalidPayload }
    }

    private func seal(_ frame: Data, carrierStage stage: CarrierStage) throws -> AppendRendezvousTransportV2Request {
        guard stage.sender == role else { throw Failure.invalidDirection }
        try Self.validate(frame, stage: stage)
        guard let material = stages[stage.label] else { throw Failure.invalidFrame }
        let lane = lane(for: stage.sender)
        let aad = try authenticatedData(stage: stage, lane: lane, frameId: material.frameId)

        var length = UInt32(frame.count).bigEndian
        var plaintext = withUnsafeBytes(of: &length) { Data($0) }
        defer { plaintext.secureWipe() }
        plaintext.append(frame)
        plaintext.append(Data(count: Self.plaintextBytes - plaintext.count))
        let box = try AES.GCM.seal(plaintext, using: material.key, authenticating: aad)
        guard let ciphertext = box.combined, ciphertext.count == Self.ciphertextBytes else {
            throw Failure.invalidFrame
        }
        return AppendRendezvousTransportV2Request(
            routeCapability: registrationRequest.routeCapability,
            laneId: lane.laneId,
            publishCapability: lane.publishCapability,
            frame: .init(frameId: material.frameId, sequence: stage.sequence, ciphertext: ciphertext)
        )
    }

    /// Open a peer frame for the next bootstrap operation.
    public func open(_ frame: RendezvousRelayCiphertextFrameV2, stage: Stage) throws -> Data {
        try open(frame, carrierStage: stage.carrierStage)
    }

    func open(_ frame: RendezvousRelayCiphertextFrameV2, routingStage: RoutingStage) throws -> Data {
        try open(frame, carrierStage: routingStage.carrierStage)
    }

    func open(_ frame: RendezvousRelayCiphertextFrameV2, recoveryStage: RecoveryStage) throws -> Data {
        try open(frame, carrierStage: recoveryStage.carrierStage)
    }

    private func open(_ frame: RendezvousRelayCiphertextFrameV2, carrierStage stage: CarrierStage) throws -> Data {
        guard stage.sender != role else { throw Failure.invalidDirection }
        return try openAuthenticated(frame, carrierStage: stage)
    }

    private func openAuthenticated(_ frame: RendezvousRelayCiphertextFrameV2, carrierStage stage: CarrierStage) throws -> Data {
        guard let material = stages[stage.label],
              frame.frameId == material.frameId,
              frame.sequence == stage.sequence,
              frame.ciphertext.count == Self.ciphertextBytes else {
            throw Failure.invalidFrame
        }
        let aad = try authenticatedData(stage: stage, lane: lane(for: stage.sender), frameId: material.frameId)
        var plaintext: Data
        do {
            let box = try AES.GCM.SealedBox(combined: frame.ciphertext)
            plaintext = try AES.GCM.open(box, using: material.key, authenticating: aad)
        } catch {
            throw Failure.decryptionFailed
        }
        defer { plaintext.secureWipe() }

        guard plaintext.count == Self.plaintextBytes else { throw Failure.invalidPayload }
        let length = plaintext.prefix(Self.lengthBytes).reduce(UInt32(0)) { ($0 << 8) | UInt32($1) }
        guard length > 0, length <= UInt32(Self.maximumPayloadBytes),
              plaintext.dropFirst(Self.lengthBytes + Int(length)).allSatisfy({ $0 == 0 }) else {
            throw Failure.invalidPayload
        }
        let frameBytes = Data(plaintext.dropFirst(Self.lengthBytes).prefix(Int(length)))
        try Self.validate(frameBytes, stage: stage)
        return frameBytes
    }

    public func syncRequest(stage: Stage) throws -> SyncRendezvousTransportV2Request {
        try syncRequest(carrierStage: stage.carrierStage)
    }

    func syncRequest(routingStage: RoutingStage) throws -> SyncRendezvousTransportV2Request {
        try syncRequest(carrierStage: routingStage.carrierStage)
    }

    func syncRequest(recoveryStage: RecoveryStage) throws -> SyncRendezvousTransportV2Request {
        try syncRequest(carrierStage: recoveryStage.carrierStage)
    }

    private func syncRequest(carrierStage stage: CarrierStage) throws -> SyncRendezvousTransportV2Request {
        guard stage.sender != role else { throw Failure.invalidDirection }
        guard stages[stage.label] != nil else { throw Failure.invalidFrame }
        let lane = lane(for: stage.sender)
        return SyncRendezvousTransportV2Request(
            routeCapability: registrationRequest.routeCapability,
            laneId: lane.laneId,
            readCapability: lane.readCapability,
            afterSequence: stage.sequence - 1,
            maxCount: 1
        )
    }

    public func deletionRequests() -> [DeleteRendezvousTransportV2Request] {
        registrationRequest.lanes.map { lane in
            DeleteRendezvousTransportV2Request(
                routeCapability: registrationRequest.routeCapability,
                laneId: lane.laneId,
                deleteCapability: lane.deleteCapability
            )
        }
    }

    public var description: String { "DirectV5RelayCarrier(<redacted>)" }
    public var debugDescription: String { description }
    public var customMirror: Mirror { Mirror(self, children: [:], displayStyle: .struct) }

    private func lane(for sender: DirectV5Bootstrap.Role) -> RendezvousRelayLaneRegistrationV2 {
        registrationRequest.lanes[sender == .initiator ? 0 : 1]
    }

    private func authenticatedData(
        stage: CarrierStage,
        lane: RendezvousRelayLaneRegistrationV2,
        frameId: RendezvousRelayFrameIDV2
    ) throws -> Data {
        try NoctweaveCanonicalJSON.encode(AssociatedData(
            purpose: purpose,
            version: Self.version,
            stage: stage.label,
            invitationDigest: invitationDigest,
            routeCapability: registrationRequest.routeCapability.rawValue,
            laneId: lane.laneId.rawValue,
            frameId: frameId.rawValue,
            sequence: stage.sequence
        ))
    }

    private static func validate(_ bytes: Data, stage: CarrierStage) throws {
        guard !bytes.isEmpty, bytes.count <= maximumPayloadBytes,
              NoctweaveCanonicalJSON.isCanonical(bytes) else { throw Failure.invalidPayload }
        let header: FrameHeader?
        if stage.hasBody {
            header = try? NoctweaveCoder.decode(BodyFrameHeader.self, from: bytes).body
        } else {
            header = try? NoctweaveCoder.decode(FrameHeader.self, from: bytes)
        }
        guard header?.type == stage.type, header?.version == version else { throw Failure.invalidPayload }
    }

    fileprivate struct CarrierStage {
        let label: String
        let sender: DirectV5Bootstrap.Role
        let sequence: UInt64
        let type: String
        let hasBody: Bool
    }

    private struct StageMaterial {
        let key: SymmetricKey
        let frameId: RendezvousRelayFrameIDV2
    }

    private struct AssociatedData: Encodable {
        let purpose: String
        let version: Int
        let stage: String
        let invitationDigest: Data
        let routeCapability: Data
        let laneId: Data
        let frameId: Data
        let sequence: UInt64
    }

    private struct FrameHeader: Decodable {
        let type: String
        let version: Int
    }

    private struct BodyFrameHeader: Decodable {
        let body: FrameHeader
    }
}
