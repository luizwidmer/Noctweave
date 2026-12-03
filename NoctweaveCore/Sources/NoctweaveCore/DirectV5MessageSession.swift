import CryptoKit
import Foundation

/// Directional message chains for an authenticated Direct v5 bootstrap.
public enum DirectV5MessageSession {
    public static let maximumPlaintextBytes = 16_384
    public static let maximumWireBytes = 32_768
    public static let maximumCounter: UInt64 = 9_007_199_254_740_990

    private static let version = 5
    private static let chainBytes = 48
    private static let messageKeyBytes = 32
    private static let nonceBytes = 12
    private static let tagBytes = 16
    private static let signatureBytes = 4627

    enum Inbound {
        case message(plaintext: Data, state: State)
        case replay(counter: UInt64)
    }

    enum TypedInbound {
        case message(payload: ApplicationPayload, state: State)
        case replay(counter: UInt64)
    }

    public enum ApplicationPayload: Sendable {
        case application(Data)
        case attachment(DirectV5Attachment.Descriptor)
    }

    private enum FrameType: String, Codable, Hashable {
        case application = "nw.direct-v5.application"
        case attachment = "nw.direct-v5.attachment"
        case callSignal = "nw.direct-v5.call-signal"

        var maximumPlaintextBytes: Int {
            switch self {
            case .application, .callSignal: DirectV5MessageSession.maximumPlaintextBytes
            case .attachment: DirectV5Attachment.maximumDescriptorBytes
            }
        }
    }

    public enum Failure: Error, Equatable {
        case invalidEndpoint
        case invalidPayload
        case invalidFrame
        case counterReplay
        case counterGap
        case counterExhausted
        case invalidEndpointSignature
        case decryptionFailed
    }

    /// A successful operation returns a candidate state for the caller to commit.
    /// Commit the candidate and exact wire together before publishing a message.
    public struct State: Sendable, CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable {
        public let role: DirectV5Bootstrap.Role
        public private(set) var sendCounter: UInt64 = 0
        public private(set) var receiveCounter: UInt64 = 0

        private let binding: Binding
        private let invitationDigest: Data
        private let localEndpoint: MLDSAKeyPair
        private let peerEndpointKey: Data
        private var sendChain: SymmetricKey
        private var receiveChain: SymmetricKey

        fileprivate init(_ result: DirectV5Bootstrap.AuthenticatedResult, localEndpoint: MLDSAKeyPair) throws {
            let binding = Binding(
                relationshipId: result.context.relationshipId,
                conversationId: result.context.conversationId,
                transcriptHash: result.transcriptHash
            )
            let localInitiates = result.role == .initiator
            let localPin = localInitiates ? result.initiatorEndpointKey : result.responderEndpointKey
            guard localEndpoint.algorithm == .mlDsa87, localEndpoint.publicKeyData == localPin,
                  result.sessionRoot.bitCount == chainBytes * 8, binding.transcriptHash.count == chainBytes else {
                throw Failure.invalidEndpoint
            }
            self.binding = binding
            self.invitationDigest = result.context.invitationDigest
            self.role = result.role
            self.localEndpoint = localEndpoint
            self.peerEndpointKey = localInitiates ? result.responderEndpointKey : result.initiatorEndpointKey
            sendChain = try initialChain(root: result.sessionRoot, binding: binding, sender: result.role)
            receiveChain = try initialChain(
                root: result.sessionRoot, binding: binding, sender: localInitiates ? .responder : .initiator
            )
        }

        init(restoring snapshot: DirectV5MessagingActivationState.Snapshot, invitationDigest: Data) throws {
            guard snapshot.isStructurallyValid, invitationDigest.count == chainBytes else {
                throw DirectV5MessagingActivationError.invalidSnapshot
            }
            let localInitiates = snapshot.role == .initiator
            let localPin = localInitiates ? snapshot.initiatorEndpointKey : snapshot.responderEndpointKey
            binding = Binding(
                relationshipId: snapshot.relationshipId, conversationId: snapshot.conversationId,
                transcriptHash: snapshot.transcriptHash
            )
            self.invitationDigest = invitationDigest
            role = snapshot.role
            localEndpoint = try MLDSAAlgorithm.mlDsa87.importKeyPair(
                privateKeyData: snapshot.localEndpointSecretKey, publicKeyData: localPin
            )
            peerEndpointKey = localInitiates ? snapshot.responderEndpointKey : snapshot.initiatorEndpointKey
            sendChain = SymmetricKey(data: snapshot.sendChain)
            receiveChain = SymmetricKey(data: snapshot.receiveChain)
            sendCounter = snapshot.sendCounter
            receiveCounter = snapshot.receiveCounter
        }

        func copyDeliveryProgress(into snapshot: inout DirectV5MessagingActivationState.Snapshot) {
            snapshot.sendChain = sendChain.dataRepresentation
            snapshot.receiveChain = receiveChain.dataRepresentation
            snapshot.sendCounter = sendCounter
            snapshot.receiveCounter = receiveCounter
        }

        public func seal(_ plaintext: Data) throws -> (wire: Data, state: State) {
            try seal(plaintext, type: .application)
        }

        /// Encodes an attachment descriptor for a peer whose support has been established.
        public func sealAttachment(_ descriptor: DirectV5Attachment.Descriptor) throws -> (wire: Data, state: State) {
            var plaintext = try descriptor.canonicalWire()
            defer { plaintext.secureWipe() }
            return try seal(plaintext, type: .attachment)
        }

        /// Binds a call to this activated relationship and the peer who started the call.
        public func callRelationshipBinding(initiatorRole: DirectV5Bootstrap.Role) -> Data {
            NoctweaveCallV2.relationshipBinding(directTranscriptHash: binding.transcriptHash, initiatorRole: initiatorRole)
        }

        /// Seal a call signal after the peers agree on the experimental Call v2 capability.
        /// Commit the returned state and wire together before transmission.
        public func sealCallSignal(
            _ signal: CallSignalV2,
            initiatorRole: DirectV5Bootstrap.Role
        ) throws -> (wire: Data, state: State) {
            try validateCallSignal(signal, initiatorRole: initiatorRole, sender: role)
            return try seal(EncodedContent.callSignal(signal).payload, type: .callSignal)
        }

        /// Open a call frame and check that the authenticated peer is its stated sender.
        /// Commit the returned state before applying the signal.
        public func openCallSignal(
            _ wire: Data,
            initiatorRole: DirectV5Bootstrap.Role
        ) throws -> (signal: CallSignalV2, state: State) {
            switch try openEnvelope(wire, allowedTypes: [.callSignal]).inbound {
            case .replay:
                throw Failure.counterReplay
            case .message(var plaintext, let state):
                defer { plaintext.secureWipe() }
                let content = EncodedContent(type: .callSignal, payload: plaintext, disposition: .silent)
                let signal = try content.decodeCallSignalV2()
                try validateCallSignal(signal, initiatorRole: initiatorRole, sender: peerRole)
                return (signal, state)
            }
        }

        private func validateCallSignal(
            _ signal: CallSignalV2,
            initiatorRole: DirectV5Bootstrap.Role,
            sender: DirectV5Bootstrap.Role
        ) throws {
            let senderRole: CallRoleV2 = sender == initiatorRole ? .initiator : .responder
            guard signal.relationshipBinding == callRelationshipBinding(initiatorRole: initiatorRole),
                  signal.senderRole == senderRole else {
                throw CallProtocolV2Error.relationshipBindingMismatch
            }
        }

        private func seal(_ plaintext: Data, type: FrameType) throws -> (wire: Data, state: State) {
            guard !plaintext.isEmpty, plaintext.count <= type.maximumPlaintextBytes else {
                throw Failure.invalidPayload
            }
            guard sendCounter <= maximumCounter else { throw Failure.counterExhausted }

            let header = binding.header(type: type, sender: role, counter: sendCounter)
            let keys = try step(chain: sendChain, header: header)
            let aad = try NoctweaveCanonicalJSON.encode(header)
            let nonce = AES.GCM.Nonce()
            let box = try AES.GCM.seal(plaintext, using: keys.message, nonce: nonce, authenticating: aad)
            let signed = EndpointInput(header: header, nonce: Data(nonce), ciphertext: box.ciphertext + box.tag)
            let signature = try localEndpoint.sign(NoctweaveCanonicalJSON.encode(signed))
            let wire = try NoctweaveCanonicalJSON.encode(Wire(
                header: header, nonce: signed.nonce, ciphertext: signed.ciphertext, signature: signature
            ))
            guard wire.count <= maximumWireBytes else { throw Failure.invalidFrame }

            var next = self
            next.sendChain = keys.nextChain
            next.sendCounter += 1
            return (wire, next)
        }

        /// Authenticate and decrypt the next inbound message. Commit the candidate before exposing delivery.
        public func open(_ wire: Data) throws -> (plaintext: Data, state: State) {
            switch try openInbound(wire) {
            case .message(let plaintext, let state): return (plaintext, state)
            case .replay: throw Failure.counterReplay
            }
        }

        func openInbound(_ wire: Data) throws -> Inbound {
            try openEnvelope(wire, allowedTypes: [.application]).inbound
        }

        /// Opens an authenticated raw message or attachment descriptor before committing the returned state.
        public func openTyped(_ wire: Data) throws -> (payload: ApplicationPayload, state: State) {
            switch try openTypedInbound(wire) {
            case .message(let payload, let state): return (payload, state)
            case .replay: throw Failure.counterReplay
            }
        }

        func openTypedInbound(_ wire: Data) throws -> TypedInbound {
            let opened = try openEnvelope(wire, allowedTypes: [.application, .attachment])
            switch opened.inbound {
            case .replay(let counter):
                return .replay(counter: counter)
            case .message(var plaintext, let next):
                switch opened.type {
                case .application:
                    return .message(payload: .application(plaintext), state: next)
                case .attachment:
                    defer { plaintext.secureWipe() }
                    let descriptor = try DirectV5Attachment.openDescriptor(plaintext)
                    return .message(payload: .attachment(descriptor), state: next)
                case .callSignal:
                    throw Failure.invalidFrame
                }
            }
        }

        private func openEnvelope(
            _ wire: Data,
            allowedTypes: Set<FrameType>
        ) throws -> (type: FrameType, inbound: Inbound) {
            guard !wire.isEmpty, wire.count <= maximumWireBytes,
                  let frame = try? NoctweaveCoder.decode(Wire.self, from: wire),
                  (try? NoctweaveCanonicalJSON.encode(frame)) == wire,
                  allowedTypes.contains(frame.header.type),
                  frame.header.counter <= maximumCounter,
                  frame.header == binding.header(type: frame.header.type, sender: peerRole, counter: frame.header.counter),
                  frame.nonce.count == nonceBytes,
                  frame.ciphertext.count > tagBytes,
                  frame.ciphertext.count <= frame.header.type.maximumPlaintextBytes + tagBytes,
                  frame.signature.count == signatureBytes else {
                throw Failure.invalidFrame
            }
            guard receiveCounter <= maximumCounter else { throw Failure.counterExhausted }

            let signed = EndpointInput(header: frame.header, nonce: frame.nonce, ciphertext: frame.ciphertext)
            guard try MLDSAAlgorithm.mlDsa87.verify(
                signature: frame.signature, data: NoctweaveCanonicalJSON.encode(signed), publicKeyData: peerEndpointKey
            ) else {
                throw Failure.invalidEndpointSignature
            }
            guard frame.header.counter >= receiveCounter else { return (frame.header.type, .replay(counter: frame.header.counter)) }
            guard frame.header.counter == receiveCounter else { throw Failure.counterGap }

            let keys = try step(chain: receiveChain, header: frame.header)
            let aad = try NoctweaveCanonicalJSON.encode(frame.header)
            let plaintext: Data
            do {
                let box = try AES.GCM.SealedBox(
                    nonce: AES.GCM.Nonce(data: frame.nonce),
                    ciphertext: frame.ciphertext.dropLast(tagBytes),
                    tag: frame.ciphertext.suffix(tagBytes)
                )
                plaintext = try AES.GCM.open(box, using: keys.message, authenticating: aad)
            } catch {
                throw Failure.decryptionFailed
            }

            var next = self
            next.receiveChain = keys.nextChain
            next.receiveCounter += 1
            return (frame.header.type, .message(plaintext: plaintext, state: next))
        }

        public var description: String { "DirectV5MessageSession.State(<redacted>)" }
        public var debugDescription: String { description }
        public var customMirror: Mirror { Mirror(self, children: [:], displayStyle: .struct) }

        func activationSnapshot(for result: DirectV5Bootstrap.AuthenticatedResult) throws -> DirectV5MessagingActivationState.Snapshot {
            let localInitiates = role == .initiator
            let initiatorKey = localInitiates ? localEndpoint.publicKeyData : peerEndpointKey
            let responderKey = localInitiates ? peerEndpointKey : localEndpoint.publicKeyData
            guard role == result.role,
                  invitationDigest == result.context.invitationDigest,
                  binding.relationshipId == result.context.relationshipId,
                  binding.conversationId == result.context.conversationId,
                  binding.transcriptHash == result.transcriptHash,
                  initiatorKey == result.initiatorEndpointKey,
                  responderKey == result.responderEndpointKey,
                  sendCounter == 0, receiveCounter == 0 else {
                throw DirectV5MessagingActivationError.invalidSnapshot
            }
            return DirectV5MessagingActivationState.Snapshot(
                version: version, profile: result.profile, generation: result.generation, role: role,
                relationshipId: binding.relationshipId, conversationId: binding.conversationId,
                transcriptHash: binding.transcriptHash,
                initiatorEndpointKey: initiatorKey, responderEndpointKey: responderKey,
                localEndpointSecretKey: localEndpoint.privateKeyData,
                sendChain: sendChain.dataRepresentation, receiveChain: receiveChain.dataRepresentation,
                sendCounter: sendCounter, receiveCounter: receiveCounter
            )
        }

        func routeExchangeMaterial() throws -> DirectV5RelayRouteExchange.SessionMaterial {
            guard sendCounter == 0, receiveCounter == 0 else { throw DirectV5RelayRouteExchange.Failure.invalidSession }
            let initiatorChain = role == .initiator ? sendChain : receiveChain
            let responderChain = role == .responder ? sendChain : receiveChain
            var input = Data()
            defer { input.secureWipe() }
            initiatorChain.withUnsafeBytes { input.append(contentsOf: $0) }
            responderChain.withUnsafeBytes { input.append(contentsOf: $0) }
            let seed = HKDF<SHA384>.deriveKey(
                inputKeyMaterial: SymmetricKey(data: input),
                salt: binding.transcriptHash,
                info: Data("nw.direct-v5.relay-route/key".utf8),
                outputByteCount: 32
            )
            return DirectV5RelayRouteExchange.SessionMaterial(
                invitationDigest: invitationDigest, relationshipID: binding.relationshipId,
                conversationID: binding.conversationId, transcriptHash: binding.transcriptHash,
                routingSeed: seed
            )
        }

        func signRouteGrant(_ body: DirectV5RelayRouteExchange.GrantBody) throws -> Data {
            guard matchesRouteGrant(body, sender: role) else { throw DirectV5RelayRouteExchange.Failure.invalidGrant }
            return try localEndpoint.sign(NoctweaveCanonicalJSON.encode(RouteGrantInput(body: body)))
        }

        func verifyRouteGrant(_ body: DirectV5RelayRouteExchange.GrantBody, signature: Data) throws -> Bool {
            guard matchesRouteGrant(body, sender: peerRole), signature.count == signatureBytes else { return false }
            return try MLDSAAlgorithm.mlDsa87.verify(
                signature: signature,
                data: NoctweaveCanonicalJSON.encode(RouteGrantInput(body: body)),
                publicKeyData: peerEndpointKey
            )
        }

        func routeLeaseControlBody(
            routeID: OpaqueReceiveRouteIDV2, previousRouteDigest: Data, renewalSequence: UInt64, renewedAt: UInt64
        ) -> DirectV5RouteLeaseControl.Body {
            DirectV5RouteLeaseControl.Body(
                type: DirectV5RouteLeaseControl.type, version: version, profile: DirectV5Bootstrap.profile,
                generation: DirectV5Bootstrap.generation, relationshipId: binding.relationshipId,
                conversationId: binding.conversationId, transcriptHash: binding.transcriptHash, sender: role,
                routeID: routeID, previousRouteDigest: previousRouteDigest,
                renewalSequence: renewalSequence, renewedAt: renewedAt
            )
        }

        func signRouteLeaseControl(_ body: DirectV5RouteLeaseControl.Body) throws -> Data {
            guard matchesRouteLeaseControl(body, sender: role) else { throw DirectV5RouteLeaseControl.Failure.invalidControl }
            return try localEndpoint.sign(NoctweaveCanonicalJSON.encode(DirectV5RouteLeaseControl.EndpointInput(body: body)))
        }

        func verifyRouteLeaseControl(_ body: DirectV5RouteLeaseControl.Body, signature: Data) throws -> Bool {
            guard matchesRouteLeaseControl(body, sender: peerRole), signature.count == signatureBytes else { return false }
            return try MLDSAAlgorithm.mlDsa87.verify(
                signature: signature, data: NoctweaveCanonicalJSON.encode(DirectV5RouteLeaseControl.EndpointInput(body: body)),
                publicKeyData: peerEndpointKey
            )
        }

        private func matchesRouteLeaseControl(_ body: DirectV5RouteLeaseControl.Body, sender: DirectV5Bootstrap.Role) -> Bool {
            body.type == DirectV5RouteLeaseControl.type
                && body.version == version
                && body.profile == DirectV5Bootstrap.profile
                && body.generation == DirectV5Bootstrap.generation
                && body.relationshipId == binding.relationshipId
                && body.conversationId == binding.conversationId
                && body.transcriptHash == binding.transcriptHash
                && body.sender == sender
        }

        func deliveryReceiptBody(_ checkpoint: DirectV5DeliveryReceipt.Checkpoint) -> DirectV5DeliveryReceipt.Body {
            DirectV5DeliveryReceipt.Body(
                type: DirectV5DeliveryReceipt.type, version: version, profile: DirectV5Bootstrap.profile,
                generation: DirectV5Bootstrap.generation, relationshipId: binding.relationshipId,
                conversationId: binding.conversationId, transcriptHash: binding.transcriptHash, sender: role,
                counter: checkpoint.counter, envelopeDigest: checkpoint.envelopeDigest
            )
        }

        func signDeliveryReceipt(_ body: DirectV5DeliveryReceipt.Body) throws -> Data {
            guard matchesDeliveryReceipt(body, sender: role), body.counter < receiveCounter else {
                throw DirectV5Delivery.Failure.invalidDeliveryReceipt
            }
            return try localEndpoint.sign(NoctweaveCanonicalJSON.encode(DirectV5DeliveryReceipt.EndpointInput(body: body)))
        }

        func verifyDeliveryReceipt(_ body: DirectV5DeliveryReceipt.Body, signature: Data) throws -> Bool {
            guard matchesDeliveryReceipt(body, sender: peerRole), signature.count == signatureBytes else { return false }
            return try MLDSAAlgorithm.mlDsa87.verify(
                signature: signature, data: NoctweaveCanonicalJSON.encode(DirectV5DeliveryReceipt.EndpointInput(body: body)),
                publicKeyData: peerEndpointKey
            )
        }

        var recoveryBinding: DirectV5RouteRecovery.SessionBinding {
            .init(relationshipID: binding.relationshipId, conversationID: binding.conversationId, transcriptHash: binding.transcriptHash)
        }

        func recoveryBody<Content: DirectV5RouteRecovery.Payload>(_ payload: Content) -> DirectV5RouteRecovery.Body<Content> {
            .init(
                type: Content.type, version: version, profile: DirectV5Bootstrap.profile, generation: DirectV5Bootstrap.generation,
                relationshipId: binding.relationshipId, conversationId: binding.conversationId,
                transcriptHash: binding.transcriptHash, sender: role, payload: payload
            )
        }

        func signRecoveryBody<Content: DirectV5RouteRecovery.Payload>(_ body: DirectV5RouteRecovery.Body<Content>) throws -> Data {
            guard matchesRecoveryBody(body, sender: role) else { throw DirectV5RouteRecovery.Failure.invalidContext }
            return try localEndpoint.sign(NoctweaveCanonicalJSON.encode(DirectV5RouteRecovery.EndpointInput(body: body)))
        }

        func verifyRecoveryBody<Content: DirectV5RouteRecovery.Payload>(
            _ body: DirectV5RouteRecovery.Body<Content>, signature: Data, sender: DirectV5Bootstrap.Role
        ) throws -> Bool {
            guard matchesRecoveryBody(body, sender: sender), signature.count == signatureBytes else { return false }
            let key = sender == role ? localEndpoint.publicKeyData : peerEndpointKey
            return try MLDSAAlgorithm.mlDsa87.verify(
                signature: signature, data: NoctweaveCanonicalJSON.encode(DirectV5RouteRecovery.EndpointInput(body: body)),
                publicKeyData: key
            )
        }

        private func matchesRecoveryBody<Content: DirectV5RouteRecovery.Payload>(
            _ body: DirectV5RouteRecovery.Body<Content>, sender: DirectV5Bootstrap.Role
        ) -> Bool {
            body.type == Content.type
                && body.version == version
                && body.profile == DirectV5Bootstrap.profile
                && body.generation == DirectV5Bootstrap.generation
                && body.binding == recoveryBinding
                && body.sender == sender
        }

        private func matchesDeliveryReceipt(_ body: DirectV5DeliveryReceipt.Body, sender: DirectV5Bootstrap.Role) -> Bool {
            body.type == DirectV5DeliveryReceipt.type
                && body.version == version
                && body.profile == DirectV5Bootstrap.profile
                && body.generation == DirectV5Bootstrap.generation
                && body.relationshipId == binding.relationshipId
                && body.conversationId == binding.conversationId
                && body.transcriptHash == binding.transcriptHash
                && body.sender == sender
        }

        private func matchesRouteGrant(_ body: DirectV5RelayRouteExchange.GrantBody, sender: DirectV5Bootstrap.Role) -> Bool {
            body.type == DirectV5RelayRouteExchange.grantType
                && body.version == version
                && body.profile == DirectV5Bootstrap.profile
                && body.generation == DirectV5Bootstrap.generation
                && body.relationshipId == binding.relationshipId
                && body.conversationId == binding.conversationId
                && body.transcriptHash == binding.transcriptHash
                && body.sender == sender
        }

        private var peerRole: DirectV5Bootstrap.Role { role == .initiator ? .responder : .initiator }
    }

    public static func start(
        _ result: DirectV5Bootstrap.AuthenticatedResult,
        localEndpoint: MLDSAKeyPair
    ) throws -> State {
        try State(result, localEndpoint: localEndpoint)
    }

    private static func initialChain(
        root: SymmetricKey,
        binding: Binding,
        sender: DirectV5Bootstrap.Role
    ) throws -> SymmetricKey {
        let info = try NoctweaveCanonicalJSON.encode(ChainInput(
            version: version,
            profile: DirectV5Bootstrap.profile,
            generation: DirectV5Bootstrap.generation,
            relationshipId: binding.relationshipId,
            conversationId: binding.conversationId,
            transcriptHash: binding.transcriptHash,
            sender: sender
        ))
        return HKDF<SHA384>.deriveKey(
            inputKeyMaterial: root, salt: binding.transcriptHash, info: info, outputByteCount: chainBytes
        )
    }

    private static func step(chain: SymmetricKey, header: Header) throws -> (message: SymmetricKey, nextChain: SymmetricKey) {
        let info = try NoctweaveCanonicalJSON.encode(StepInput(header: header))
        let material = HKDF<SHA384>.deriveKey(
            inputKeyMaterial: chain,
            salt: header.transcriptHash,
            info: info,
            outputByteCount: messageKeyBytes + chainBytes
        )
        return material.withUnsafeBytes { bytes in
            let message = SymmetricKey(data: UnsafeRawBufferPointer(rebasing: bytes[..<messageKeyBytes]))
            let nextChain = SymmetricKey(data: UnsafeRawBufferPointer(rebasing: bytes[messageKeyBytes...]))
            return (message, nextChain)
        }
    }

    private struct Binding: Sendable {
        let relationshipId: UUID
        let conversationId: UUID
        let transcriptHash: Data

        func header(type: FrameType, sender: DirectV5Bootstrap.Role, counter: UInt64) -> Header {
            Header(
                type: type, version: version, profile: DirectV5Bootstrap.profile, generation: DirectV5Bootstrap.generation,
                relationshipId: relationshipId, conversationId: conversationId, transcriptHash: transcriptHash,
                sender: sender, counter: counter
            )
        }
    }

    private struct Header: Codable, Equatable {
        let type: FrameType
        let version: Int
        let profile: String
        let generation: Int
        let relationshipId: UUID
        let conversationId: UUID
        let transcriptHash: Data
        let sender: DirectV5Bootstrap.Role
        let counter: UInt64
    }

    private struct ChainInput: Encodable {
        let purpose = "nw.direct-v5.application.chain"
        let version: Int
        let profile: String
        let generation: Int
        let relationshipId: UUID
        let conversationId: UUID
        let transcriptHash: Data
        let sender: DirectV5Bootstrap.Role
    }

    private struct StepInput: Encodable {
        let purpose: String
        let header: Header

        init(header: Header) {
            self.purpose = header.type.rawValue + ".step"
            self.header = header
        }
    }

    private struct EndpointInput: Encodable {
        let purpose: String
        let header: Header
        let nonce: Data
        let ciphertext: Data

        init(header: Header, nonce: Data, ciphertext: Data) {
            self.purpose = header.type.rawValue + ".endpoint"
            self.header = header
            self.nonce = nonce
            self.ciphertext = ciphertext
        }
    }

    private struct RouteGrantInput: Encodable {
        let purpose = "nw.direct-v5.route-grant.endpoint"
        let body: DirectV5RelayRouteExchange.GrantBody
    }

    private struct Wire: Codable {
        let header: Header
        let nonce: Data
        let ciphertext: Data
        let signature: Data
    }
}
