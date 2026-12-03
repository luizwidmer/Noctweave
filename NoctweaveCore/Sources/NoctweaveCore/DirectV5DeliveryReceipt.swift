import Foundation

/// An endpoint's cumulative receipt for durably opened application envelopes.
enum DirectV5DeliveryReceipt {
    static let type = "nw.direct-v5.delivery-receipt"
    private static let prefix = Data("\0nw.direct-v5.delivery-receipt\0".utf8)
    private static let maximumWireBytes = 8_192

    struct Checkpoint: Codable, Equatable, Sendable {
        let counter: UInt64
        let envelopeDigest: Data

        var isStructurallyValid: Bool {
            counter <= DirectV5MessageSession.maximumCounter && envelopeDigest.count == DirectV5DeliveryState.digestBytes
        }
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
        let counter: UInt64
        let envelopeDigest: Data

        var checkpoint: Checkpoint { Checkpoint(counter: counter, envelopeDigest: envelopeDigest) }
    }

    struct EndpointInput: Encodable {
        let purpose = "nw.direct-v5.delivery-receipt.endpoint"
        let body: Body
    }

    private struct Signed: Codable {
        let body: Body
        let endpointSignature: Data
    }

    static func recognizes(_ wire: Data) -> Bool { wire.starts(with: prefix) }

    static func seal(_ checkpoint: Checkpoint, session: DirectV5MessageSession.State) throws -> Data {
        guard checkpoint.isStructurallyValid else { throw DirectV5Delivery.Failure.invalidDeliveryReceipt }
        let body = session.deliveryReceiptBody(checkpoint)
        return try prefix + NoctweaveCanonicalJSON.encode(Signed(
            body: body, endpointSignature: session.signDeliveryReceipt(body)
        ))
    }

    static func open(_ wire: Data, session: DirectV5MessageSession.State) throws -> Checkpoint {
        guard recognizes(wire), wire.count <= maximumWireBytes else { throw DirectV5Delivery.Failure.invalidDeliveryReceipt }
        let encoded = Data(wire.dropFirst(prefix.count))
        guard let receipt = try? NoctweaveCoder.decode(Signed.self, from: encoded),
              try NoctweaveCanonicalJSON.encode(receipt) == encoded, receipt.body.checkpoint.isStructurallyValid,
              try session.verifyDeliveryReceipt(receipt.body, signature: receipt.endpointSignature) else {
            throw DirectV5Delivery.Failure.invalidDeliveryReceipt
        }
        return receipt.body.checkpoint
    }
}
