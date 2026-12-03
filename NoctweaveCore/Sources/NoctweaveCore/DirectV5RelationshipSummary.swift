import Foundation

/// Local discovery metadata for an installed Direct v5 relationship.
public struct DirectV5RelationshipSummary: Encodable, Equatable {
    public let relationshipID: UUID
    public let conversationID: UUID
    /// Transport address. The store retains endpoint trust configuration.
    public let relay: RelayEndpoint
}

public extension ClientState {
    /// Installed relationships belonging to the active local persona.
    var activeDirectV5Relationships: [DirectV5RelationshipSummary] {
        directV5MessagingState.sessions.compactMap { session in
            guard session.ownerPersonaID == activePersonaID, session.status == .active,
                  let routing = session.routing else { return nil }
            let endpoint = routing.localReceiveRoute.relay
            return DirectV5RelationshipSummary(
                relationshipID: session.snapshot.relationshipId,
                conversationID: session.snapshot.conversationId,
                relay: RelayEndpoint(host: endpoint.host, port: endpoint.port,
                                     useTLS: endpoint.useTLS, transport: endpoint.transport)
            )
        }.sorted { $0.relationshipID.uuidString < $1.relationshipID.uuidString }
    }
}
