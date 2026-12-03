import CryptoKit
import Foundation

public enum DirectV5BootstrapJournalError: Error, Equatable, Sendable {
    case stateUnavailable
    case unauthorizedMutation
    case alreadyReserved
    case reservationConflict
    case legacyIdentifierConflict
    case reservationMissing
    case conflictingReceipt
    case capacityExceeded
}

/// Local replay and profile authority for the fresh Direct v5 bootstrap.
///
/// A reservation is terminal even if the cryptographic exchange is interrupted.
/// The journal retains proof metadata and the responder's exact confirmation,
/// with no session key material or in-progress handshake state.
public struct DirectV5BootstrapJournal: Codable, Equatable, Sendable {
    public static let maximumEntries = 256
    public static let maximumLegacyIdentifiers = 8_192
    private static let digestBytes = 48
    private static let maximumConfirmationBytes = 1_024

    public struct Reservation: Codable, Equatable, Sendable {
        public let invitationDigest: Data
        public let relationshipID: UUID
        public let conversationID: UUID
        public let role: DirectV5Bootstrap.Role
        public let initiatorAuthorityDigest: Data
        public let responderAuthorityDigest: Data

        fileprivate init(context: DirectV5Bootstrap.Context, role: DirectV5Bootstrap.Role) {
            invitationDigest = context.invitationDigest
            relationshipID = context.relationshipId
            conversationID = context.conversationId
            self.role = role
            initiatorAuthorityDigest = Data(SHA384.hash(data: context.initiatorAuthorityKey))
            responderAuthorityDigest = Data(SHA384.hash(data: context.responderAuthorityKey))
        }

        fileprivate var isStructurallyValid: Bool {
            invitationDigest.count == digestBytes
                && relationshipID != conversationID
                && initiatorAuthorityDigest.count == digestBytes
                && responderAuthorityDigest.count == digestBytes
                && initiatorAuthorityDigest != responderAuthorityDigest
        }

        fileprivate var identifiers: Set<UUID> { [relationshipID, conversationID] }

        fileprivate var authorities: Set<Data> { [initiatorAuthorityDigest, responderAuthorityDigest] }
    }

    public struct Receipt: Codable, Equatable, Sendable {
        public let transcriptHash: Data
        public let generation: Int
        public let profile: String
        public let outboundConfirmation: Data?

        fileprivate init(_ result: DirectV5Bootstrap.AuthenticatedResult) {
            transcriptHash = result.transcriptHash
            generation = result.generation
            profile = result.profile
            outboundConfirmation = result.outboundConfirmation
        }

        fileprivate func isStructurallyValid(for role: DirectV5Bootstrap.Role) -> Bool {
            guard transcriptHash.count == digestBytes,
                  generation == DirectV5Bootstrap.generation,
                  profile == DirectV5Bootstrap.profile else { return false }
            switch role {
            case .initiator:
                return outboundConfirmation == nil
            case .responder:
                guard let outboundConfirmation else { return false }
                return !outboundConfirmation.isEmpty
                    && outboundConfirmation.count <= maximumConfirmationBytes
            }
        }
    }

    public struct Entry: Codable, Equatable, Sendable {
        public let reservation: Reservation
        public fileprivate(set) var receipt: Receipt?
    }

    public private(set) var entries: [Entry] = []
    public private(set) var legacyIdentifiers: Set<UUID> = []

    var isEmpty: Bool { entries.isEmpty && legacyIdentifiers.isEmpty }

    private enum CodingKeys: String, CodingKey, CaseIterable {
        case entries
        case legacyIdentifiers
    }

    public init() {}

    public init(from decoder: Decoder) throws {
        let container = try strictClientStateContainer(
            decoder,
            keyedBy: CodingKeys.self,
            description: "Direct v5 bootstrap journal",
            optionalKeys: [.legacyIdentifiers]
        )
        entries = try container.decode([Entry].self, forKey: .entries)
        if container.contains(.legacyIdentifiers) {
            let encoded = try container.decode([String].self, forKey: .legacyIdentifiers)
            try requireValidClientStateDecoding(
                !encoded.isEmpty && encoded.count <= Self.maximumLegacyIdentifiers,
                key: .legacyIdentifiers,
                container: container,
                description: "Invalid legacy pairwise identifier count"
            )
            var previous = ""
            for identifier in encoded {
                guard let id = UUID(uuidString: identifier), id.uuidString == identifier, previous < identifier else {
                    throw DecodingError.dataCorruptedError(
                        forKey: .legacyIdentifiers, in: container, debugDescription: "Invalid legacy pairwise identifier"
                    )
                }
                legacyIdentifiers.insert(id)
                previous = identifier
            }
        }
        try requireValidClientStateDecoding(
            isStructurallyValid,
            key: .entries,
            container: container,
            description: "Invalid Direct v5 bootstrap journal"
        )
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(entries, forKey: .entries)
        if !legacyIdentifiers.isEmpty {
            try container.encode(legacyIdentifiers.map(\.uuidString).sorted(), forKey: .legacyIdentifiers)
        }
    }

    var isStructurallyValid: Bool {
        guard entries.count <= Self.maximumEntries,
              legacyIdentifiers.count <= Self.maximumLegacyIdentifiers else { return false }
        var invitations = Set<Data>()
        var identifiers = legacyIdentifiers
        var authorities = Set<Data>()
        for entry in entries {
            let reservation = entry.reservation
            guard reservation.isStructurallyValid,
                  entry.receipt?.isStructurallyValid(for: reservation.role) ?? true,
                  invitations.insert(reservation.invitationDigest).inserted,
                  identifiers.isDisjoint(with: reservation.identifiers),
                  authorities.isDisjoint(with: reservation.authorities) else { return false }
            identifiers.formUnion(reservation.identifiers)
            authorities.formUnion(reservation.authorities)
        }
        return true
    }

    mutating func preserveLegacyIdentifiers(_ identifiers: Set<UUID>) throws {
        let captured = legacyIdentifiers.union(identifiers)
        guard captured.count <= Self.maximumLegacyIdentifiers else {
            throw DirectV5BootstrapJournalError.capacityExceeded
        }
        guard entries.allSatisfy({ captured.isDisjoint(with: $0.reservation.identifiers) }) else {
            throw DirectV5BootstrapJournalError.legacyIdentifierConflict
        }
        legacyIdentifiers = captured
    }

    mutating func reserve(
        context: DirectV5Bootstrap.Context,
        role: DirectV5Bootstrap.Role
    ) throws -> Reservation {
        let reservation = Reservation(context: context, role: role)
        guard legacyIdentifiers.isDisjoint(with: reservation.identifiers) else {
            throw DirectV5BootstrapJournalError.legacyIdentifierConflict
        }
        if let existing = entries.first(where: {
            $0.reservation.invitationDigest == reservation.invitationDigest
                || !$0.reservation.identifiers.isDisjoint(with: reservation.identifiers)
                || !$0.reservation.authorities.isDisjoint(with: reservation.authorities)
        }) {
            throw existing.reservation == reservation
                ? DirectV5BootstrapJournalError.alreadyReserved
                : DirectV5BootstrapJournalError.reservationConflict
        }
        guard entries.count < Self.maximumEntries else {
            throw DirectV5BootstrapJournalError.capacityExceeded
        }
        entries.append(Entry(reservation: reservation, receipt: nil))
        return reservation
    }

    mutating func record(_ result: DirectV5Bootstrap.AuthenticatedResult) throws -> Receipt {
        let reservation = Reservation(context: result.context, role: result.role)
        guard legacyIdentifiers.isDisjoint(with: reservation.identifiers) else {
            throw DirectV5BootstrapJournalError.legacyIdentifierConflict
        }
        guard let index = entries.firstIndex(where: {
            $0.reservation.invitationDigest == reservation.invitationDigest
        }) else {
            throw DirectV5BootstrapJournalError.reservationMissing
        }
        guard entries[index].reservation == reservation else {
            throw DirectV5BootstrapJournalError.reservationConflict
        }
        let receipt = Receipt(result)
        guard receipt.isStructurallyValid(for: reservation.role) else {
            throw DirectV5BootstrapJournalError.conflictingReceipt
        }
        if let priorReceipt = entries[index].receipt {
            guard priorReceipt == receipt else {
                throw DirectV5BootstrapJournalError.conflictingReceipt
            }
            return priorReceipt
        }
        entries[index].receipt = receipt
        return receipt
    }
}
