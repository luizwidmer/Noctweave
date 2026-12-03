import Crypto
import CSQLite
import XCTest
@testable import NoctweaveRelayServer

final class NoctwebDataStoreTests: XCTestCase {
    private struct PublisherKey {
        let privateKey: Data
        let publicKey: Data

        init() throws {
            let pair = try OQSSignatureVerifier.shared.generateKeyPairThrowing(
                algorithm: NoctwebDataV2.signingAlgorithm
            )
            privateKey = pair.privateKey
            publicKey = pair.publicKey
        }

        func sign(_ data: Data) throws -> Data {
            try OQSSignatureVerifier.shared.signThrowing(
                data: data,
                privateKey: privateKey,
                publicKey: publicKey,
                algorithm: NoctwebDataV2.signingAlgorithm
            )
        }
    }

    func testMalformedAuthorizationTranscriptFailsClosedWithoutTrapping() {
        let authorization = NoctwebDataAuthorizationV2(
            actorKind: .publisher,
            actorID: "nwpub2_" + String(repeating: "a", count: 96),
            nonce: Data(repeating: 1, count: NoctwebDataV2.nonceBytes),
            expiresAt: Date(timeIntervalSince1970: .nan),
            signature: Data(
                repeating: 2,
                count: NoctwebDataV2.publisherSignatureBytes
            )
        )
        let request = NoctwebDataRecordGetRequestV2(
            databaseID: "nwdb2_" + String(repeating: "b", count: 96),
            collection: "records",
            recordID: "item",
            authorization: authorization
        )

        XCTAssertFalse(authorization.isStructurallyValid)
        XCTAssertFalse(request.isStructurallyValid)
        XCTAssertFalse(NoctwebDataTranscriptV2.getRecord(request).isEmpty)
    }

    func testRelayHandlerReadsLiveProvisioningConfiguration() throws {
        let initial = RelayConfiguration(
            netHostEnabled: true,
            noctwebDataEnabled: true,
            noctwebDataDatabaseCreationEnabled: false,
            publisherPassword: "old-password"
        )
        let configurationStore = RelayConfigurationStore(initial)
        let handler = RelayHandler(
            store: RelayStore(fileURL: nil, temporalBucketSeconds: 0),
            maxMessageBytes: 512 * 1_024,
            maxLineBytes: 640 * 1_024,
            localEndpoint: nil,
            relayConfiguration: initial,
            relayConfigurationStore: configurationStore,
            relayIdentityRuntime: RelayIdentityRuntime(
                keyMaterial: try RelayIdentityKeyMaterialV2.generate()
            ),
            forwardingRequestTimeoutSeconds: 2,
            noctwebDataStore: RelayNoctwebDataStore()
        )
        XCTAssertFalse(
            handler.currentRelayConfiguration
                .isNoctwebDataDatabaseCreationEnabled
        )
        XCTAssertEqual(
            handler.currentRelayConfiguration.publisherPassword,
            "old-password"
        )

        configurationStore.replace(with: RelayConfiguration(
            netHostEnabled: true,
            noctwebDataEnabled: true,
            noctwebDataDatabaseCreationEnabled: true,
            publisherPassword: "rotated-password"
        ))
        XCTAssertTrue(
            handler.currentRelayConfiguration
                .isNoctwebDataDatabaseCreationEnabled
        )
        XCTAssertEqual(
            handler.currentRelayConfiguration.publisherPassword,
            "rotated-password"
        )
    }

    func testNoctwebDataWorkLimiterBoundsDetachedJobs() {
        let limiter = NoctwebDataWorkLimiter(maximumInFlight: 2)
        XCTAssertTrue(limiter.tryAcquire())
        XCTAssertTrue(limiter.tryAcquire())
        XCTAssertFalse(limiter.tryAcquire())
        limiter.release()
        XCTAssertTrue(limiter.tryAcquire())
        limiter.release()
        limiter.release()
    }

    func testRetiredJavaScriptPublisherWriteFixtureIsRejected() {
        let fixture = Data(#"""
        {"databaseID":"nwdb1_0addfd02b26e7678f5503ad95acf98b2b660435245dcc1129c0469b923295991","collection":"catalog","recordID":"tea","payload":"eyJhbGdvcml0aG0iOiJBRVMtMjU2LUdDTSIsImNpcGhlcnRleHQiOiJKTWkyRFNKMFovSlZwY1U1Q0lRMElNOTd1aXNDbmhKTkdvaGdqNGR0eDB1WnB3MTZ0UFJJS0c4PSIsImtleUlEIjoiMk9LemdvVXN0emUwZEZIazN6aVlvM2hGc0o2V2RoaW1SSk1YZkRyVXJzcz0iLCJub25jZSI6InhUWEpobUhUNUNZRzM3ejMiLCJ2ZXJzaW9uIjoxfQ==","expectedRevision":0,"idempotencyKey":"72XdilVz9FaP+jIcSFiCgoJxeIfC+zMw2e55VY2AVYE=","authorization":{"actorKind":"publisher","actorID":"nwpub1_0141db19e5bf1c573e8c13e27b452cb4788658c6860ad54bca34d7fcb3fb93da","nonce":"mnZ9CQW8JooaIY/EMWQvzSl2sTVKD4/w/Xq1FnC+9Rw=","expiresAt":"2026-08-14T00:03:05Z","signature":"vZ/MQsEelDXzTQSEhfRNP3M0AqmTX6kDcafqW1aDdJBwCcB1hRbUx5W/LF8aAqd84gFI+U13K3cW/QzTeN0ECg=="}}
        """#.utf8)
        XCTAssertThrowsError(try RelayCodec.decoder().decode(
            NoctwebDataRecordPutRequestV2.self,
            from: fixture
        ))
    }

    func testRecordValidationRejectsExhaustedRevisionWithoutOverflowing() throws {
        let databaseID = "nwdb2_" + String(repeating: "a", count: 96)
        let payloadEncoder = JSONEncoder()
        payloadEncoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        let payload = try payloadEncoder.encode(NoctwebDataEncryptedPayloadV2(
            keyID: Data(repeating: 1, count: NoctwebDataV2.payloadKeyIDBytes),
            nonce: Data(repeating: 2, count: NoctwebDataV2.payloadNonceBytes),
            ciphertext: Data(repeating: 3, count: 17)
        ))
        let provenance = NoctwebDataRecordProvenanceV2(
            actorKind: .publisher,
            actorID: "nwpub2_" + String(repeating: "b", count: 96),
            actorSigningPublicKey: Data(repeating: 3, count: NoctwebDataV2.publisherPublicKeyBytes),
            authorizationNonce: Data(repeating: 4, count: NoctwebDataV2.nonceBytes),
            authorizationExpiresAt: Date(timeIntervalSince1970: 2),
            idempotencyKey: Data(repeating: 5, count: NoctwebDataV2.idempotencyKeyBytes),
            expectedRevision: .max,
            signature: Data(repeating: 6, count: NoctwebDataV2.publisherSignatureBytes)
        )
        let record = NoctwebDataRecordV2(
            databaseID: databaseID,
            collection: "items",
            recordID: "one",
            ownerAccountID: nil,
            payload: payload,
            revision: .max,
            createdAt: Date(timeIntervalSince1970: 1),
            updatedAt: Date(timeIntervalSince1970: 1),
            provenance: provenance
        )
        XCTAssertFalse(provenance.isStructurallyValid)
        XCTAssertFalse(record.isStructurallyValid)
        XCTAssertThrowsError(try RelayCodec.encoder().encode(record))
    }

    func testPublisherCRUDPersistsInsideRelaySQLite() throws {
        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent(UUID().uuidString, isDirectory: true)
        let sqliteURL = directory.appendingPathComponent("relay_store.sqlite")
        addTeardownBlock { try? FileManager.default.removeItem(at: directory) }

        let publisher = try PublisherKey()
        let origin = makeOrigin(publisher: publisher)
        let store = RelayNoctwebDataStore(fileURL: sqliteURL)
        try store.load()
        let create = try makeCreate(origin: origin, publisher: publisher)
        XCTAssertTrue(try store.createDatabase(create).created)

        let account = try OQSSignatureVerifier.shared.generateKeyPairThrowing(algorithm: NoctwebDataV2.signingAlgorithm)
        let registration = try makeRegistration(
            databaseID: origin.databaseID,
            privateKey: account.privateKey,
            publicKey: account.publicKey
        )
        XCTAssertTrue(try store.registerAccount(registration).created)

        let notice = try makePut(
            origin: origin,
            publisher: publisher,
            collection: "notices",
            recordID: "welcome",
            ownerAccountID: registration.accountID
        )
        let noticeRecord = try store.putRecord(
            notice,
            now: Date(timeIntervalSince1970: 10)
        )
        XCTAssertEqual(try store.getRecord(.init(
            databaseID: origin.databaseID,
            collection: "notices",
            recordID: "welcome",
            ownerAccountID: registration.accountID
        )), noticeRecord)
        XCTAssertEqual(try store.deleteRecord(
            makeDelete(record: noticeRecord, origin: origin, publisher: publisher)
        ).ownerAccountID, registration.accountID)

        let mixed = try makePut(
            origin: origin,
            publisher: publisher,
            collection: "mixed",
            recordID: "global"
        )
        let mixedRecord = try store.putRecord(
            mixed,
            now: Date(timeIntervalSince1970: 10)
        )
        XCTAssertEqual(
            try store.getRecord(
                makePublisherGet(
                    origin: origin,
                    publisher: publisher,
                    collection: "mixed",
                    recordID: "global"
                ),
                now: Date(timeIntervalSince1970: 10)
            ),
            mixedRecord
        )

        let unownedPrivateNotice = try makePut(
            origin: origin,
            publisher: publisher,
            collection: "private-notices",
            recordID: "orphaned"
        )
        XCTAssertThrowsError(try store.putRecord(
            unownedPrivateNotice,
            now: Date(timeIntervalSince1970: 10)
        )) {
            XCTAssertEqual($0 as? RelayNoctwebDataStoreError, .unauthorized)
        }

        let put = try makePut(origin: origin, publisher: publisher)
        let record = try store.putRecord(put, now: Date(timeIntervalSince1970: 10))
        XCTAssertEqual(record.revision, 1)
        XCTAssertEqual(
            try store.putRecord(put, now: Date(timeIntervalSince1970: 20)),
            record
        )
        XCTAssertEqual(try store.getRecord(.init(
            databaseID: origin.databaseID,
            collection: "products",
            recordID: "coffee"
        )), record)

        let restored = RelayNoctwebDataStore(fileURL: sqliteURL)
        try restored.load()
        XCTAssertEqual(try restored.listRecords(.init(
            databaseID: origin.databaseID,
            collection: "products",
            limit: 8
        )).records, [record])
        XCTAssertTrue(try tableExists("noctweb_data_databases_v3", at: sqliteURL))
        XCTAssertFalse(try tableExists("noctweb_data_service_v1", at: sqliteURL))

        let delete = try makeDelete(record: record, origin: origin, publisher: publisher)
        XCTAssertEqual(try restored.deleteRecord(delete).deletedRevision, 1)
        XCTAssertThrowsError(try restored.getRecord(.init(
            databaseID: origin.databaseID,
            collection: "products",
            recordID: "coffee"
        ))) { XCTAssertEqual($0 as? RelayNoctwebDataStoreError, .databaseUnavailable) }
    }

    func testWireRejectsUnknownFieldsAndInvalidSignature() throws {
        let publisher = try PublisherKey()
        let origin = makeOrigin(publisher: publisher)
        let create = try makeCreate(origin: origin, publisher: publisher)
        let request = RelayRequest.createNoctwebDatabaseV2(create)
        let encoded = try RelayCodec.encoder(sortedKeys: true).encode(request)
        XCTAssertEqual(try RelayCodec.decoder().decode(RelayRequest.self, from: encoded), request)

        var object = try XCTUnwrap(JSONSerialization.jsonObject(with: encoded) as? [String: Any])
        XCTAssertEqual(object["version"] as? Int, 2)
        var retiredFrame = object
        retiredFrame["version"] = 1
        XCTAssertThrowsError(try RelayCodec.decoder().decode(
            RelayRequest.self,
            from: JSONSerialization.data(withJSONObject: retiredFrame)
        ))
        var body = try XCTUnwrap(object["body"] as? [String: Any])
        body["unexpected"] = true
        object["body"] = body
        XCTAssertThrowsError(try RelayCodec.decoder().decode(
            RelayRequest.self,
            from: JSONSerialization.data(withJSONObject: object)
        ))

        let put = try makePut(origin: origin, publisher: publisher)
        var putObject = try XCTUnwrap(
            JSONSerialization.jsonObject(with: RelayCodec.encoder().encode(put))
                as? [String: Any]
        )
        putObject["unexpected"] = true
        XCTAssertThrowsError(try RelayCodec.decoder().decode(
            NoctwebDataRecordPutRequestV2.self,
            from: JSONSerialization.data(withJSONObject: putObject)
        ))

        let invalid = NoctwebDataDatabaseCreateRequestV2(
            origin: create.origin,
            collections: create.collections,
            idempotencyKey: create.idempotencyKey,
            signature: Data(repeating: 9, count: NoctwebDataV2.publisherSignatureBytes)
        )
        XCTAssertThrowsError(try RelayNoctwebDataStore().createDatabase(invalid)) {
            XCTAssertEqual($0 as? RelayNoctwebDataStoreError, .authenticationRequired)
        }
    }

    func testFreshStoreIsolatesRetiredDatabaseTables() throws {
        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent(UUID().uuidString, isDirectory: true)
        let sqliteURL = directory.appendingPathComponent("relay_store.sqlite")
        addTeardownBlock { try? FileManager.default.removeItem(at: directory) }

        try RelayNoctwebDataStore(fileURL: sqliteURL).load()
        var database: OpaquePointer?
        XCTAssertEqual(
            sqlite3_open_v2(sqliteURL.path, &database, SQLITE_OPEN_READWRITE, nil),
            SQLITE_OK
        )
        let opened = try XCTUnwrap(database)
        defer { sqlite3_close(opened) }
        XCTAssertEqual(sqlite3_exec(opened, """
            CREATE TABLE noctweb_data_service_v1 (
                singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
                snapshot BLOB NOT NULL
            );
            INSERT INTO noctweb_data_service_v1 (singleton, snapshot)
            VALUES (1, X'7B7D');
            CREATE TABLE noctweb_data_databases_v2 (
                database_id TEXT PRIMARY KEY NOT NULL,
                state BLOB NOT NULL
            );
            INSERT INTO noctweb_data_databases_v2 (database_id, state)
            VALUES ('retired', X'7B7D');
            """, nil, nil, nil), SQLITE_OK)

        let store = RelayNoctwebDataStore(fileURL: sqliteURL)
        try store.load()
        let publisher = try PublisherKey()
        let origin = makeOrigin(publisher: publisher)
        let request = try makeCreate(origin: origin, publisher: publisher)
        XCTAssertTrue(try store.createDatabase(request).created)
        let reopened = RelayNoctwebDataStore(fileURL: sqliteURL)
        try reopened.load()
        XCTAssertFalse(try reopened.createDatabase(request).created)
        var statement: OpaquePointer?
        XCTAssertEqual(sqlite3_prepare_v2(opened, """
            SELECT snapshot FROM noctweb_data_service_v1 WHERE singleton = 1
            UNION ALL
            SELECT state FROM noctweb_data_databases_v2 WHERE database_id = 'retired';
            """, -1, &statement, nil), SQLITE_OK)
        let rows = try XCTUnwrap(statement)
        defer { sqlite3_finalize(rows) }
        for _ in 0..<2 {
            XCTAssertEqual(sqlite3_step(rows), SQLITE_ROW)
            let bytes = try XCTUnwrap(sqlite3_column_blob(rows, 0))
            XCTAssertEqual(Data(bytes: bytes, count: Int(sqlite3_column_bytes(rows, 0))), Data("{}".utf8))
        }
        XCTAssertEqual(sqlite3_step(rows), SQLITE_DONE)
    }

    func testSQLiteSymlinkTargetIsRejected() throws {
        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent(UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(
            at: directory,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700]
        )
        let target = directory.appendingPathComponent("attacker.sqlite")
        try Data().write(to: target)
        let link = directory.appendingPathComponent("relay_store.sqlite")
        try FileManager.default.createSymbolicLink(
            at: link,
            withDestinationURL: target
        )
        addTeardownBlock { try? FileManager.default.removeItem(at: directory) }

        XCTAssertThrowsError(try RelayNoctwebDataStore(fileURL: link).load()) {
            XCTAssertEqual($0 as? RelayNoctwebDataStoreError, .corruptPersistence)
        }
    }

    private func makeOrigin(publisher: PublisherKey) -> NoctwebDataOriginV2 {
        let publicKey = publisher.publicKey
        return .init(
            relaySuffix: NoctwebRelaySuffixV1(rawValue: ".store")!,
            siteLabel: "market",
            publisherID: noctwebDataPublisherID(for: publicKey),
            publisherSigningPublicKey: publicKey
        )
    }

    private func makeCreate(
        origin: NoctwebDataOriginV2,
        publisher: PublisherKey
    ) throws -> NoctwebDataDatabaseCreateRequestV2 {
        let collections = [
            NoctwebDataCollectionV2(
                name: "products",
                readPolicy: .publicRead,
                writePolicy: .publisher
            ),
            NoctwebDataCollectionV2(
                name: "mixed",
                readPolicy: .ownerOrPublisher,
                writePolicy: .ownerOrPublisher
            ),
            NoctwebDataCollectionV2(
                name: "notices",
                readPolicy: .publicRead,
                writePolicy: .publisher
            ),
            NoctwebDataCollectionV2(
                name: "private-notices",
                readPolicy: .owner,
                writePolicy: .publisher
            ),
        ]
        let key = Data(repeating: 1, count: NoctwebDataV2.idempotencyKeyBytes)
        let draft = NoctwebDataDatabaseCreateRequestV2(
            origin: origin,
            collections: collections,
            idempotencyKey: key,
            signature: Data(repeating: 0, count: NoctwebDataV2.publisherSignatureBytes)
        )
        return .init(
            origin: origin,
            collections: collections,
            idempotencyKey: key,
            signature: try publisher.sign(NoctwebDataTranscriptV2.createDatabase(draft))
        )
    }

    private func makePut(
        origin: NoctwebDataOriginV2,
        publisher: PublisherKey,
        collection: String = "products",
        recordID: String = "coffee",
        ownerAccountID: String? = nil
    ) throws -> NoctwebDataRecordPutRequestV2 {
        let payload = try makeEncryptedPayload(
            Data(#"{"name":"Coffee","price":8}"#.utf8),
            databaseID: origin.databaseID,
            collection: collection,
            recordID: recordID,
            ownerAccountID: ownerAccountID,
            revision: 1
        )
        let nonce = Data(repeating: 2, count: NoctwebDataV2.nonceBytes)
        let idempotencyKey = Data(SHA256.hash(data: Data(
            "put\u{0}\(collection)\u{0}\(ownerAccountID ?? "")\u{0}\(recordID)".utf8
        )))
        let expiresAt = Date(timeIntervalSince1970: 120)
        let draftAuthorization = NoctwebDataAuthorizationV2(
            actorKind: .publisher,
            actorID: origin.publisherID,
            nonce: nonce,
            expiresAt: expiresAt,
            signature: Data(repeating: 0, count: NoctwebDataV2.publisherSignatureBytes)
        )
        let draft = NoctwebDataRecordPutRequestV2(
            databaseID: origin.databaseID,
            collection: collection,
            recordID: recordID,
            ownerAccountID: ownerAccountID,
            payload: payload,
            expectedRevision: 0,
            idempotencyKey: idempotencyKey,
            authorization: draftAuthorization
        )
        return .init(
            databaseID: draft.databaseID,
            collection: draft.collection,
            recordID: draft.recordID,
            ownerAccountID: ownerAccountID,
            payload: payload,
            expectedRevision: 0,
            idempotencyKey: idempotencyKey,
            authorization: .init(
                actorKind: .publisher,
                actorID: origin.publisherID,
                nonce: nonce,
                expiresAt: expiresAt,
                signature: try publisher.sign(NoctwebDataTranscriptV2.putRecord(draft))
            )
        )
    }

    private func makeDelete(
        record: NoctwebDataRecordV2,
        origin: NoctwebDataOriginV2,
        publisher: PublisherKey
    ) throws -> NoctwebDataRecordDeleteRequestV2 {
        let nonce = Data(repeating: 4, count: NoctwebDataV2.nonceBytes)
        let key = Data(SHA256.hash(data: Data(
            "\(record.collection)\u{0}\(record.ownerAccountID ?? "")\u{0}\(record.recordID)".utf8
        )))
        let expiresAt = Date(timeIntervalSince1970: floor(Date().timeIntervalSince1970) + 120)
        let draftAuthorization = NoctwebDataAuthorizationV2(
            actorKind: .publisher,
            actorID: origin.publisherID,
            nonce: nonce,
            expiresAt: expiresAt,
            signature: Data(repeating: 0, count: NoctwebDataV2.publisherSignatureBytes)
        )
        let draft = NoctwebDataRecordDeleteRequestV2(
            databaseID: record.databaseID,
            collection: record.collection,
            recordID: record.recordID,
            ownerAccountID: record.ownerAccountID,
            expectedRevision: record.revision,
            idempotencyKey: key,
            authorization: draftAuthorization
        )
        return .init(
            databaseID: record.databaseID,
            collection: record.collection,
            recordID: record.recordID,
            ownerAccountID: record.ownerAccountID,
            expectedRevision: record.revision,
            idempotencyKey: key,
            authorization: .init(
                actorKind: .publisher,
                actorID: origin.publisherID,
                nonce: nonce,
                expiresAt: expiresAt,
                signature: try publisher.sign(NoctwebDataTranscriptV2.deleteRecord(draft))
            )
        )
    }

    private func makePublisherGet(
        origin: NoctwebDataOriginV2,
        publisher: PublisherKey,
        collection: String,
        recordID: String,
        ownerAccountID: String? = nil
    ) throws -> NoctwebDataRecordGetRequestV2 {
        let nonce = Data(repeating: 6, count: NoctwebDataV2.nonceBytes)
        let expiresAt = Date(timeIntervalSince1970: 120)
        let draftAuthorization = NoctwebDataAuthorizationV2(
            actorKind: .publisher,
            actorID: origin.publisherID,
            nonce: nonce,
            expiresAt: expiresAt,
            signature: Data(repeating: 0, count: NoctwebDataV2.publisherSignatureBytes)
        )
        let draft = NoctwebDataRecordGetRequestV2(
            databaseID: origin.databaseID,
            collection: collection,
            recordID: recordID,
            ownerAccountID: ownerAccountID,
            authorization: draftAuthorization
        )
        return .init(
            databaseID: origin.databaseID,
            collection: collection,
            recordID: recordID,
            ownerAccountID: ownerAccountID,
            authorization: .init(
                actorKind: .publisher,
                actorID: origin.publisherID,
                nonce: nonce,
                expiresAt: expiresAt,
                signature: try publisher.sign(
                    NoctwebDataTranscriptV2.getRecord(draft)
                )
            )
        )
    }

    private func makeEncryptedPayload(
        _ plaintext: Data,
        databaseID: String,
        collection: String,
        recordID: String,
        ownerAccountID: String? = nil,
        revision: UInt64
    ) throws -> Data {
        let keyMaterial = Data(repeating: 0xA7, count: NoctwebDataV2.payloadKeyBytes)
        var keyIDMaterial = Data("org.noctweave.noctweb/payload-key-id/v2".utf8)
        keyIDMaterial.append(0)
        keyIDMaterial.append(keyMaterial)
        let keyID = Data(SHA384.hash(data: keyIDMaterial))
        var nonceMaterial = Data(databaseID.utf8)
        nonceMaterial.append(Data(collection.utf8))
        nonceMaterial.append(Data(recordID.utf8))
        nonceMaterial.append(plaintext)
        let nonce = Data(SHA256.hash(data: nonceMaterial).prefix(NoctwebDataV2.payloadNonceBytes))
        let aad = NoctwebDataTranscriptV2.encryptedPayloadAAD(
            databaseID: databaseID,
            collection: collection,
            recordID: recordID,
            ownerAccountID: ownerAccountID,
            revision: revision,
            keyID: keyID
        )
        let sealed = try AES.GCM.seal(
            plaintext,
            using: SymmetricKey(data: keyMaterial),
            nonce: AES.GCM.Nonce(data: nonce),
            authenticating: aad
        )
        let envelope = NoctwebDataEncryptedPayloadV2(
            keyID: keyID,
            nonce: nonce,
            ciphertext: sealed.ciphertext + sealed.tag
        )
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        return try encoder.encode(envelope)
    }

    private func makeRegistration(
        databaseID: String,
        privateKey: Data,
        publicKey: Data
    ) throws -> NoctwebDataAccountRegisterRequestV2 {
        let accountID = NoctwebDataAccountRegisterRequestV2.accountID(
            databaseID: databaseID,
            publicKey: publicKey
        )
        let key = Data(repeating: 7, count: NoctwebDataV2.idempotencyKeyBytes)
        let draft = NoctwebDataAccountRegisterRequestV2(
            databaseID: databaseID,
            accountID: accountID,
            accountSigningPublicKey: publicKey,
            idempotencyKey: key,
            signature: Data(repeating: 0, count: NoctwebDataV2.accountSignatureBytes)
        )
        return .init(
            databaseID: databaseID,
            accountID: accountID,
            accountSigningPublicKey: publicKey,
            idempotencyKey: key,
            signature: try OQSSignatureVerifier.shared.signThrowing(
                data: NoctwebDataTranscriptV2.registerAccount(draft),
                privateKey: privateKey,
                publicKey: publicKey,
                algorithm: NoctwebDataV2.signingAlgorithm
            )
        )
    }

    private func tableExists(_ name: String, at url: URL) throws -> Bool {
        var database: OpaquePointer?
        guard sqlite3_open_v2(url.path, &database, SQLITE_OPEN_READONLY, nil) == SQLITE_OK,
              let database else { return false }
        defer { sqlite3_close(database) }
        var statement: OpaquePointer?
        guard sqlite3_prepare_v2(
            database,
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?;",
            -1,
            &statement,
            nil
        ) == SQLITE_OK, let statement else { return false }
        defer { sqlite3_finalize(statement) }
        sqlite3_bind_text(statement, 1, name, -1, unsafeBitCast(-1, to: sqlite3_destructor_type.self))
        return sqlite3_step(statement) == SQLITE_ROW
    }
}
