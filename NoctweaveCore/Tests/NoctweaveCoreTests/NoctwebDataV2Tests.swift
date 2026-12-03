import CryptoKit
import XCTest
@testable import NoctweaveCore

final class NoctwebDataV2Tests: XCTestCase {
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

    func testDatabaseCreationIsSeparatelyDefaultOff() {
        let serving = RelayConfiguration(
            kind: .standard,
            netHostEnabled: true,
            noctwebDataEnabled: true
        )
        XCTAssertTrue(serving.isNoctwebDataEnabled)
        XCTAssertFalse(serving.isNoctwebDataDatabaseCreationEnabled)

        let provisioning = RelayConfiguration(
            kind: .standard,
            netHostEnabled: true,
            noctwebDataEnabled: true,
            noctwebDataDatabaseCreationEnabled: true
        )
        XCTAssertTrue(provisioning.isNoctwebDataDatabaseCreationEnabled)
        XCTAssertEqual(
            NoctwebDataV2.advertisedCapabilityLimits(
                databaseCreationEnabled: false
            )["databaseCreationEnabled"],
            0
        )
        XCTAssertEqual(
            NoctwebDataV2.advertisedCapabilityLimits(
                databaseCreationEnabled: true
            )["databaseCreationEnabled"],
            1
        )
    }

    func testCrossLanguageOriginAccountAndPayload() throws {
        XCTAssertEqual(
            String(data: try! JSONEncoder().encode(NoctwebRelaySuffixV1(rawValue: ".vector")!), encoding: .utf8),
            #"".vector""#
        )
        let publisherKey = Data((0..<NoctwebDataV2.publisherPublicKeyBytes).map { UInt8($0 % 256) })
        let publisherID = noctwebDataPublisherID(for: publisherKey)
        XCTAssertEqual(
            publisherID,
            "nwpub2_c1fa15518b0ab9c7b12eb5d107aa363478d24dee1e0848ac00f99b3bccc545c390f94010e87e6ed6a10e0217c42e4402"
        )
        let origin = NoctwebDataOriginV2(
            relaySuffix: NoctwebRelaySuffixV1(rawValue: ".vector")!,
            siteLabel: "shop",
            publisherID: publisherID,
            publisherSigningPublicKey: publisherKey
        )
        XCTAssertEqual(
            origin.databaseID,
            "nwdb2_1302e3162320d5bbd5d17a360b83123510a30afacabd2ddc190999b4fa26bdfb900c529cd8cfbdcac9a6ee611f4347f7"
        )
        let accountKey = Data((0..<NoctwebDataV2.accountPublicKeyBytes).map {
            UInt8(($0 * 17 + 3) % 256)
        })
        let accountID = NoctwebDataAccountRegisterRequestV2.accountID(
            databaseID: origin.databaseID,
            publicKey: accountKey
        )
        XCTAssertEqual(
            accountID,
            "nwa2_6eade6da27ad80c8b7fa5871405daab339ad2c25e8b1b096744d1b56015885ced41f9cb5bc6f468ee3c0385d9c8d6959"
        )

        let javascriptCanonical = Data(#"{"algorithm":"AES-256-GCM","ciphertext":"GzRVaXgmvS2F38MPveRfFYjdenP0Dnk2XMGs73FI","keyID":"lKQiCErA0taHHJadstYD1X1AcFtYxehHVHhunD8pdNHHGDqBRL1RA/0eqz6BA7iZ","nonce":"xTXJhmHT5CYG37z3","version":2}"#.utf8)
        let payload = try XCTUnwrap(noctwebDataEncryptedPayload(from: javascriptCanonical))
        let aad = NoctwebDataTranscriptV2.encryptedPayloadAAD(
            databaseID: origin.databaseID,
            collection: "cart",
            recordID: "tea",
            ownerAccountID: accountID,
            revision: 1,
            keyID: payload.keyID
        )
        let sealed = try AES.GCM.SealedBox(
            nonce: AES.GCM.Nonce(data: payload.nonce),
            ciphertext: payload.ciphertext.dropLast(16),
            tag: payload.ciphertext.suffix(16)
        )
        let plaintext = try AES.GCM.open(
            sealed,
            using: SymmetricKey(data: Data(repeating: 7, count: NoctwebDataV2.payloadKeyBytes)),
            authenticating: aad
        )
        XCTAssertEqual(plaintext, Data(#"{"name":"tea"}"#.utf8))
    }

    func testMaximumRecordPageFitsDefaultRelayResponseBudget() throws {
        let databaseID = "nwdb2_" + String(repeating: "a", count: 96)
        let accountID = "nwa2_" + String(repeating: "b", count: 96)
        let collection = String(repeating: "c", count: 48)
        let payload = try noctwebDataEncodeEncryptedPayload(.init(
            keyID: Data(repeating: 1, count: NoctwebDataV2.payloadKeyIDBytes),
            nonce: Data(repeating: 2, count: NoctwebDataV2.payloadNonceBytes),
            ciphertext: Data(repeating: 3, count: 49_000)
        ))
        XCTAssertGreaterThan(payload.count, 65_000)
        XCTAssertLessThanOrEqual(payload.count, NoctwebDataV2.maximumRecordBytes)
        let records = (0..<NoctwebDataV2.maximumPage).map { index in
            let recordID = String(format: "%02d-", index)
                + String(repeating: "r", count: 90)
            return NoctwebDataRecordV2(
                databaseID: databaseID,
                collection: collection,
                recordID: recordID,
                ownerAccountID: accountID,
                payload: payload,
                revision: 1,
                createdAt: Date(timeIntervalSince1970: 1),
                updatedAt: Date(timeIntervalSince1970: 1),
                provenance: .init(
                    actorKind: .account,
                    actorID: accountID,
                    actorSigningPublicKey: Data(
                        repeating: 4,
                        count: NoctwebDataV2.accountPublicKeyBytes
                    ),
                    authorizationNonce: Data(
                        repeating: 5,
                        count: NoctwebDataV2.nonceBytes
                    ),
                    authorizationExpiresAt: Date(timeIntervalSince1970: 2),
                    idempotencyKey: Data(
                        repeating: 6,
                        count: NoctwebDataV2.idempotencyKeyBytes
                    ),
                    expectedRevision: 0,
                    signature: Data(
                        repeating: 7,
                        count: NoctwebDataV2.accountSignatureBytes
                    )
                )
            )
        }
        let list = NoctwebDataRecordListV2(records: records, nextCursor: nil)
        XCTAssertTrue(list.isStructurallyValid)
        let request = RelayRequest.listNoctwebRecords(.init(
            databaseID: databaseID,
            collection: collection,
            ownerAccountID: accountID,
            limit: NoctwebDataV2.maximumPage
        ))
        let response = RelayResponse.success(
            .noctwebRecords(list),
            respondingTo: request
        )
        XCTAssertLessThanOrEqual(
            try NoctweaveCoder.encode(response).count,
            RelayClientPolicy.defaultMaximumResponseBytes
        )
    }

    func testRecordValidationRejectsExhaustedRevisionWithoutOverflowing() throws {
        let databaseID = "nwdb2_" + String(repeating: "a", count: 96)
        let payload = try noctwebDataEncodeEncryptedPayload(.init(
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
        XCTAssertThrowsError(try NoctweaveCoder.encode(record))
    }

    func testPublisherAndOriginScopedAccountPoliciesCASAndPersistence() throws {
        let fileURL = FileManager.default.temporaryDirectory
            .appendingPathComponent(UUID().uuidString)
            .appendingPathComponent("relay_store.sqlite")
        addTeardownBlock {
            try? FileManager.default.removeItem(at: fileURL.deletingLastPathComponent())
        }
        let publisher = try NoctwebDataV2.signingAlgorithm.generateKeyPair()
        let origin = makeOrigin(publisher: publisher, label: "shop")
        let store = RelayNoctwebDataStore(fileURL: fileURL)
        let create = try makeCreate(
            origin: origin,
            collections: [
                .init(name: "catalog", readPolicy: .publicRead, writePolicy: .publisher),
                .init(name: "carts", readPolicy: .owner, writePolicy: .owner),
                .init(name: "mixed", readPolicy: .ownerOrPublisher, writePolicy: .ownerOrPublisher),
                .init(name: "notices", readPolicy: .publicRead, writePolicy: .publisher),
                .init(name: "private-notices", readPolicy: .owner, writePolicy: .publisher),
            ],
            publisher: publisher
        )
        XCTAssertTrue(try store.createDatabase(create).created)
        XCTAssertFalse(try store.createDatabase(create).created)

        let account = try NoctwebDataV2.signingAlgorithm.generateKeyPair()
        let registration = try makeRegistration(databaseID: origin.databaseID, account: account)
        XCTAssertTrue(try store.registerAccount(registration).created)

        let cart = try makeAccountPut(
            databaseID: origin.databaseID,
            collection: "carts",
            recordID: "active",
            payload: Data(#"{"sku":"tea","quantity":2}"#.utf8),
            expectedRevision: 0,
            account: account,
            accountID: registration.accountID
        )
        let inserted = try store.putRecord(cart)
        XCTAssertEqual(inserted.revision, 1)
        XCTAssertEqual(try store.putRecord(cart), inserted, "identical idempotent replay must be stable")
        XCTAssertThrowsError(try store.getRecord(.init(
            databaseID: origin.databaseID,
            collection: "carts",
            recordID: "active"
        ))) { XCTAssertEqual($0 as? RelayNoctwebDataStoreError, .unauthorized) }

        let authorizedGet = try makeAccountGet(
            databaseID: origin.databaseID,
            collection: "carts",
            recordID: "active",
            account: account,
            accountID: registration.accountID
        )
        XCTAssertEqual(try store.getRecord(authorizedGet), inserted)
        XCTAssertThrowsError(try store.getRecord(authorizedGet)) {
            XCTAssertEqual($0 as? RelayNoctwebDataStoreError, .authenticationRequired)
        }

        let expiredGet = try makeAccountGet(
            databaseID: origin.databaseID,
            collection: "carts",
            recordID: "active",
            account: account,
            accountID: registration.accountID,
            expiresAt: Date(timeIntervalSince1970: 1)
        )
        XCTAssertThrowsError(try store.getRecord(expiredGet)) {
            XCTAssertEqual($0 as? RelayNoctwebDataStoreError, .authenticationRequired)
        }

        let secondAccount = try NoctwebDataV2.signingAlgorithm.generateKeyPair()
        let secondRegistration = try makeRegistration(
            databaseID: origin.databaseID,
            account: secondAccount
        )
        XCTAssertTrue(try store.registerAccount(secondRegistration).created)
        let secondCart = try makeAccountPut(
            databaseID: origin.databaseID,
            collection: "carts",
            recordID: "active",
            payload: Data(#"{"sku":"coffee","quantity":1}"#.utf8),
            expectedRevision: 0,
            account: secondAccount,
            accountID: secondRegistration.accountID
        )
        let secondInserted = try store.putRecord(secondCart)
        XCTAssertEqual(secondInserted.recordID, inserted.recordID)
        XCTAssertNotEqual(secondInserted.ownerAccountID, inserted.ownerAccountID)
        let secondGet = try makeAccountGet(
            databaseID: origin.databaseID,
            collection: "carts",
            recordID: "active",
            account: secondAccount,
            accountID: secondRegistration.accountID
        )
        XCTAssertEqual(try store.getRecord(secondGet), secondInserted)

        let ownerNotice = try makePublisherPut(
            databaseID: origin.databaseID,
            collection: "notices",
            recordID: "shared",
            payload: Data(#"{"message":"hello"}"#.utf8),
            publisher: publisher,
            publisherID: origin.publisherID,
            ownerAccountID: registration.accountID
        )
        let ownerNoticeRecord = try store.putRecord(ownerNotice)
        XCTAssertEqual(
            try store.getRecord(.init(
                databaseID: origin.databaseID,
                collection: "notices",
                recordID: "shared",
                ownerAccountID: registration.accountID
            )),
            ownerNoticeRecord
        )
        XCTAssertEqual(
            try store.listRecords(.init(
                databaseID: origin.databaseID,
                collection: "notices",
                ownerAccountID: registration.accountID,
                limit: 8
            )).records,
            [ownerNoticeRecord]
        )
        let ownerNoticeDelete = try makePublisherDelete(
            record: ownerNoticeRecord,
            publisher: publisher,
            publisherID: origin.publisherID
        )
        XCTAssertEqual(
            try store.deleteRecord(ownerNoticeDelete).ownerAccountID,
            registration.accountID
        )

        let unownedMixed = try makePublisherPut(
            databaseID: origin.databaseID,
            collection: "mixed",
            recordID: "global",
            payload: Data(#"{"message":"publisher"}"#.utf8),
            publisher: publisher,
            publisherID: origin.publisherID
        )
        let unownedMixedRecord = try store.putRecord(unownedMixed)
        XCTAssertEqual(
            try store.getRecord(makePublisherGet(
                databaseID: origin.databaseID,
                collection: "mixed",
                recordID: "global",
                publisher: publisher,
                publisherID: origin.publisherID
            )),
            unownedMixedRecord
        )

        let unownedPrivateNotice = try makePublisherPut(
            databaseID: origin.databaseID,
            collection: "private-notices",
            recordID: "orphaned",
            payload: Data(#"{"message":"unreachable"}"#.utf8),
            publisher: publisher,
            publisherID: origin.publisherID
        )
        XCTAssertThrowsError(try store.putRecord(unownedPrivateNotice)) {
            XCTAssertEqual($0 as? RelayNoctwebDataStoreError, .unauthorized)
        }

        let stale = try makeAccountPut(
            databaseID: origin.databaseID,
            collection: "carts",
            recordID: "active",
            payload: Data(#"{"sku":"tea","quantity":3}"#.utf8),
            expectedRevision: 0,
            account: account,
            accountID: registration.accountID
        )
        XCTAssertThrowsError(try store.putRecord(stale)) {
            XCTAssertEqual($0 as? RelayNoctwebDataStoreError, .conflict)
        }

        let catalog = try makePublisherPut(
            databaseID: origin.databaseID,
            collection: "catalog",
            recordID: "tea",
            payload: Data(#"{"price":12,"stock":4}"#.utf8),
            publisher: publisher,
            publisherID: origin.publisherID
        )
        XCTAssertEqual(try store.putRecord(catalog).recordID, "tea")
        let publicList = try store.listRecords(.init(
            databaseID: origin.databaseID,
            collection: "catalog",
            limit: 8
        ))
        XCTAssertEqual(publicList.records.map(\.recordID), ["tea"])

        let restored = RelayNoctwebDataStore(fileURL: fileURL)
        try restored.load()
        XCTAssertEqual(try restored.getRecord(authorizedGet), inserted)

        let otherOrigin = makeOrigin(publisher: try NoctwebDataV2.signingAlgorithm.generateKeyPair(), label: "shop")
        XCTAssertNotEqual(origin.databaseID, otherOrigin.databaseID)
        XCTAssertThrowsError(try restored.getRecord(.init(
            databaseID: otherOrigin.databaseID,
            collection: "catalog",
            recordID: "tea"
        ))) { XCTAssertEqual($0 as? RelayNoctwebDataStoreError, .databaseUnavailable) }
    }

    func testWireRoundTripAndTamperedSignatureRejection() throws {
        let publisher = try NoctwebDataV2.signingAlgorithm.generateKeyPair()
        let origin = makeOrigin(publisher: publisher, label: "wire")
        let create = try makeCreate(
            origin: origin,
            collections: [.init(name: "items", readPolicy: .publicRead, writePolicy: .publisher)],
            publisher: publisher
        )
        let request = RelayRequest.createNoctwebDatabase(create)
        let encoded = try JSONEncoder().encode(request)
        XCTAssertEqual(try JSONDecoder().decode(RelayRequest.self, from: encoded), request)
        var retiredFrame = try XCTUnwrap(JSONSerialization.jsonObject(with: encoded) as? [String: Any])
        XCTAssertEqual(retiredFrame["version"] as? Int, 2)
        retiredFrame["version"] = 1
        XCTAssertThrowsError(try JSONDecoder().decode(
            RelayRequest.self,
            from: JSONSerialization.data(withJSONObject: retiredFrame)
        ))
        let substituted = RelayResponse.success(
            .noctwebDatabase(.init(
                databaseID: "nwdb2_" + String(repeating: "0", count: 96),
                created: true
            )),
            respondingTo: request
        )
        XCTAssertTrue(substituted.isResponse(to: request))
        XCTAssertFalse(substituted.isSemanticallyBound(to: request))

        let store = RelayNoctwebDataStore()
        XCTAssertTrue(try store.createDatabase(create).created)
        let validPut = try makePublisherPut(
            databaseID: origin.databaseID,
            collection: "items",
            recordID: "one",
            payload: Data("valid".utf8),
            publisher: publisher,
            publisherID: origin.publisherID
        )
        let tampered = NoctwebDataRecordPutRequestV2(
            databaseID: validPut.databaseID,
            collection: validPut.collection,
            recordID: validPut.recordID,
            ownerAccountID: nil,
            payload: try makeEncryptedPayload(
                Data("tampered".utf8),
                databaseID: validPut.databaseID,
                collection: validPut.collection,
                recordID: validPut.recordID,
                ownerAccountID: nil,
                revision: validPut.expectedRevision + 1
            ),
            expectedRevision: validPut.expectedRevision,
            idempotencyKey: validPut.idempotencyKey,
            authorization: validPut.authorization
        )
        XCTAssertThrowsError(try store.putRecord(tampered)) {
            XCTAssertEqual($0 as? RelayNoctwebDataStoreError, .authenticationRequired)
        }

        var putObject = try XCTUnwrap(
            JSONSerialization.jsonObject(with: JSONEncoder().encode(validPut))
                as? [String: Any]
        )
        putObject["unexpected"] = true
        XCTAssertThrowsError(try JSONDecoder().decode(
            NoctwebDataRecordPutRequestV2.self,
            from: JSONSerialization.data(withJSONObject: putObject)
        ))

        let envelope = NoctwebDataEncryptedPayloadV2(
            keyID: Data(repeating: 7, count: NoctwebDataV2.payloadKeyIDBytes),
            nonce: Data(repeating: 8, count: NoctwebDataV2.payloadNonceBytes),
            ciphertext: Data(repeating: 9, count: 17)
        )
        let canonical = try noctwebDataEncodeEncryptedPayload(envelope)
        let noncanonical = try JSONSerialization.data(
            withJSONObject: JSONSerialization.jsonObject(with: canonical),
            options: [.prettyPrinted]
        )
        XCTAssertNotEqual(canonical, noncanonical)
        XCTAssertNil(noctwebDataEncryptedPayload(from: noncanonical))

        let retiredPayload = Data(#"{"algorithm":"AES-256-GCM","ciphertext":"JMi2DSJ0Z/JVpcU5CIQ0IM97uisCnhJNGohgj4dtx0uZpw16tPRIKG8=","keyID":"2OKzgoUstze0dFHk3ziYo3hFsJ6WdhimRJMXfDrUrss=","nonce":"xTXJhmHT5CYG37z3","version":1}"#.utf8)
        XCTAssertNil(noctwebDataEncryptedPayload(from: retiredPayload))
    }

    private func makeOrigin(
        publisher: MLDSAKeyPair,
        label: String
    ) -> NoctwebDataOriginV2 {
        let publicKey = publisher.publicKeyData
        return NoctwebDataOriginV2(
            relaySuffix: NoctwebRelaySuffixV1(rawValue: ".test")!,
            siteLabel: label,
            publisherID: noctwebDataPublisherID(for: publicKey),
            publisherSigningPublicKey: publicKey
        )
    }

    private func makeCreate(
        origin: NoctwebDataOriginV2,
        collections: [NoctwebDataCollectionV2],
        publisher: MLDSAKeyPair
    ) throws -> NoctwebDataDatabaseCreateRequestV2 {
        let key = Data(repeating: 1, count: NoctwebDataV2.idempotencyKeyBytes)
        let draft = NoctwebDataDatabaseCreateRequestV2(
            origin: origin,
            collections: collections,
            idempotencyKey: key,
            signature: Data(repeating: 0, count: NoctwebDataV2.publisherSignatureBytes)
        )
        return NoctwebDataDatabaseCreateRequestV2(
            origin: origin,
            collections: collections,
            idempotencyKey: key,
            signature: try publisher.sign(NoctwebDataTranscriptV2.createDatabase(draft))
        )
    }

    private func makeRegistration(
        databaseID: String,
        account: MLDSAKeyPair
    ) throws -> NoctwebDataAccountRegisterRequestV2 {
        let accountID = NoctwebDataAccountRegisterRequestV2.accountID(
            databaseID: databaseID,
            publicKey: account.publicKeyData
        )
        let key = Data(repeating: 2, count: NoctwebDataV2.idempotencyKeyBytes)
        let draft = NoctwebDataAccountRegisterRequestV2(
            databaseID: databaseID,
            accountID: accountID,
            accountSigningPublicKey: account.publicKeyData,
            idempotencyKey: key,
            signature: Data(repeating: 0, count: NoctwebDataV2.accountSignatureBytes)
        )
        return .init(
            databaseID: databaseID,
            accountID: accountID,
            accountSigningPublicKey: account.publicKeyData,
            idempotencyKey: key,
            signature: try account.sign(NoctwebDataTranscriptV2.registerAccount(draft))
        )
    }

    private func makeAccountPut(
        databaseID: String,
        collection: String,
        recordID: String,
        payload: Data,
        expectedRevision: UInt64,
        account: MLDSAKeyPair,
        accountID: String
    ) throws -> NoctwebDataRecordPutRequestV2 {
        let nonce = Data(repeating: 3, count: NoctwebDataV2.nonceBytes)
        let encryptedPayload = try makeEncryptedPayload(
            payload,
            databaseID: databaseID,
            collection: collection,
            recordID: recordID,
            ownerAccountID: accountID,
            revision: expectedRevision + 1
        )
        let key = Data(SHA256.hash(data: encryptedPayload + Data(recordID.utf8)))
        let expiresAt = authorizationExpiry()
        let draftAuthorization = NoctwebDataAuthorizationV2(
            actorKind: .account,
            actorID: accountID,
            nonce: nonce,
            expiresAt: expiresAt,
            signature: Data(repeating: 0, count: NoctwebDataV2.accountSignatureBytes)
        )
        let draft = NoctwebDataRecordPutRequestV2(
            databaseID: databaseID,
            collection: collection,
            recordID: recordID,
            ownerAccountID: accountID,
            payload: encryptedPayload,
            expectedRevision: expectedRevision,
            idempotencyKey: key,
            authorization: draftAuthorization
        )
        let authorization = NoctwebDataAuthorizationV2(
            actorKind: .account,
            actorID: accountID,
            nonce: nonce,
            expiresAt: expiresAt,
            signature: try account.sign(NoctwebDataTranscriptV2.putRecord(draft))
        )
        return .init(
            databaseID: databaseID,
            collection: collection,
            recordID: recordID,
            ownerAccountID: accountID,
            payload: encryptedPayload,
            expectedRevision: expectedRevision,
            idempotencyKey: key,
            authorization: authorization
        )
    }

    private func makeAccountGet(
        databaseID: String,
        collection: String,
        recordID: String,
        account: MLDSAKeyPair,
        accountID: String,
        expiresAt suppliedExpiry: Date? = nil
    ) throws -> NoctwebDataRecordGetRequestV2 {
        let nonce = Data(repeating: 4, count: NoctwebDataV2.nonceBytes)
        let expiresAt = suppliedExpiry ?? authorizationExpiry()
        let draftAuthorization = NoctwebDataAuthorizationV2(
            actorKind: .account,
            actorID: accountID,
            nonce: nonce,
            expiresAt: expiresAt,
            signature: Data(repeating: 0, count: NoctwebDataV2.accountSignatureBytes)
        )
        let draft = NoctwebDataRecordGetRequestV2(
            databaseID: databaseID,
            collection: collection,
            recordID: recordID,
            ownerAccountID: accountID,
            authorization: draftAuthorization
        )
        let authorization = NoctwebDataAuthorizationV2(
            actorKind: .account,
            actorID: accountID,
            nonce: nonce,
            expiresAt: expiresAt,
            signature: try account.sign(NoctwebDataTranscriptV2.getRecord(draft))
        )
        return .init(
            databaseID: databaseID,
            collection: collection,
            recordID: recordID,
            ownerAccountID: accountID,
            authorization: authorization
        )
    }

    private func makePublisherPut(
        databaseID: String,
        collection: String,
        recordID: String,
        payload: Data,
        publisher: MLDSAKeyPair,
        publisherID: String,
        ownerAccountID: String? = nil
    ) throws -> NoctwebDataRecordPutRequestV2 {
        let nonce = Data(repeating: 5, count: NoctwebDataV2.nonceBytes)
        let encryptedPayload = try makeEncryptedPayload(
            payload,
            databaseID: databaseID,
            collection: collection,
            recordID: recordID,
            ownerAccountID: ownerAccountID,
            revision: 1
        )
        let key = Data(SHA256.hash(data: encryptedPayload + Data(recordID.utf8)))
        let expiresAt = authorizationExpiry()
        let draftAuthorization = NoctwebDataAuthorizationV2(
            actorKind: .publisher,
            actorID: publisherID,
            nonce: nonce,
            expiresAt: expiresAt,
            signature: Data(repeating: 0, count: NoctwebDataV2.publisherSignatureBytes)
        )
        let draft = NoctwebDataRecordPutRequestV2(
            databaseID: databaseID,
            collection: collection,
            recordID: recordID,
            ownerAccountID: ownerAccountID,
            payload: encryptedPayload,
            expectedRevision: 0,
            idempotencyKey: key,
            authorization: draftAuthorization
        )
        let authorization = NoctwebDataAuthorizationV2(
            actorKind: .publisher,
            actorID: publisherID,
            nonce: nonce,
            expiresAt: expiresAt,
            signature: try publisher.sign(NoctwebDataTranscriptV2.putRecord(draft))
        )
        return .init(
            databaseID: databaseID,
            collection: collection,
            recordID: recordID,
            ownerAccountID: ownerAccountID,
            payload: encryptedPayload,
            expectedRevision: 0,
            idempotencyKey: key,
            authorization: authorization
        )
    }

    private func makePublisherGet(
        databaseID: String,
        collection: String,
        recordID: String,
        publisher: MLDSAKeyPair,
        publisherID: String,
        ownerAccountID: String? = nil
    ) throws -> NoctwebDataRecordGetRequestV2 {
        let nonce = Data(repeating: 6, count: NoctwebDataV2.nonceBytes)
        let expiresAt = authorizationExpiry()
        let draftAuthorization = NoctwebDataAuthorizationV2(
            actorKind: .publisher,
            actorID: publisherID,
            nonce: nonce,
            expiresAt: expiresAt,
            signature: Data(repeating: 0, count: NoctwebDataV2.publisherSignatureBytes)
        )
        let draft = NoctwebDataRecordGetRequestV2(
            databaseID: databaseID,
            collection: collection,
            recordID: recordID,
            ownerAccountID: ownerAccountID,
            authorization: draftAuthorization
        )
        return .init(
            databaseID: databaseID,
            collection: collection,
            recordID: recordID,
            ownerAccountID: ownerAccountID,
            authorization: .init(
                actorKind: .publisher,
                actorID: publisherID,
                nonce: nonce,
                expiresAt: expiresAt,
                signature: try publisher.sign(
                    NoctwebDataTranscriptV2.getRecord(draft)
                )
            )
        )
    }

    private func makePublisherDelete(
        record: NoctwebDataRecordV2,
        publisher: MLDSAKeyPair,
        publisherID: String
    ) throws -> NoctwebDataRecordDeleteRequestV2 {
        let nonce = Data(repeating: 6, count: NoctwebDataV2.nonceBytes)
        let key = Data(SHA256.hash(data: Data(
            "\(record.collection)\u{0}\(record.ownerAccountID ?? "")\u{0}\(record.recordID)".utf8
        )))
        let expiresAt = authorizationExpiry()
        let draftAuthorization = NoctwebDataAuthorizationV2(
            actorKind: .publisher,
            actorID: publisherID,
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
                actorID: publisherID,
                nonce: nonce,
                expiresAt: expiresAt,
                signature: try publisher.sign(
                    NoctwebDataTranscriptV2.deleteRecord(draft)
                )
            )
        )
    }

    private func authorizationExpiry() -> Date {
        Date(timeIntervalSince1970: floor(Date().timeIntervalSince1970) + 120)
    }

    private func makeEncryptedPayload(
        _ plaintext: Data,
        databaseID: String,
        collection: String,
        recordID: String,
        ownerAccountID: String?,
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
        return try noctwebDataEncodeEncryptedPayload(.init(
            keyID: keyID,
            nonce: nonce,
            ciphertext: sealed.ciphertext + sealed.tag
        ))
    }
}
