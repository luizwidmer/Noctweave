import Foundation
import XCTest
@testable import NoctweaveRelayServer

final class OQSSignatureVerifierTests: XCTestCase {
    func testExplicitMLDSA87SignsAndVerifiesUsingExactParameterLengths() throws {
        let verifier = OQSSignatureVerifier.shared
        let message = Data("relay signature profile test".utf8)
        XCTAssertTrue(verifier.isAvailable(for: .mlDSA87))

        let key = try verifier.generateKeyPairThrowing(algorithm: .mlDSA87)
        XCTAssertEqual(key.publicKey.count, 2_592)
        XCTAssertEqual(key.privateKey.count, 4_896)
        let signature = try verifier.signThrowing(
            data: message, privateKey: key.privateKey, publicKey: key.publicKey, algorithm: .mlDSA87
        )
        XCTAssertEqual(signature.count, 4_627)
        XCTAssertTrue(try verifier.verifyThrowing(
            signature: signature, data: message, publicKey: key.publicKey, algorithm: .mlDSA87
        ))
        XCTAssertFalse(try verifier.verifyThrowing(
            signature: signature, data: message + Data([1]), publicKey: key.publicKey, algorithm: .mlDSA87
        ))
        XCTAssertFalse(try verifier.verifyThrowing(
            signature: signature.dropLast(), data: message, publicKey: key.publicKey, algorithm: .mlDSA87
        ))
        XCTAssertFalse(try verifier.verifyThrowing(
            signature: signature, data: message, publicKey: key.publicKey.dropLast(), algorithm: .mlDSA87
        ))
        XCTAssertFalse(try verifier.verifyThrowing(signature: signature, data: message, publicKey: key.publicKey))
    }

    func testDefaultMLDSA65RemainsSeparateAndCannotSignAsMLDSA87() throws {
        let verifier = OQSSignatureVerifier.shared
        let message = Data("legacy signature profile test".utf8)
        let key = try verifier.generateKeyPairThrowing()
        let signature = try verifier.signThrowing(
            data: message, privateKey: key.privateKey, publicKey: key.publicKey
        )
        XCTAssertEqual(signature.count, 3_309)
        XCTAssertTrue(try verifier.verifyThrowing(signature: signature, data: message, publicKey: key.publicKey))
        XCTAssertFalse(try verifier.verifyThrowing(
            signature: signature, data: message, publicKey: key.publicKey, algorithm: .mlDSA87
        ))
        XCTAssertThrowsError(try verifier.signThrowing(
            data: message, privateKey: key.privateKey, publicKey: key.publicKey, algorithm: .mlDSA87
        )) { error in
            XCTAssertEqual(error as? OQSSignatureVerifierError, .invalidLocalKeyMaterial)
        }
    }
}
