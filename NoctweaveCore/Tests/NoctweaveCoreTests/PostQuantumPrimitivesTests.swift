import Foundation
import NoctweaveCore
import XCTest

final class PostQuantumPrimitivesTests: XCTestCase {
    func testMLKEM1024EncapsulatesAndDecapsulates() throws {
        let algorithm = MLKEMAlgorithm.mlKem1024
        let generated = try algorithm.generateKeyPair()
        XCTAssertEqual(generated.algorithm, algorithm)
        XCTAssertEqual(generated.publicKeyData.count, 1568)
        XCTAssertEqual(generated.privateKeyData.count, 3168)

        let imported = try algorithm.importKeyPair(
            privateKeyData: generated.privateKeyData,
            publicKeyData: generated.publicKeyData
        )
        let output = try algorithm.encapsulate(to: imported.publicKeyData)
        XCTAssertEqual(output.ciphertext.count, 1568)
        XCTAssertEqual(output.sharedSecret.count, 32)
        XCTAssertEqual(try imported.decapsulate(ciphertext: output.ciphertext), output.sharedSecret)

        var modifiedCiphertext = output.ciphertext
        modifiedCiphertext[0] ^= 1
        XCTAssertNotEqual(try imported.decapsulate(ciphertext: modifiedCiphertext), output.sharedSecret)
    }

    func testMLKEMRejectsCrossParameterInputsAndMismatchedKeys() throws {
        let standard = MLKEMAlgorithm.mlKem768
        let higher = MLKEMAlgorithm.mlKem1024
        let standardKeyPair = try standard.generateKeyPair()
        let higherKeyPair = try higher.generateKeyPair()
        XCTAssertTrue(try standard.isValidPublicKey(standardKeyPair.publicKeyData))
        XCTAssertTrue(try higher.isValidPublicKey(higherKeyPair.publicKeyData))
        XCTAssertFalse(try higher.isValidPublicKey(standardKeyPair.publicKeyData))
        XCTAssertFalse(try standard.isValidPublicKey(higherKeyPair.publicKeyData))

        XCTAssertThrowsError(try higher.encapsulate(to: standardKeyPair.publicKeyData)) {
            XCTAssertEqual($0 as? CryptoError, .invalidPublicKey)
        }
        XCTAssertThrowsError(try AgreementKeyPair.encapsulate(to: higherKeyPair.publicKeyData)) {
            XCTAssertEqual($0 as? CryptoError, .invalidPublicKey)
        }
        let standardOutput = try standard.encapsulate(to: standardKeyPair.publicKeyData)
        XCTAssertThrowsError(try higherKeyPair.decapsulate(ciphertext: standardOutput.ciphertext)) {
            XCTAssertEqual($0 as? CryptoError, .invalidPayload)
        }
        let otherHigherKeyPair = try higher.generateKeyPair()
        XCTAssertThrowsError(try higher.importKeyPair(
            privateKeyData: higherKeyPair.privateKeyData,
            publicKeyData: otherHigherKeyPair.publicKeyData
        )) {
            XCTAssertEqual($0 as? CryptoError, .invalidPrivateKey)
        }
    }

    func testMLDSA87SignsAndVerifies() throws {
        let algorithm = MLDSAAlgorithm.mlDsa87
        let generated = try algorithm.generateKeyPair()
        XCTAssertEqual(generated.algorithm, algorithm)
        XCTAssertEqual(generated.publicKeyData.count, 2592)
        XCTAssertEqual(generated.privateKeyData.count, 4896)

        let imported = try algorithm.importKeyPair(
            privateKeyData: generated.privateKeyData,
            publicKeyData: generated.publicKeyData
        )
        let message = Data()
        let signature = try imported.sign(message)
        XCTAssertEqual(signature.count, 4627)
        XCTAssertTrue(try algorithm.verify(signature: signature, data: message, publicKeyData: imported.publicKeyData))

        var modifiedSignature = signature
        modifiedSignature[0] ^= 1
        XCTAssertFalse(try algorithm.verify(
            signature: modifiedSignature,
            data: message,
            publicKeyData: imported.publicKeyData
        ))
        let oversizedMessage = Data(count: 512 * 1024 + 1)
        XCTAssertThrowsError(try imported.sign(oversizedMessage)) {
            XCTAssertEqual($0 as? CryptoError, .invalidPayload)
        }
        XCTAssertFalse(try algorithm.verify(
            signature: signature,
            data: oversizedMessage,
            publicKeyData: imported.publicKeyData
        ))
    }

    func testMLDSARejectsCrossParameterInputsAndMismatchedKeys() throws {
        let standard = MLDSAAlgorithm.mlDsa65
        let higher = MLDSAAlgorithm.mlDsa87
        let standardKeyPair = try standard.generateKeyPair()
        let higherKeyPair = try higher.generateKeyPair()
        XCTAssertTrue(try standard.isValidPublicKey(standardKeyPair.publicKeyData))
        XCTAssertTrue(try higher.isValidPublicKey(higherKeyPair.publicKeyData))
        XCTAssertFalse(try higher.isValidPublicKey(standardKeyPair.publicKeyData))
        XCTAssertFalse(try standard.isValidPublicKey(higherKeyPair.publicKeyData))

        let message = Data("Noctweave profile selection".utf8)
        let standardSignature = try standardKeyPair.sign(message)
        let higherSignature = try higherKeyPair.sign(message)
        XCTAssertFalse(try higher.verify(
            signature: standardSignature,
            data: message,
            publicKeyData: standardKeyPair.publicKeyData
        ))
        XCTAssertFalse(try SigningKeyPair.verifyThrowing(
            signature: higherSignature,
            data: message,
            publicKeyData: higherKeyPair.publicKeyData
        ))

        let otherHigherKeyPair = try higher.generateKeyPair()
        XCTAssertThrowsError(try higher.importKeyPair(
            privateKeyData: higherKeyPair.privateKeyData,
            publicKeyData: otherHigherKeyPair.publicKeyData
        )) {
            XCTAssertEqual($0 as? CryptoError, .invalidPrivateKey)
        }
    }
}
