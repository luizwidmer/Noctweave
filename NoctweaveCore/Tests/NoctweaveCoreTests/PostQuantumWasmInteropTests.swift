#if os(macOS)
import CryptoKit
import Foundation
import NoctweaveCore
import XCTest

final class PostQuantumWasmInteropTests: XCTestCase {
    func testSwiftAndWasmShareKEMAndSignatureBytes() throws {
        guard let jsDirectory = ProcessInfo.processInfo.environment["NOCTWEAVE_PQC_INTEROP_JS_DIR"] else {
            throw XCTSkip("Set NOCTWEAVE_PQC_INTEROP_JS_DIR to run with a NoctweaveJS checkout.")
        }
        let profiles: [(String, MLKEMAlgorithm, MLDSAAlgorithm)] = [
            ("ML-KEM-768/ML-DSA-65", .mlKem768, .mlDsa65),
            ("ML-KEM-1024/ML-DSA-87", .mlKem1024, .mlDsa87)
        ]
        let message = Data("Noctweave primitive interoperability v1".utf8)

        for (profile, kem, dsa) in profiles {
            let recipient = try kem.generateKeyPair()
            let encapsulated = try kem.encapsulate(to: recipient.publicKeyData)
            let signer = try dsa.generateKeyPair()
            let request = Request(
                profile: profile,
                message: message,
                kemPublicKey: recipient.publicKeyData,
                kemPrivateKey: recipient.privateKeyData,
                ciphertext: encapsulated.ciphertext,
                signaturePublicKey: signer.publicKeyData,
                signature: try signer.sign(message)
            )
            let response = try exchange(request, jsDirectory: jsDirectory)

            XCTAssertEqual(response.decapsulatedDigest, digest(encapsulated.sharedSecret), profile)
            let sharedSecret = try recipient.decapsulate(ciphertext: response.ciphertext)
            XCTAssertEqual(digest(sharedSecret), response.encapsulatedDigest, profile)
            XCTAssertTrue(response.verifiedSignature, profile)
            XCTAssertTrue(try dsa.verify(signature: response.signature, data: message,
                                         publicKeyData: response.signaturePublicKey), profile)

            var modifiedCiphertext = response.ciphertext
            modifiedCiphertext[0] ^= 1
            XCTAssertNotEqual(digest(try recipient.decapsulate(ciphertext: modifiedCiphertext)),
                              response.encapsulatedDigest, profile)
            XCTAssertFalse(try dsa.verify(signature: response.signature, data: message + Data([0]),
                                          publicKeyData: response.signaturePublicKey), profile)
        }
    }

    private func exchange(_ request: Request, jsDirectory: String) throws -> Response {
        let helper = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent().deletingLastPathComponent()
            .deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("scripts/test-pqc-wasm-interop.mjs")
        let input = Pipe()
        let output = Pipe()
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/env")
        process.arguments = ["node", helper.path]
        process.currentDirectoryURL = URL(fileURLWithPath: jsDirectory, isDirectory: true)
        process.standardInput = input
        process.standardOutput = output
        let encodedRequest = try JSONEncoder().encode(request)
        try process.run()
        // The ephemeral KEM private key crosses only this local pipe.
        try input.fileHandleForWriting.write(contentsOf: encodedRequest)
        try input.fileHandleForWriting.close()
        let response = output.fileHandleForReading.readDataToEndOfFile()
        process.waitUntilExit()
        guard process.terminationReason == .exit, process.terminationStatus == 0 else {
            throw InteropError.nodeFailed(process.terminationStatus)
        }
        return try JSONDecoder().decode(Response.self, from: response)
    }

    private func digest(_ data: Data) -> Data { Data(SHA256.hash(data: data)) }

    private enum InteropError: Error {
        case nodeFailed(Int32)
    }

    private struct Request: Encodable {
        let profile: String
        let message: Data
        let kemPublicKey: Data
        let kemPrivateKey: Data
        let ciphertext: Data
        let signaturePublicKey: Data
        let signature: Data
    }

    private struct Response: Decodable {
        let decapsulatedDigest: Data
        let encapsulatedDigest: Data
        let ciphertext: Data
        let verifiedSignature: Bool
        let signaturePublicKey: Data
        let signature: Data
    }
}
#endif
