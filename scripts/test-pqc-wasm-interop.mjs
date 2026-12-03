import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";

const { NoctweaveOQSWasmAdapter } = await import(pathToFileURL(resolve("src/index.js")));
const { default: oqsFactory } = await import(pathToFileURL(resolve("wasm/dist/noctweave_oqs.js")));
const request = JSON.parse(readFileSync(0, "utf8"));
const adapter = await NoctweaveOQSWasmAdapter.fromFactoryForProfile(oqsFactory, request.profile);

const decode = (value) => Buffer.from(value, "base64");
const encode = (value) => Buffer.from(value).toString("base64");
const digest = (value) => createHash("sha256").update(value).digest("base64");
const message = decode(request.message);
const kemPrivateKey = decode(request.kemPrivateKey);
const encapsulated = adapter.encapsulate(decode(request.kemPublicKey));
const decapsulated = adapter.decapsulate(decode(request.ciphertext), kemPrivateKey);
const signing = adapter.generateSigningKeypair();
try {
  process.stdout.write(JSON.stringify({
    decapsulatedDigest: digest(decapsulated),
    encapsulatedDigest: digest(encapsulated.sharedSecret),
    ciphertext: encode(encapsulated.ciphertext),
    verifiedSignature: adapter.verify(message, decode(request.signature), decode(request.signaturePublicKey)),
    signaturePublicKey: encode(signing.publicKey),
    signature: encode(adapter.sign(message, signing.secretKey))
  }));
} finally {
  kemPrivateKey.fill(0);
  decapsulated.fill(0);
  encapsulated.sharedSecret.fill(0);
  signing.secretKey.fill(0);
}
