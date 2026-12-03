#!/usr/bin/env python3
"""Sign or verify a Noctweave release artifact with a trusted ML-DSA-87 key."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import tempfile


# RFC 9881 canonical SubjectPublicKeyInfo header for a 2,592-byte ML-DSA-87 key.
ML_DSA_87_SPKI_HEADER = bytes.fromhex("30820a32300b060960864801650304031303820a2100")
PUBLIC_KEY_BYTES = 2592
SIGNATURE_BYTES = 4627
CONTEXT = "Noctweave release artifact v1"


def run_openssl(openssl, *arguments):
    result = subprocess.run(
        [openssl, *arguments], stdin=subprocess.DEVNULL, capture_output=True, timeout=15,
    )
    if result.returncode:
        raise ValueError(result.stderr.decode(errors="replace").strip() or "OpenSSL rejected the operation")
    return result.stdout


def signing_input(artifact, release):
    with artifact.open("rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise ValueError("The artifact must be a regular file")
        digest = hashlib.file_digest(stream, "sha384").hexdigest()
    manifest = {"artifact": artifact.name, "release": release, "sha384": digest}
    return json.dumps(manifest, ensure_ascii=True, separators=(",", ":"), sort_keys=True).encode("ascii")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=("sign", "verify"))
    parser.add_argument("artifact", type=Path)
    parser.add_argument("signature", type=Path)
    parser.add_argument("--release", required=True, help="Exact release identifier expected for the artifact")
    parser.add_argument("--key", required=True, type=Path, help="PEM private key to sign or trusted PEM public key to verify")
    parser.add_argument("--passphrase-file", type=Path, help="Read an encrypted signing key's passphrase from this file")
    parser.add_argument("--openssl", default="openssl", help="Path to OpenSSL 4 with ML-DSA support")
    args = parser.parse_args()

    signing = args.operation == "sign"
    if not args.release.strip() or len(args.release) > 128:
        parser.error("--release must be a non-empty release identifier of at most 128 characters")
    if args.passphrase_file and not signing:
        parser.error("--passphrase-file applies only to signing")
    passphrase = ["-passin", f"file:{args.passphrase_file}"] if args.passphrase_file else []
    try:
        public_input = [] if signing else ["-pubin"]
        spki = run_openssl(
            args.openssl, "pkey", *public_input, *passphrase, "-in", args.key, "-pubout", "-outform", "DER",
        )
        if len(spki) != len(ML_DSA_87_SPKI_HEADER) + PUBLIC_KEY_BYTES or not spki.startswith(ML_DSA_87_SPKI_HEADER):
            raise ValueError("The release key must be an ML-DSA-87 key")
        with tempfile.TemporaryDirectory(prefix="noctweave-release-signature-") as temporary:
            workspace = Path(temporary)
            message = workspace / "release.json"
            message.write_bytes(signing_input(args.artifact, args.release))
            options = ["-in", message, "-pkeyopt", f"context-string:{CONTEXT}"]
            if signing:
                signature = run_openssl(args.openssl, "pkeyutl", "-sign", "-inkey", args.key, *passphrase, *options)
                if len(signature) != SIGNATURE_BYTES:
                    raise ValueError("OpenSSL did not return an ML-DSA-87 signature")
                with args.signature.open("xb") as output:
                    output.write(signature)
                print(f"Signed {args.artifact.name} with ML-DSA-87")
            else:
                with args.signature.open("rb") as stream:
                    signature = stream.read(SIGNATURE_BYTES + 1)
                if len(signature) != SIGNATURE_BYTES:
                    raise ValueError("Invalid ML-DSA-87 signature length")
                trusted_key = workspace / "trusted-public-key.der"
                trusted_key.write_bytes(spki)
                signature_path = workspace / "artifact.sig"
                signature_path.write_bytes(signature)
                run_openssl(
                    args.openssl, "pkeyutl", "-verify", "-pubin", "-keyform", "DER", "-inkey", trusted_key,
                    "-sigfile", signature_path, *options,
                )
                print(f"Verified {args.artifact.name} with the supplied ML-DSA-87 key")
    except (ValueError, OSError, subprocess.TimeoutExpired) as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    main()
