# Noctweb receipt verification assets

The relay embeds the NoctweaveJS browser WASM build and its JavaScript
loader so the Noctweb publisher can verify ML-DSA-87 receipts from the
relay origin. These files match the output of `npm run build:oqs-wasm`
in NoctweaveJS. Its build pins and the artifact digests are in
[provenance.json](provenance.json).

Copy both build outputs together and refresh their build pins and digests
when updating the provider. The release verification checks the digests
and compares the files directly when the SDK checkout is available.
