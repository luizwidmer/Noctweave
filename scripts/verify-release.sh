#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
RELAY_DIR="$ROOT_DIR/NoctweaveRelayServer"
SECURITY_KEYS_DIR="$ROOT_DIR/NoctweaveSecurityKeys"
SBOM_PATH="$ROOT_DIR/NoctweaveDocumentation/noctweave_sbom.json"
CYCLONEDX_SBOM_PATH="$ROOT_DIR/NoctweaveDocumentation/noctweave_cyclonedx_sbom.json"
BUN_LOCK_PATH="$RELAY_DIR/bun.lock"

source "$ROOT_DIR/scripts/liboqs-runtime.sh"
source "$ROOT_DIR/scripts/liboqs-version.sh"

cd "$ROOT_DIR"

VERIFY_TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/noctweave-release-check.XXXXXX")"
trap 'rm -rf "$VERIFY_TMP_DIR"' EXIT

echo "Resolving Swift package pins..."
for package_dir in "$RELAY_DIR" "$SECURITY_KEYS_DIR"; do
  package_name="$(basename "$package_dir")"
  cp "$package_dir/Package.resolved" "$VERIFY_TMP_DIR/$package_name.Package.resolved.before"
  (cd "$package_dir" && swift package resolve)
  if ! cmp -s "$VERIFY_TMP_DIR/$package_name.Package.resolved.before" "$package_dir/Package.resolved"; then
    diff -u "$VERIFY_TMP_DIR/$package_name.Package.resolved.before" "$package_dir/Package.resolved"
    echo "Swift package resolution changed $package_dir/Package.resolved." >&2
    exit 1
  fi
done

echo "Checking immutable liboqs Docker source pin..."
python3 - <<'PY' "$RELAY_DIR/Dockerfile" "$LIBOQS_VERSION" "$LIBOQS_COMMIT"
import pathlib
import re
import sys

text = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
expected_version = sys.argv[2]
expected_commit = sys.argv[3]
version_match = re.search(r"^ARG LIBOQS_VERSION=([^\s]+)$", text, flags=re.MULTILINE)
if not version_match or version_match.group(1) != expected_version:
    raise SystemExit("Dockerfile liboqs version does not match scripts/liboqs-version.sh")
match = re.search(r"^ARG LIBOQS_COMMIT=([0-9a-f]{40})$", text, flags=re.MULTILINE)
if not match:
    raise SystemExit("Dockerfile must pin LIBOQS_COMMIT to a 40-character commit")
if match.group(1) != expected_commit:
    raise SystemExit("Dockerfile liboqs commit does not match scripts/liboqs-version.sh")
if 'git -C /tmp/liboqs fetch --depth 1 origin "${LIBOQS_COMMIT}"' not in text:
    raise SystemExit("Dockerfile must fetch liboqs by LIBOQS_COMMIT")
if 'test "$(git -C /tmp/liboqs rev-parse HEAD)" = "${LIBOQS_COMMIT}"' not in text:
    raise SystemExit("Dockerfile must verify the fetched liboqs commit")
stages = re.findall(r"^FROM\s+([^\s]+)(?:\s+AS\s+[^\s]+)?$", text, flags=re.MULTILINE | re.IGNORECASE)
if len(stages) < 2 or not stages[-1].startswith("ubuntu:22.04@sha256:"):
    raise SystemExit("Docker runtime stage must remain digest-pinned Ubuntu 22.04")
if 'COPY --from=builder /usr/lib/swift/linux/*.so /usr/lib/swift/linux/' not in text:
    raise SystemExit("Docker runtime stage must copy only Swift shared libraries")
if 'strip --strip-unneeded .build/release/NoctweaveRelayServer' not in text:
    raise SystemExit("Docker relay binary must be stripped for release")
PY

echo "Checking the Noctweb publisher's pinned liboqs WASM assets..."
python3 - "$RELAY_DIR" "$LIBOQS_VERSION" "$LIBOQS_COMMIT" \
  "${NOCTWEAVE_JS_PACKAGE_PATH:-$ROOT_DIR/NoctweaveJS}" <<'PY'
import hashlib
import json
import os
import pathlib
import sys

relay_path, version, commit, sdk_path = sys.argv[1:]
relay = pathlib.Path(relay_path)
assets = relay / "Sources/NoctweaveRelayServer/Resources/NoctwebOQS"
sdk = pathlib.Path(sdk_path)
provenance = json.loads((assets / "provenance.json").read_text(encoding="utf-8"))
if provenance["liboqsVersion"] != version or provenance["liboqsCommit"] != commit:
    raise SystemExit("The publisher WASM liboqs source pin must match the release pin")
expected_assets = {"noctweave_oqs.js", "noctweave_oqs.wasm"}
if set(provenance["sha256"]) != expected_assets:
    raise SystemExit("The publisher WASM manifest must pin the loader and binary")
for name in sorted(expected_assets):
    actual = (assets / name).read_bytes()
    if hashlib.sha256(actual).hexdigest() != provenance["sha256"][name]:
        raise SystemExit(f"The publisher WASM artifact does not match its digest: {name}")
    if sdk.is_dir() and actual != (sdk / "wasm/dist" / name).read_bytes():
        raise SystemExit(f"The publisher WASM artifact differs from the SDK artifact: {name}")

if sdk.is_dir():
    liboqs_pins = (sdk / "scripts/liboqs-version.sh").read_text(encoding="utf-8").splitlines()
    emscripten_pins = (sdk / "scripts/build-oqs-wasm.sh").read_text(encoding="utf-8").splitlines()
    if f'LIBOQS_VERSION="{version}"' not in liboqs_pins or f'LIBOQS_COMMIT="{commit}"' not in liboqs_pins:
        raise SystemExit("The SDK WASM liboqs pin differs from the publisher provenance")
    for script_name, manifest_key in (
        ("EXPECTED_EMSCRIPTEN_VERSION", "emscriptenVersion"),
        ("EXPECTED_EMSCRIPTEN_COMMIT", "emscriptenCommit"),
    ):
        if f'{script_name}="{provenance[manifest_key]}"' not in emscripten_pins:
            raise SystemExit("The SDK WASM Emscripten pin differs from the publisher provenance")
elif os.environ.get("NOCTWEAVE_JS_PACKAGE_PATH"):
    raise SystemExit(f"The specified NoctweaveJS checkout does not exist: {sdk}")

dockerfile = (relay / "Dockerfile").read_text(encoding="utf-8")
bundle = "NoctweaveRelayServer_NoctweaveRelayServer.resources"
asset_copy = (
    "COPY --from=builder /app/Sources/NoctweaveRelayServer/Resources/NoctwebOQS "
    f"/usr/local/bin/{bundle}/NoctwebOQS"
)
if asset_copy not in dockerfile:
    raise SystemExit("The relay release image must contain the publisher WASM resources")
PY

echo "Checking immutable container bases and runtime users..."
python3 - <<'PY' \
  "$RELAY_DIR/Dockerfile" \
  "$RELAY_DIR/Dockerfile.caddy-l4" \
  "$RELAY_DIR/Dockerfile.coturn" \
  "$RELAY_DIR/ReticulumBridge/Dockerfile"
import pathlib
import re
import sys

for value in sys.argv[1:]:
    path = pathlib.Path(value)
    text = path.read_text(encoding="utf-8")
    bases = re.findall(
        r"^FROM\s+([^\s]+)(?:\s+AS\s+[^\s]+)?$",
        text,
        flags=re.MULTILINE | re.IGNORECASE,
    )
    if not bases or any(not re.search(r"@sha256:[0-9a-f]{64}$", base) for base in bases):
        raise SystemExit(f"Every container base must be digest-pinned: {path}")

required = {
    "Dockerfile": "USER noctweave:noctweave",
    "Dockerfile.caddy-l4": "USER noctweave-caddy:noctweave-caddy",
    "Dockerfile.coturn": "USER nobody:nogroup",
    "ReticulumBridge/Dockerfile": "USER noctweave:noctweave",
}
for suffix, marker in required.items():
    path = next(pathlib.Path(value) for value in sys.argv[1:] if str(value).endswith(suffix))
    if marker not in path.read_text(encoding="utf-8"):
        raise SystemExit(f"Container runtime must retain its non-root user: {path}")

caddy = pathlib.Path(sys.argv[2]).read_text(encoding="utf-8")
for marker in (
    "go install github.com/caddyserver/xcaddy/cmd/xcaddy@v0.4.7",
    "xcaddy build v2.11.9",
    "github.com/mholt/caddy-l4@v0.1.3",
    "github.com/go-jose/go-jose/v4@v4.1.9",
    "github.com/go-chi/chi/v5@v5.5.0",
    "github.com/klauspost/compress@v1.20.5",
    "go mod download github.com/go-jose/go-jose/v3@v3.0.5",
    "patch --batch --fuzz=0 -p1 -d /opt/noctweave-go-jose-v3 < /tmp/go-jose-v3-rsa-limit.patch",
    "go test -count=1 . ./json ./cipher",
    "--replace github.com/go-jose/go-jose/v3=/opt/noctweave-go-jose-v3",
    "golang.org/x/crypto@v0.59.0",
    "golang.org/x/net@v0.63.0",
    "golang.org/x/text@v0.44.0",
    "google.golang.org/grpc@v1.85.0",
):
    if marker not in caddy:
        raise SystemExit(f"Caddy dependency floor missing: {marker}")

reticulum = pathlib.Path(sys.argv[4]).read_text(encoding="utf-8")
if "python -m pip uninstall --yes pip setuptools urllib3" not in reticulum:
    raise SystemExit("Reticulum runtime must remove unused packaging and HTTP tools after installation")
if "RUN python -c 'import noctweave_reticulum_bridge'" not in reticulum:
    raise SystemExit("Reticulum runtime must import the bridge after pruning unused packages")
for path in (pathlib.Path(sys.argv[2]), pathlib.Path(sys.argv[3]), pathlib.Path(sys.argv[4])):
    if "apk upgrade --no-cache" not in path.read_text(encoding="utf-8"):
        raise SystemExit(f"Alpine runtime/build packages must be upgraded: {path}")
for path in (pathlib.Path(sys.argv[2]), pathlib.Path(sys.argv[3])):
    if "brotli-libs>=1.2.1-r0" not in path.read_text(encoding="utf-8"):
        raise SystemExit(f"Caddy and coturn must enforce patched Brotli package floor: {path}")
PY

echo "Checking vendored Apple liboqs version and algorithms..."
for config in "$ROOT_DIR"/NoctweaveCore/Vendor/liboqs.xcframework/*/Headers/oqs/oqsconfig.h; do
  grep -q "OQS_VERSION_TEXT \"$LIBOQS_VERSION\"" "$config"
  for algorithm in KEM_ml_kem_768 KEM_ml_kem_1024 SIG_ml_dsa_65 SIG_ml_dsa_87; do
    grep -qx "#define OQS_ENABLE_$algorithm 1" "$config"
  done
done

echo "Checking vendored YubiKit source and local patch..."
python3 scripts/verify-yubikit-vendor.py

echo "Refreshing machine-readable SBOM..."
SBOM_CHECK_DIR="$VERIFY_TMP_DIR/sbom"
mkdir -p "$SBOM_CHECK_DIR"
GENERATED_SBOM_PATH="$SBOM_CHECK_DIR/noctweave_sbom.json"
GENERATED_CYCLONEDX_SBOM_PATH="$SBOM_CHECK_DIR/noctweave_cyclonedx_sbom.json"
scripts/generate-sbom.py \
  --output "$GENERATED_SBOM_PATH" \
  --cyclonedx-output "$GENERATED_CYCLONEDX_SBOM_PATH" \
  >/dev/null
diff -u "$SBOM_PATH" "$GENERATED_SBOM_PATH"
diff -u "$CYCLONEDX_SBOM_PATH" "$GENERATED_CYCLONEDX_SBOM_PATH"

echo "Checking documented container pins against the SBOM..."
python3 - <<'PY' "$SBOM_PATH" "$ROOT_DIR/NoctweaveDocumentation/dependency_sbom_and_release_policy.md"
import json
import pathlib
import sys

sbom_path, policy_path = sys.argv[1:]
with open(sbom_path, encoding="utf-8") as handle:
    payload = json.load(handle)
policy = pathlib.Path(policy_path).read_text(encoding="utf-8")

runtime = next(
    (
        component
        for component in payload.get("components", [])
        if component.get("type") == "container-base-image"
        and component.get("pinFile") == "NoctweaveRelayServer/Dockerfile"
        and component.get("stage") == "stage-2"
    ),
    None,
)
if runtime is None:
    raise SystemExit("SBOM must inventory the relay runtime container image")
version = runtime.get("version")
revision = runtime.get("revision")
if not version or not revision or len(revision) != 64:
    raise SystemExit("Relay runtime SBOM pin must include a version and SHA-256 digest")
documented_pin = f"`{runtime['name']}:{version}@sha256:{revision[:6]}…`"
if documented_pin not in policy:
    raise SystemExit(
        "Dependency policy relay runtime pin is stale; expected " + documented_pin
    )
PY

echo "Validating SBOM JSON..."
python3 -m json.tool "$SBOM_PATH" >/dev/null
python3 -m json.tool "$CYCLONEDX_SBOM_PATH" >/dev/null
python3 - <<'PY' "$CYCLONEDX_SBOM_PATH"
import json
import sys

path = sys.argv[1]
with open(path, encoding="utf-8") as handle:
    payload = json.load(handle)

if payload.get("bomFormat") != "CycloneDX" or payload.get("specVersion") != "1.6":
    raise SystemExit("CycloneDX SBOM must declare bomFormat=CycloneDX and specVersion=1.6")

refs = [component.get("bom-ref") for component in payload.get("components", [])]
if not refs or any(not ref for ref in refs):
    raise SystemExit("CycloneDX SBOM components must include bom-ref values")
if len(refs) != len(set(refs)):
    raise SystemExit("CycloneDX SBOM component bom-ref values must be unique")
PY

echo "Checking desktop dependency inventory and advisory state..."
python3 - <<'PY' "$SBOM_PATH" "$BUN_LOCK_PATH"
import json
import re
import sys

sbom_path, lock_path = sys.argv[1:]
with open(sbom_path, encoding="utf-8") as handle:
    payload = json.load(handle)
with open(lock_path, encoding="utf-8") as handle:
    lock_text = handle.read()

npm_components = {
    (component.get("name"), component.get("version"))
    for component in payload.get("components", [])
    if component.get("type") == "npm-package"
}
if not npm_components:
    raise SystemExit("SBOM must inventory the resolved Bun/npm dependency graph")
if any(name == "ip-address" and version != "10.3.1" for name, version in npm_components):
    raise SystemExit("SBOM resolved a vulnerable ip-address release")
if re.search(r'"ip-address": \["ip-address@(?!10\.3\.1")', lock_text):
    raise SystemExit("bun.lock resolved a vulnerable ip-address release")
PY
if ! command -v bun >/dev/null 2>&1; then
  echo "Bun 1.4.5 or newer is required for frozen desktop dependency verification." >&2
  exit 1
fi
python3 - "$(bun --version)" <<'PY'
import re
import sys

match = re.fullmatch(r"([0-9]+)\.([0-9]+)\.([0-9]+)(?:\+[0-9A-Za-z.-]+)?", sys.argv[1])
if not match or tuple(map(int, match.groups())) < (1, 4, 5):
    raise SystemExit("Bun 1.4.5 or newer is required for release verification")
PY
cp "$RELAY_DIR/package.json" "$VERIFY_TMP_DIR/package.json.before"
cp "$BUN_LOCK_PATH" "$VERIFY_TMP_DIR/bun.lock.before"
(cd "$RELAY_DIR" && bun install --frozen-lockfile --ignore-scripts >/dev/null)
for dependency_file in package.json bun.lock; do
  if ! cmp -s "$VERIFY_TMP_DIR/$dependency_file.before" "$RELAY_DIR/$dependency_file"; then
    diff -u "$VERIFY_TMP_DIR/$dependency_file.before" "$RELAY_DIR/$dependency_file"
    echo "Frozen Bun install changed $dependency_file." >&2
    exit 1
  fi
done
(cd "$RELAY_DIR" && bun audit)

echo "Checking local secret and state ignore rules..."
for sensitive_path in \
  ".env" \
  "NoctweaveRelayServer/.env" \
  "NoctweaveRelayServer/relay_store.sqlite" \
  "NoctweaveRelayServer/operator-config.json" \
  "NoctweaveRelayServer/relay_identity_v1.json" \
  "NoctweaveRelayServer/coordinator_directory_signing_key"; do
  git check-ignore -q "$sensitive_path"
done

echo "Checking Swift package dependency graph..."
(cd "$RELAY_DIR" && swift package show-dependencies >/dev/null)
python3 - <<'PY' "$RELAY_DIR/Package.swift" "$RELAY_DIR/Package.resolved"
import json
import pathlib
import re
import sys

manifest = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
if not re.search(
    r'swift-nio\.git",\s*exact:\s*"2\.105\.3"',
    manifest,
):
    raise SystemExit("SwiftNIO must retain the 2.105.3 pin")
if not re.search(
    r'swift-crypto\.git",\s*exact:\s*"5\.2\.0"',
    manifest,
):
    raise SystemExit("Swift Crypto must retain the 5.2.0 pin")

resolved = json.loads(pathlib.Path(sys.argv[2]).read_text(encoding="utf-8"))
nio = next(
    (pin for pin in resolved.get("pins", []) if pin.get("identity") == "swift-nio"),
    None,
)
if not nio or nio.get("state", {}).get("version") != "2.105.3":
    raise SystemExit("Package.resolved must retain SwiftNIO 2.105.3")
crypto = next(
    (pin for pin in resolved.get("pins", []) if pin.get("identity") == "swift-crypto"),
    None,
)
if not crypto or crypto.get("state", {}).get("version") != "5.2.0":
    raise SystemExit("Package.resolved must retain Swift Crypto 5.2.0")
PY

python3 - <<'PY' "$SECURITY_KEYS_DIR/Vendor/YubiKit/Package.swift" "$SECURITY_KEYS_DIR/Package.resolved"
import json
import pathlib
import sys

manifest = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
if '.package(url: "https://github.com/apple/swift-log.git", exact: "1.15.1")' not in manifest:
    raise SystemExit("YubiKit's Swift Log dependency must remain pinned to 1.15.1")
resolved = json.loads(pathlib.Path(sys.argv[2]).read_text(encoding="utf-8"))
log = next((pin for pin in resolved.get("pins", []) if pin.get("identity") == "swift-log"), None)
if not log or log.get("state", {}).get("version") != "1.15.1":
    raise SystemExit("NoctweaveSecurityKeys/Package.resolved must retain Swift Log 1.15.1")
PY

echo "Running Linux relay test suite..."
(cd "$RELAY_DIR" && swift test)

echo "Checking ML-DSA-87 release artifact signatures..."
(
  umask 077
  openssl_binary="$(command -v "${NOCTWEAVE_OPENSSL:-openssl}")"
  if [[ "$openssl_binary" != /* ]]; then
    openssl_binary="$PWD/$openssl_binary"
  fi
  cd "$VERIFY_TMP_DIR"
  "$openssl_binary" genpkey -algorithm ML-DSA-87 -out test-release.key
  "$openssl_binary" pkey -in test-release.key -pubout -out test-release.pub
  printf '%s\n' "Noctweave release verifier fixture" > test-release.archive
  signer="$ROOT_DIR/scripts/release-artifact-signature.py"
  python3 "$signer" sign test-release.archive test-release.sig \
    --release test-1 --key test-release.key --openssl "$openssl_binary"
  python3 "$signer" verify test-release.archive test-release.sig \
    --release test-1 --key test-release.pub --openssl "$openssl_binary"
  if python3 "$signer" verify test-release.archive test-release.sig \
    --release test-2 --key test-release.pub --openssl "$openssl_binary" 2>/dev/null; then
    echo "Release signature accepted a different release identifier." >&2
    exit 1
  fi
  printf '%s\n' "changed" >> test-release.archive
  if python3 "$signer" verify test-release.archive test-release.sig \
    --release test-1 --key test-release.pub --openssl "$openssl_binary" 2>/dev/null; then
    echo "Release signature accepted modified bytes." >&2
    exit 1
  fi
)

echo "Building and scanning final container images..."
CONTAINER_SCAN_OUTPUT_DIR="${NOCTWEAVE_CONTAINER_SCAN_OUTPUT_DIR:-$VERIFY_TMP_DIR/container-scans}"
NOCTWEAVE_TRIVY_CACHE_DIR="$VERIFY_TMP_DIR/trivy-cache" \
  NOCTWEAVE_CONTAINER_SCAN_OUTPUT_DIR="$CONTAINER_SCAN_OUTPUT_DIR" \
  NOCTWEAVE_CONTAINER_SCAN_RUN_TOKEN="$VERIFY_TMP_DIR" \
  "$ROOT_DIR/scripts/verify-container-release.sh"
if [[ ! -f "$CONTAINER_SCAN_OUTPUT_DIR/release-gate-complete" ]] || \
  [[ "$(cat "$CONTAINER_SCAN_OUTPUT_DIR/release-gate-complete")" != "$VERIFY_TMP_DIR" ]]; then
  echo "Final-image release verification stopped before all four images passed." >&2
  exit 1
fi

echo "Running Trivy filesystem scan..."
# These are retained audit/release history, the intentionally vulnerable v3
# advisory sentinel, or local tool/source checkouts; none is an active release
# dependency. The v3 sentinel has its own strict scan above.
trivy fs --config "" --ignorefile "" --ignore-unfixed=false \
  --cache-dir "$VERIFY_TMP_DIR/trivy-cache" --skip-db-update \
  --skip-dirs .runtime --skip-dirs ReleaseArtifacts --skip-dirs .research \
  --skip-dirs NoctweaveCore/liboqs \
  --skip-dirs scripts/fixtures/caddy-go-jose-v3 \
  --skip-dirs NoctweaveJS/.local --skip-dirs NoctweaveRelayServer/.local \
  --skip-dirs NoctweaveJS/.hutch --skip-dirs NoctweaveRelayServer/.hutch \
  --scanners vuln,secret --severity HIGH,CRITICAL --exit-code 1 "$ROOT_DIR"

echo "Release verification complete."
