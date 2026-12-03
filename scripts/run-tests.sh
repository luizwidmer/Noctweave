#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
RELAY_DIR="$ROOT_DIR/NoctweaveRelayServer"
CORE_DIR="$ROOT_DIR/NoctweaveCore"
JS_DIR="${NOCTWEAVE_JS_DIR:-$ROOT_DIR/NoctweaveJS}"

source "$ROOT_DIR/scripts/liboqs-runtime.sh"
source "$ROOT_DIR/scripts/swiftpm-options.sh"

echo "Building public Core and CLI product paths..."
swift build --package-path "$CORE_DIR" "${NOCTWEAVE_SWIFT_BUILD_FLAGS[@]}"

echo "Running Core XCTest suite..."
if [ -f "$JS_DIR/package.json" ]; then
  export NOCTWEAVE_PQC_INTEROP_JS_DIR="$JS_DIR"
fi
swift test --package-path "$CORE_DIR" "${NOCTWEAVE_SWIFT_BUILD_FLAGS[@]}"

echo "Running public CLI acceptance suite (state, archive access, Direct v5 command policy)..."
"$ROOT_DIR/scripts/test-cli.sh"

echo "Building public relay product path..."
swift build --package-path "$RELAY_DIR" "${NOCTWEAVE_SWIFT_BUILD_FLAGS[@]}"

echo "Running relay XCTest suite and product integration coverage..."
swift test --package-path "$RELAY_DIR" "${NOCTWEAVE_SWIFT_BUILD_FLAGS[@]}"

echo "Running relay process shutdown and restart checks..."
RELAY_BIN="$(swift build --package-path "$RELAY_DIR" "${NOCTWEAVE_SWIFT_BUILD_FLAGS[@]}" --show-bin-path)"
python3 "$RELAY_DIR/scripts/test-shutdown.py" "$RELAY_BIN/NoctweaveRelayServer"

echo "Running optional Reticulum bridge unit suite..."
python3 -m unittest discover \
  -s "$RELAY_DIR/ReticulumBridge/tests" \
  -p 'test_*.py'

if command -v bun >/dev/null 2>&1 && [ -f "$RELAY_DIR/package.json" ]; then
  echo "Running public relay OperatorWebUI and Electrobun launcher TypeScript suite..."
  (cd "$RELAY_DIR" && bun test desktop/test desktop/checks)
  (cd "$RELAY_DIR" && npm run typecheck:desktop)
else
  echo "Bun or the public relay desktop package is unavailable; skipping Electrobun TypeScript checks."
fi

if [ -f "$JS_DIR/package.json" ]; then
  echo "Running standalone NoctweaveJS protocol suite..."
  (cd "$JS_DIR" && npm test)

  if command -v bun >/dev/null 2>&1 && [ -d "$JS_DIR/desktop/checks" ]; then
    echo "Running standalone NoctweaveJS desktop build-runner checks..."
    (cd "$JS_DIR" && bun test desktop/checks)
  fi

  echo "Running standalone NoctweaveJS desktop type-check..."
  (cd "$JS_DIR" && npm run typecheck:desktop)
else
  echo "Standalone NoctweaveJS checkout not found; skipping cross-repository JavaScript checks."
  echo "Set NOCTWEAVE_JS_DIR or clone https://github.com/luizwidmer/NoctweaveJS beside this repository."
fi

echo "Tests complete."
