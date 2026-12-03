#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CORE_DIR="$ROOT_DIR/NoctweaveCore"
source "$ROOT_DIR/scripts/liboqs-runtime.sh"
source "$ROOT_DIR/scripts/swiftpm-options.sh"
unset NOCTWEAVE_CLI_MINIMUM_DIRECT_PROFILE

# Build once, then exercise the actual product directly. Each invocation still
# uses the same fresh private state and runs the complete CLI command handler.
swift build --package-path "$CORE_DIR" "${NOCTWEAVE_SWIFT_BUILD_FLAGS[@]}" --product NoctweaveCLI
CORE_BIN="$(swift build --package-path "$CORE_DIR" "${NOCTWEAVE_SWIFT_BUILD_FLAGS[@]}" --show-bin-path)"
CLI="$CORE_BIN/NoctweaveCLI"
test -x "$CLI"
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/noctweave-cli.XXXXXX")"
trap 'rm -rf "$WORK_DIR"' EXIT

STATE_FILE="$WORK_DIR/state.json"

"$CLI" help >"$WORK_DIR/help.txt"
grep -Fq -- 'Direct v5 is required for live messaging and pairing.' "$WORK_DIR/help.txt"
grep -Fq -- 'history --relationship <uuid> --out <private-file>' "$WORK_DIR/help.txt"
grep -Fq -- 'relationships-v5 [--state path]' "$WORK_DIR/help.txt"
if grep -Eq '^  (send |pairing-invitation |group-send )' "$WORK_DIR/help.txt"; then
  echo "CLI help advertises a retired command." >&2
  exit 1
fi
grep -Fq -- 'pair-v5-relay --role initiator --relay <TLS URL>' "$WORK_DIR/help.txt"
grep -Fq -- 'send-v5 --relationship <uuid> --relay <TLS URL> --transaction <retry-uuid>' "$WORK_DIR/help.txt"
grep -Fq -- 'send-v5-attachment --relationship <uuid> --relay <TLS URL> --transaction <retry-uuid>' "$WORK_DIR/help.txt"
grep -Fq -- 'retry-v5-attachment --relationship <uuid> --relay <TLS URL> --transaction <retry-uuid>' "$WORK_DIR/help.txt"
grep -Fq -- 'cancel-v5-attachment --relationship <uuid> --relay <TLS URL> --transaction <retry-uuid>' "$WORK_DIR/help.txt"
grep -Fq -- 'receipt-v5 --relationship <uuid> --relay <TLS URL>' "$WORK_DIR/help.txt"
grep -Fq -- 'fetch-v5-attachment --relationship <uuid> --relay <TLS URL> --counter <n> --out <new-private-file>' "$WORK_DIR/help.txt"
grep -Fq -- 'recover-v5-initiate --relationship <uuid> --relay <HTTPS URL> --invitation-out <private-file>' "$WORK_DIR/help.txt"
grep -Fq -- 'recover-v5-export-invitation --relationship <uuid> --relay <HTTPS URL> --invitation-out <private-file>' "$WORK_DIR/help.txt"
grep -Fq -- 'recover-v5-accept --relationship <uuid> --relay <HTTPS URL> --invitation-file <private-file>' "$WORK_DIR/help.txt"
grep -Fq -- 'recover-v5-resume --relationship <uuid> --relay <HTTPS URL> [--wait 1...300]' "$WORK_DIR/help.txt"
grep -Fq -- 'recover-v5-export --relationship <uuid> --relay <HTTPS URL> --continuation-out <new-private-file>' "$WORK_DIR/help.txt"
grep -Fq -- 'recover-v5-import --relationship <uuid> --relay <HTTPS URL> --continuation-file <private-file>' "$WORK_DIR/help.txt"
grep -Fq -- 'recover-v5-abandon --relationship <uuid> --relay <HTTPS URL> --abandonment-out <private-file>' "$WORK_DIR/help.txt"
grep -Fq -- 'recover-v5-export-abandonment --relationship <uuid> --relay <HTTPS URL> --abandonment-out <private-file>' "$WORK_DIR/help.txt"
grep -Fq -- 'recover-v5-import-abandonment --relationship <uuid> --relay <HTTPS URL> --abandonment-file <private-file>' "$WORK_DIR/help.txt"
grep -Fq -- 'replay-v5 --relationship <uuid> --relay <HTTPS URL>' "$WORK_DIR/help.txt"

if "$CLI" pair-v5-relay --plaintext true >"$WORK_DIR/v5-error.txt" 2>&1; then
  echo "Direct v5 accepted an unencrypted state option." >&2
  exit 1
fi
grep -Fq -- 'Unsupported option for this command: --plaintext' "$WORK_DIR/v5-error.txt"

if "$CLI" pair-v5-relay --role initiator --relay http://127.0.0.1:9340 >"$WORK_DIR/v5-error.txt" 2>&1; then
  echo "Direct v5 accepted an unencrypted relay by default." >&2
  exit 1
fi
grep -Fq -- 'Direct v5 pairing requires a TLS relay.' "$WORK_DIR/v5-error.txt"

if "$CLI" pair-v5-relay --allow-insecure-loopback true >"$WORK_DIR/v5-error.txt" 2>&1; then
  echo "Direct v5 pairing accepted a missing role." >&2
  exit 1
fi
grep -Fq -- 'Missing required option `--role`.' "$WORK_DIR/v5-error.txt"

if "$CLI" receipt-v5 --allow-early-renewal true >"$WORK_DIR/v5-error.txt" 2>&1; then
  echo "Direct v5 receipt publication accepted a lease-renewal option." >&2
  exit 1
fi
grep -Fq -- 'Unsupported option for this command: --allow-early-renewal' "$WORK_DIR/v5-error.txt"
for command in send-v5-attachment retry-v5-attachment cancel-v5-attachment fetch-v5-attachment recover-v5-initiate recover-v5-export-invitation recover-v5-accept recover-v5-resume recover-v5-export recover-v5-import \
  recover-v5-abandon recover-v5-export-abandonment recover-v5-import-abandonment replay-v5; do
  if "$CLI" "$command" --plaintext true >"$WORK_DIR/v5-error.txt" 2>&1; then
    echo "$command accepted an unencrypted state option." >&2
    exit 1
  fi
  grep -Fq -- 'Unsupported option for this command: --plaintext' "$WORK_DIR/v5-error.txt"
done

recovery_options=(--relationship 13e985be-5cda-4739-9d90-2345a51a6724 --relay https://relay.example --state "$STATE_FILE")
attachment_options=("${recovery_options[@]}" --transaction 2ba692b8-ba89-4d85-b3a2-a027d9313993)
attachment_input="$WORK_DIR/attachment-input"
printf '\000\377' >"$attachment_input"

expect_attachment_input_error() {
  local expected="$1"
  shift
  if "$CLI" send-v5-attachment "${attachment_options[@]}" "$@" >"$WORK_DIR/v5-error.txt" 2>&1; then
    echo "Direct v5 attachment send accepted invalid input." >&2
    exit 1
  fi
  grep -Fq -- "$expected" "$WORK_DIR/v5-error.txt"
}

expect_attachment_input_error '`--mime-type` must be a lowercase type/subtype' --file "$attachment_input" --mime-type IMAGE/PNG
expect_attachment_input_error '`--ttl-seconds` must be between 60 and 604800 seconds.' \
  --file "$attachment_input" --mime-type image/png --ttl-seconds 59
expect_attachment_input_error 'Attachment input must be separate from local state' --file "$STATE_FILE" --mime-type image/png
expect_attachment_input_error 'Attachment input must be separate from local state' --file "$STATE_FILE.pending" --mime-type image/png

ln -s "$attachment_input" "$WORK_DIR/attachment-symlink"
expect_attachment_input_error 'Attachment input file could not be opened as a non-symlink.' \
  --file "$WORK_DIR/attachment-symlink" --mime-type image/png
touch "$WORK_DIR/attachment-empty"
expect_attachment_input_error 'Attachment input changed while being read or is empty.' \
  --file "$WORK_DIR/attachment-empty" --mime-type image/png
dd if=/dev/zero of="$WORK_DIR/attachment-large" bs=1 count=1 seek=8388608 2>/dev/null
expect_attachment_input_error 'Attachment input must be a bounded regular file.' \
  --file "$WORK_DIR/attachment-large" --mime-type image/png
printf 'test token\n' >"$WORK_DIR/attachment-test-auth"
ln "$WORK_DIR/attachment-test-auth" "$WORK_DIR/attachment-auth-alias"
expect_attachment_input_error 'Attachment input must be separate from local state' \
  --file "$WORK_DIR/attachment-auth-alias" --mime-type image/png --auth-file "$WORK_DIR/attachment-test-auth"

for command in retry-v5-attachment cancel-v5-attachment; do
  if "$CLI" "$command" "${recovery_options[@]}" >"$WORK_DIR/v5-error.txt" 2>&1; then
    echo "$command accepted a missing transaction." >&2
    exit 1
  fi
  grep -Fq -- 'Missing required option `--transaction`.' "$WORK_DIR/v5-error.txt"
done

if "$CLI" fetch-v5-attachment "${recovery_options[@]}" --counter 0 --out "$WORK_DIR/attachment" >"$WORK_DIR/v5-error.txt" 2>&1; then
  echo "Direct v5 attachment fetch accepted a zero counter." >&2
  exit 1
fi
grep -Fq -- '`--counter` must be a positive message counter.' "$WORK_DIR/v5-error.txt"
if "$CLI" fetch-v5-attachment "${recovery_options[@]}" --counter 1 --out "$STATE_FILE" >"$WORK_DIR/v5-error.txt" 2>&1; then
  echo "Direct v5 attachment fetch accepted local state as its output." >&2
  exit 1
fi
grep -Fq -- 'A sensitive output path must not replace local state' "$WORK_DIR/v5-error.txt"
test ! -e "$STATE_FILE" && test ! -e "$WORK_DIR/attachment"

if "$CLI" recover-v5-resume "${recovery_options[@]}" --wait 301 >"$WORK_DIR/v5-error.txt" 2>&1; then
  echo "Direct v5 route recovery accepted an unbounded wait." >&2
  exit 1
fi
grep -Fq -- 'Direct v5 recovery `--wait` must be between 1 and 300 seconds.' "$WORK_DIR/v5-error.txt"

if "$CLI" recover-v5-initiate "${recovery_options[@]}" --invitation-out "$STATE_FILE" \
  >"$WORK_DIR/v5-error.txt" 2>&1; then
  echo "Direct v5 route recovery accepted local state as an invitation output." >&2
  exit 1
fi
grep -Fq -- 'A sensitive output path must not replace local state' "$WORK_DIR/v5-error.txt"
test ! -e "$STATE_FILE"

if "$CLI" recover-v5-export-invitation "${recovery_options[@]}" --invitation-out "$STATE_FILE" \
  >"$WORK_DIR/v5-error.txt" 2>&1; then
  echo "Direct v5 recovery accepted local state as a reserved invitation output." >&2
  exit 1
fi
grep -Fq -- 'A sensitive output path must not replace local state' "$WORK_DIR/v5-error.txt"
test ! -e "$STATE_FILE"

RECOVERY_INPUT="$WORK_DIR/recovery.private.json"
printf 'not an invitation\n' >"$RECOVERY_INPUT"
chmod 0644 "$RECOVERY_INPUT"
if "$CLI" recover-v5-accept "${recovery_options[@]}" --invitation-file "$RECOVERY_INPUT" \
  >"$WORK_DIR/v5-error.txt" 2>&1; then
  echo "Direct v5 route recovery accepted an invitation readable by others." >&2
  exit 1
fi
grep -Fq -- 'Direct v5 recovery invitation must be owned by this user with mode 0600.' "$WORK_DIR/v5-error.txt"

chmod 0600 "$RECOVERY_INPUT"
dd if=/dev/zero of="$RECOVERY_INPUT" bs=8193 count=1 2>/dev/null
if "$CLI" recover-v5-accept "${recovery_options[@]}" --invitation-file "$RECOVERY_INPUT" \
  >"$WORK_DIR/v5-error.txt" 2>&1; then
  echo "Direct v5 route recovery accepted an oversized invitation." >&2
  exit 1
fi
grep -Fq -- 'Direct v5 recovery invitation must be a bounded regular file.' "$WORK_DIR/v5-error.txt"

RECOVERY_LINK="$WORK_DIR/recovery-link"
ln -s "$RECOVERY_INPUT" "$RECOVERY_LINK"
if "$CLI" recover-v5-accept "${recovery_options[@]}" --invitation-file "$RECOVERY_LINK" \
  >"$WORK_DIR/v5-error.txt" 2>&1; then
  echo "Direct v5 route recovery followed a symlink to an invitation." >&2
  exit 1
fi
grep -Fq -- 'Direct v5 recovery invitation file could not be opened as a non-symlink.' "$WORK_DIR/v5-error.txt"

CONTINUATION_INPUT="$WORK_DIR/continuation.private"
printf 'private fixture\n' >"$CONTINUATION_INPUT"
chmod 0644 "$CONTINUATION_INPUT"
if "$CLI" recover-v5-export "${recovery_options[@]}" --continuation-out "$STATE_FILE" \
  >"$WORK_DIR/v5-error.txt" 2>&1; then
  echo "Direct v5 recovery accepted local state as a continuation output." >&2
  exit 1
fi
grep -Fq -- 'A sensitive output path must not replace local state' "$WORK_DIR/v5-error.txt"
test ! -e "$STATE_FILE"

if "$CLI" recover-v5-export "${recovery_options[@]}" --continuation-out "$CONTINUATION_INPUT" \
  --auth-file "$CONTINUATION_INPUT" >"$WORK_DIR/v5-error.txt" 2>&1; then
  echo "Direct v5 recovery accepted its relay authentication file as a continuation output." >&2
  exit 1
fi
grep -Fq -- 'A sensitive output path must not replace local state' "$WORK_DIR/v5-error.txt"
test "$(cat "$CONTINUATION_INPUT")" = 'private fixture'

if "$CLI" recover-v5-import "${recovery_options[@]}" --continuation-file "$CONTINUATION_INPUT" \
  >"$WORK_DIR/v5-error.txt" 2>&1; then
  echo "Direct v5 recovery accepted a continuation readable by others." >&2
  exit 1
fi
grep -Fq -- 'Direct v5 recovery continuation must be owned by this user with mode 0600.' "$WORK_DIR/v5-error.txt"

chmod 0600 "$CONTINUATION_INPUT"
dd if=/dev/zero of="$CONTINUATION_INPUT" bs=32769 count=1 2>/dev/null
if "$CLI" recover-v5-import "${recovery_options[@]}" --continuation-file "$CONTINUATION_INPUT" \
  >"$WORK_DIR/v5-error.txt" 2>&1; then
  echo "Direct v5 recovery accepted an oversized continuation." >&2
  exit 1
fi
grep -Fq -- 'Direct v5 recovery continuation must be a bounded regular file.' "$WORK_DIR/v5-error.txt"

ABANDONMENT_PROOF="$WORK_DIR/abandonment.private"
printf 'private proof fixture\n' >"$ABANDONMENT_PROOF"
chmod 0644 "$ABANDONMENT_PROOF"
for command in recover-v5-abandon recover-v5-export-abandonment; do
  if "$CLI" "$command" "${recovery_options[@]}" --abandonment-out "$STATE_FILE" \
    >"$WORK_DIR/v5-error.txt" 2>&1; then
    echo "$command accepted local state as an abandonment proof output." >&2
    exit 1
  fi
  grep -Fq -- 'A sensitive output path must not replace local state' "$WORK_DIR/v5-error.txt"
  test ! -e "$STATE_FILE"
done

if "$CLI" recover-v5-export-abandonment "${recovery_options[@]}" --abandonment-out "$ABANDONMENT_PROOF" \
  --auth-file "$ABANDONMENT_PROOF" >"$WORK_DIR/v5-error.txt" 2>&1; then
  echo "Direct v5 recovery accepted its relay authentication file as an abandonment proof output." >&2
  exit 1
fi
grep -Fq -- 'A sensitive output path must not replace local state' "$WORK_DIR/v5-error.txt"
test "$(cat "$ABANDONMENT_PROOF")" = 'private proof fixture'

if "$CLI" recover-v5-abandon "${recovery_options[@]}" --invitation-file "$ABANDONMENT_PROOF" \
  --abandonment-out "$ABANDONMENT_PROOF" >"$WORK_DIR/v5-error.txt" 2>&1; then
  echo "Direct v5 recovery accepted its invitation file as an abandonment proof output." >&2
  exit 1
fi
grep -Fq -- 'A sensitive output path must not replace local state' "$WORK_DIR/v5-error.txt"
test "$(cat "$ABANDONMENT_PROOF")" = 'private proof fixture'

ABANDONMENT_OUT="$WORK_DIR/abandonment-out.private"
if "$CLI" recover-v5-abandon "${recovery_options[@]}" --invitation-file "$ABANDONMENT_PROOF" \
  --abandonment-out "$ABANDONMENT_OUT" >"$WORK_DIR/v5-error.txt" 2>&1; then
  echo "Direct v5 recovery accepted an expired invitation readable by others." >&2
  exit 1
fi
grep -Fq -- 'Direct v5 recovery invitation must be owned by this user with mode 0600.' "$WORK_DIR/v5-error.txt"
test ! -e "$ABANDONMENT_OUT"

if "$CLI" recover-v5-import-abandonment "${recovery_options[@]}" --abandonment-file "$ABANDONMENT_PROOF" \
  >"$WORK_DIR/v5-error.txt" 2>&1; then
  echo "Direct v5 recovery accepted an abandonment proof readable by others." >&2
  exit 1
fi
grep -Fq -- 'Direct v5 abandonment proof must be owned by this user with mode 0600.' "$WORK_DIR/v5-error.txt"

chmod 0600 "$ABANDONMENT_PROOF"
dd if=/dev/zero of="$ABANDONMENT_PROOF" bs=8193 count=1 2>/dev/null
if "$CLI" recover-v5-import-abandonment "${recovery_options[@]}" --abandonment-file "$ABANDONMENT_PROOF" \
  >"$WORK_DIR/v5-error.txt" 2>&1; then
  echo "Direct v5 recovery accepted an oversized abandonment proof." >&2
  exit 1
fi
grep -Fq -- 'Direct v5 abandonment proof must be a bounded regular file.' "$WORK_DIR/v5-error.txt"

ABANDONMENT_LINK="$WORK_DIR/abandonment-link"
ln -s "$ABANDONMENT_PROOF" "$ABANDONMENT_LINK"
if "$CLI" recover-v5-import-abandonment "${recovery_options[@]}" --abandonment-file "$ABANDONMENT_LINK" \
  >"$WORK_DIR/v5-error.txt" 2>&1; then
  echo "Direct v5 recovery followed a symlink to an abandonment proof." >&2
  exit 1
fi
grep -Fq -- 'Direct v5 abandonment proof file could not be opened as a non-symlink.' "$WORK_DIR/v5-error.txt"

"$CLI" init \
  --display-name "CLI smoke persona" \
  --accept-privacy-policy true \
  --accept-terms-of-use true \
  --state "$STATE_FILE" \
  --plaintext true >"$WORK_DIR/init.json"

"$CLI" status \
  --state "$STATE_FILE" \
  --plaintext true >"$WORK_DIR/status.json"

for legacy_command in prepare-participant pairing-invitation pair-offer pair-accept send sync maintain \
  attachment-download-prepare attachment-download-fetch retry-deliveries discard-delivery \
  resume-rollovers finalize-routes discard-rollover continuity-offer continuity-invitation \
  continuity-policy relationship-policy safety-number mark-read block \
  group-create group-send group-sync group-maintain group-resume group-invite-request \
  group-admission-prepare group-admission-resume group-add-member group-link-add-member \
  group-join-accept group-delete raw; do
  if "$CLI" "$legacy_command" \
    >"$WORK_DIR/floor-error.txt" 2>&1; then
    echo "Direct v5 floor admitted $legacy_command." >&2
    exit 1
  fi
  grep -Fq -- "is unavailable with Direct v5 enforced." "$WORK_DIR/floor-error.txt"
done

for floor in 4 invalid; do
  if NOCTWEAVE_CLI_MINIMUM_DIRECT_PROFILE="$floor" "$CLI" send >"$WORK_DIR/floor-error.txt" 2>&1; then
    echo "An unsupported CLI profile floor was accepted." >&2
    exit 1
  fi
  grep -Fq -- 'NOCTWEAVE_CLI_MINIMUM_DIRECT_PROFILE must be 5 when set.' "$WORK_DIR/floor-error.txt"
done
NOCTWEAVE_CLI_MINIMUM_DIRECT_PROFILE=5 "$CLI" help >"$WORK_DIR/explicit-floor-help.txt"
cmp "$WORK_DIR/help.txt" "$WORK_DIR/explicit-floor-help.txt"

"$CLI" relationships \
  --state "$STATE_FILE" --plaintext true >"$WORK_DIR/read-only-relationships.json"
"$CLI" groups --state "$STATE_FILE" --plaintext true >"$WORK_DIR/read-only-groups.json"
"$CLI" group-admissions --state "$STATE_FILE" --plaintext true >"$WORK_DIR/read-only-group-admissions.json"
if "$CLI" relationships-v5 --state "$STATE_FILE" --plaintext true >"$WORK_DIR/v5-error.txt" 2>&1; then
  echo "Direct v5 relationship listing accepted an unencrypted state option." >&2
  exit 1
fi
grep -Fq -- 'Unsupported option for this command: --plaintext' "$WORK_DIR/v5-error.txt"
if "$CLI" burn-persona --state "$STATE_FILE" >"$WORK_DIR/burn-error.txt" 2>&1; then
  echo "Persona burn accepted an absent confirmation." >&2
  exit 1
fi
grep -Fq -- 'Persona burn requires `--confirm BURN`.' "$WORK_DIR/burn-error.txt"
if "$CLI" history \
  --relationship 13e985be-5cda-4739-9d90-2345a51a6724 --state "$STATE_FILE" --plaintext true \
  --out "$WORK_DIR/history.json" >"$WORK_DIR/history-error.txt" 2>&1; then
  echo "Legacy history accepted an unknown relationship." >&2
  exit 1
fi
grep -Fq -- 'Relationship is not present in this local state.' "$WORK_DIR/history-error.txt"
test ! -e "$WORK_DIR/history.json"

echo "NoctweaveCLI smoke tests passed."
