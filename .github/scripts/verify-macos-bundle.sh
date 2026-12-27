#!/usr/bin/env bash
# Check what `tauri build --target <target>` left behind: the files exist, and the app
# is built for the right CPU and signed as intended. ci.yml and release.yml share it.
# Usage: verify-macos-bundle.sh <target> [--signature adhoc|developer-id]
#                               [--check-updater-key] [--smoke-test]
#
#   --signature          the signature the app must have (default: adhoc)
#   --check-updater-key  the updater archive must be signed with the key the app trusts
#   --smoke-test         start the app and see that it keeps running
#
# macOS ships bash 3.2 and BSD tools: use nothing newer.
set -euo pipefail

SMOKE_SECONDS="${SMOKE_SECONDS:-20}"

# Job logs need a sign-in to read, annotations do not: so failures carry their details.
# An annotation is one line; these escapes stand for its line breaks.
annotate() {
  printf '::%s::' "$1"
  printf '%s\n' "$2" | LC_ALL=C awk '
    { gsub(/%/, "%25"); gsub(/\r/, "%0D"); printf "%s%s", (NR > 1 ? "%0A" : ""), $0 }
    END { print "" }'
}

fail() {
  annotate error "$1"
  exit 1
}

usage() {
  fail "$1
Usage: verify-macos-bundle.sh <target> [--signature adhoc|developer-id] [--check-updater-key] [--smoke-test]"
}

target="${1:-}"
[ "$#" -gt 0 ] && shift
signature=adhoc
check_updater_key=false
smoke_test=false
while [ "$#" -gt 0 ]; do
  case "$1" in
    --signature)
      signature="${2:-}"
      [ "$#" -gt 1 ] && shift
      ;;
    --check-updater-key) check_updater_key=true ;;
    --smoke-test) smoke_test=true ;;
    *) usage "Unknown option: $1" ;;
  esac
  shift
done

# lipo and the DMG's file name each have their own word for the architecture.
case "$target" in
  aarch64-apple-darwin) lipo_arch=arm64 dmg_arch=aarch64 ;;
  x86_64-apple-darwin) lipo_arch=x86_64 dmg_arch=x64 ;;
  *) usage "Unknown target: '$target'" ;;
esac
case "$signature" in
  adhoc | developer-id) ;;
  *) usage "Unknown signature: '$signature'" ;;
esac

cd "$(dirname "$0")/../.."
config=src-tauri/tauri.conf.json
version=$(node -p 'JSON.parse(require("fs").readFileSync(process.argv[1], "utf8")).version' "$config") ||
  fail "Could not read the version from $config."

# ─── Files ────────────────────────────────────────────────────────────────────
bundle="src-tauri/target/$target/release/bundle"
app="$bundle/macos/WhisperDesk.app"
archive="$app.tar.gz"
dmg="$bundle/dmg/WhisperDesk_${version}_${dmg_arch}.dmg"

[ -d "$app" ] || fail "The app was not built: $app"
summary="Built for $target ($signature signature):"
for file in "$dmg" "$archive" "$archive.sig"; do
  [ -s "$file" ] || fail "Missing or empty: $file"
  size=$(wc -c < "$file" | tr -d ' ')
  summary="$summary
$(basename "$file"): $size bytes"
done

# ─── Architecture ─────────────────────────────────────────────────────────────
executable=$(plutil -extract CFBundleExecutable raw -o - "$app/Contents/Info.plist") ||
  fail "Could not read the executable's name from $app/Contents/Info.plist."
binary="$app/Contents/MacOS/$executable"
[ -x "$binary" ] || fail "The app has no executable at $binary"
archs=$(lipo -archs "$binary") || fail "lipo could not read $binary"
archs="${archs% }"
[ "$archs" = "$lipo_arch" ] || fail "$binary is built for '$archs', not for '$lipo_arch'."

# ─── Signature ────────────────────────────────────────────────────────────────
output=$(codesign --verify --deep --strict --verbose=2 "$app" 2>&1) ||
  fail "The app's signature is not valid:
$output"

# Captured first: with pipefail, a grep that stops reading early could fail a pipe.
details=$(codesign -d --verbose=2 "$app" 2>&1) || fail "codesign could not describe the app:
$details"
has_detail() { grep -Eq "$1" <<< "$details"; }

if [ "$signature" = adhoc ]; then
  has_detail '^Signature=adhoc$' || fail "The app is not signed ad-hoc:
$details"
else
  has_detail '^Authority=Developer ID Application: ' ||
    fail "The app is not signed with a Developer ID Application certificate:
$details"
fi
has_detail '^CodeDirectory .*flags=[^ ]*[(,]runtime[,)]' ||
  fail "The app is not signed with the hardened runtime:
$details"

# Under the hardened runtime, macOS refuses the microphone to an app without this one.
entitlements=$(codesign -d --entitlements - --xml "$app" 2> /dev/null | tr -d '[:space:]') ||
  fail "codesign could not read the app's entitlements."
grep -Fq '<key>com.apple.security.device.audio-input</key><true/>' <<< "$entitlements" ||
  fail "The app lacks the audio-input entitlement. It has: $entitlements"

# ─── Updater key ──────────────────────────────────────────────────────────────
# Tauri only warns when the signing key is not the one the app trusts, and every
# installed app would then refuse the update. Both files hold base64 of a minisign
# text whose second line is base64 of: algorithm (2 bytes), key id (8 bytes), data.
# A function, because bash 3.2 can misread a here-document inside $(...).
compare_updater_keys() {
  node - "$config" "$archive.sig" << 'EOF'
const { readFileSync } = require("node:fs");
const [config, signature] = process.argv.slice(2).map((file) => readFileSync(file, "utf8"));

const keyId = (name, encoded, length) => {
  const line = Buffer.from(encoded, "base64").toString("utf8").split("\n")[1] ?? "";
  const bytes = Buffer.from(line, "base64");
  if (bytes.length !== length || !/^E[dD]$/.test(bytes.toString("latin1", 0, 2))) {
    console.log(`The ${name} is not in minisign format.`);
    process.exit(1);
  }
  // Stored little-endian; minisign prints it the other way round.
  return bytes.subarray(2, 10).reverse().toString("hex").toUpperCase();
};

const trusted = keyId("updater public key", JSON.parse(config).plugins.updater.pubkey, 42);
const used = keyId("updater signature", signature, 74);
if (used !== trusted) {
  console.log(`The updater archive is signed with key ${used}, but the app trusts ${trusted}.`);
  process.exit(1);
}
console.log(`Updater key: ${used}, the one the app trusts`);
EOF
}

if [ "$check_updater_key" = true ]; then
  output=$(compare_updater_keys 2>&1) || fail "$output"
  summary="$summary
$output"
fi

# ─── Smoke test ───────────────────────────────────────────────────────────────
# A failed start waits behind an error dialog, so a process that is still running
# proves little: the app also prints the failure, and that is looked for.
if [ "$smoke_test" = true ]; then
  output_file=$(mktemp "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/smoke-test.XXXXXX")
  "$binary" > "$output_file" 2>&1 &
  pid=$!
  trap 'kill -9 "$pid" 2> /dev/null || true; rm -f "$output_file"' EXIT

  printed() { tail -n 40 "$output_file" | tail -c 3000; }
  waited=0
  while [ "$waited" -lt "$SMOKE_SECONDS" ]; do
    sleep 1
    waited=$((waited + 1))
    if grep -Eq 'WhisperDesk could not|startup failed|panicked' "$output_file"; then
      fail "The app failed to start. It printed:
$(printed)"
    fi
    if ! kill -0 "$pid" 2> /dev/null; then
      status=0
      wait "$pid" || status=$?
      fail "The app exited after about $waited s with status $status. It printed:
$(printed)"
    fi
  done
  summary="$summary
Smoke test: still running after $SMOKE_SECONDS s, no startup error"
fi

annotate notice "$summary"
