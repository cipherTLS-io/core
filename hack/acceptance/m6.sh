#!/bin/sh
# Real M6 acceptance gate (core M6.1–M6.4, DR-008, DR-010).
# Proves immutable reference pack resolution, offline/failed-refresh safety,
# unsupported-build fail-closed behavior, selective drift scoping, bounded
# shell-free certificate.expiry execution, stale-plan rejection, and zero-CGo
# Go SDK schema validation with zero NL/model dependency.
set -eu
cd "$(dirname "$0")/../.."
ROOT="$(pwd)"

CARGO="${CARGO:-cargo}"
if ! command -v "$CARGO" >/dev/null 2>&1 && [ -x "$HOME/.cargo/bin/cargo" ]; then
  CARGO="$HOME/.cargo/bin/cargo"
  PATH="$HOME/.cargo/bin:$PATH"
  export PATH
fi

GO="${GO:-go}"
if ! command -v "$GO" >/dev/null 2>&1 && [ -x "/usr/local/go/bin/go" ]; then
  GO="/usr/local/go/bin/go"
  PATH="/usr/local/go/bin:$PATH"
  export PATH
fi

OPENSSL_BIN="${CIPHERTLS_TEST_OPENSSL:-/opt/homebrew/bin/openssl}"
if [ ! -x "$OPENSSL_BIN" ]; then
  echo "M6 FAIL: OpenSSL 4.1.0 executable not found at $OPENSSL_BIN (set CIPHERTLS_TEST_OPENSSL)" >&2
  exit 1
fi

echo "==> [M6] 1. Build standalone Rust CLI (ciphertls-core)"
"$CARGO" build --quiet -p ciphertls-cli
BIN="$ROOT/target/debug/ciphertls-core"

echo "==> [M6] 2. Run Rust unit tests (ciphertls-schema + ciphertls-core)"
"$CARGO" test --workspace --quiet

echo "==> [M6] 3. Verify CLI JSON contracts (version, host probe, offline doc)"
"$BIN" version --json | grep -q '"schema":"ciphertls-version/v1"'
"$BIN" host probe --binary "$OPENSSL_BIN" --json | grep -q '"supported":true'
"$BIN" doc --binary "$OPENSSL_BIN" x509 -enddate --json | grep -q '"section_sha256":"37a73615eb77f87df23c4b49e24cfea8bf29451cbd7ba4675b3c9c53ae9ae461"'
if [ -x /usr/bin/openssl ]; then
  if "$BIN" host probe --binary /usr/bin/openssl --json >/dev/null; then
    echo "M6 FAIL: /usr/bin/openssl (LibreSSL) must fail closed" >&2
    exit 1
  fi
fi

echo "==> [M6] 4. Run all binding TestM6_* acceptance tests via stdlib zero-CGo Go SDK"
(
  cd "$ROOT/bindings/go"
  GOWORK=off CGO_ENABLED=0 \
    CIPHERTLS_CORE_BIN="$BIN" \
    CIPHERTLS_TEST_OPENSSL="$OPENSSL_BIN" \
    "$GO" test -v -count=1 -run '^TestM6_' ./...
)

echo "M6: PASS (ciphertls-core Rust CLI + bindings/go zero-CGo SDK verified against $OPENSSL_BIN)"
