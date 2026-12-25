#!/bin/sh
# Real M0 acceptance gate for ciphertls-io/core (M0.0–M0.5).
# Proves:
#   1. Expanded OpenSSL 3.0.22 / 3.5.9 / 4.1.1 POD corpus index & accurate 3.5->4.1 diff
#      (-engine removed in openssl-verify, 0 false alerts on -vfyopt, -CAfile indexed).
#   2. Multi-stack host TLS identity probe (`host-stack/v1`).
#   3. Real `openssl verify` chain verification (`check-result/v1`) and release-bound
#      `explain` (`explain-result/v1`) with strict execution/observation/assertion separation.
#   4. Pinned container execution (`--image ciphertls-openssl:3.5.9` and `4.1.1`) whenever a
#      Docker daemon and images are accessible (or required via CIPHERTLS_REQUIRE_DOCKER=1).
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

OPENSSL_BIN="${CIPHERTLS_TEST_OPENSSL:-}"
if [ -z "$OPENSSL_BIN" ]; then
  for cand in /opt/homebrew/bin/openssl /usr/local/bin/openssl /usr/bin/openssl; do
    if [ -x "$cand" ] && "$cand" version 2>/dev/null | grep -q '^OpenSSL '; then
      OPENSSL_BIN="$cand"
      break
    fi
  done
fi
if [ -z "$OPENSSL_BIN" ] || [ ! -x "$OPENSSL_BIN" ]; then
  echo "M0 FAIL: no OpenSSL executable found (set CIPHERTLS_TEST_OPENSSL)" >&2
  exit 1
fi

echo "==> [M0] 1. Build standalone Rust CLI (ciphertls-core)"
"$CARGO" build --quiet -p ciphertls-cli
BIN="$ROOT/target/debug/ciphertls-core"

echo "==> [M0] 2. Verify host probe and expanded 3.5 -> 4.1 POD corpus diff"
"$BIN" host probe --all --json | grep -q '"schema":"host-stack/v1"'
"$BIN" corpus index 3.0 --json | grep -q '"tag":"openssl-3.0.22"'
"$BIN" corpus index 3.5 --json | grep -q '"tag":"openssl-3.5.9"'
"$BIN" corpus index 4.1 --json | grep -q '"tag":"openssl-4.1.1"'
verify_diff="$("$BIN" corpus diff 3.5 4.1 openssl-verify --json)"
printf '%s\n' "$verify_diff" | grep -q '"-engine"'
if printf '%s\n' "$verify_diff" | grep -q '"-vfyopt"'; then
  echo "M0 FAIL: false positive -vfyopt change in openssl-verify diff" >&2
  exit 1
fi

echo "==> [M0] 3. Run binding TestM0_* Go SDK acceptance tests (CGO_ENABLED=0)"
(
  cd "$ROOT/bindings/go"
  GOWORK=off CGO_ENABLED=0 \
    CIPHERTLS_CORE_BIN="$BIN" \
    CIPHERTLS_TEST_OPENSSL="$OPENSSL_BIN" \
    "$GO" test -v -count=1 -run '^TestM0_' ./...
)

echo "==> [M0] 4. Verify container execution when Docker daemon & pinned images are present"
if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1 \
   && docker image inspect ciphertls-openssl:3.5.9 >/dev/null 2>&1 \
   && docker image inspect ciphertls-openssl:4.1.1 >/dev/null 2>&1; then
  tmp_dir="$(mktemp -d)"
  trap 'rm -rf "$tmp_dir"' EXIT
  "$OPENSSL_BIN" req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
    -keyout "$tmp_dir/root.key" -out "$tmp_dir/root.pem" -days 30 \
    -subj "/CN=Core M0 Root CA" \
    -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" 2>/dev/null
  "$OPENSSL_BIN" req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
    -keyout "$tmp_dir/int.key" -out "$tmp_dir/int.csr" -subj "/CN=Core M0 Intermediate CA" 2>/dev/null
  printf "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n" > "$tmp_dir/ca.ext"
  "$OPENSSL_BIN" x509 -req -in "$tmp_dir/int.csr" -CA "$tmp_dir/root.pem" -CAkey "$tmp_dir/root.key" \
    -CAcreateserial -out "$tmp_dir/int.pem" -days 30 -extfile "$tmp_dir/ca.ext" 2>/dev/null
  "$OPENSSL_BIN" req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
    -keyout "$tmp_dir/leaf.key" -out "$tmp_dir/leaf.csr" -subj "/CN=leaf.core-m0.test" 2>/dev/null
  printf "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n" > "$tmp_dir/leaf.ext"
  "$OPENSSL_BIN" x509 -req -in "$tmp_dir/leaf.csr" -CA "$tmp_dir/int.pem" -CAkey "$tmp_dir/int.key" \
    -CAcreateserial -out "$tmp_dir/leaf.pem" -days 30 -extfile "$tmp_dir/leaf.ext" 2>/dev/null

  for img in ciphertls-openssl:3.5.9 ciphertls-openssl:4.1.1; do
    "$BIN" check chain --image "$img" \
      --root "$tmp_dir/root.pem" --untrusted "$tmp_dir/int.pem" --leaf "$tmp_dir/leaf.pem" \
      --expect-outcome valid --json | grep -q '"status":"met"'
    "$BIN" check chain --image "$img" \
      --root "$tmp_dir/root.pem" --leaf "$tmp_dir/leaf.pem" \
      --expect-outcome invalid --expect-reason unable_to_get_local_issuer --json | grep -q '"status":"met"'
  done
  echo "M0: PASS (host + pinned Docker images ciphertls-openssl:3.5.9 and 4.1.1 verified)"
else
  if [ "${CIPHERTLS_REQUIRE_DOCKER:-0}" = "1" ]; then
    echo "M0 FAIL: CIPHERTLS_REQUIRE_DOCKER=1 set but Docker daemon or pinned images unavailable" >&2
    exit 1
  fi
  echo "M0: PASS (host OpenSSL $OPENSSL_BIN verified; container sub-check skipped — Docker daemon/images not active in this shell)"
fi
