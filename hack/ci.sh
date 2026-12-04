#!/bin/sh
# Local commit gate — the single proof of record (k3sm / method.programs v1.1 / DR-010).
# No GitHub Actions workflows run in this repository; this script enforces Rust workspace
# checks, stdlib zero-CGo Go SDK checks, local DCO sign-off, privacy scrub, and acceptance
# manifest honesty.
set -eu
cd "$(dirname "$0")/.."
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

ci_done=0
ci_tmp="$(mktemp -d)"
cleanup() {
  rc=$?
  rm -rf "$ci_tmp"
  if [ "$ci_done" -ne 1 ]; then
    echo "FAIL: hack/ci.sh aborted before completion (exit $rc)" >&2
    exit 1
  fi
}
trap cleanup EXIT

echo "==> cargo fmt --all -- --check"
"$CARGO" fmt --all -- --check

echo "==> cargo test --workspace"
"$CARGO" test --workspace

echo "==> cargo build -p ciphertls-cli"
"$CARGO" build --quiet -p ciphertls-cli

echo "==> bindings/go gofmt"
GOFMT="$(dirname -- "$(command -v "$GO")")/gofmt"
if [ ! -x "$GOFMT" ]; then
  GOFMT="gofmt"
fi
unformatted="$("$GOFMT" -l bindings/go)"
if [ -n "$unformatted" ]; then
  printf 'Formatting required:\n%s\n' "$unformatted" >&2
  exit 1
fi

echo "==> bindings/go list / vet / CGO_ENABLED=0 test / mod tidy"
(
  cd "$ROOT/bindings/go"
  if ! GOWORK=off "$GO" list ./... >"$ci_tmp/golist.out" 2>"$ci_tmp/golist.err"; then
    echo "FAIL: go list ./... failed in bindings/go:" >&2
    cat "$ci_tmp/golist.err" >&2
    exit 1
  fi
  GOWORK=off CGO_ENABLED=0 "$GO" vet ./...
  GOWORK=off CGO_ENABLED=0 CIPHERTLS_CORE_BIN="$ROOT/target/debug/ciphertls-core" "$GO" test -count=1 ./...
  before_mod="$(cat go.mod)"
  before_sum=""
  [ -f go.sum ] && before_sum="$(cat go.sum)"
  GOWORK=off "$GO" mod tidy
  after_mod="$(cat go.mod)"
  after_sum=""
  [ -f go.sum ] && after_sum="$(cat go.sum)"
  if [ "$before_mod" != "$after_mod" ] || [ "$before_sum" != "$after_sum" ]; then
    echo "FAIL: bindings/go/go.mod or go.sum changed after 'go mod tidy'" >&2
    exit 1
  fi
)

echo "==> DCO sign-off (local commit history)"
python3 -B -c '
import subprocess, sys
out = subprocess.check_output(
    ["git", "log", "--format=%H%x1f%s%x1f%(trailers:key=Signed-off-by,valueonly)%x1e"],
    text=True,
)
missing = []
for rec in out.split("\x1e"):
    rec = rec.strip()
    if not rec:
        continue
    sha, subj, trailers = rec.split("\x1f", 2)
    if not trailers.strip():
        missing.append(f"{sha[:7]} {subj}")
if missing:
    print("FAIL: commits missing Signed-off-by trailer (use git commit -s):", file=sys.stderr)
    for m in missing:
        print(" ", m, file=sys.stderr)
    sys.exit(1)
'

echo "==> privacy scrub"
sh hack/check.sh

echo "==> acceptance dispatcher tests"
python3 -B -m unittest discover -s hack/tests -p 'test_*.py'

echo "==> acceptance manifest"
python3 -B hack/acceptance.py

ci_done=1
echo "ci: commit checks passed; see milestone results above"
