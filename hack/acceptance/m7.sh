#!/bin/sh
# Real M7 acceptance gate (core M7.0–M7.2, companion.md §5).
# Proves:
#   1. Core compiles and runs ordinary M6 commands WITHOUT the optional 'nl' feature.
#   2. Opt-in '--enable-nl' is enforced fail-closed.
#   3. Held-out baseline vs. candidate evaluation achieves 0 false executions and beats
#      the baseline on paraphrase recall.
#   4. Binding TestM7_NLAbstentionAndSafety passes via the stdlib zero-CGo Go SDK.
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

echo "==> [M7] 1. Verify zero-NL build (--no-default-features) keeps ordinary M6 intact"
"$CARGO" build --quiet -p ciphertls-cli --no-default-features
BIN="$ROOT/target/debug/ciphertls-core"
"$BIN" version --json | grep -q '"schema":"ciphertls-version/v1"'
if "$BIN" nl route --enable-nl --query "when does leaf.pem expire?" >/dev/null 2>&1; then
  echo "M7 FAIL: nl route must fail closed when compiled without 'nl' feature" >&2
  exit 1
fi

echo "==> [M7] 2. Build with optional 'nl' feature and verify opt-in gate"
"$CARGO" build --quiet -p ciphertls-cli
"$CARGO" test --quiet -p ciphertls-nl
if "$BIN" nl route --query "when does leaf.pem expire?" >/dev/null 2>&1; then
  echo "M7 FAIL: nl route must refuse without explicit --enable-nl" >&2
  exit 1
fi

echo "==> [M7] 3. Verify held-out evaluation (0 false executions, candidate recall > baseline)"
EVAL_JSON="$("$BIN" nl eval --enable-nl --dataset "$ROOT/packs/nl/eval-heldout.json" --json)"
printf '%s\n' "$EVAL_JSON" | python3 -B -c '
import json, sys
rep = json.load(sys.stdin)
assert rep["schema"] == "nl-eval/v1"
assert rep["total_cases"] >= 30
b, c = rep["baseline"], rep["candidate"]
assert b["false_executions"] == 0, f"baseline false exec: {b}"
assert c["false_executions"] == 0, f"candidate false exec: {c}"
assert c["positive_matched"] > b["positive_matched"], f"candidate did not beat baseline: {c} vs {b}"
print("  baseline:  %d/%d exact, %d/%d pos, %d false_exec" % (b["exact_correct"], b["total"], b["positive_matched"], b["positive_total"], b["false_executions"]))
print("  candidate: %d/%d exact, %d/%d pos, %d false_exec" % (c["exact_correct"], c["total"], c["positive_matched"], c["positive_total"], c["false_executions"]))
'

echo "==> [M7] 4. Run binding TestM7_NLAbstentionAndSafety via stdlib zero-CGo Go SDK"
(
  cd "$ROOT/bindings/go"
  GOWORK=off CGO_ENABLED=0 CIPHERTLS_CORE_BIN="$BIN" \
    "$GO" test -v -count=1 -run '^TestM7_' ./...
)

echo "M7: PASS (optional ciphertls-nl adapter verified with 0 false executions and zero-NL build isolation)"
