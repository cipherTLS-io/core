# `check-result/v1`, `explain-result/v1`, `host-stack/v1`, and `corpus-diff/v1`

Status: implemented M0 wire schemas (`ciphertls-core` Rust CLI + `bindings/go` zero-CGo SDK, updated 2026-12-25).
Implements [docs/design/evidence-contract.md](../docs/design/evidence-contract.md) and
[rules/correctness/chain.yaml](../rules/correctness/chain.yaml).

## 1. `check-result/v1`

Emitted by `ciphertls-core check chain ... --json` and decoded fail-closed by
`ciphertls.DecodeCheckResult` (which verifies both the schema version and mandatory execution /
observation / assertion invariants).

```json
{
  "schema": "check-result/v1",
  "rule_id": "correctness/chain",
  "check_id": "omitted-intermediate",
  "execution": {
    "status": "completed",
    "exit_code": 2,
    "error_kind": "",
    "diagnostic": ""
  },
  "observation": {
    "outcome": "invalid",
    "reason": "unable_to_get_local_issuer",
    "raw_diagnostic": "error 20 at 0 depth lookup: unable to get local issuer certificate",
    "verified_subject": "CN=leaf.ciphertls.test",
    "error_depth": 0,
    "errors": [
      {
        "code": 20,
        "depth": 0,
        "reason": "unable_to_get_local_issuer",
        "subject": "CN=leaf.ciphertls.test",
        "raw_diagnostic": "error 20 at 0 depth lookup: unable to get local issuer certificate"
      }
    ]
  },
  "assertion": {
    "status": "met",
    "expected_outcome": "invalid",
    "expected_reason": "unable_to_get_local_issuer"
  },
  "provenance": {
    "rule_id": "correctness/chain",
    "check_id": "omitted-intermediate",
    "execution_mode": "host_binary",
    "implementation": "OpenSSL",
    "version": "4.1.1",
    "release_series": "4.1",
    "source_match": "exact_patch",
    "verified_at_unix": 1798184400,
    "attime_explicit": false,
    "binary_path": "/opt/homebrew/bin/openssl",
    "binary_sha256": "...",
    "image_ref": "",
    "image_digest": "",
    "argv": ["..."],
    "input_hashes": { "leaf": "...", "root": "..." },
    "trust_inputs": {
      "ca_file": "...",
      "untrusted": "",
      "default_ca_disabled": true,
      "purpose": "unspecified",
      "x509_strict": false
    },
    "env_overrides": []
  },
  "citations": [
    {
      "page": "openssl-verify",
      "section": "OPTIONS",
      "option": "-untrusted",
      "release": "4.1",
      "source_tag": "openssl-4.1.1",
      "source_commit": "e6d19b7ea82019f3b12f1dc6c291e4d7bda36e39",
      "canonical_sha256": "...",
      "lines": [110, 115],
      "text": "..."
    },
    {
      "page": "openssl-verify",
      "section": "OPTIONS",
      "option": "-CAfile",
      "release": "4.1",
      "source_tag": "openssl-4.1.1",
      "source_commit": "e6d19b7ea82019f3b12f1dc6c291e4d7bda36e39",
      "canonical_sha256": "...",
      "lines": [126, 130],
      "text": "..."
    }
  ]
}
```

### Mandatory invariants

1. `execution.status != "completed"` implies `observation.outcome == "unknown"` and
   `assertion.status == "not_evaluated"`. (`DecodeCheckResult` rejects violations fail-closed.)
2. `execution.exit_code` is `null` when no child process ran.
3. Missing files, private-key PEM blocks, oversized inputs (`> 512 KiB` for chain bundles),
   unrecognized OpenSSL stderr errors, unsupported TLS implementations, and container runtime
   failures MUST NOT produce `observation.outcome == "invalid"` or `assertion.status == "met"`.
4. Private key bytes never appear in stdout, stderr, diagnostics, or serialized JSON.
5. Validated input bytes are staged into a private `0700` temp directory before execution and passed
   after `--` to prevent TOCTOU, flag injection, and `OSSL_STORE` `:` URI confusion.

## 2. `explain-result/v1`

Emitted by `ciphertls-core explain ... --json`.

- `--from-result <check-result.json>` binds explanation strictly to `provenance.release_series`
  from the recorded result and resolves the text from the pinned corpus snapshot (never trusting
  potentially tampered embedded text), even when the host runs a different OpenSSL release or
  LibreSSL.
- `--release <ver> --option <flag>` requires an explicit release and fails closed for unsupported
  implementations (such as LibreSSL).

## 3. `host-stack/v1` and `corpus-diff/v1`

- `ciphertls-core host probe --all --json` emits `host-stack/v1` (discovered binaries, language
  runtime consumers, `openssl-env(7)` override names, header-vs-library checks, and factual stack
  mismatches).
- `ciphertls-core corpus diff <from> <to> <page> --json` emits `corpus-diff/v1` (`added`,
  `removed`, `changed` by whitespace-normalized `canonical_sha256`, and `unchanged_count`) over
  expanded OpenSSL `.pod` snapshots (`3.0.22`, `3.5.9`, `4.1.1`).
