# `companion-result/v1` — Language-Neutral Wire Contract

**Status:** frozen for `M6` (`v0.1`, one-way door per major version).
**Authority:** `docs/findings-m6.md`, `docs/design/companion.md`, `docs/decisions/DR-010-rust-core-and-go-sdk.md`.

Every `ciphertls-core` subcommand invoked with `--json` emits a single UTF-8 JSON object on stdout
carrying a top-level `"schema"` identifier. Consumers MUST validate `"schema"` and reject unknown or
unsupported schema versions fail-closed.

## 1. `companion-result/v1` (task execution result)

Emitted by `ciphertls-core task run ... --json`.

```json
{
  "schema": "companion-result/v1",
  "execution": {
    "status": "completed",
    "exit_code": 0,
    "error_kind": "",
    "diagnostic": ""
  },
  "observation": {
    "kind": "certificate_expiry",
    "raw_not_after": "Dec 31 23:59:59 2027 GMT",
    "not_after_utc": "2027-12-31T23:59:59Z"
  },
  "assertion": "none",
  "provenance": {
    "task_id": "certificate.expiry",
    "binary_path": "/opt/homebrew/bin/openssl",
    "binary_sha256": "<64 lowercase hex>",
    "implementation": "OpenSSL",
    "version": "4.1.0",
    "argv": ["/opt/homebrew/bin/openssl", "x509", "-in", "<path>", "-noout", "-enddate"],
    "input_path": "<path>",
    "input_sha256": "<64 lowercase hex>",
    "plan_sha256": "<64 lowercase hex>",
    "env_overrides": []
  },
  "reference_status": {
    "supported": true,
    "source_url": "https://raw.githubusercontent.com/openssl/openssl/2f4e3a5fec05394068cfa7379890ab552483a8a6/doc/man1/openssl-x509.pod.in",
    "source_commit": "2f4e3a5fec05394068cfa7379890ab552483a8a6",
    "source_sha256": "794aeccccb5b9b60fd36fd4a96b187ca7e24a9ae00714913eab27480efae950c",
    "source_release": "openssl-4.1.0",
    "section_locator": "openssl-x509:-enddate",
    "section_sha256": "37a73615eb77f87df23c4b49e24cfea8bf29451cbd7ba4675b3c9c53ae9ae461",
    "offline": true,
    "last_checked_utc": "2026-11-24T00:00:00Z",
    "refresh_error": ""
  }
}
```

### Invariants

1. **`execution.status`** is strictly one of `"completed"`, `"error"`, or `"not_run"`.
2. **`execution.error_kind`** is `""` on `"completed"`, and otherwise a stable machine token:
   `unsupported_build`, `missing_input`, `invalid_input`, `private_key_rejected`,
   `input_too_large`, `stale_plan`, `reference_missing`, `exec_failed`, `exec_timeout`,
   `output_too_large`, `parse_error`, `unsupported_task`.
3. **`observation`** is `null` unless `execution.status == "completed"`. When present for
   `certificate.expiry`, `not_after_utc` is normalized RFC 3339 UTC (`YYYY-MM-DDTHH:MM:SSZ`).
4. **`assertion`** is ALWAYS `"none"` for `certificate.expiry`. Reading `notAfter` never implies
   chain trust, hostname validity, revocation status, or overall certificate validity.
5. **Zero secret leakage:** `diagnostic`, stdout, and logs MUST NEVER echo PEM body bytes,
   private-key material, or secret environment values (`env_overrides` lists variable names only).
6. **Plan binding (`plan_sha256`):** Computed canonically over `{task_id, binary_path, binary_sha256,
   implementation, version, argv, input_sha256, source_commit, section_sha256, max_input_bytes,
   max_stdout_bytes, max_stderr_bytes, exec_timeout_ms}`. If binary or input SHA-256 changes between
   `task plan` and `task run --plan`, execution MUST refuse with `execution.status = "not_run"` and
   `execution.error_kind = "stale_plan"`.

## 2. Frozen M6 resource limits

| Limit | Value |
|---|---|
| `max_input_bytes` | `65536` (64 KiB) |
| `max_stdout_bytes` | `4096` (4 KiB) |
| `max_stderr_bytes` | `8192` (8 KiB) |
| `exec_timeout_ms` | `5000` (5 s) |
| `max_reference_fetch_bytes` | `262144` (256 KiB) |

## 3. Companion auxiliary schemas (`v1`)

- **`ciphertls-version/v1`** (`ciphertls-core version --json`): `{schema, cli_version, supported_schemas}`.
- **`host-probe/v1`** (`ciphertls-core host probe --binary <path> --json`): `{schema, binary_path, binary_sha256, implementation, version, raw_first_line, supported, env_overrides, error}`.
- **`reference-lookup/v1`** (`ciphertls-core doc ... --json`): `{schema, supported, implementation, version, page, section, section_text, reference_status, affected_workflows, error}`.
- **`companion-plan/v1`** (`ciphertls-core task plan ... --json`): `{schema, task_id, plan_sha256, provenance, reference_status, limits, error}`.
- **`drift-report/v1`** (`ciphertls-core drift check ... --json`): `{schema, pack_id, source_commit, changed_sections, removed_sections, unparsable_sections, affected_workflows, runtime_recheck_required, explanation_review_required}`.
- **`nl-route/v1`** (optional `M7`, `ciphertls-core nl route --enable-nl ... --json`): `{schema, router, status, task_id, slots, reason, reference_hint, confidence_diagnostic}` where `status` is strictly `"matched" | "clarify" | "unsupported"`. MUST NEVER carry `argv`, binary paths, or execution status.
- **`nl-eval/v1`** (optional `M7`, `ciphertls-core nl eval --enable-nl ... --json`): `{schema, dataset_sha256, total_cases, baseline, candidate}` comparing exact accuracy, positive paraphrase recall, safe abstention rate, false-execution count, and latency (microseconds).
- **`host-stack/v1`** (`M0.4`, `ciphertls-core host probe --all --json`): `{schema, os, binaries, consumers, env_overrides, mismatches}` reporting all `openssl` binaries on `PATH`, `/usr/bin/openssl`, `python3`, `node`, `curl`, and factual stack mismatches.
- **`corpus-index/v1`** & **`corpus-diff/v1`** (`M0.2`, `ciphertls-core corpus index|diff ... --json`): canonical option-level POD index and cross-release `added` / `removed` / `changed` option diff with exact upstream tag, commit, and line ranges.
