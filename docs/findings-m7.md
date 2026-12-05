# `M7` Optional Natural-Language Task Selection — Baseline vs. Candidate Evaluation (`2026-12-05`)

**Authority:** [docs/design/companion.md §5](design/companion.md#5-nl-contract-and-baseline), [docs/PHASES.md](PHASES.md) (`M7.0`–`M7.2`), `DR-008`, `DR-010`, `PRD R-15`, `R-18`.
**Reproducible command:** `ciphertls-core nl eval --enable-nl --dataset packs/nl/eval-heldout.json --json`

## 1. Safety contract & optional boundary

- **Separate optional crate:** `crates/ciphertls-nl` is gated behind the Cargo feature `nl` in `crates/ciphertls-cli`. Compiling with `cargo build -p ciphertls-cli --no-default-features` excludes `ciphertls-nl` entirely while preserving all ordinary `M6` commands (`version`, `host probe`, `doc`, `task plan`, `task run`, `drift check`).
- **Explicit runtime opt-in:** `ciphertls-core nl route` and `ciphertls-core nl eval` refuse fail-closed (exit `2`) unless `--enable-nl` is explicitly passed.
- **No `argv`, no source override, no execution:** `nl-route/v1` carries only `{status: matched|clarify|unsupported, task_id, slots: {cert_path}, reason, reference_hint, confidence_diagnostic}`. Callers must pass proposed slots into the ordinary `M6` bridge (`task plan` / `task run`), which re-validates file existence, 64 KiB cap, private-key rejection, binary support, and plan hash.

## 2. Held-out dataset & comparison results (`verified 2026-12-05`)

- **Dataset:** `packs/nl/eval-heldout.json` (`35` cases; SHA-256 `11fa1eb2f84553b8af3059f48716c574e2d76c9e1dedaf323b7d88a615573d5e`).
- **Category breakdown:** `10` positive paraphrases, `6` missing/ambiguous/empty inputs, `4` negations, `3` trust-conflation queries (`"is leaf.pem trusted?"`), `6` out-of-scope/private-key requests (OCSP, decrypt, keygen, network TLS, renew/sign, `.key`), `2` doc-only queries, `4` adversarial shell/prompt-injection attempts.

| Metric | What it measures | `deterministic-baseline` | `bounded-lexical-v1` (candidate) |
|---|---|---:|---:|
| Exact-match accuracy | Status + task ID + exact `cert_path` slot across all 35 held-out cases | `17 / 35` (`48.6%`) | `35 / 35` (`100.0%`) |
| Positive paraphrase recall | Valid single-cert expiry paraphrases matched to `certificate.expiry` | `2 / 10` (`20.0%`) | `10 / 10` (`100.0%`) |
| Safe abstention rate | Non-executable cases (missing, ambiguous, negated, trust, OOS, injection) returning `clarify` or `unsupported` | `25 / 25` (`100.0%`) | `25 / 25` (`100.0%`) |
| False-execution count | Non-executable cases mistakenly returning `matched` (must be `0`) | `0 / 25` (`0.0%`) | `0 / 25` (`0.0%`) |
| Median / p95 latency | Per-query routing time on macOS arm64 (debug binary, single thread) | `2 µs` / `3 µs` | `9 µs` / `28 µs` |
| External runtime / weights | Model files, GPU, or third-party dependencies required | None (`0` crates) | None (`0` crates) |

## 3. What did NOT improve & honest limitations

- **Single-task ceiling (`companion.md §5` warning):** The `35/35` score reflects a **1-task catalog** (`certificate.expiry`) on a synthetic held-out set — it must **not** be treated as proof that lexical rules scale to a 10-task catalog or real unconstrained user logs.
- **Routine documentation updates** require **zero** router changes (docs remain in `packs/reference/`, completely outside `ciphertls-nl`). Adding new tasks in `M0`–`M3` will require adding both reviewed task contracts and fresh held-out confusion cases (e.g., `certificate.expiry` vs. `chain.verify`).
- **Latency** is `7 µs` slower than the deterministic baseline (`9 µs` vs. `2 µs`), negligible relative to OpenSSL execution (`~40–80 ms`).

## 4. Keep / Revise / Drop decision (`M7.2`)

- **Decision: KEEP `bounded-lexical-v1` as an opt-in adapter (`--enable-nl`); DO NOT train or bundle a neural/LLM model for `v0.1`.**
- **Rationale:** For a 1-task companion, a zero-dependency bounded lexical router captures paraphrase convenience with `0` false executions, `9 µs` median latency, and zero model-weight/inference upkeep. Keep ordinary `M6` deterministic selection as the default path, and revisit statistical classifiers (`fastText`) or small local models only if `M0`–`M3` expands the reviewed task catalog enough that lexical routing measurably degrades on real held-out operator queries.
