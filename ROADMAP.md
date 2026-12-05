# Roadmap

Grouped by minor version. What a version contains is the promise; when it ships is not. Delivery
state lives in `docs/PHASES.md` and is proven by `hack/acceptance/phases.json`; this file never
claims more than the ledger does. Entries without ledger rows are uncommitted direction,
not ready work. All versions below are planned; none is a release claim.

Zero-dependency Rust core & standalone CLI (`crates/`, `--json`) paired with a stdlib `CGO_ENABLED=0`
Go primary SDK (`bindings/go/`, [DR-010](docs/decisions/DR-010-rust-core-and-go-sdk.md)). M6 uses an
explicitly selected existing OpenSSL executable for one read-only task (`M6` verified `2026-12-05`).
Container checks remain later scope. NL is an optional adapter; no model is selected or bundled. See
[DR-008](docs/decisions/DR-008-companion-first.md). Phase IDs are stable identifiers, not delivery
order. Earlier version groupings below are replanned.

## Reading order (why M6 comes before M0)

> Phase IDs are permanent identifiers (never renumbered once cited in issues and decision records).
> Under [DR-008](docs/decisions/DR-008-companion-first.md), delivery order is **`M6` (v0.1 companion
> foundation) → optional `M7` (NL router eval) → `M0`–`M2` (later container engine & corpus)**.

## v0.1 target — companion foundation

- M6 (**verified 2026-12-05**): applicable reference packs (`openssl-4.1.0`, `openssl-4.1.1`),
  offline lookup, explicit read-only `certificate.expiry`, frozen `companion-result/v1` wire spec,
  selective section-drift records, and zero-CGo Go SDK (`bindings/go/`) without an NL runtime
- Optional M7 experiment: task ID and typed slots from natural language, measured against a
  deterministic baseline; proceed only if accuracy and upkeep justify the extra dependency

## Later — the three answers for one chain command

- M0 walking skeleton: two release images, the corpus and diff for one command, one check run in a
  container, the host probed, all from a fresh clone
- M1 the whole corpus: man1, man5 and man7 for every supported release, each binary's `-help`
  captured, the index rebuilt nightly and published as a release asset
- M2 checks as files and a stable API: `pkg/corpus`, `pkg/check`, `pkg/sandbox` the products
  import; the correctness rule set

## Later — rule sets and the library manual

- M3 named rule sets beyond correctness: FIPS 140-3, NIST SP 800-52, CA/Browser Forum baseline,
  Mozilla; 3-valued `Outcome` (`determined` / `unresolved` / `outsideScope`) evaluation where each
  finding cites the normative rule and manual/RFC section
- M4 man3 indexed (the library manual), for the terminal's explain on library-level artifacts

## Not yet assigned

- Canonical semantic hashing for OpenSSL `.pod.in` and RFCXML v3 (RFC 5280 / RFC 8446 / RFC 9525)
  to separate operative requirement edits from editorial/formatting churn
- Optional external formal policy-oracle (e.g., Lean 4) + piecewise regime/cliff differential
  witness verification for CABF-BR cert lifetime schedules (`398d → 200d → 100d → 47d`), `@SECLEVEL`
  key-strength transitions, and companion safety invariants (via versioned JSONL witnesses)
- CHANGES.md indexing per release, mapped to the options it touched
- a link map onto docs.openssl.org, which is built from the same files
- OpenSSL compiled to WebAssembly as a sandbox the browser products can use
