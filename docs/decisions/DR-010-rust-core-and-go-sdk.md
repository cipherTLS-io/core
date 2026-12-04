# DR-010 — Rust core engine & CLI with stdlib zero-CGo Go SDK

**Date:** 2026-12-04. **Status:** decided. **Maintainer:** veronaimars.

## Question

What implementation language and binding boundary should `ciphertls-io/core` use as it moves from the
validated `M6.0` spike into `M6.1`–`M6.4` product code?

## Context

- `DR-002` (2026-11-07) and `DR-009` (2026-11-24) sketched `core` as a single Go module (`pkg/*` +
  `cmd/ciphertls-core`), but as of `M6.0` only a 12-line scaffold stub exists (`0` lines of product
  code).
- OpenSSL itself is written in C with a C-ABI extension boundary (`libcrypto`, `libssl`, and OpenSSL
  3.x/4.x `OSSL_PROVIDER`). A core written in Rust provides memory safety without a GC runtime,
  explicit secret-handling discipline, zero third-party runtime dependencies, and a clean path to
  C ABI (`cdylib`) or `wasm32` embedding later without rewriting the engine.
- Both downstream consumers (`ciphertls-io/aitls` and `ciphertls-io/openssl-workshop`) are Go CLIs
  and benefit from a typed, zero-dependency, `CGO_ENABLED=0` Go SDK speaking canonical JSON over the
  standalone `ciphertls-core` binary.
- Adopting the language and binding hierarchy **Rust core & CLI (`crates/`) -> Go primary SDK
  (`bindings/go/`, stdlib-only, `CGO_ENABLED=0`) -> optional C/WASM ABI -> optional Python** now
  costs one scaffold transition before `M6.1` instead of a post-`M6` rewrite.

## Decision

1. **Supersedes the Go-only core implementation clause of `DR-002` and `DR-009`.** Organization name
   (`ciphertls-io`), repository boundaries (`DR-003`), companion-first delivery order (`DR-008`),
   binary name (`ciphertls-core`), and the frozen `companion-result/v1` contract remain unchanged.
2. **Rust core & standalone CLI (`crates/`):**
   - `crates/ciphertls-schema` — language-neutral wire types, canonical JSON, and SHA-256 hashing
     with zero third-party crate dependencies.
   - `crates/ciphertls-core` — immutable reference pack resolution, offline/refresh/drift logic
     (`M6.1`), host binary probing, PEM/size/private-key pre-checks, bounded shell-free bridge
     execution, and plan-hash validation (`M6.2`).
   - `crates/ciphertls-cli` — standalone `ciphertls-core` binary exposing canonical `--json`
     subcommands (`version`, `host probe`, `doc`, `task plan`, `task run`, `drift check`).
3. **Primary Go SDK (`bindings/go/`):**
   - Module `github.com/ciphertls-io/core/bindings/go`, stdlib-only, `CGO_ENABLED=0`.
   - Drives the standalone `ciphertls-core` binary over canonical JSON, validates schema versions
     fail-closed (`M6.3`), and hosts the binding `TestM6_*` acceptance tests (`companion.md §7`).
4. **Canonical wire contract (`spec/companion-result-v1.md`):**
   - Promoted from `docs/findings-m6.md` into a standalone language-neutral spec so Rust, Go, and
     future C/WASM/Python consumers verify against one contract.
5. **Local commit gate (`hack/ci.sh`):**
   - Enforces `cargo fmt --all -- --check`, `cargo test --workspace`, `gofmt`, `CGO_ENABLED=0 go vet`,
     `CGO_ENABLED=0 go test` in `bindings/go/`, local DCO sign-off, privacy scrub, dispatcher tests,
     and acceptance manifest honesty in one command.

## Consequences

- Building and verifying `core` requires both the Rust toolchain (`rustc`/`cargo`) and Go (`1.21+`).
- The root Go scaffold stub (`cmd/ciphertls-core/main.go` and root `go.mod`) is replaced by the
  Cargo workspace at repo root and the Go SDK module at `bindings/go/go.mod`.
- Downstream Go consumers (`aitls`, `openssl-workshop`) import
  `github.com/ciphertls-io/core/bindings/go` instead of internal core packages, keeping the binary
  boundary explicit and versioned.
