# Limitations — `ciphertls-io/core`

This page states what `ciphertls-io/core` **cannot** do, **deliberately does not** do, and
**has not yet built**. Where this page disagrees with a roadmap or mockup, this page wins.

## Current maturity (verified 2026-12-25)

- **Implemented & gate-verified (`M6`, optional `M7`, and `M0`):**
  `ciphertls-core` (zero external Rust crates) and `github.com/ciphertls-io/core/bindings/go`
  (`CGO_ENABLED=0`) pass `sh hack/ci.sh`, `python3 -B hack/acceptance.py --phase M6`, `--phase M7`,
  and `CIPHERTLS_REQUIRE_DOCKER=1 python3 -B hack/acceptance.py --phase M0` (expanded `3.0.22` LTS,
  `3.5.9` LTS, and `4.1.1` POD corpus embedded in the binary, `corpus diff`, `host probe --all`,
  host + pinned-container `check chain`, and release-bound `explain`).
- **Not yet completed (`M1`, `M2`, prebuilt binaries):**
  - Full-corpus nightly refresh (`M1`) and stabilized post-M0 API freeze (`M2`) remain pending.
  - No prebuilt release binaries are published; build from source with Rust + Go.
  - `reference refresh` currently operates on local candidate files (`--candidate`) or simulated
    errors; no live upstream network fetcher is bundled in `ciphertls-core`.
  - `M7` (`crates/ciphertls-nl`) is a compile-time optional, zero-weight lexical scoping
    experiment covering a single task (`certificate.expiry`), not a general LLM or NLP engine.
  - No independent outside user-demand validation is claimed (`R-18`).

## Design ceilings (by construction, never chased)

1. **No cryptographic re-implementation or OpenSSL fork.** `core` invokes unmodified OpenSSL
   binaries and parses their bounded outputs; it never reimplements X.509 path verification, TLS
   handshakes, or cryptographic primitives.
2. **Unsupported TLS stacks fail closed.** On macOS, `/usr/bin/openssl` is LibreSSL, and `curl`,
   Python, and Node may link different libraries. `core` reports non-OpenSSL or unlisted builds as
   unsupported rather than silently substituting another binary or falling back to latest docs.
3. **An expiry observation (`M6`) is never a trust verdict.** `certificate.expiry` reads `notAfter`
   from a single local PEM file. It does not check trust chains, hostnames, EKUs, revocation
   (CRL/OCSP), or remote servers.
4. **Chain verification (`M0.3`) records exact scope.** By default `check chain` verifies signature
   path validity against an explicit `-CAfile` with `-no-CApath -no-CAstore`; unless `--purpose`,
   `--x509-strict`, or `--attime` are passed, those constraints are recorded as unspecified in
   provenance. Revocation (CRL/OCSP) and remote TLS probing are out of scope at `M0`.
5. **Host inspection is not service-level proof.** Probing binaries on `PATH` does not prove what
   a running daemon, container, or language runtime links unless that specific runtime is probed.
6. **Models never generate shell commands or substitute for checks.** In optional `M7`, natural
   language can only select a reviewed task ID and propose typed slots; `bridge` validates every
   input and invokes binaries directly without a shell.
7. **Automatic fetch is not automatic adoption.** Refreshing an upstream manual snapshot surfaces
   diffs and triggers fixture re-runs; updating expected outcomes or explanations remains a human
   review step.
8. **No private-key custody or broker yet.** Default output/log redaction starts at artifact
   ingestion (`R-10`), but any OpenSSL Provider / broker custody layer ("use without possession")
   is separate future scope requiring its own design and decision record.
