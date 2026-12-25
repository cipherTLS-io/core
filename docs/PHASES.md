---
repo: core
schema: phases/v1
current_phase: M1
updated: 2026-12-25
updated_by: veronaimars
phases:
  - id: M6
    title: "Documentation companion and read-only expiry bridge (design \u00a75.6; R12\u2013R18)"
    status: done
    completed: 2026-12-04
    depends_on: []
    subphases:
      - id: M6.0
        title: "Spike \u2014 exact build, applicable source, parser and limits"
        status: done
        completed: 2026-11-24
        deliverables:
          - id: M6.0-d1
            done: true
            proof: "python3 -B hack/spike/m6.py (V1-V6 PASS on macOS arm64, OpenSSL 4.1.0 + LibreSSL 3.3.6 + openssl-4.1.0 tag commit 2f4e3a5f); recorded in docs/findings-m6.md"
            desc: "docs/findings-m6.md records the tested executable/build, upstream source mapping, certificate/output parsing, config/provider environment and concrete resource limits; unknown mappings remain unsupported"
      - id: M6.1
        title: "Reference pack and refresh"
        status: done
        completed: 2026-12-04
        deliverables:
          - id: M6.1-d1
            done: true
            proof: "crates/ciphertls-core/src/reference.rs + packs/reference/openssl-4.1.0/{manifest.json,openssl-x509.pod.in} (commit 2f4e3a5f, SHA-256 794aeccc...); verified by cargo test --workspace and TestM6_ReferenceOfflineAndFailedRefresh, TestM6_ReferenceUnsupportedBuild, TestM6_DriftSelectiveDependents"
            desc: "Implement reference store (DR-010 Rust core) and one immutable reference pack with source commit/hash/section, applicability, last successful refresh and affected-workflow IDs"
        acceptance:
          - id: M6.1-a1
            met: true
            proof: "python3 -B hack/acceptance.py --phase M6 (PASS 2026-12-04)"
            check: "Offline lookup retains the selected snapshot; failed refresh, wrong implementation/release, moved source and changed/removed/unparsable sections are visible; latest docs never silently replace execution context"
            method: e2e
      - id: M6.2
        title: "Typed read-only bridge"
        status: done
        completed: 2026-12-04
        deliverables:
          - id: M6.2-d1
            done: true
            proof: "crates/ciphertls-core/src/bridge.rs + crates/ciphertls-cli/src/main.rs; verified by TestM6_ExpiryValidPEM, TestM6_ExpiryExpiredPEM, TestM6_ExpiryErrorAndKeyReject, TestM6_ExpiryShellMetacharPath, TestM6_ExpiryStalePlan"
            desc: "Implement certificate.expiry through the bounded shell-free bridge using validated argv and explicit execution; record companion-result/v1 with expiry observation and provenance"
        acceptance:
          - id: M6.2-a1
            met: true
            proof: "python3 -B hack/acceptance.py --phase M6 (PASS 2026-12-04)"
            check: "Good and expired certificates return expiry observations, never trust verdicts; malformed, missing, oversized and unsupported inputs are execution errors; paths with shell metacharacters cannot execute shell code; changed input or executable invalidates the plan"
            method: e2e
      - id: M6.3
        title: "Consumer contract without a model"
        status: done
        completed: 2026-12-04
        deliverables:
          - id: M6.3-d1
            done: true
            proof: "spec/companion-result-v1.md + bindings/go (github.com/ciphertls-io/core/bindings/go, stdlib-only CGO_ENABLED=0); verified by TestM6_NoNLDependency (rejects companion-result/v99 fail-closed)"
            desc: "Expose and document the provisional reference/bridge interfaces (Rust CLI --json + Go SDK) and pack versions for aitls M6; reference retrieval and expiry require no NL runtime or external source service"
        acceptance:
          - id: M6.3-a1
            met: true
            proof: "python3 -B hack/acceptance.py --phase M6 (PASS 2026-12-04)"
            check: "A consumer using a recorded core revision accepts the result schema and rejects unsupported versions; no private artifact bytes appear in reference requests or default output/logs"
            method: e2e
      - id: M6.4
        title: "gate"
        status: done
        completed: 2026-12-04
        deliverables:
          - id: M6.4-d1
            done: true
            proof: "hack/acceptance/m6.sh + hack/acceptance/phases.json (skeleton: false); sh hack/ci.sh and python3 -B hack/acceptance.py --phase M6 PASS on macOS arm64 against OpenSSL 4.1.0 + LibreSSL 3.3.6"
            desc: "Replace hack/acceptance/m6.sh with real proof and flip skeleton to false in the same change; record exact supported builds and clean-checkout evidence"
  - id: M7
    title: "Optional NL task selection experiment (design \u00a75.6; R15, R18)"
    status: done
    completed: 2026-12-05
    depends_on: ["M6"]
    subphases:
      - id: M7.0
        title: "Spike \u2014 baseline and held-out evaluation"
        status: done
        completed: 2026-12-05
        deliverables:
          - id: M7.0-d1
            done: true
            proof: "packs/nl/eval-heldout.json (35 cases, SHA-256 11fa1eb2...) + docs/findings-m7.md record deterministic baseline (17/35 exact, 2/10 pos, 0 false_exec) vs. bounded-lexical-v1 (35/35 exact, 10/10 pos, 0 false_exec, 9us median)"
            desc: "Record deterministic task-selection baseline, held-out paraphrase/negation/ambiguity/out-of-scope cases and a candidate router; no model is preselected"
      - id: M7.1
        title: "Optional router boundary"
        status: done
        completed: 2026-12-05
        deliverables:
          - id: M7.1-d1
            done: true
            proof: "crates/ciphertls-nl (optional Cargo feature 'nl', explicit --enable-nl flag) + bindings/go RouteNL/EvalNL; verified with --no-default-features zero-NL build and TestM7_NLAbstentionAndSafety"
            desc: "Implement optional NL adapter returning matched task ID and typed slots, clarify, or unsupported; retain the ordinary task path"
        acceptance:
          - id: M7.1-a1
            met: true
            proof: "python3 -B hack/acceptance.py --phase M7 (PASS 2026-12-05)"
            check: "NL cannot supply argv, change sources or execute; ambiguous, negated and out-of-scope requests do not run the task; held-out results compare correct routing, abstention, latency and maintenance against the baseline"
            method: e2e
      - id: M7.2
        title: "gate"
        status: done
        completed: 2026-12-05
        deliverables:
          - id: M7.2-d1
            done: true
            proof: "hack/acceptance/m7.sh + hack/acceptance/phases.json (skeleton: false) + docs/findings-m7.md (keep opt-in lexical adapter, do not bundle neural/LLM weights for 1-task v0.1)"
            desc: "Replace hack/acceptance/m7.sh with actual comparison evidence; document keep, revise or drop decision before treating NL as a product feature"
  - id: M0
    title: "Walking skeleton — one man page by tag, indexed and diffed; one check in a pinned container; the host probed (design §7)"
    status: done
    completed: 2026-12-25
    depends_on: [M6]
    subphases:
      - id: M0.0
        title: "Spike — copy one man page by tag, index it, run one check in a container (design §4)"
        status: done
        completed: 2026-12-25
        deliverables:
          - id: M0.0-d1
            done: true
            proof: "docs/findings-m0.md records expanded POD-to-index shape, live 3.5.9 (52s) & 4.1.1 (49s) container builds and image digests, and check-result/v1 contract"
            desc: "docs/findings-m0.md records the POD-to-index shape, container build time, and the check output contract"
      - id: M0.1
        title: "Release images (design §4 Images)"
        status: done
        completed: 2026-12-25
        deliverables:
          - id: M0.1-d1
            done: true
            proof: "images/openssl-3.5 (sha256:f0ddbd15..., OpenSSL 3.5.9) and images/openssl-4.1 (sha256:8405297b..., OpenSSL 4.1.1) built from pinned debian:bookworm-slim@sha256:8fc23199... and verified with --network=none --read-only --cap-drop=ALL"
            desc: "images/openssl-3.5 and images/openssl-4.1 build from the tagged OpenSSL source; `openssl version` inside each prints the pinned release"
      - id: M0.2
        title: "Corpus and diff for one command (design §5.1, §5.2)"
        status: done
        completed: 2026-12-05
        deliverables:
          - id: M0.2-d1
            done: true
            proof: "corpus/{3.0,3.5,4.1}/SOURCE + expanded doc/man1/openssl-{verify,x509,req,verification-options}.pod (openssl-3.0.22 @ a279090b, openssl-3.5.9 @ 45e844fa, openssl-4.1.1 @ e6d19b7e, expanded via release doc/perlvars.pm); embedded in binary via embedded.rs"
            desc: "`ciphertls-core corpus index` indexes expanded man1 PODs at each tag under corpus/<version>/ with SOURCE (tag, commit, perlvars_sha256)"
          - id: M0.2-d2
            done: true
            proof: "ciphertls-core corpus diff 3.5 4.1 openssl-{verify,x509,req} + TestM0_CorpusDiff35vs41 (-engine removed & 0 false alerts in verify; -engine/-keygen_engine removed in req; -multi added & -engine removed in x509)"
            desc: "`ciphertls-core corpus diff 3.5 4.1 openssl-verify` lists added, removed, and canonically changed options"
      - id: M0.3
        title: "One check in a container (design §5.3, §5.4)"
        status: done
        completed: 2026-12-25
        deliverables:
          - id: M0.3-d1
            done: true
            proof: "crates/ciphertls-core/src/check.rs + spec/check-result-v1.md + ciphertls-core check chain / explain; verified live via TestM0_ChainVerificationAndAssertions and pinned containers ciphertls-openssl:3.5.9 & 4.1.1"
            desc: "Run the chain rule with named artifact bindings in exact pinned images or explicit host binaries; emit separate execution, observation and assertion states with the provenance and citation contract of design §5.4"
          - id: M0.3-d2
            done: true
            proof: "bindings/go CheckChain, ExplainOption, ExplainFromResult, DecodeCheckResult (enforces schema & execution/observation/assertion invariants fail-closed)"
            desc: "Expose the narrow provisional Go API to both consumers; reject unsupported result schema versions and document the reviewed core revision used by each"
        acceptance:
          - id: M0.3-a1
            met: true
            proof: "CIPHERTLS_REQUIRE_DOCKER=1 python3 -B hack/acceptance.py --phase M0 (PASS 2026-12-25 against ciphertls-openssl:3.5.9 & 4.1.1)"
            check: "Fresh clone and exact release images: complete chain verifies; omitted intermediate produces the intended invalid-chain reason; missing file and sandbox errors never satisfy the negative assertion; result records exact provenance and citation"
            method: e2e
          - id: M0.3-a2
            met: true
            proof: "TestM0_ChainVerificationAndAssertions + cargo test --workspace (verified check-result/v99 & invariant rejection, 3.5.9 explanation pinned despite 4.1.1 host, zero private-key byte leakage)"
            check: "Reference consumer fixtures accept the versioned result and reject unsupported schemas; mismatched host release does not alter its citation; default logs/results contain no sensitive fixture bytes"
            method: integration
      - id: M0.4
        title: "The host probe (design §5.0)"
        status: done
        completed: 2026-12-05
        deliverables:
          - id: M0.4-d1
            done: true
            proof: "crates/ciphertls-core/src/host.rs + ciphertls-core host probe --all --json + TestM0_HostStackProbe (verified 5 stacks / 4 mismatches on macOS arm64: OpenSSL 4.1.1, LibreSSL 3.3.6, python3 3.6.4, node 3.5.4, curl SecureTransport+LibreSSL 3.3.6)"
            desc: "`ciphertls-core host probe --all` prints the stack identity JSON of design §5.0 on this Mac (LibreSSL at /usr/bin, OpenSSL from Homebrew, Python, Node, curl each read the way they report it); mismatches are listed as facts"
      - id: M0.5
        title: "gate"
        status: done
        completed: 2026-12-25
        deliverables:
          - id: M0.5-d1
            done: true
            proof: "hack/acceptance/m0.sh + hack/acceptance/phases.json (skeleton: false); sh hack/ci.sh and CIPHERTLS_REQUIRE_DOCKER=1 python3 -B hack/acceptance.py --phase M0 PASS"
            desc: "hack/acceptance/m0.sh replaces the skeleton; phases.json flips skeleton to false in the same change"
  - id: M1
    title: "The whole corpus, rebuilt nightly"
    status: todo
    depends_on: [M0]
    subphases:
      - id: M1.1
        title: "man1, man5, man7 for every supported release; -help captured (design §5.1)"
        status: todo
        deliverables:
          - id: M1.1-d1
            done: false
            desc: "every release selected by the explicit support matrix is copied at an immutable source commit and indexed; `ciphertls-core help capture` records each subcommand's -help from the pinned image beside the index"
          - id: M1.1-d2
            done: false
            desc: "a nightly workflow discovers new release snapshots, preserves prior source identities, flags moved tags and emits changed/removed/unparsable section records for consumer revalidation"
      - id: M1.2
        title: "gate"
        status: todo
        deliverables:
          - id: M1.2-d1
            done: false
            desc: "hack/acceptance/m1.sh replaces the skeleton"
  - id: M2
    title: "Checks as files and a stable API"
    status: todo
    depends_on: [M1]
    subphases:
      - id: M2.1
        title: "pkg/corpus, pkg/check, pkg/sandbox (design §4 Components)"
        status: todo
        deliverables:
          - id: M2.1-d1
            done: false
            desc: "stabilize the provisional Go interface consumed since M0; document compatibility, check schema and correctness rules; the products retain real revision/release pins"
      - id: M2.2
        title: "gate"
        status: todo
        deliverables:
          - id: M2.2-d1
            done: false
            desc: "hack/acceptance/m2.sh replaces the skeleton"
---

# Phases

The YAML frontmatter is authoritative; the prose after it is a mirror for reading. One command per
phase proves it: `hack/acceptance/phases.json` maps each gate to the script whose exit 0 means
met. A gate that does not exist yet ships as an always-red skeleton so nothing is green by
accident.

Phases are `M<N>`, sub-phases `M<N>.<k>`; `.0` is a spike whose findings are written back as
`docs/findings-m<N>.md`, the middle numbers are deliverables, the last is the gate that swaps the
skeleton for the real acceptance script. Deliverable ids are `M<N>.<k>-d<j>`, acceptance ids
`M<N>.<k>-a<j>`. Status: ✅ done, 🟡 in progress, ⛔ blocked, ⬜ todo. Completion dates and proof are added only when the behavior is demonstrated.


## Reading order (why M6 comes before M0)

> Phase IDs are permanent identifiers (never renumbered once cited in issues and decision records).
> Under [DR-008](decisions/DR-008-companion-first.md), delivery order is **`M6` (`v0.1` companion
> foundation) → optional `M7` (NL router eval) → `M0`–`M2` (later container engine & corpus)**.
> `M6` (`M6.0`–`M6.4`), optional `M7` (`M7.0`–`M7.2`), and `M0` (`M0.0`–`M0.5`, host + pinned `3.5.9`/`4.1.1` containers) are ✅ done (`hack/acceptance/{m6,m7,m0}.sh`); `M1`–`M2` remain ⬜ todo.

## Mirror

Selected delivery order (2026-11-12): **M6 first**, then evaluate optional **M7**.
M0 and its successors retain their IDs for later chain/learning/workbench work.
Phase numbers are stable identifiers, not execution order; follow dependencies.

- **M6** proves the documentation companion and one read-only expiry task without a model.
- **M7** evaluates optional NL selection against the ordinary task path; it is not required for M6.

- **M0** proves the whole loop once: pinned OpenSSL in a container, a manual copied by tag and
  indexed, a diff between two releases, one check that reads real artifacts, and the host probed.
- **M1** widens the copy to every supported release and every page, and makes change visible every
  night.
- **M2** stabilizes the provisional M0 consumer interface and its compatibility contract.
