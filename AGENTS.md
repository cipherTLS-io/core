# Agent instructions — ciphertls-io/core

Selected priority (2026-11-12): [DR-008](docs/decisions/DR-008-companion-first.md) and [companion contract](docs/design/companion.md). Architecture (2026-12-04): [DR-010](docs/decisions/DR-010-rust-core-and-go-sdk.md) — **Rust core & standalone CLI** (`crates/ciphertls-{schema,core,cli}`, canonical `--json`, zero third-party deps) -> **Go primary SDK** (`bindings/go/`, stdlib-only, `CGO_ENABLED=0`) -> optional C/WASM ABI -> optional Python. Wire contract: [spec/companion-result-v1.md](spec/companion-result-v1.md). Begin with core M6; M6 needs no model. M7 is an optional comparison, not a prerequisite.


Read `CLAUDE.md`, `README.md`, `docs/setup-review.md`, `docs/DESIGN.md`,
`docs/PHASES.md`, `CONTRIBUTING.md` and the acceptance manifest before changing behavior.
Shared authorities: [program map](docs/program.md), [PRD](docs/PRD.md), [evidence contract](docs/design/evidence-contract.md). When reviewing a consumer, use its actual pinned core revision;
main-branch links are navigation, not a compatibility pin.

## Work and evidence

- Select an existing deliverable and verify its dependencies. Cross-repository IDs name the
  owning repository; inspect its evidence at the consumed revision. No automated ready-work
  command is installed yet.
- Cite the relevant requirement IDs, design sections and decision records in the PR. DR-008 selects companion-first delivery; its implementation remains unproved. DR-007
  remains a proposed later chain contract, with first-delivery priority superseded by DR-008.
- Preserve requirement, decision and phase IDs. A new implementation choice updates design and
  its decision record before it becomes an instruction to other contributors.
- Run `sh hack/ci.sh`. To prove a milestone, also run
  `python3 hack/acceptance.py --phase M6` (substitute the milestone).
- Record command, commit, environment, input identities and actual outcome. A skeleton reported
  PENDING is unfinished work even when the commit gate passes. Do not mark a row complete without
  its specific evidence and satisfied dependencies.
- A code or runtime contract change needs discriminating tests. Documentation corrections do not
  complete product phases. Site examples come from captured runs once those exist.

## PR and merge review

Check requirement → design/DR → diff → tests → acceptance → public claim. Validate the core pin
and affected consumer contract together. Report manual checks, inaccessible dependencies and
unresolved decisions explicitly. Preserve the existing PR template and DCO requirements.

Private coordination can supply priority and release context; it must not create hidden technical
acceptance criteria. Public comments cite public requirements and reproducible evidence. If a
private constraint changes public behavior, request a public requirement/decision revision before
judging implementation against it. Do not copy private planning or links into public changes.

Read access and successful checks do not authorize merging, publishing or changing visibility.
Follow the maintainer's existing authorization for those actions. If a required decision remains
open, identify it rather than fabricating approval.
