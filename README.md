<!-- markframe:start -->
<p align="center">
  <picture><source media="(prefers-color-scheme: dark)" srcset="./brand/readme/hero.svg"/><source media="(prefers-color-scheme: light)" srcset="./brand/readme/hero-light.svg"/><img src="./brand/readme/hero.svg" width="100%" alt="CipherTLS Core -- Exact binary truth. Typed OpenSSL bridge."/></picture>
</p>

<p align="center">
  <a href="docs/user/README.md"><picture><source media="(prefers-color-scheme: dark)" srcset="./brand/readme/nav-quickstart.svg"/><source media="(prefers-color-scheme: light)" srcset="./brand/readme/nav-quickstart-light.svg"/><img src="./brand/readme/nav-quickstart.svg" alt="Quickstart"/></picture></a>&nbsp;
  <a href="docs/design/companion.md"><picture><source media="(prefers-color-scheme: dark)" srcset="./brand/readme/nav-companion-design.svg"/><source media="(prefers-color-scheme: light)" srcset="./brand/readme/nav-companion-design-light.svg"/><img src="./brand/readme/nav-companion-design.svg" alt="Companion Design"/></picture></a>&nbsp;
  <a href="docs/findings-m6.md"><picture><source media="(prefers-color-scheme: dark)" srcset="./brand/readme/nav-m6-0-findings.svg"/><source media="(prefers-color-scheme: light)" srcset="./brand/readme/nav-m6-0-findings-light.svg"/><img src="./brand/readme/nav-m6-0-findings.svg" alt="M6.0 Findings"/></picture></a>&nbsp;
  <a href="docs/PHASES.md"><picture><source media="(prefers-color-scheme: dark)" srcset="./brand/readme/nav-phases.svg"/><source media="(prefers-color-scheme: light)" srcset="./brand/readme/nav-phases-light.svg"/><img src="./brand/readme/nav-phases.svg" alt="Phases"/></picture></a>
</p>

<p align="center">
  <a href="docs/design/companion.md"><picture><source media="(prefers-color-scheme: dark)" srcset="./brand/readme/card-companion-architecture.svg"/><source media="(prefers-color-scheme: light)" srcset="./brand/readme/card-companion-architecture-light.svg"/><img src="./brand/readme/card-companion-architecture.svg" width="48.8%" alt="Companion Architecture"/></picture></a>&nbsp;
  <a href="docs/findings-m6.md"><picture><source media="(prefers-color-scheme: dark)" srcset="./brand/readme/card-m6-0-spike-findings.svg"/><source media="(prefers-color-scheme: light)" srcset="./brand/readme/card-m6-0-spike-findings-light.svg"/><img src="./brand/readme/card-m6-0-spike-findings.svg" width="48.8%" alt="M6.0 Spike Findings"/></picture></a>
  <br/>
  <a href="docs/PRD.md"><picture><source media="(prefers-color-scheme: dark)" srcset="./brand/readme/card-program-map-prd.svg"/><source media="(prefers-color-scheme: light)" srcset="./brand/readme/card-program-map-prd-light.svg"/><img src="./brand/readme/card-program-map-prd.svg" width="48.8%" alt="Program Map &amp; PRD"/></picture></a>&nbsp;
  <a href="docs/PHASES.md"><picture><source media="(prefers-color-scheme: dark)" srcset="./brand/readme/card-phases-limitations.svg"/><source media="(prefers-color-scheme: light)" srcset="./brand/readme/card-phases-limitations-light.svg"/><img src="./brand/readme/card-phases-limitations.svg" width="48.8%" alt="Phases &amp; Limitations"/></picture></a>
</p>

---
<!-- markframe:end -->

# ciphertls-io/core

**Availability: `M6` and optional `M7` implemented and verified (`2026-12-05`, OpenSSL `4.1.0` &
`4.1.1`); `M0` is active (`M0.0`, `M0.2`, `M0.4` done; `M0.1`/`M0.3` Docker container builds and
`M0.5` gate pending) and `M1`–`M2` remain pending skeletons.** No prebuilt binary release is
published yet (tagged `v0.1.0` source / Go SDK). Start with the
[quickstart](docs/user/README.md), [limitations](docs/user/limitations.md),
[M6.0 findings](docs/findings-m6.md), [wire spec](spec/companion-result-v1.md), and
[design](docs/DESIGN.md).

**CipherTLS** makes real OpenSSL verifiable, version-accurate, and safe for both humans and AI
agents — without hiding the binary, hallucinating flags, or handing secrets to a model.

This repository (`ciphertls-io/core`, binary `ciphertls-core`) is the **ground-truth engine**
under [aitls](https://github.com/ciphertls-io/aitls) and
[openssl-workshop](https://github.com/ciphertls-io/openssl-workshop). It has no user interface of
its own. Deterministic grounding (`M6`) comes first because it is the guardrail that makes AI safe
for cryptography: identify the explicitly selected OpenSSL build, bind an immutable upstream manual
snapshot, and run reviewed read-only tasks through a typed, shell-free bridge. Optional
natural-language task selection (`M7`) is evaluated against that deterministic baseline; container
checks (`M0`+) and workshop lessons remain later slices.

Selected direction: [program map](docs/program.md), [companion design](docs/design/companion.md),
[DR-008](docs/decisions/DR-008-companion-first.md),
[DR-009](docs/decisions/DR-009-ciphertls-org-and-rename.md), and
[DR-010](docs/decisions/DR-010-rust-core-and-go-sdk.md) (Rust core & CLI + stdlib zero-CGo Go SDK).

Maintainer: `veronaimars`. License: Apache-2.0.

## Why not just `openssl` + `man` or a raw LLM in a shell?

- **Adding another crypto tool adds another TLS stack.** On macOS, `/usr/bin/openssl` (LibreSSL),
  Homebrew OpenSSL, Python, Node, and `curl` already disagree (see [DESIGN.md §2](docs/DESIGN.md#2-the-core-constraint)).
- **Manuals and runbooks drift silently.** Downstream guides and AI prompts routinely cite EOL
  OpenSSL 1.1.1 flags or removed 3.x options against OpenSSL 4.x binaries.
- **Raw LLMs in a shell have no guardrails.** They guess removed flags, build shell strings from
  untrusted paths, confuse exit-code-0 inspection with cryptographic trust, and read private keys
  into transcripts.

`core` solves the shared half once: exact binary identity, immutable upstream doc snapshots,
selective drift detection, and a typed `companion-result/v1` contract that separates execution
errors, observations, and cryptographic assertions.

<!-- markframe:block:core-guardrail-flow:start -->
<p align="center">
  <picture><source media="(prefers-color-scheme: dark)" srcset="./brand/readme/diagram-core-guardrail-flow.svg"/><source media="(prefers-color-scheme: light)" srcset="./brand/readme/diagram-core-guardrail-flow-light.svg"/><img src="./brand/readme/diagram-core-guardrail-flow.svg" width="100%" alt="DETERMINISTIC GUARDRAIL PIPELINE -- HOST PROBE → PACK STORE → TYPED BRIDGE → RESULT V1"/></picture>
</p>
<!-- markframe:block:core-guardrail-flow:end -->

<!-- markframe:block:core-trust-callout:start -->
<p align="center">
  <a href="spec/companion-result-v1.md">
    <picture><source media="(prefers-color-scheme: dark)" srcset="./brand/readme/callout-core-trust-callout.svg"/><source media="(prefers-color-scheme: light)" srcset="./brand/readme/callout-core-trust-callout-light.svg"/><img src="./brand/readme/callout-core-trust-callout.svg" width="100%" alt="CONTRACT · COMPANION-RESULT/V1: Execution exit 0 is an observation — never cryptographic trust"/></picture>
  </a>
</p>
<!-- markframe:block:core-trust-callout:end -->

## A look (`M6` — captured output on macOS arm64, OpenSSL 4.1.1, `2026-12-05`)

<!-- markframe:block:core-captured-cli:start -->
<p align="center">
  <picture><source media="(prefers-color-scheme: dark)" srcset="./brand/readme/code-core-captured-cli.svg"/><source media="(prefers-color-scheme: light)" srcset="./brand/readme/code-core-captured-cli-light.svg"/><img src="./brand/readme/code-core-captured-cli.svg" width="100%" alt="SESSION 1 — ABRIDGED CAPTURED M6 OUTPUT (ADD --JSON FOR CANONICAL WIRE CONTRACT)"/></picture>
</p>

<details>
<summary>Copy runnable commands</summary>

```bash
ciphertls-core doc --binary /opt/homebrew/bin/openssl x509 -enddate
ciphertls-core task run certificate.expiry --binary /opt/homebrew/bin/openssl --cert leaf.pem
```

</details>
<!-- markframe:block:core-captured-cli:end -->

Add `--json` to any subcommand for canonical `spec/companion-result-v1.md` output.

## Later roadmap (`M0`+ shared engine)

After `M6`/`M7`, `core` adds pinned release containers, full-corpus option diffs across releases,
and shared verification rules for both `aitls` and `openssl-workshop`. See [ROADMAP.md](ROADMAP.md)
and [docs/PHASES.md](docs/PHASES.md).

## Status & Layout

<!-- markframe:block:core-phase-matrix:start -->
<p align="center">
  <picture><source media="(prefers-color-scheme: dark)" srcset="./brand/readme/table-core-phase-matrix.svg"/><source media="(prefers-color-scheme: light)" srcset="./brand/readme/table-core-phase-matrix-light.svg"/><img src="./brand/readme/table-core-phase-matrix.svg" width="100%" alt="TABLE 1 — VERIFIED DELIVERY PHASES · BACKED BY HACK/ACCEPTANCE/PHASES.JSON"/></picture>
</p>
<!-- markframe:block:core-phase-matrix:end -->

`M6` (`M6.0`–`M6.4`) and optional `M7` (`M7.0`–`M7.2`) ✅ verified (`sh hack/ci.sh`,
`python3 -B hack/acceptance.py --phase M6`, `--phase M7`); `M0` is active (`M0.0`, `M0.2`, `M0.4`
done; `M0.1`/`M0.3` Docker builds and `M0.5` gate pending) and `M1`–`M2` remain pending skeletons.
Delivery state lives in
[docs/PHASES.md](docs/PHASES.md), proven by [hack/acceptance/phases.json](hack/acceptance/phases.json).
Program PRD: [docs/PRD.md](docs/PRD.md).

| Path | What |
|---|---|
| `crates/ciphertls-schema/` | Zero-dependency FIPS 180-4 SHA-256, canonical JSON, and `companion-result/v1` wire types |
| `crates/ciphertls-core/` | Immutable reference pack store, selective drift detector, host probe, and bounded shell-free bridge |
| `crates/ciphertls-cli/` | Standalone `ciphertls-core` binary (`version`, `host probe`, `doc`, `task plan/run`, `drift check`) |
| `bindings/go/` | Primary Go SDK (`github.com/ciphertls-io/core/bindings/go`, stdlib-only, `CGO_ENABLED=0`) + `TestM6_*` suite |
| `spec/` | Language-neutral wire contracts (`spec/companion-result-v1.md`) |
| `packs/reference/` | Pinned immutable upstream OpenSSL manual packs (`openssl-4.1.0`, `openssl-4.1.1`) |
| `corpus/` | Full OpenSSL manuals copied by release tag (M0+); see `THIRD_PARTY.md` |
| `rules/` | Shared correctness and policy rules (`rules/correctness/` first) |
| `docs/` | `PRD.md`, `program.md`, `DESIGN.md`, `design/companion.md`, `PHASES.md`, `decisions/`, `user/` |
| `hack/` | `ci.sh` (local commit gate), `check.sh` (privacy scrub), `acceptance.py`, `acceptance/m6.sh`, `spike/` |

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md): run `sh hack/ci.sh` locally, sign off every commit
(`git commit -s`), follow Conventional Commits, and read [GOVERNANCE.md](GOVERNANCE.md),
[MAINTAINERS.md](MAINTAINERS.md), and [SECURITY.md](SECURITY.md).

## Licence

Apache-2.0 ([LICENSE](LICENSE)). OpenSSL documentation under `corpus/` keeps its own Apache-2.0
notices; see [THIRD_PARTY.md](THIRD_PARTY.md) and [NOTICE](NOTICE).
