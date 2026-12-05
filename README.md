<!-- markframe:start -->
<p align="center">
  <img src="./brand/readme/hero.svg" width="100%" alt="Header"/>
</p>

<p align="center">
  <a href="docs/user/README.md"><img src="./brand/readme/nav-quickstart.svg" alt="Quickstart"/></a>&nbsp;
  <a href="docs/design/companion.md"><img src="./brand/readme/nav-companion-design.svg" alt="Companion Design"/></a>&nbsp;
  <a href="docs/findings-m6.md"><img src="./brand/readme/nav-m6-0-findings.svg" alt="M6.0 Findings"/></a>&nbsp;
  <a href="docs/PHASES.md"><img src="./brand/readme/nav-phases.svg" alt="Phases"/></a>
</p>

<p align="center">
  <a href="docs/design/companion.md"><img src="./brand/readme/card-companion-architecture.svg" width="48.8%" alt="Companion Architecture"/></a>&nbsp;
  <a href="docs/findings-m6.md"><img src="./brand/readme/card-m6-0-spike-findings.svg" width="48.8%" alt="M6.0 Spike Findings"/></a>
  <br/>
  <a href="docs/PRD.md"><img src="./brand/readme/card-program-map-prd.svg" width="48.8%" alt="Program Map &amp; PRD"/></a>&nbsp;
  <a href="docs/PHASES.md"><img src="./brand/readme/card-phases-limitations.svg" width="48.8%" alt="Phases &amp; Limitations"/></a>
</p>

---
<!-- markframe:end -->

# ciphertls-io/core

**Availability: `M6` implemented and verified (`2026-12-05`, OpenSSL `4.1.0` & `4.1.1`); `M7` and
`M0`–`M2` remain pending.** No public binary release is published yet. Start with the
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

## A look (`M6` — captured output on macOS arm64, OpenSSL 4.1.1, `2026-12-05`)

```text
$ ciphertls-core doc --binary /opt/homebrew/bin/openssl x509 -enddate
source:   openssl-4.1.1@e6d19b7e (openssl-x509)
section:  openssl-x509:-enddate (sha256: 37a73615eb77f87df23c4b49e24cfea8bf29451cbd7ba4675b3c9c53ae9ae461)
checked:  2026-12-05T14:48:00Z (offline=true)

=item B<-enddate>

Prints out the expiry date of the certificate, that is the notAfter date.

$ ciphertls-core task run certificate.expiry --binary /opt/homebrew/bin/openssl --cert leaf.pem
status:   completed (exit 0)
observed: notAfter=Dec 31 23:59:59 2027 GMT (2027-12-31T23:59:59Z)
verdict:  none (expiry observation only; not trust, hostname, or revocation validation)
```

Add `--json` to any subcommand for canonical `spec/companion-result-v1.md` output.

## Later roadmap (`M0`+ shared engine)

After `M6`/`M7`, `core` adds pinned release containers, full-corpus option diffs across releases,
and shared verification rules for both `aitls` and `openssl-workshop`. See [ROADMAP.md](ROADMAP.md)
and [docs/PHASES.md](docs/PHASES.md).

## Status & Layout

`M6` (`M6.0`–`M6.4`) ✅ verified (`sh hack/ci.sh` and `python3 -B hack/acceptance.py --phase M6`);
`M7` and `M0`–`M2` remain pending skeletons. Delivery state lives in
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
