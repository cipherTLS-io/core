# M0 Findings — Expanded POD Corpus, Host Stack Probe, Chain Verification, and Container Boundary

Date: 2026-12-25 (supersedes initial 2026-12-05 raw `.pod.in` spike)
Host: macOS (`darwin/arm64`), OpenSSL `4.1.1` (`/opt/homebrew/bin/openssl`), Apple LibreSSL `3.3.6` (`/usr/bin/openssl`)

## 1. Expanded POD corpus (`M0.2`)

- **Important correction (2026-12-25):** Upstream OpenSSL `doc/man1/*.pod.in` files are unexpanded
  Perl `Text::Template` sources containing macros such as `{- $OpenSSL::safe::opt_trust_item -}`
  and `{- $OpenSSL::safe::opt_engine_item -}`. Indexing raw `.pod.in` missed `-CAfile`,
  `-no-CApath`, `-purpose`, `-attime`, and `-engine`, and caused `-vfyopt` and `-quiet` to swallow
  macro blocks and produce false-positive option diffs.
- Each release snapshot under `corpus/{3.0,3.5,4.1}/doc/man1/` is now expanded from unmodified
  upstream `.pod.in` + that release's exact `doc/perlvars.pm` (default OpenSSL `Configure`, zero
  unexpanded `{- ... -}` blocks) alongside unmodified `openssl-verification-options.pod`:
  - `3.0`: `openssl-3.0.22` (commit `a279090b9cd6b682a5a178410765a63e619fa2d9`)
  - `3.5`: `openssl-3.5.9` (commit `45e844fa2a14ec92d146bd8f5778ac130b6625fb`)
  - `4.1`: `openssl-4.1.1` (commit `e6d19b7ea82019f3b12f1dc6c291e4d7bda36e39`)
- All three releases plus `packs/reference/openssl-{3.0.22,3.5.9,4.1.0,4.1.1}` are compiled into
  `ciphertls-core` (`crates/ciphertls-core/src/embedded.rs`) so a standalone binary works without a
  sibling checkout.
- **Verified real `3.5.9 -> 4.1.1` diffs (`ciphertls-core corpus diff`, 2026-12-25):**
  - `openssl-verify`: `0` added, **`1` removed (`-engine`)**, **`0` changed**, `50` unchanged
    (`-untrusted`, `-CAfile`, `-no-CApath`, `-no-CAstore`, `-attime`, `-purpose` all indexed; zero
    false alert on `-vfyopt`).
  - `openssl-req`: `0` added, **`2` removed (`-engine`, `-keygen_engine`)**, `7` changed
    (`-addext`, `-extensions`, `-keyform`, `-newkey`, `-reqexts`, `-x509`, `-x509v1`), `47` unchanged.
  - `openssl-x509`: `1` added (`-multi`), **`1` removed (`-engine`)**, `8` changed
    (`-CAkeyform`, `-checkend`, `-checkip`, `-dateopt`, `-extensions`, `-extfile`, `-force_pubkey`,
    `-keyform`), `69` unchanged.

## 2. Multi-stack host probe (`M0.4`)

- Verified live via `ciphertls-core host probe --all --json` (`host-stack/v1`):
  - Enforces bounded timeouts & stdout caps (`Limits`) on all subprocesses, canonicalizes
    deduplicated binaries, preserves `OPENSSL_CONF`/`OPENSSL_MODULES` when listing active providers,
    detects `(Library: OpenSSL ...)` header-vs-library mismatches, checks `openssl-env(7)` vars
    (`OPENSSL_*`, `SSL_CERT_FILE`, `SSL_CERT_DIR`, `RANDFILE`, `CTLOG_FILE`), and parses Linux/macOS
    `curl` TLS backends (`OpenSSL`, `LibreSSL`, `GnuTLS`, `wolfSSL`, `NSS`, `mbedTLS`, `BoringSSL`,
    `rustls`, `AWS-LC`, `Schannel`).
  - On this macOS arm64 workstation: `5` stacks discovered / `4` factual mismatches (`OpenSSL 4.1.1`,
    `LibreSSL 3.3.6`, `python3 3.6.4`, `node 3.5.4`, `curl SecureTransport+LibreSSL 3.3.6`).

## 3. Real `openssl verify` execution and evidence contract (`M0.3`)

- Rule metadata (`id`, `versions`, `checks`) is parsed directly from `rules/correctness/chain.yaml`.
- All bound inputs (`root`, optional `untrusted`, `leaf`) are pre-checked (`<= 512 KiB`, regular
  file, PEM certificate header including `CERTIFICATE` / `TRUSTED CERTIFICATE` / `X509 CERTIFICATE`,
  private keys rejected before `exec`), hashed, and staged into a private `0700` temp directory
  before passing `--` + staged paths to `openssl verify` (eliminating TOCTOU, `-flag` injection,
  and OpenSSL `OSSL_STORE` `:` URI confusion).
- Isolation flags: `-CAfile <root> -no-CApath -no-CAstore` plus optional `--attime <unix>`,
  `--purpose <name>`, and `--x509-strict`. Provenance always records `verified_at_unix`,
  `attime_explicit`, `purpose`, `x509_strict`, and `source_match` (`exact_patch` vs
  `series_snapshot:<tag>`).
- Verified live against `/opt/homebrew/bin/openssl` (`OpenSSL 4.1.1`):
  - **Complete chain** (`-untrusted int.pem -- leaf.pem`): `execution.status="completed"`,
    `exit_code=0`, `observation.outcome="valid"`, `observation.reason="ok"`, `assertion.status="met"`.
  - **Omitted intermediate**: `execution.status="completed"`, `exit_code=2`,
    `observation.outcome="invalid"`, `observation.reason="unable_to_get_local_issuer"`,
    `observation.error_depth=0`, `observation.errors[]` capturing all OpenSSL verify error lines,
    `assertion.status="met"`, citing **both** `openssl-verify OPTIONS -untrusted` and `-CAfile`.
  - **Error & security invariants**:
    - Missing file, private key PEM, unrecognized OpenSSL exit, LibreSSL binary, and container
      runtime failure all keep `observation.outcome="unknown"` and `assertion.status="not_evaluated"`.
    - `ciphertls.DecodeCheckResult` enforces both schema version and mandatory execution/observation/assertion invariants fail-closed.
    - `sanitize_stderr` truncates on UTF-8 character boundaries (never panics on multi-byte Subject DNs).
    - `explain --from-result` resolves strictly from the pinned corpus for the result's execution
      release (ignoring any tampered embedded citation text).

## 4. Container runtime verification (`M0.1` — verified live 2026-12-25)

- Both `images/openssl-3.5/Containerfile` and `images/openssl-4.1/Containerfile` pin their base
  image to `debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c`,
  verify exact upstream Git commits before compiling with `--libdir=lib -Wl,-rpath,/opt/openssl/lib`
  and `make install_sw install_ssldirs`, strip headers/static archives, and verify `openssl version -a`
  as non-root `USER 10001:10001` under `pipefail`.
- **Verified live builds (`linux/arm64`, Docker `29.10.2`, 2026-12-25):**

| Image tag | Upstream commit | Build time | Recorded image digest (`Id`) | Size | Verified `version -a` |
|---|---|---|---|---|---|
| `ciphertls-openssl:3.5.9` | `45e844fa2a14ec92d146bd8f5778ac130b6625fb` | `~52s` | `sha256:f0ddbd15e4e7330ae70a2b252635fedd32b5f53ca393dc696ed646d71777ba96` | `149.9 MB` | `OpenSSL 3.5.9 29 Sep 2026` |
| `ciphertls-openssl:4.1.1` | `e6d19b7ea82019f3b12f1dc6c291e4d7bda36e39` | `49s` | `sha256:8405297b1dc0a962b9c136e4c34e18c37241f668618e5d5a69eb706a949bc18b` | `150.1 MB` | `OpenSSL 4.1.1 1 Dec 2026` |

- **Verified live `ciphertls-core check chain --image` runs (both images):**
  - Executed via digest (`resolved_digest`, no mutable-tag TOCTOU) with `--network=none --read-only
    --cap-drop=ALL --security-opt=no-new-privileges:true --user 10001:10001 --pids-limit=64
    --memory=128m --cpus=1 --mount type=bind,source=<0700_stage>,target=/work,readonly`.
  - `ciphertls-openssl:3.5.9`: complete chain -> `execution=completed (0)`, `observation=valid (ok)`,
    `assertion=met`; omitted intermediate -> `execution=completed (2)`,
    `observation=invalid (unable_to_get_local_issuer)`, `assertion=met`, citing
    `openssl-3.5.9@45e844fa` `-untrusted` (`lines 111-116`) & `-CAfile` (`lines 137-141`).
  - `ciphertls-openssl:4.1.1`: complete chain -> `execution=completed (0)`, `observation=valid (ok)`,
    `assertion=met`; omitted intermediate -> `execution=completed (2)`,
    `observation=invalid (unable_to_get_local_issuer)`, `assertion=met`, citing
    `openssl-4.1.1@e6d19b7e` `-untrusted` (`lines 110-115`) & `-CAfile` (`lines 126-130`).
- Container failures (nonexistent image or stopped daemon) remain verified to yield
  `execution=error`, `observation=unknown`, `assertion=not_evaluated`.
