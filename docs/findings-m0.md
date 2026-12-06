# M0 Findings — Corpus, Host Stack Probe, Chain Verification, and Container Boundary

Date: 2026-12-05
Host: macOS (`darwin/arm64`), OpenSSL `4.1.1` (`/opt/homebrew/bin/openssl`), Apple LibreSSL `3.3.6` (`/usr/bin/openssl`)

## 1. POD-to-index shape (`M0.2`)

- Unmodified upstream `doc/man1/openssl-{verify,x509,req}.pod.in` snapshots are pinned under
  `corpus/3.5/` (`openssl-3.5.9`, commit `45e844fa2a14ec92d146bd8f5778ac130b6625fb`) and
  `corpus/4.1/` (`openssl-4.1.1`, commit `e6d19b7ea82019f3b12f1dc6c291e4d7bda36e39`).
- Each `=item B<-flag>` entry records `section`, `lines: [start, end]`, `raw_sha256`, and
  whitespace-normalized `canonical_sha256` (`crates/ciphertls-core/src/corpus.rs`).
- Verified real `3.5.9 -> 4.1.1` diffs (`ciphertls-core corpus diff`):
  - `openssl-req`: `-keygen_engine` removed, `7` options changed (`-addext`, `-config`, `-key`, `-new`, `-newkey`, `-passin`, `-x509`), `42` unchanged.
  - `openssl-x509`: `-multi` added, `8` options changed, `65` unchanged.
  - `openssl-verify`: `-vfyopt` changed, `8` unchanged (`-untrusted` pinned at `OPTIONS`, lines `67-71` in `4.1.1`).

## 2. Multi-stack host probe (`M0.4`)

- Verified live via `ciphertls-core host probe --all --json` (`host-stack/v1`) on this host:
  - Discovered `5` TLS stacks across `PATH` and runtimes: Homebrew `OpenSSL 4.1.1`, system
    `LibreSSL 3.3.6`, `python3` (`OpenSSL 3.6.4`), `node` (`OpenSSL 3.5.4`), and `curl`
    (`SecureTransport + LibreSSL 3.3.6`).
  - Reported `4` factual mismatches without assuming any single stack is "wrong".

## 3. Real `openssl verify` execution and evidence contract (`M0.3`)

- Tested live against `/opt/homebrew/bin/openssl` (`OpenSSL 4.1.1`) on a disposable 3-certificate
  ECDSA P-256 chain (`root.pem -> int.pem -> leaf.pem`):
  - Isolation flags: `-CAfile <root> -no-CApath -no-CAstore` (explicit trust anchor only; disables
    host default CA directories and stores).
  - **Complete chain** (`-untrusted int.pem leaf.pem`): stdout `<leaf>: OK`, stderr empty, exit `0`
    -> `execution.status="completed"`, `exit_code=0`, `observation.outcome="valid"`,
    `observation.reason="ok"`, `assertion.status="met"`.
  - **Omitted intermediate** (`leaf.pem` without `-untrusted`): stdout empty, stderr
    `CN=leaf.ciphertls.test` + `error 20 at 0 depth lookup: unable to get local issuer certificate`
    + `error <leaf>: verification failed`, exit `2` -> `execution.status="completed"`,
    `exit_code=2`, `observation.outcome="invalid"`, `observation.reason="unable_to_get_local_issuer"`,
    `assertion.status="met"`, citing `openssl-verify` `OPTIONS` `-untrusted` from `openssl-4.1.1`.
  - **Error invariants**:
    - Missing file -> `execution.status="error"`, `exit_code=null`, `observation.outcome="unknown"`,
      `assertion.status="not_evaluated"` (cannot satisfy a negative assertion).
    - Private key PEM input -> rejected before `exec` (`error_kind="private_key_rejected"`), zero
      key bytes in stdout/stderr/JSON, `assertion.status="not_evaluated"`.
    - Arbitrary nonzero exit without a recognized `error <N> at <D> depth lookup:` line ->
      `execution.status="error"`, `observation.outcome="unknown"`, `assertion.status="not_evaluated"`.
    - Unsupported implementation (`/usr/bin/openssl` LibreSSL `3.3.6`) -> `execution.status="not_run"`,
      `error_kind="unsupported_build"`, no silent substitution of Homebrew OpenSSL.
    - Schema fail-closed -> `ciphertls.DecodeCheckResult` rejects `check-result/v99`.
    - Host-mismatch explanation -> `ciphertls-core explain --from-result` on a recorded `3.5.9`
      result resolves `openssl-3.5.9` (`45e844fa...`) even while the host runs `4.1.1`.

## 4. Container runtime status (`M0.1`)

- `images/openssl-3.5/Containerfile` (`openssl-3.5.9`, commit `45e844fa2a14ec92d146bd8f5778ac130b6625fb`)
  and `images/openssl-4.1/Containerfile` (`openssl-4.1.1`, commit `e6d19b7ea82019f3b12f1dc6c291e4d7bda36e39`)
  are authored with non-root `USER 10001:10001` and pre-build commit-hash verification.
- `ciphertls-core check chain --image <ref>` wires `docker image inspect` +
  `docker run --rm --network=none --read-only --cap-drop=ALL` with read-only artifact mounts.
- **Not run on 2026-12-05:** Docker Desktop daemon was not running on this workstation
  (`Cannot connect to the Docker daemon`), so live `docker build` timings and image digests are
  not yet recorded. Running `--image` with Docker stopped was verified live to produce
  `execution.status="error"`, `observation.outcome="unknown"`, and
  `assertion.status="not_evaluated"` (proving container failures never satisfy negative assertions).
- Consequently, `core` `M0.1` remains `in_progress` and `hack/acceptance/phases.json` keeps `M0`
  `skeleton: true` until both release images are built and verified against a running container
  daemon.
