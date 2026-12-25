# Quickstart — `ciphertls-core`

Status: `M6` + optional `M7` verified; `M0` host-pinned chain check, expanded `3.0`/`3.5`/`4.1`
POD corpus, and multi-stack host probe implemented (`M0.1` Docker image builds pending a running
container daemon). See [limitations](limitations.md) for the exact ceiling.

## Build and verify from source (Linux or macOS)

Requirements: Rust toolchain (`cargo`), Go `1.22+` (`CGO_ENABLED=0`), Python 3.9+, and an installed
OpenSSL binary (`3.0.22`, `3.5.9`, `4.1.0`, or `4.1.1` for exact `M6` reference pack checks).

```sh
cargo build --release -p ciphertls-cli
sh hack/ci.sh
python3 -B hack/acceptance.py --phase M6
python3 -B hack/acceptance.py --phase M7
```

`ciphertls-core` embeds the pinned `3.0.22`, `3.5.9`, `4.1.0`, and `4.1.1` reference snapshots and
expanded `3.0`/`3.5`/`4.1` POD corpus directly into the binary, so `target/release/ciphertls-core`
can be placed on `PATH` and invoked standalone from any directory.

## Core CLI examples

```sh
# 1. Probe all TLS stacks on this host (PATH openssl binaries, python3, node, curl)
./target/release/ciphertls-core host probe --all

# 2. Diff real expanded OpenSSL 3.5.9 vs 4.1.1 manual options
./target/release/ciphertls-core corpus diff 3.5 4.1 openssl-verify
./target/release/ciphertls-core corpus diff 3.5 4.1 openssl-req
./target/release/ciphertls-core corpus diff 3.5 4.1 openssl-x509

# 3. Release-pinned offline manual lookup (works for any option on verified pages)
./target/release/ciphertls-core doc --impl OpenSSL --version 4.1.1 verify -CAfile
./target/release/ciphertls-core doc --impl OpenSSL --version 3.5.9 x509 -enddate

# 4. Read-only certificate expiry plan & execution (observation only; never a trust verdict)
./target/release/ciphertls-core task plan certificate.expiry --binary "$(command -v openssl)" --cert leaf.pem --json
./target/release/ciphertls-core task run  certificate.expiry --binary "$(command -v openssl)" --cert leaf.pem --json

# 5. Real openssl verify chain check (strict execution / observation / assertion separation)
./target/release/ciphertls-core check chain \
  --root root.pem --untrusted int.pem --leaf leaf.pem \
  --binary "$(command -v openssl)" --json

# 6. Explain an option pinned to a recorded result's execution release (even if host differs)
./target/release/ciphertls-core explain --from-result result.json --option -untrusted
```

Add `--no-default-features` when compiling `ciphertls-cli` to exclude the optional `M7`
`ciphertls-nl` crate completely.

## Go SDK (`CGO_ENABLED=0`, stdlib only)

```sh
go get github.com/ciphertls-io/core/bindings/go@v0.1.0
```

See [spec/companion-result-v1.md](../../spec/companion-result-v1.md),
[spec/check-result-v1.md](../../spec/check-result-v1.md), [design](../DESIGN.md), and
[phases](../PHASES.md).
