# Images

One directory per supported OpenSSL release, each with a `Containerfile` that compiles unmodified
`openssl` from the tagged upstream source and verifies the exact commit SHA from `corpus/<ver>/SOURCE`
before building.

| Directory | Tag | Pinned Commit | Non-root UID |
|---|---|---|---|
| `images/openssl-3.5/` | `openssl-3.5.9` | `45e844fa2a14ec92d146bd8f5778ac130b6625fb` | `10001:10001` |
| `images/openssl-4.1/` | `openssl-4.1.1` | `e6d19b7ea82019f3b12f1dc6c291e4d7bda36e39` | `10001:10001` |

## Build and verify

```sh
docker build -f images/openssl-3.5/Containerfile -t ciphertls-openssl:3.5.9 images/openssl-3.5
docker build -f images/openssl-4.1/Containerfile -t ciphertls-openssl:4.1.1 images/openssl-4.1

docker run --rm --network=none --read-only --cap-drop=ALL ciphertls-openssl:3.5.9 version -a
docker run --rm --network=none --read-only --cap-drop=ALL ciphertls-openssl:4.1.1 version -a
```

Record the resulting image digest (`docker image inspect --format '{{.Id}}'`) whenever publishing or
accepting `M0.1`. `ciphertls-core check chain --image <ref>` invokes containers with
`--rm --network=none --read-only --cap-drop=ALL` and read-only fixture mounts only.
