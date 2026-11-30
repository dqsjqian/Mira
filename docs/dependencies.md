# Dependency versions and reproducible builds

Mira uses one [`dependencies.json`](../dependencies.json), the same layout as
[Aria](https://github.com/dqsjqian/Aria). Each dependency has source fields, an
optional requested `version`, and a generated `resolved` object. Sources are
recorded once. A missing/empty version or `"latest"` means latest stable when
first resolved or deliberately updated; normal builds reuse the persisted
result. Commit this file to reproduce the selection in CI.

| Library | Policy | Locked | Used by |
| --- | --- | --- | --- |
| OpenSSL | latest | 4.1.0 | TLS, DNSSEC, WebSocket, QUIC |
| zlib | latest | 1.4 | WebSocket permessage-deflate |
| nghttp2 | `1.71.0-mira.1` | [1.71.0-mira.1](https://github.com/dqsjqian/nghttp2/releases/tag/v1.71.0-mira.1) | HTTP/2 messaging and CONNECT tunnels |
| nghttp3 | `1.19.0-mira.1` | [1.19.0-mira.1](https://github.com/dqsjqian/nghttp3/releases/tag/v1.19.0-mira.1) | HTTP/3 messaging and CONNECT tunnels |
| ngtcp2 | latest | [1.26.0](https://github.com/ngtcp2/ngtcp2/releases/tag/v1.26.0) | QUIC transport and OpenSSL adapter |

The forks carry a fixed version because automatic selection deliberately
ignores downstream `-mira.N` tags. Move them explicitly after publishing a new
fork release (see [CONNECT 204](#connect-204)).

## CLI and selection

Dependency resolution, source verification and shared artifact storage use
[ForgeDeps](https://github.com/dqsjqian/ForgeDeps). Library builders and patches
are supplied by the separately versioned
[ForgeRecipes](https://github.com/dqsjqian/ForgeRecipes) package; Mira keeps only
its module selection in `scripts/dependency_config.py`. Install the pinned
versions with Python 3.14+ in the environment used to build:

```sh
python -m pip install -r requirements-build.txt
python -m forgedeps init /path/to/shared-dependencies
```

`scripts/build.py` does this on first use when the running interpreter lacks the
pins. It passes its own interpreter to CMake; with direct CMake invocation,
select one using `-DFORGEDEPS_PYTHON_EXECUTABLE=/path/to/python` when necessary.
The optional `FORGEDEPS_CMAKE_DIR` points at the package's CMake directory; it
is normally located with `python -m forgedeps cmake-dir`. The optional
authenticated `gh` CLI can supply GitHub API access.

```sh
python3 scripts/dependencies.py update --file dependencies.json
python3 scripts/dependencies.py update --file dependencies.json --only openssl
python3 scripts/dependencies.py update --file dependencies.json --only ngtcp2 --version ngtcp2=1.26.0
python3 scripts/dependencies.py resolve --file dependencies.json --offline
python3 scripts/build.py deps
```

An invocation-specific version overrides an explicit declaration. A declaration
with a fixed version is restored by the next resolution without that override.
If the declaration uses the default/latest policy, ordinary resolution keeps a
previous command-line selection until another explicit request or update.
`--only` limits writes to selected entries; include every override in that list
when combining the two arguments.

Resolution is atomic across the selected entries. It records complete GitHub
commits and SHA256 values for downloads. The result's `request_hash` binds the
source fields and requested policy; editing either invalidates the old result.
Editing `resolved` by hand is unsupported. A successful update still requires
the compatibility testing described below.

## CMake integration

CMake prepares only the dependencies of enabled modules, with the actual
compiler, configuration and ABI flags. ForgeDeps builds each library once into
the registered shared workspace; the same compiler, SDK, architecture,
configuration and ABI flags select the same artifact across consumers. The
build directory contains `forgedeps-environment.json`, not a merged third-party
prefix. `FORGEDEPS_HOME` selects another initialized workspace explicitly.

OpenSSL is part of the locked dependency graph; an arbitrary `OPENSSL_ROOT_DIR`
cannot replace that library. A host OpenSSL executable may still be used as an
independent certificate-generation or interoperability tool.

| Option | Meaning |
| --- | --- |
| `MIRA_DEP_<NAME>_VERSION` | Version request for `OPENSSL`, `ZLIB`, `NGHTTP2`, `NGHTTP3` or `NGTCP2` |
| `MIRA_PIN_<NAME>_SOURCE_DIR` | Trusted local source tree for that library (snapshotted and content-hashed, not verified against the lock) |
| `MIRA_DEPENDENCIES_FILE` | Another complete dependency file (empty: Mira's `dependencies.json`) |
| `MIRA_DEPENDENCIES_OFFLINE` | Require locked metadata and cached downloads (`FORGEDEPS_OFFLINE=1` is equivalent) |
| `MIRA_DEPENDENCIES_CONFIGURATION` | Dependency configuration; selects one for multi-config generators (default Release) |
| `FORGEDEPS_PYTHON_EXECUTABLE` / `FORGEDEPS_CMAKE_DIR` / `FORGEDEPS_HOME` | Tooling interpreter, bridge directory and shared workspace |

```sh
cmake -S . -B build/custom -DMIRA_ENABLE_HTTP3=ON -DMIRA_DEP_OPENSSL_VERSION=4.0.3
```

Overrides and missing results are resolved to an ignored build-directory
`mira-dependencies.json`, leaving the source file unchanged. The effective file
binds the complete source-file fingerprint; updating source requirements or
results invalidates older build selections. Clear a cached version option,
for example `-DMIRA_DEP_OPENSSL_VERSION=`, to return to project policy and
results. Use the updater to persist a shared selection instead of editing
build caches. `MIRA_DEPENDENCY_CONFIGURATION` is accepted as a deprecated
spelling of `MIRA_DEPENDENCIES_CONFIGURATION`.

## Leased sessions and CI

The build runner holds artifact leases across configuration, compilation and
tests. Raw CI commands use `scripts/ci/dependency_session.py`; it discovers
receipts from build directories and reruns configuration while holding the
selected generations. To protect a separate build/install invocation against
concurrent package replacement, run it with:

```sh
python -m forgedeps run --environment build/custom/forgedeps-environment.json -- cmake --build build/custom
```

The independent HTTP/3 curl is also a shared artifact, built with the exact
protocol artifact references from the consumer's environment:

```sh
python scripts/ci/build_interop_curl.py --environment build/protocols/forgedeps-environment.json
```

Its executable path is recorded in `build/interop-curl/binary.txt`; its own
`environment.json` retains all transitive generations for leased test commands.

## CONNECT 204

As checked on 2026-11-30, upstream nghttp2 v1.71.0 and nghttp3 v1.19.0,
including their default branches, classify a 204 response as bodyless before
applying CONNECT semantics. This rejects tunnel DATA after a successful
CONNECT 204. [RFC 9110 section 9.3.6](https://www.rfc-editor.org/rfc/rfc9110.html#section-9.3.6)
requires every successful CONNECT 2xx response to switch to tunnel mode and
requires the recipient to ignore Content-Length in that response.

The maintenance forks apply that rule before ordinary bodyless-response handling.
Ordinary 204, HEAD and 304 retain their content restrictions; failed CONNECT
responses retain normal Content-Length checks. The public headers expose
`NGHTTP2_HAS_CONNECT_2XX_TUNNEL` and `NGHTTP3_HAS_CONNECT_2XX_TUNNEL` with value 1.
Mira enables 204 tunnels only with the corresponding capability. Builds against
upstream libraries without it return `not_supported` for CONNECT 204. Header and
library files must come from the same installation.

The numeric library version and ABI remain compatible with the upstream base.
Runtime version strings include `-mira.N` to identify the downstream build.
Mira preserves the actual response status on the wire and continues to reject
Content-Length on outgoing successful CONNECT responses.

## Updating and verifying

For any required third-party capability, first verify the latest upstream
release. If a reproducible defect remains, follow the shared
[maintenance policy](https://github.com/dqsjqian/ForgeDeps/blob/main/docs/DEPENDENCY-MAINTENANCE.md):
maintain a focused fork with a failing-upstream regression, supported-platform
CI, immutable releases and a documented upstream synchronization path.

Each fork's `MIRA.md` describes its stable upstream base and release process:
every `v<upstream>-mira.N` tag carries the downstream commits on top of that
upstream tag, and the fork's `main` follows upstream development. Its source
archive contains the committed source, exact recursive submodules, license files
and a `MIRA-SOURCE.json` provenance manifest. GitHub's generated source archives
omit submodule contents, so use the published `.tar.xz` asset.

Before changing a pin, run the fork's library regressions and archive CI, then
verify Mira's H2/H3 CONNECT matrix, normal HTTP traffic, runtime drivers and
independent aioquic interoperation. The CONNECT matrix includes 200, 201 and 204,
bidirectional WebSocket DATA, half-close, cancellation, backpressure and status
preservation. The independent peer check requires 204 support in CI.

Update the ForgeRecipes default and this lock together.
`scripts/ci/test_protocol_deps.py` checks that every fixed recipe version and
archive hash matches `dependencies.json`. Retain immutable published tags and
archive hashes. When an upstream stable release passes these regressions,
review replacing the downstream patch.
