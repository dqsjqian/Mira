# Changelog

Version source, compatibility policy and consumption instructions are maintained
in the [release guide](docs/RELEASES.md). Version headings below are historical
records; they are not additional definitions of the current build version.

## [Unreleased]

## [1.5.0] - 2026-12-15

### Added

- Reclaim the oldest idle connection owned by a client when a shared connection
  budget is full. Set `evict_fresh_idle` to `false` to reclaim only expired
  connections. Active leases are never evicted.

### Changed

- Index resolver cache entries by the full query and expiry time, preserving
  LRU order, positive and negative lifetimes and explicit cache invalidation.
- Drain cancelled operations from a dedicated queue on POSIX and Windows.
- Defer compaction of partially read HTTP/2 CONNECT bodies and track retained
  HTTP/3 output chunks without scanning all streams.
- Verify installed SDK consumers with the producer's single-configuration
  build type, including builds without a named configuration.

## [1.4.0] - 2026-11-30

### Changed

- The dependency build follows the same ForgeDeps layout as Aria:
  the lock moves from `scripts/protocol-dependencies.json` to the root
  `dependencies.json`, module selection from `scripts/ci/protocol_config.py`
  to `scripts/dependency_config.py`, and `scripts/dependencies.py`
  (`resolve`/`update`) maintains it. `docs/PROTOCOL-DEPENDENCIES.md` is now
  `docs/dependencies.md`.
- CMake accepts `MIRA_DEP_<NAME>_VERSION`, `MIRA_PIN_<NAME>_SOURCE_DIR`,
  `MIRA_DEPENDENCIES_FILE`, `MIRA_DEPENDENCIES_OFFLINE` and
  `FORGEDEPS_CMAKE_DIR`. Overrides resolve into the build tree without editing
  the lock. `MIRA_DEPENDENCY_CONFIGURATION` is renamed to
  `MIRA_DEPENDENCIES_CONFIGURATION`; the old name still works with a
  deprecation message. `scripts/build.py deps` verifies the lock.
- Dependencies are locked to their latest releases: OpenSSL 4.1.0, zlib 1.4,
  ngtcp2 1.26.0, and the maintenance forks nghttp2 1.71.0-mira.1 and
  nghttp3 1.19.0-mira.1 (upstream 1.71.0 / 1.19.0 plus the CONNECT 2xx
  tunnel fix). Build tooling: ForgeDeps 0.4.13, ForgeRecipes 0.1.11.
- The TLS module and its tests build without deprecation warnings against
  OpenSSL 4.1, so `MIRA_WARNINGS_AS_ERRORS` builds keep working; OpenSSL 3.x
  remains supported. On Windows, `OpenSSL::Crypto` also links `bcrypt`, which
  OpenSSL 4.1's static libcrypto needs and MinGW does not add on its own.

### Fixed

- `run_autobahn.py` pins the official tool's PyPy GC nursery to 4 MB
  (`PYPY_GC_NURSERY`, still overridable) and records it in `summary.json`.
  PyPy sizes the nursery from the reported CPU cache: Intel Xeon 6 runners
  report 480 MB and got a 240 MB nursery, so the tool grew to about 15 GB and
  was OOM-killed (exit 137) with every case missing. Mira was not at fault.

## [1.3.0] - 2026-11-25

### Fixed

- MQTT `Client`, `ws::ByteStream` and `observe()` no longer decide that an
  operation threw by comparing `std::uncaught_exceptions()`. A normal return
  resumed inside unrelated stack unwinding was recorded as an exception
  (MQTT/ByteStream then failed the connection). Each operation now records its
  own normal exit or catches and rethrows its own exception.
- WebSocket: after a back-pressured automatic reply, a waiting `send()`
  continues from the event loop instead of inside the reader's
  `read_frame()`, so the caller's code after `send()` no longer runs with
  the read direction still held. Without an event loop, a bounded `send()`
  that meets an automatic reply waits for it and then applies its stop token
  and deadline, instead of failing with `not_supported` depending on timing.
- A buffered HTTP/1 server that runs out of memory for a request body frees
  the partial body before answering, and closes without a reply if even that
  reply cannot be allocated, instead of letting `std::bad_alloc` escape.
- `run_until_complete`'s termination diagnostic includes a posted callback
  failure that was being held back until the root finished.
- Only committed bytes of `Buffer` are readable. Consuming the readable prefix
  no longer invalidates an outstanding writable span; repeated reads reuse storage.
- The HTTP server accepts one leading CRLF before a request line. Response
  framing remains strict, including the existing rules for 1xx and 204.
- WebSocket upgrades read in blocks, retaining any first-frame bytes that
  arrived with the handshake. Frame payloads grow with received data and
  masking operates on whole slices.
- HTTP/1 and WebSocket operation cleanup distinguishes the operation's own
  exceptions from unrelated stack unwinding on the thread that resumes it.
- `schedule_on(EventLoop&)` observes loop teardown without running ordinary
  abandoned posts. `run_until_complete` lets the root finish before propagating
  a posted callback's exception. POSIX wake coalescing is reset after draining.
- A buffered HTTP/1 server no longer reserves the request body from the
  declared Content-Length beyond 1 MiB. With a large or unbounded
  `max_body_size`, one header could allocate gigabytes before any body byte
  arrived, and the resulting `std::length_error`/`std::bad_alloc` escaped
  `serve_connection` and stopped `tcp::serve`. Allocation failures while
  buffering a body now answer 413/500 and close the connection.
- `request_with_redirects` bounds a chain by `max_redirects` only, like curl
  and browsers. Revisiting a URL is no longer rejected, so POST -> 303 -> GET
  of the same URL (Post/Redirect/Get) and cookie-setting re-authentication
  hops complete; loops still end with `limit_exceeded`.
- `MultiplexClient` retires a connection that can no longer open streams
  (peer GOAWAY, transport failure, stopped after an application exception)
  and dials a fresh one on the next request, instead of failing every later
  request to that origin. A dead origin no longer blocks a different origin
  at quota. Streams accepted before GOAWAY finish on their original session;
  shutdown still stops and joins all sessions. `Http2Connection` and
  `Http3Connection` expose `usable()`.
- WebSocket: an application `send()` issued while the reader's automatic Pong
  or Close reply is blocked by back-pressure now waits for that frame instead
  of failing with `invalid_argument`. A queued send can time out or be
  cancelled on the loop thread while the Pong is still blocked, without
  interrupting that reply. Custom streams without `event_loop()` can supply
  their loop to `ws::Connection` for bounded waits. Two concurrent application
  writers are still rejected.
- Configure fails when nghttp2 does not come from the ForgeDeps recipe graph.

### Changed

- `schedule_on(EventLoop&)` is documented as throwing `std::system_error`
  (`Errc::cancelled`) when the loop is torn down while the hop is queued.
  Code awaiting such a hop during shutdown should expect that exception.

### Performance

- Work submitted from the event loop's own thread (post, yield/sleep timers,
  deadlines, cancellation) no longer writes the self-pipe wake-up, and on Apple
  platforms zero-timeout polls use `kevent64` with `KEVENT_FLAG_IMMEDIATE`
  (a zero timespec costs 12-20 us there). Same-thread `yield()` and
  post-to-resume are about 2.5x faster on macOS (about 1.4 us to 0.55 us).

## [1.2.1] - 2026-10-27

- Build optional protocol dependencies through the shared ForgeDeps artifact
  store and external ForgeRecipes, including locked OpenSSL and installed SDKs.
- Hold dependency generations across builds, tests and independent HTTP/3 curl
  interoperability. Keep application source and dependency artifacts separate.
- Support OpenSSL 4 certificate APIs while retaining OpenSSL 3.5 QUIC support.
- Start the HTTP/3 abandon probe before asserting connection-pool death, so the
  multiplex regression observes an actually pending request (a MinGW timeout).
- Read pinned license texts from the recipe package, cap sanitizer build
  parallelism in containers, and run the whole matrix on the newest stable
  toolchains (GCC 16, Clang 23, VS 2026, Xcode 27, NDK r30, Python 3.14).

## [1.2.0] - 2026-10-26

### Added

- Explicit file-transfer policies, native/copied byte accounting and bounded
  fallback transfers, including Linux/macOS sendfile and Windows TransmitFile.
- Opt-in TCP TLS 1.3 early data with explicit replay-safe policy and independent
  OpenSSL acceptance/rejection checks.
- Explicit HTTP client cookie/cache state, MQTT outbound topic aliases and
  optional locally validated DNSSEC queries.
- Successful CONNECT 204 tunnels through maintained nghttp2/nghttp3 releases,
  capability-gated for compatibility with upstream installations. Tests cover
  bidirectional DATA, WebSocket negotiation, half-close and independent aioquic.
- Shared AriaDeps 0.3.0 dependency tooling with immutable fork source pins.

### Fixed

- Age DNSSEC evidence TTLs during asynchronous key/proof retrieval.
- Validate suspended transfer cancellation, deadlines, truncation and files
  larger than 4 GiB; preserve shared-library builds with test instrumentation.
- Avoid Windows cookie-expiry calendar overflow and MQTT narrowing warnings.
- Make Windows TLS interoperability checks byte-exact and synchronized, and
  classify aborted test sockets without weakening application-data assertions.
- Apply CONNECT tunnel semantics before ordinary bodyless-response rules while
  retaining normal Content-Length validation for failed CONNECT responses.

Physical-device validation and Linux io_uring, splice and MSG_ZEROCOPY remain
explicit boundaries in the README and roadmap. Simulator/emulator results do
not establish physical-device acceptance.

## [1.1.1] - 2026-10-08

### Fixed

- Restore protocol dependency migration contracts, including pinned source locks,
  configuration, OpenSSL/toolchain selection, static-library options and notices.
- Pin the shared AriaDeps package and cover offline builds, verified reuse and
  Windows Python installation in CI.

- Reject framing, routing and connection-control fields in HTTP/1 request
  trailers, matching response parsing. Buffered and streaming connections stop
  dispatching pipelined requests after invalid trailers.
- Apply the per-line header limit to generated `Expect: 100-continue` fields
  before modifying the serialized output.

## [1.1.0] - 2026-10-07

### Added

- Opt-in H2/H3 structured session drivers with independent input/output progress,
  stream-local cancellation, bounded multi-request client sessions and duplex
  Extended CONNECT. Owning per-origin H2/TLS and H3 client pools enforce explicit
  origin/active limits and joined shutdown without business-request retries.
  Legacy caller-provided drivers retain their exclusive contract.
- TLS per-name certificate selection, immutable generation snapshots and atomic
  server reload, combined mTLS/multi-ALPN policy and local fail-closed CRL checks.
  Server OCSP stapling publishes caller-supplied DER responses; clients validate
  strictly under request/require policies (signature, issuer/serial binding,
  validity windows, status) with raw CertificateStatus checks against OpenSSL
  re-encoding.
- Explicit system-resolver policy caches, in-flight query coalescing, independent
  cancellation and cache invalidation; separate asynchronous DNS UDP/TCP exchanges.
- UDP ASM multicast and platform-explicit packet metadata/source selection.
- QUIC configurable PMTUD/packet ceiling/congestion control, bounded RFC 9221
  DATAGRAM receive queues, qlog sinks and connection statistics. An optional
  bounded shared replay store rejects duplicate early flights and fails closed
  on capacity or storage failure; distributed replay policy remains application-owned.
- MQTT versioned, bounded session checkpoints with broker-scope/client/version
  binding and expiry handling; client checkpoints refuse undelivered events.
  Binary WebSocket byte streams compose with the MQTT client.
- SOCKS5 BIND two-response negotiation, UDP ASSOCIATE, strict unfragmented UDP
  encoding/decoding and an owning UDP association with explicit TCP monitoring.
- Opt-in operation observation, stream decorators, cross-loop counters and fixed
  latency histograms; focused ThreadSanitizer jobs and independent aioquic H3,
  early-data acceptance/rejection and WebSocket Extended CONNECT validation.
- Protocol-neutral DoH multiplexed mapping.
- Optional libuv TCP reference benchmark and revision-scoped longer fault-soak
  evidence. These do not establish a universal cross-library performance ranking.

### Fixed

- Build warning-free under `-Wsign-conversion` with Android NDK bionic ifindex
  signedness and under MSVC `/WX` heterogeneous optional comparisons.
- Preserve buffered MQTT completion identifiers until their events are consumed;
  restore expiry notices without preventing a one-slot CONNACK handshake.
- Keep H2/H3 tunnel input consumption independent of a blocked output flush.
- Avoid redundant Apple SDK C-header include precedence over standalone libc++.

Verification remains revision/configuration-specific. No new Release is implied
by this development entry; mobile/WAN and unsupported platform extensions remain
explicit acceptance boundaries.

## [1.0.0] — 2026-09-30

This release includes the development work recorded below and the
[September audit repairs](docs/AUDIT-2026-09-30.md). The earlier development
milestone entry is retained as history, not a separately published release.

### Added

- Opt-in validated QUIC migration/NAT rebinding with path-aware input/output;
  fixed-peer behavior remains the default. Client-initiated migration and
  dispatcher peer updates use ngtcp2 path validation, not CID possession alone.
- Bounded, in-memory QUIC `SessionCache` and explicitly shared `ServerContext`
  ticket domains. Raw QUIC 0-RTT requires `EarlyDataPolicy::replay_safe` plus
  `open_early_stream` / `write_early`; it provides no anti-replay guarantee and
  rejected early data is never automatically replayed at the QUIC layer.
- Opt-in H2/H3 Extended CONNECT with actual peer SETTINGS gating, `:protocol`
  validation and bounded tunnel I/O. `ConnectStream` borrows a driver that
  serializes connection progress/flush and honors cancellation/deadlines; each
  adapter permits only one operation at a time. WebSocket field negotiation,
  subprotocols and permessage-deflate compose over accepted tunnels without an
  HTTP/1 upgrade. Status 204 tunnels explicitly return `not_supported` because
  the pinned engines treat 204 as bodyless.
- `tcp::dial` races deduplicated, family-interleaved candidates with bounded
  attempts/parallelism, staggered starts, one deadline and loser cancellation/join.
  System resolution still completes through bounded getaddrinfo workers; this
  is not independent asynchronous A/AAAA resolution.
- HTTP/1 `begin` / `send_body` / `finish` streaming uploads with content-length
  or chunked framing and one exchange budget; this form is send-first.
- HTTP/1 duplex `ClientConnection::exchange`: a pulled body uploads while a
  concurrent reader parses 1xx/final heads. `Expect: 100-continue` holds the
  body until 100, a final response (`skipped`) or `continue_timeout`; an early
  refusal (>= 300 or closing) withholds the rest (`interrupted`), an early
  keep-alive 2xx lets it finish. In-flight writes are never cancelled for an
  early response. `serve_connection` answers 100-continue eagerly for buffered
  handlers and on first read for streaming ones, closes instead of draining a
  refused body, and rejects unknown expectations with 417.
- HTTP/3 0-RTT on both ends (`EarlyDataPolicy::replay_safe`). Clients with a
  ticket are `early_ready()` at once and send GET/HEAD/OPTIONS whole-body
  requests in 0-RTT under default SETTINGS; other requests wait for 1-RTT
  (`http3::Connection::request` drives the handshake for them). Rejected early
  requests are resubmitted after the handshake on the same stream IDs. Servers
  accepting 0-RTT answer in 0.5-RTT, flag early requests with
  `Event::early_data` and answer unsafe early requests `425 Too Early` without
  surfacing them. `quic::Options::early_data_context`, pinned by
  `ServerContext`, must equal `http3::early_data_context(limits)`, binding every
  ticket domain to identical SETTINGS. Tests prove one-round-trip completion,
  transparent rejection, the 425 path with a hand-built client, and binding
  failures; there is still no anti-replay store.
- `Mira::socks`: RFC 1928 CONNECT and RFC 1929 password authentication for
  clients and proxies over any bounded stream, exact-length reads that leave
  the stream at the first tunnelled byte, strict address handling and typed
  reply errors. `client::dial_via_socks5` composes `tcp::dial` under one
  deadline and never resolves domain targets locally.
- `Mira::dns`: RFC 1035/6891 codec with strictly backward compression
  pointers, bounded names/counts before allocation, typed common records and
  EDNS(0) with RFC 8467 padding; RFC 8484 DoH GET/POST mapping in both
  directions and an HTTP/1 `doh::query` over TCP or TLS.
- `Mira::mqtt`: MQTT 3.1.1 and 5.0 codec for all packet types and both roles
  (strict flags, minimal lengths, UTF-8, topic syntax, reason codes and the 5.0
  per-packet property table), a socket-free client `Session` (QoS 1/2 flows,
  CONNACK limits, inbound topic aliases, keep-alive supervision, enhanced
  AUTH, ordered DUP/PUBREL resumption or `discarded` reports) and a duplex
  `Client<Stream>` whose keep-alive is a timer-driven writer safe over TLS.
  `mira_mqtt_client` interoperates with an independent Python broker and
  mosquitto; CI requires the mosquitto cases and fuzzes the codec.
- Separate `Mira::client` and optional `Mira::client_tls` composition targets for
  owned HTTP/1 and HTTPS pools. Normalized origins and client/TLS configuration
  instances stay isolated; recycling requires a drained reusable response and
  no retained session tasks. No automatic business-request replay is added.
- Thread-safe shared `ResourceBudget`, bounded application `try_post` /
  `BoundedExecutor` admission and `LoopGroup` with bounded queued/unfinished root
  tasks on independent thread-affine loops. Reliable continuation `post` remains
  separate; accounting quotas are not allocator or process-RSS limits.
- TCP server admission-stop, grace drain, cooperative cancel and join, with
  separate handler deadlines. The TLS/ALPN managed server example bounds
  handshakes, dispatches H1/H2 explicitly and rejects missing/unknown ALPN.
- Windows independent-H3/MinGW validation entry points and an iOS device-smoke
  scaffold; their validation limits are recorded separately below.
- Case-sensitive WebSocket subprotocol negotiation, required-selection policy,
  and negotiated-protocol accessors.
- Opt-in RFC7692 permessage-deflate with bounded raw zlib codecs, directional
  context takeover and window negotiation, fragmented UTF-8 validation,
  decompression limits, WSS duplex coverage and independent Python zlib peers.
  Sending supports window bits 9-15 and receiving 8-15; ws now links zlib.
- Compression-aware fuzzing, installed zlib dependency-isolation checks and
  a full official Autobahn `--compression` mode; final conformance remains
  subject to the generated reports, not the earlier non-compression counts.
- Opt-in stateless QUIC Retry admission with ngtcp2 AEAD tokens, source-address
  binding, strict expiry, service-scoped key rotation and bounded reply limiting.
- Required-Retry HTTP/3 multi-client example, independent curl interoperability
  observing Retry on real UDP, and a seeded bounded fault/churn harness with JSON
  content, fairness, resource-drain and sampled-RSS evidence.
- Windows MSVC QUIC/HTTP3 runtime coverage, pinned multi-config dependency
  builds and installed-package static-library dependency propagation.
- Same-event-loop TLS and WSS duplex I/O, with independent request deadline
  timers and permanent session cancellation instead of unsafe wire retries.
  TLS `Stream::create` now requires its `EventLoop&` as the first argument.
- Bounded QUIC closing/draining tombstones retaining all issued CIDs for three
  PTOs, paced input-triggered close retransmission and shared cache accounting.
- Official Autobahn 25.10.1 client/server coverage, including compression:
  `d3424f0` passed 517 cases per role (514 OK + 3 INFORMATIONAL), 1,034 total
  (1,028 OK + 6 INFORMATIONAL), with zero failures, NON-STRICT, missing or
  excluded cases. This supersedes the earlier non-compression baseline only
  for that tested revision; later changes require fresh reports.
- WebSocket framing and handshake libFuzzer harnesses, plus regression-tested
  conformance report checking and cross-platform pinned dependency extraction.
- CID-routed single-port QUIC/H3 dispatchers, bounded admission and resource
  reservations, shared payload budgets, multi-client runtime tests and example.
- H2/H3 incremental request/response bodies with bounded chunk queues,
  deferred/resumed output, ACK-safe H3 lifetimes and stream fairness tests.
- Optional RFC6455 WebSocket/WSS, secure masking/handshake primitives, framing
  and UTF-8 negative tests, independent Python interoperability and TCP duplex.
- Shareable RAII resource budgets, bounded connection leases, establishment-only
  reconnect policy, admission-controlled TCP serving and cooperative shutdown.
- SSE resume example, POSIX filesystem local streams and real socket benchmarks
  reporting throughput, latency percentiles and observed server RSS.

### Fixed

- Structured task retirement and event-loop shutdown now protect coroutine and
  continuation lifetimes during cancellation, reentrancy and allocation failure.
- Immediately completing task loops use constant native stack even in GCC Debug
  builds, with synchronized completion when an awaited task switches threads.
- IOCP shutdown reuses its dispatch buffer to avoid allocating an empty vector's
  container proxy under MSVC Debug STL. Allocation-failure tests emit fatal
  diagnostics directly instead of waiting for a CRT dialog.
- HTTP uploads, DoH and MQTT preserve terminal failures and release response or
  stream ownership safely. DoH accounts for HTTP cache age in DNS TTLs.
- Protocol parsers, event queues and buffers enforce limits before allocation;
  WebSocket terminal handling and QUIC/H3 handshake test driving are corrected.
- Installed versions derive from CMake, with major-version source compatibility
  and exact-version/header consistency checks. CI test fixtures compile cleanly
  with MSVC's warnings-as-errors policy.
- Protocol dependency builds retain MSVC compiler PDBs beside installed static
  libraries so temporary build cleanup does not discard their debug information.
- Protocol dependency packaging preserves embedded copyright and license notices,
  including sfparse, its UTF-8 DFA, PCG and the Chromium window filter. The SDK
  installs a third-party license inventory alongside Mira's MIT license.
- QUIC session tickets now bind the actually loaded CA trust material, including
  X509 AUX trusted/rejected purposes and CRLs, instead of relying on a file path.
  Same-path CA replacement no longer restores an old session or enables 0-RTT.
  Fingerprinting the loaded store avoids a separate hash/load path race. Default
  system trust may load sources lazily, so it conservatively neither stores nor
  resumes tickets; full certificate verification remains enabled.
- Incremental UTF-8 validation rejects impossible text prefixes without waiting
  for the remainder of a frame or fragmented message.
- Event-loop timer/deadline registration rolls back every partially registered
  operation on allocation failure; IOCP accept also releases its pending socket.
- HTTP/2 TLS tests consume close_notify before completing the TCP shutdown,
  preventing unread ciphertext from turning successful responses into resets.
- QUIC rotates bidirectional stream output instead of starving higher stream IDs.
- Installed consumer verification restricts multi-config generators to the
  configuration actually installed, including vcpkg's configuration mappings.

### Verification boundaries

- Audit validation and its limits are recorded in the [audit](docs/AUDIT-2026-09-30.md).
  The following measurements are historical development baselines. Release CI
  and archive checksums are linked from the published Release.
- Final 2026-09-28 source including trust-bound ticket caching: local AppleClang
  Release, GCC and ASan+UBSan each passed 85/85; installed-consumer and dependency
  isolation checks passed. macOS LeakSanitizer was not run. Remote `d3424f0` CI
  passed 17/17. These are historical results; the audit and Release provide
  later validation records.
- Latest `ws.connect_network` passed four same-library real-network scenarios:
  H2 over TCP and H3 over UDP, each with compression disabled/enabled. The
  first-Initial-flight drop setting was removed; this test is not PTO recovery
  evidence or independent Extended CONNECT interoperability.
- `build/all-main/sustained-600.json`: 600-second H3 real-UDP loopback soak,
  13,548/13,548 requests, 10,161 short streams completing during slow-response
  overlap, and zero final connections/routes/tombstones/queued bytes/reserved
  payload bytes. This is one-machine evidence, not multi-host/WAN or an RSS cap.
- Windows MSVC independent HTTP/3 curl and Retry checks, and MinGW H2/H3
  runtime and independent curl tests, passed in the hosted audit follow-up.
  MinGW does not build its own source-pinned curl. iOS host smoke and unsigned
  cross-compilation passed; device execution lacks a signing profile. Android
  device runs and multi-host validation have no evidence.

## [0.5.0] — 2026-09-28 (development milestone)

### Added

- Runnable client/server pairs for TCP, UDP, HTTP/1.1, HTTP/2 and HTTP/3.
  Smoke tests cover keep-alive, concurrent streams, zero-byte datagrams,
  connection refusal and deadlines. H3 examples require explicit certificates.
- HTTP/3 `receive_events()` exposes real request IDs in arrival order with
  bounded connection-level queues. Resets are errors, not successful EOF;
  recent consumed terminal states remain terminal on repeated reads.
- Isolated installed-SDK consumer tests, including required/optional components,
  lower-case version headers, H3 without H2, and QUIC without H3 dependencies.
- Hash-pinned independent HTTP/3 curl builder and strict Linux interoperability
  gate. A missing external client is explicitly skipped elsewhere, never passed.

### Fixed

- HTTP/1 chunk terminators reject invalid prefixes immediately rather than
  accumulating unbounded data while waiting for a newline.
- POSIX readiness batches keep pending operations cancellable until dispatch;
  closing/reusing another ready descriptor cannot redirect old I/O. Socket
  writes suppress SIGPIPE locally without changing process-wide disposition.
- Scattered writes skip trailing empty fragments instead of reporting EOF.
- Endpoint equality compares family, IP, port and IPv6 scope, not OS padding,
  BSD length bytes or flow labels.
- QUIC/H3 process already-expired timers before awaiting another datagram,
  distinguish caller deadlines from protocol timers, and keep the peer fixed.
- The overload benchmark appends short reads correctly; a configurable read
  chunk makes the fragmented-response path independently reproducible.
- Parser implementation objects now carry libFuzzer coverage instrumentation,
  rather than instrumenting only the harness translation units.

### Changed

- Shared HTTP field types live in dependency-free `Mira::http_common`; HTTP/3
  no longer requires nghttp2. H2/H3 field aliases remain source-compatible,
  but their canonical namespace changed: rebuild consumers for this minor release.
- Package components use the correct `Mira_*` variables, and QUIC/H3 have
  separate exports. `mira_h3_server` now takes port, certificate and key paths.

### Added

- CI: a UCRT64 MinGW job (GCC + OpenSSL from the ucrt64 packages, full suite
  with TLS). MSVC-only Windows coverage shipped two real MinGW-only defects
  in 0.4.0 — the resolver's empty diagnostics and a coroutine conditional
  that stalls under GCC 15 — and neither toolchain can see the other's
  blind spot.

### Fixed

- Windows: the resolver's diagnostic is never empty. `gai_strerrorA` is
  uneven across toolchains — MinGW's copy returns an empty string for
  several WSA codes (`WSATYPE_NOT_FOUND` among them) — so the category now
  falls back to a static table of the codes `getaddrinfo` documents, then
  to the raw value.
- Windows: the TLS tests no longer select the connection step with
  `co_await` inside both branches of a conditional operator. Under GCC 15
  (MinGW) the operation completes but its awaiter is never resumed, so
  every loopback exchange stalled until the deadline; plain `if/else`
  lowers correctly on every toolchain.

## [0.4.0] — 2026-09-27

The audit-hardening release: the negative space of the parsers is explored
continuously (fuzzing), the loop's own costs are measured (benchmarks), the
examples prove real interop (curl speaks to every server), and the seams the
library is built on became named, executable contracts.

### Changed

- The codebase speaks one language in its comments, diagnostics, and test
  labels: English throughout — a comment a global contributor cannot read is
  a contract nobody can check. The bilingual README stays; the code does not.
- `post()` takes `mira::move_only_function<void()>`: posted work no longer
  has to be copyable, so a callable capturing a `Task` can be posted
  directly. The library owns one backing implementation on every platform:
  toolchain feature macros cannot be trusted here — the Android NDK
  advertises `__cpp_lib_move_only_function` while its libc++ ships without
  the type, which is how a macro-gated branch compiles on the desktop and
  fails on the phone. CI on macOS/iOS/Android/Windows caught exactly that.
- The `Executor` concept now probes the exact resumption closure
  `schedule_on` posts (`detail::PostedResumption`) instead of a function
  pointer, so a type satisfying the concept is a type that actually works.
  `ExecutorFor<E, F>` is added for per-callable checks.
- **Scattered writes**: `AsyncVectorWriteStream`/`BoundedVectorWriteStream`
  concepts and `writev_all` join the stream seam; `EventLoop::writev`
  (writev(2)/WSASend) and `tcp::Socket::writev_some` implement them. A
  response head and body now leave in one submission without being
  concatenated, removing a full copy of every response body. `writev_all`
  rebuilds its tail view per short write but allocates it once per call, so
  a scattered transfer costs no malloc per iteration.
- A request body whose Content-Length is parsed reserves its size up front:
  one allocation plus linear appends instead of the vector's doubling growth.
- `Errc::internal` added: an exception that crossed a library boundary (e.g. a
  throwing HTTP handler) is reported as `internal` instead of escaping the
  connection loop. `serve_connection` answers 500 when nothing was sent and
  drops the connection when a head is already on the wire.
- `quic::Bytes` is `std::vector<std::byte>`: the wire surfaces (engine
  accept/receive/write, HTTP/3 request/respond and connection serve/write)
  speak the library-wide byte type; the C API boundaries (ngtcp2/nghttp3)
  reinterpret inside the engines' own translation units only.
- HTTP/2 and HTTP/3 share one header-list type (`http2/headers.hpp`): HPACK
  and QPACK compress the same field-section semantics, so `http3::Header` is
  `http2::Header` instead of a pair of strings. Limits stay per-protocol.
- The datagram contract is a named core seam: `transport::DatagramTransport`
  (`mira/transport/datagram.hpp`) replaces the QUIC-local concept of the
  same shape. `udp::Socket` satisfies it, deliberately broken shapes do not,
  and both directions are pinned by compile-time assertions
  (`transport/tests/test_datagram_concept.cpp`) — a concept nobody asserts
  is a comment pretending to be a contract. `quic::Connection` and
  `http3::Connection` constrain against the transport-level name now.
- Destroying a `tls::Stream` with an operation still in flight terminates
  with a diagnosis instead of leaving the borrowed state dangling silently —
  the same contract `Task` already carries.
- Destroying an `http2::Connection` with an operation still in flight aborts
  with a diagnosis, and overlapping `flush`/`read`/`pump` on one connection
  fails with `invalid_argument` instead of corrupting the session — the same
  borrow contract as `tls::Stream` and `http::ClientConnection`.
- Reusing a parsed `Request`/`Response` keeps header-string capacity:
  `HeaderMap::clear` drains entries into a bounded spare pool that `append`
  reuses, so keep-alive serving stops reallocating every header on every
  request.
- Response/request head serialisation reserves its total size up front
  instead of growing through a dozen reallocations on the way.
- In-process benchmarks land under `bench/` (opt-in via `MIRA_BUILD_BENCH`):
  HTTP/1.1 keep-alive small responses and HTTP/2 concurrent streams, with
  the blessed invocation pinned in `scripts/bench/run.sh`.
- Request bodies can stream. A handler whose third parameter is
  `std::span<const std::byte>` gets the whole buffered body as before; any
  other callable gets a `RequestBodyReader` and pulls slices while it runs —
  uploads no longer need to fit in memory to make progress. Either way the
  connection loop guarantees the body is drained (or the connection dropped)
  before the next request parses, which is the keep-alive desync rule applied
  to the streaming path too. Trailers of a chunked body land on the reader
  after the final read.
- Benchmarks grew the scenarios the first two were chosen against:
  `bench_h1_churn` (full connection lifetime: accept, one exchange, close),
  `bench_h1_cancel` (deadline and stop-token teardown overhead), and
  `bench_h1_overload` (4 KiB bodies pushed through a 512 B read window —
  the price of backpressure).
- libFuzzer harnesses land under `fuzz/` (opt-in via `MIRA_BUILD_FUZZERS`,
  clang): the request parser is fuzzed across arbitrary chunk boundaries with
  seed corpus covering smuggling shapes. CI runs a short smoke pass on Linux.
- The response parser gets the same treatment — `fuzz_response_parser` —
  because a client parsing an untrusted server's bytes is the same class of
  hazard as a server parsing an untrusted client's. The harness exercises
  the documented 1xx reset loop, HEAD/CONNECT body rules and close-delimited
  framing; its minimized seed corpus (383 inputs) replays in CI alongside
  the request harness, 60s cap each.
- The examples directory earns its name: `hello_world_server` (the
  three-step minimum — accept, `serve_connection`, `run_until_complete`)
  and `tiny_file_server` (streaming both directions: uploads via
  `RequestBodyReader` to disk, downloads via chunked `send_head_chunked` /
  `write` / `finish`, directory listing, traversal refusal, a MIME table).
  Both ship with out-of-process smoke tests, and the file server's test
  includes real curl interop — an external client against Mira's stack,
  byte-compared, since that is the claim "HTTP server" makes.
- `h2_prior_knowledge_server` joins the examples (built when
  `MIRA_ENABLE_HTTP2=ON`): the thinnest honest demonstration of the http2
  layer — a TCP listener, a server-role `Session`, per-connection `pump`,
  requests answered as their headers arrive and reclaimed once the stream
  retires (`take_body`/`release`). Its test is real nghttp2 inside curl
  speaking prior-knowledge HTTP/2, single and `--parallel` concurrent
  streams, skipped with a message where no HTTP/2-capable curl exists.
- `h3_server` follows for HTTP/3 (built when `MIRA_ENABLE_HTTP3=ON`): one
  UDP socket, a startup-generated localhost certificate, `Connection::serve`
  for the QUIC handshake, request streams answered in arrival order. Its
  test is curl's native QUIC stack — ngtcp2 + nghttp3 — speaking real h3
  with `--http3-only` and `--cacert`, verifying TLS 1.3, ALPN, QPACK and
  the response framing end to end.

### Fixed

- `RequestBodyReader::trailers()` is documented as borrowing the connection's
  parser: the view dies with `serve_connection` (or moves on with the next
  request), so values that must outlive the request need copying out — the
  streaming test itself tripped on this, and its ASan build now copies before
  the connection ends.
- The CI fuzz job builds with libc++: Ubuntu's clang pairs with a system
  libstdc++ that lacks `std::expected`, which made `Result<T>` vanish and
  every core TU fail. `-stdlib=libc++` (plus `libc++-dev`) gives the harness
  a complete C++23 library; the fuzz harness also includes `<cstdlib>` for
  `std::abort`, which libc++ does not drag in transitively.
- `bench/CMakeLists.txt` no longer requires nghttp2: a bare
  `cmake -DMIRA_BUILD_BENCH=ON` used to die at generate time because
  `bench_h2_roundtrip` linked `Mira::http2` unconditionally. The bench set
  degrades to the HTTP/1.1 scenarios with a note pointing at
  `scripts/bench/run.sh`.
- QUIC/HTTP/3 pump loops no longer mistake the caller's expired deadline for
  the engine timer: the operation now fails with `timed_out` instead of
  spinning the loop thread on a silent peer.
- Registering a stop callback after an irreversible submit can no longer
  cause a double-resume under allocation failure; the callback registration
  degrades instead.
- Operations on a moved-from `EventLoop` (sleep/wait/read/write/accept/
  connect/yield on every backend) now fail with `cancelled` instead of
  dereferencing a null backend.
- `datagrams_` bookkeeping in the POSIX backend is now locked, matching the
  rest of the cross-thread submission paths.
- `dispatch_depth_` is `std::atomic<int>`; the shutdown diagnostic no longer
  commits a data race of its own.
- HTTP handler exceptions can no longer escape `serve_connection`.
- Release hygiene: every version now ships its tarball as a release asset.
  The v0.1.6 and v0.3.0 releases were published without the archive the
  consumption example pins, which made the documented URL a 404; both
  archives are attached, and `Mira-0.4.0.tar.gz` ships with this release
  so the pin resolves on day one.

## [0.3.0]

### Renamed

- The project is now **Mira** (formerly `continuo`). Export sets, package
  config, and CMake options all follow the new name (`MiraConfig.cmake`,
  `MIRA_*` options).

## [0.2.0]

Initial public layout: core coroutine engine (task/scope/loop), transport
(TCP/UDP), HTTP/1.1, and optional TLS / HTTP/2 / HTTP/3 modules.
