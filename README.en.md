<h1 align="center"><img src="images/readme-hero.svg" width="100%" alt="Mira · C++23 networking"></h1>

<p align="center"><strong>Networking made simple. Control when it matters.</strong></p>

[简体中文](README.md) · [Quick start](#guide-quick-start) · [Client API](#guide-api-tour) · [Platforms](#guide-platforms) · [Releases](https://github.com/dqsjqian/Mira/releases)

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![CI](https://github.com/dqsjqian/Mira/actions/workflows/ci.yml/badge.svg)](https://github.com/dqsjqian/Mira/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/dqsjqian/Mira)](https://github.com/dqsjqian/Mira/releases/latest)

Mira is an independent C++23 networking library. Fetch a small response, consume a stream one chunk at a time, or work directly with sockets. The same coroutine model runs on kqueue, epoll and IOCP. No UI framework is required.

<a id="guide-quick-start"></a>

## Make your first request

From the repository root, use CMake 3.21+, Ninja and a C++23 toolchain with `std::expected`. The HTTP example needs neither a public service nor OpenSSL.

```sh
cmake -S . -B build/quick -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build/quick --target mira_hello_world_server mira_fetch
```

In one terminal run `build/quick/mira_hello_world_server 8082`. In another, run `build/quick/mira_fetch`. Expect `200 hello from Mira's HTTP server`. Stop the server with Ctrl+C.

The [complete client](examples/fetch.cpp) sets a five-second budget and accepts at most 4 KiB. A transport error and an HTTP error status take different paths.

```cpp
#include <mira/client/http.hpp>
#include <chrono>
#include <iostream>
#include <string>
#include <utility>

using namespace std::chrono_literals;

Mira::Task<void> fetch(Mira::EventLoop& loop, std::string url, int& exit_code) {
    auto client = Mira::client::HttpClient::create(loop, {});
    if (!client) {
        std::cerr << client.error().message() << '\n';
        co_return;
    }
    auto response = co_await client->get(std::move(url), {.timeout = 5s, .max_response_bytes = 4096});
    if (!response) {
        std::cerr << response.error().message() << '\n';
        co_return;
    }
    std::cout << response->status << ' ' << response->body << '\n';
    exit_code = response->status == 200 ? 0 : 1;
}

int main(int argc, char** argv) {
    auto loop = Mira::EventLoop::create();
    if (!loop) return 1;
    int exit_code = 1;
    const char* url = argc > 1 ? argv[1] : "http://127.0.0.1:8082/";
    if (!loop->run_until_complete(fetch(*loop, url, exit_code))) return 1;
    return exit_code;
}
```

For an installed SDK, save the example as `main.cpp` alongside this `CMakeLists.txt`. Set `CMAKE_PREFIX_PATH` to the SDK installation prefix.

```cmake
cmake_minimum_required(VERSION 3.21)
project(hello_mira LANGUAGES CXX)
find_package(Mira CONFIG REQUIRED COMPONENTS client)
add_executable(hello_mira main.cpp)
target_link_libraries(hello_mira PRIVATE Mira::client)
```

<a id="guide-api-tour"></a>

## Choose the right level

| Task | Entry point |
|---|---|
| Read a small HTTP/1.1 response or send data | `HttpClient::get` or `request` · `Mira::client` |
| Use HTTPS | `HttpsFactory::create` and `HttpsClient` · `Mira::client_tls` |
| Process a large response or SSE | `stream` waits for each sink; a chunk is not necessarily an event |
| Control framing, retries or routing | [Sessions](modules/client/tests/test_pool.cpp) · [Streaming uploads](modules/client/tests/upload_peer.cpp) · [Low-level client](examples/http1_client.cpp) |
| Serve requests or build a protocol | [HTTP server](examples/hello_world_server.cpp) · [TCP](examples/echo_server.cpp) · [UDP](examples/udp_server.cpp) |

![Application requests, sessions and custom I/O share one event loop](images/readme-stack.svg)

`get`, `request` and `stream` do not follow redirects or retry. Only fully consumed, reusable connections return to the pool. For HTTPS build with `python3 scripts/build.py release --tls` (Python 3.14+); keep certificate and hostname verification enabled.

<a id="guide-platforms"></a>

## Platforms and protocols

macOS and iOS use kqueue, Linux and Android use epoll, and Windows uses IOCP. [Platform matrix](docs/PROTOCOLS.en.md#guide-platforms) · [Protocol guide](docs/PROTOCOLS.en.md) · [Examples](examples/)

Optional modules include TLS, WebSocket, HTTP/2, QUIC/HTTP/3 and DNSSEC. Use the [dependency guide](docs/dependencies.md) to reproduce a build. Upgrading an SDK requires rebuilding its consumers.

[Client guide (中文)](docs/CLIENT.md) · [Architecture (中文)](docs/ARCHITECTURE.md) · [Measurements (中文)](docs/PERFORMANCE.md) · [Maintenance](docs/ROADMAP.md) · [Release policy](docs/RELEASES.md) · [Changelog](CHANGELOG.md) · [Notices](THIRD_PARTY_NOTICES.md)
