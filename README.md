<h1 align="center"><img src="images/readme-hero.zh.svg" width="100%" alt="Mira · C++23 跨平台网络库"></h1>

<p align="center"><strong>让网络通信简单可靠，让复杂连接尽在掌控。</strong></p>

[English](README.en.md) · [快速开始](#guide-quick-start) · [选择接口](#guide-api-tour) · [平台与协议](#guide-platforms) · [下载发行版](https://github.com/dqsjqian/Mira/releases)

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![CI](https://github.com/dqsjqian/Mira/actions/workflows/ci.yml/badge.svg)](https://github.com/dqsjqian/Mira/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/dqsjqian/Mira)](https://github.com/dqsjqian/Mira/releases/latest)

Mira 是独立的 C++23 网络库。取一段数据、逐块接收响应，或直接控制套接字，都可以用同一套协程接口。底层按平台选择 kqueue、epoll 或 IOCP，不依赖界面框架。

<a id="guide-quick-start"></a>

## 发出第一个请求

准备 CMake 3.21+、Ninja 和支持 `std::expected` 的 C++23 工具链。在仓库根目录执行以下命令。示例只访问本机，不需要公网服务或 OpenSSL。

```sh
cmake -S . -B build/quick -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build/quick --target mira_hello_world_server mira_fetch
```

在第一个终端运行 `build/quick/mira_hello_world_server 8082`，在第二个终端运行 `build/quick/mira_fetch`。看到 `200 hello from Mira's HTTP server` 后，用 Ctrl+C 停止服务端。

下面是[完整客户端](examples/fetch.cpp)。请求设置 5 秒超时，响应正文最多接收 4 KiB。网络操作失败时读取错误，收到响应后再判断 HTTP 状态码。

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

已安装 SDK？把程序保存为 `main.cpp`，在同一目录放置以下 `CMakeLists.txt`，配置项目时用 `CMAKE_PREFIX_PATH` 指定 SDK 安装目录。

```cmake
cmake_minimum_required(VERSION 3.21)
project(hello_mira LANGUAGES CXX)
find_package(Mira CONFIG REQUIRED COMPONENTS client)
add_executable(hello_mira main.cpp)
target_link_libraries(hello_mira PRIVATE Mira::client)
```

<a id="guide-api-tour"></a>

## 按任务选择接口

| 要做什么 | 从哪里开始 |
|---|---|
| 读取小响应或提交数据 | `HttpClient::get` 或 `request`，链接 `Mira::client` |
| 通过 HTTPS 访问服务 | `HttpsFactory::create` 和 `HttpsClient`，链接 `Mira::client_tls` |
| 处理大响应或 SSE | `stream` 等当前块处理完再读下一块；一块数据不一定是一条完整事件 |
| 自己控制分帧、重试或路由 | [会话与连接池](modules/client/tests/test_pool.cpp) · [流式上传](modules/client/tests/upload_peer.cpp) · [底层客户端](examples/http1_client.cpp) |
| 开发服务端或自定义协议 | [HTTP 服务](examples/hello_world_server.cpp) · [TCP](examples/echo_server.cpp) · [UDP](examples/udp_server.cpp) |

![普通请求、流式会话与自定义传输共享同一个事件循环](images/readme-stack.zh.svg)

`get`、`request`、`stream` 不自动重试或跟随重定向。只有读完且可复用的连接才会回池。启用 HTTPS 时使用 Python 3.14+ 运行 `python3 scripts/build.py release --tls`，保留证书和主机名校验。

<a id="guide-platforms"></a>

## 平台与协议

macOS 和 iOS 使用 kqueue，Linux 和 Android 使用 epoll，Windows 使用 IOCP。[平台矩阵](docs/PROTOCOLS.md#guide-platforms) · [协议指南](docs/PROTOCOLS.md) · [完整示例](examples/)

TLS、WebSocket、HTTP/2、QUIC/HTTP/3、DNSSEC 按需启用。构建可选模块前先看[依赖说明](docs/dependencies.md)。升级 SDK 时需要重新编译使用方。

[客户端指南](docs/CLIENT.md) · [架构](docs/ARCHITECTURE.md) · [性能实测](docs/PERFORMANCE.md) · [维护范围](docs/ROADMAP.md) · [版本策略](docs/RELEASES.md) · [版本记录](CHANGELOG.md) · [第三方许可](THIRD_PARTY_NOTICES.md)
