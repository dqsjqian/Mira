# HTTP 客户端：从一次请求到持续接收

[中文首页](../README.md) · [English quick start](../README.en.md) · [协议与平台](PROTOCOLS.md) · [生命周期](ARCHITECTURE.md#per-operation-cancellation-and-deadlines)

一个请求只需要选两件事：是否使用 TLS，以及响应是一次取完还是按块处理。`HttpClient` 和 `HttpsClient` 共用下列接口，分别只接受 `http://` 和 `https://`。它们处理 HTTP/1.1，不会自动协商成 HTTP/2 或 HTTP/3。

| 需求 | 使用方式 | 结果归谁 |
|---|---|---|
| 获取小响应 | `get(url, options)` | `BufferedResponse` 持有状态码、响应头和二进制安全的 `std::string` 正文 |
| 提交表单、JSON 或二进制数据 | `request(FetchRequest, options)` | 请求按值传递，可移动；结果同上 |
| 接收下载、分块响应或 SSE | `stream(FetchRequest, sink, options)` | 返回响应头；每次回调中的数据只借用到该次处理结束 |
| 需要手动分帧、读取尾部字段 | `acquire` → `start` → `read_body` → `trailers` → `recycle` | 调用方管理 `Session`，读完以前不能复用 |
| 需要逐块上传或接收提前响应 | [上传示例](../modules/client/tests/upload_peer.cpp)或 `ClientConnection::exchange` | 自行管理生产者和流的寿命 |

## 小响应和自定义请求

从[可运行示例](../examples/fetch.cpp)开始。批量请求时，在同一事件循环内创建并复用一个客户端；不要为每个 URL 重建连接池。下面两个函数都使用 `Mira::client`，只需在已有的循环协程中调用。

```cpp
#include <mira/client/http.hpp>
#include <chrono>
#include <string>
#include <utility>

using namespace std::chrono_literals;

Mira::Task<Mira::Result<Mira::client::BufferedResponse>>
submit(Mira::client::HttpClient& client, std::string url, std::string body) {
    Mira::client::FetchRequest request{.url = std::move(url),
                                       .method = Mira::http::Method::post,
                                       .body = std::move(body)};
    request.headers.append("Content-Type", "application/octet-stream");
    co_return co_await client.request(std::move(request),
        {.timeout = 5s, .max_response_bytes = 64 * 1024});
}
```

`Result` 失败表示参数、连接、协议、限额或取消等错误。服务端返回 404 或 503 仍是一次有效的 HTTP 响应；应用决定是否接受。不要把一次超时解释成“对端肯定没有执行”。

## 流式读取

```cpp
#include <mira/client/http.hpp>
#include <chrono>
#include <cstddef>
#include <span>
#include <stop_token>
#include <string>
#include <utility>

struct Transfer { unsigned status; std::size_t bytes; };

Mira::Task<Mira::Result<Transfer>>
count_bytes(Mira::client::HttpClient& client, std::string url, std::stop_token stop) {
    std::size_t bytes = 0;
    auto consume = [&bytes](const Mira::http::Response& head,
                            std::span<const std::byte> part) -> Mira::Result<void> {
        if (head.status == 200) bytes += part.size();
        return {};
    };
    auto response = co_await client.stream({.url = std::move(url)}, consume,
        {.timeout = std::chrono::seconds{15}, .stop = stop});
    if (!response) co_return Mira::fail(response.error());
    co_return Transfer{response->status, bytes};
}
```

- 接收器也可返回 `Mira::Task<Mira::Result<void>>`。同一请求不会并行调用它；当前任务完成后才会取下一块。接收器应配合停止令牌，不应阻塞循环。超时不会强行中断用户代码。
- 空正文不调用接收器，因此最终仍要检查返回的响应头。一个块不等于一个字符、一行或一条 SSE 事件。需要跨线程保存时，先复制数据，再投递；回到界面线程后检查请求是否仍有效。
- 接收器返回失败时，保留原错误码并丢弃连接；抛出的异常通过等待点传播。已交付数据不能撤回，下载场景应先写临时文件，完整成功后再替换目标文件。

## HTTPS

启用 `MIRA_ENABLE_TLS`，请求 `client_tls` 组件并链接 `Mira::client_tls`。工厂持有独立的信任配置，不能跨客户端借用连接。以下函数从显式 CA 文件构造 HTTPS 客户端；不传文件时，macOS 与 Linux 使用 OpenSSL 的默认信任路径，Windows 读取系统根证书；`SSL_CERT_FILE`、`SSL_CERT_DIR` 可覆盖。这不等同于钥匙串等系统原生策略。

```cpp
#include <mira/client/https.hpp>
#include <string_view>
#include <utility>

Mira::Result<Mira::client::HttpsClient>
make_https(Mira::EventLoop& loop, std::string_view ca_file) {
    auto factory = Mira::client::HttpsFactory::create({.ca_file = ca_file});
    if (!factory) return Mira::fail(factory.error());
    return Mira::client::HttpsClient::create(loop, std::move(*factory));
}
```

## 限制、取消和复用

1. `FetchOptions::timeout` 从任务首次执行时起算，零表示立即到期，负值无效。`deadline` 是绝对时间点，与 `timeout` 及客户端的 `request_timeout` 取较早者。解析、拨号、握手、发送和接收不会逐段刷新时限。取消或超时应等任务返回再销毁事件循环。
2. `max_response_bytes` 默认 1 MiB，对已交付的正文累计计数。已知长度超额时提前拒绝；分块或读到 EOF 的正文逐块检查。解析器自身的 `max_body_size`、`max_chunk_size` 仍独立生效，放大单次限额不能绕过它们。该限制不包含接收器自行分配的内存，也不是进程内存上限。
3. URL 需为完整的 HTTP 或 HTTPS 地址；保留原路径与查询，不发送片段。拒绝用户信息、空端口、协议不匹配和带区域标识的地址。链路本地 IPv6 请通过 `acquire` 传入带作用域的主机名。对于 302 等响应，便捷接口只返回状态和响应头，不默认重发、转发凭据或切换协议。
4. 需要自动跟随时使用 [`request_with_redirects`](../modules/client/include/mira/client/redirect.hpp)。跨协议会停下并返回 `unfollowed_location`。若应用自行继续，必须沿用原截止时间和剩余跳数，按新来源重新选择凭据和 TLS 策略。不要默认降级为 HTTP。
5. 只有完整读完、允许复用的连接才会回池。超限、截断、接收器拒绝、取消和超时均不会留下可复用的半截响应。底层 `acquire`、`Session`、`ClientConnection` 的接口和生命周期仍保持不变。

## 验证

[独立 SDK 测试](../scripts/ci/check_install_consumer.py)会检查首页程序与源码一致，在单独的 CMake 项目中编译它，并用本机服务端校验输出。[回环测试](../modules/client/tests/fetch_peer.cpp)覆盖真实收发、拒绝不可信 CA、连接复用和释放；[同机对照](PERFORMANCE.md)记录测量条件与结果。
