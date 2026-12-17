# modules/http — HTTP/1.1

本模块只依赖 `modules/core` 的流概念，不引用具体套接字类型。同一套解析器可用于 TCP、TLS 和测试中的内存缓冲区；分层检查会强制执行这一约束。

| 接口 | 职责 |
| --- | --- |
| `RequestParser` | 增量解析请求，按 `decide_framing` 判定报文边界 |
| `write_response_head` / `write_chunk` / `write_last_chunk` | 序列化并决定分帧方式；调用方自行传入 `Content-Length` 或 `Transfer-Encoding` 时直接报错，不静默丢弃 |
| `ResponseWriter`、`serve_connection` | 驱动单连接请求循环，支持连接复用和流水线 |
| `Limits`、`ServerOptions` | 默认启用保守限额 |
| `grammar.hpp` | 解析和序列化共用 RFC 9110 字符类与列表拆分规则，避免两份 `tchar` 表产生分歧 |

<a id="rules-this-module-actually-follows"></a>

## 报文边界与限额

为防止不同实现对报文结束位置判断不一而引发请求走私，以下输入一律拒绝：

- `Content-Length` 与 `Transfer-Encoding` 冲突；`chunked` 重复或不在末尾。
- 冒号前有空白、使用旧式折行、字段名包含非 `tchar` 字符。
- 应为 CRLF 处只有 LF，或其他位置出现 CR。

默认限制首部数量、首部和起始行大小、正文大小、分块大小及分块扩展长度。需要更大限额时显式配置。

<a id="not-here-and-why"></a>

## 应用负责的策略

路由与静态文件策略由应用决定。`tiny_file_server` 仅演示流式下载和显式启用的上传，不提供生产环境的文件服务策略。

<a id="streaming-clients-and-verification"></a>

## 流式传输、客户端与验证

- **服务端**：`RequestBodyReader` 流式读取请求，也可继续使用缓冲式处理器。`ResponseWriter` 支持定长响应、分块传输和显式结束；HTTP/1.0 流式响应以关闭连接标记结束。
- **客户端**：`ClientConnection` 解析响应，支持流式上传、`Expect: 100-continue` 和上传期间并发处理提前到达的响应。独立的客户端模块负责组合协议、传输层与连接池。
- **协议边界**：HTTP/2、HTTP/3 是独立可选模块，仅通过 `http_common` 共享字段定义，不引入 HTTP/1 连接机制。
- **超时**：`ServerOptions::idle_timeout`、`ServerOptions::request_timeout`、`ClientOptions::request_timeout` 均默认 60 秒，显式设为零可关闭对应时限。为大文件或慢速传输放宽报文限额时，也要调整请求超时。
- **取消**：上传源可接收 `OperationOptions`，取得本次交换的停止令牌和绝对截止时间。服务端处理器可用第四个参数接收同一组选项，也可从 `writer.operation_options()` 获取。异步回调应继续传递选项；忽略取消的回调无法被强制停止。旧回调签名仍受支持。

CI 对请求和响应解析器做模糊测试，并用独立的 curl 检查 HTTP/1 示例服务器。这些检查不能代替构造输入与生命周期回归测试，结果只适用于实测修订版和配置。
