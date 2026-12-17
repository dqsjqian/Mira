# Mira 的维护范围与设计决策

**让常见请求容易写对，让复杂连接始终可控。** Mira 是独立的 C++23 网络库。应用可以只链接需要的组件，不必引入界面、AI 服务或 Aria。Mira 管网络，应用负责业务规则、凭据、存储和界面。

## 本轮决定

保留现有的 `EventLoop`、`Task`、`AsyncStream`、连接池和 `Session`。普通请求与按块接收共用这些实现，不新建运行时，不新增强制依赖。现有后端和公开组件以兼容维护为主，不承诺跨版本二进制兼容。新接口是否继续扩展，取决于真实应用能否减少重复代码，以及边界行为能否被自动验证。

| 使用场景 | 选择与理由 |
|---|---|
| 小响应或普通提交 | `get` / `request` 持有请求参数，限制响应字节，读完再回池。由应用判断 HTTP 状态，不替应用重放请求。 |
| 下载或流式事件 | `stream` 等每块数据处理完。HTTP 分块不等于事件，拆包、凭据与过期结果判断留给应用。 |
| 代理、证书策略、自定义协议 | 保留 `ClientConnection` 和 `AsyncStream`。系统代理、原生信任和自定义路由不能被一层固定封装取代。 |
| 消息循环与图形应用 | 网络对象归所属循环管理。跨线程前复制借用的数据，交付给界面前检查操作是否仍然有效。Aria 的 HTTP/REST/SSE 适配器提供服务端能力，不替应用发送请求。 |

完整用法见[客户端指南](CLIENT.md)，组件选择和平台边界见[协议参考](PROTOCOLS.md)。

## 验收依据

- [独立安装包验证](../scripts/ci/check_install_consumer.py)在新工程中通过 `find_package(Mira)` 使用已安装头文件。基础客户端隐藏可选加密依赖；协议不匹配、预取消、过期请求均不应进入解析器或保留连接。
- [HTTP 与 HTTPS 回环](../scripts/ci/check_fetch.py)检查同连接复用、二进制提交、状态码、异步接收器、长度限制、超时、取消、连接中断与恢复。测试服务端独立核对请求顺序和连接编号。可信与不可信的 TLS 测试证书分开验证。另见[连接池测试](../modules/client/tests/test_pool.cpp)和[流式上传](../modules/client/tests/upload_peer.cpp)。
- [性能对照](PERFORMANCE.md)使用同一负载对比旧版会话、新版会话和新版流式入口。分别记录新连接、复用连接、首块正文、取消至释放和预算峰值。不用单机结果推断公网表现，也不把减少几行调用代码换算成生产效率。
- 本地组合需以真实的 Mira 源码或安装包重建使用方，并核对编译和链接来源。分别记录 Release、ASan/UBSan、原生平台、模拟器与真机，不能用本地结果替代对应提交的跨平台 CI。正式发布条件见[发布指南](RELEASES.md)。

## 历史决策及适用条件

以下记录来自 2026-10-25 起的设计评估。历史数据描述当时的测试对象，不是对所有版本的承诺。

### HTTP/3 与默认超时（P1-2、P1-3）

`MIRA_ENABLE_HTTP3` 不再标为实验性，默认仍关闭。历史依据包括独立的 aioquic、curl 和 Linux/macOS/Windows MSVC Retry 互操作，以及 600 秒回环持续运行的 13,548 次成功请求。上游 ossl QUIC TLS 适配器仍有其自身的实验性声明；本库不把单机验证扩展为真实多机、WAN 或反向 Extended CONNECT 结论。

`http::ServerOptions::idle_timeout`、`http::ServerOptions::request_timeout` 与 `http::ClientOptions::request_timeout` 默认 60 秒，原值为零。服务端分别限制请求间空闲期和请求处理期；上面三个配置中的零表示关闭相应时限。单次操作的 `FetchOptions::timeout` 为零则表示立即到期。大文件需分别考虑正文大小和时间预算。

### ABI 与后端（P2-10、P2-2）

同一主版本承诺源码兼容。模板、内联代码和协程帧的二进制布局可能随工具链或头文件变化，每次换 SDK 都要重新编译使用方。稳定的 C ABI、版本化命名空间和 ABI 检查不属于本系列承诺。

Linux 使用 epoll。没有可复现的性能瓶颈时，不加入 `io_uring` 或额外的 liburing 依赖。若重新评估，必须在相同负载下优于 epoll，验证 GCC、Clang、多内核及系统限制下的回退；保持完成式接口、文件描述符生命周期和计时语义。评估范围包括 `io_uring_setup` / `io_uring_enter`、批量提交、内核超时与计时轮的取舍，以及内核版本或 seccomp 不允许时回退到 epoll。SQPOLL 只能显式开启。

### 文件传输（P2-3）

2026-10-26 起，`FileSource`、`tcp::Socket::send_file` 和 `send_buffer` 区分复制、优先原生及强制原生三种策略。Linux/macOS 走 `sendfile`，Windows 走 `TransmitFile`。强制原生不支持时明确拒绝，回退复制只分配有界缓冲。用户空间缓冲当前使用复制，不把原生 API 计数称作零拷贝。

源文件在对端读取完成前须保持不变。文件读取或缺页可能阻塞事件循环。取消不撤回已发送字节，缓冲只能在完成后复用。Windows 运行结果以 IOCP 原生测试为准。Linux 管道 `splice` 和 `MSG_ZEROCOPY` 不在支持范围；重新评估需要验证内核错误队列的完成通知、跨平台字节一致性、回退、取消与大文件实测收益。

### TCP TLS 1.3 早期数据（P2-5）

**状态。** 已接入真实 OpenSSL `SSL_write_early_data` / `SSL_read_early_data`
和 `tls::Engine` / `tls::Stream` 驱动。普通握手保持默认禁用；共享的
`EarlyDataPolicy`、`EarlyDataStatus`、`ReplayStore`、`MemoryReplayStore`
位于 core，QUIC 保留原命名空间别名，不增加 TLS 对 QUIC 的依赖。

**威胁模型与准入。** 早期数据可被攻击者跨连接重放，且没有前向保密。
调用方必须通过 `handshake_early_data(payload, EarlyDataPolicy::replay_safe)`
显式声明整个载荷可安全重放；TLS 不解析 HTTP 方法，HTTP 安全方法也不自动
证明业务无副作用。每次载荷最多 16 KiB。服务器必须同时配置 `replay_safe`
与共享 `ReplayStore`；缺少存储的配置被拒绝。OpenSSL 验证 PSK binder 后，
以协议域、身份/配置代次 scope 和受加密票据保护的随机 32 字节 ID 散列进行
原子 claim。同一票据即使使用新的 ClientHello 也只能接受一次早期数据；
重复、容量满、时钟回拨或存储故障均 fail closed。内置 OpenSSL 反重放缓存
不作为替代品；开启该功能后使用强制的 ReplayStore 准入门。

**票据范围、有效期及轮转。** 默认有效期 1 小时，允许 1 秒至 7 天。
票据携带同一单调纳秒时钟上的绝对到期值，claim 保留至该期限；服务端也设置
OpenSSL session timeout。客户端取本地 timeout、服务端 ticket lifetime hint
与 7 天上限的最小值，并在 resume 及首次发送前复查单调期限。
`SessionTicket` 仅内存、move-only、单次消费，与原客户端 Context 快照和对端
名称绑定，因此也绑定该快照的 CA、ALPN 和验证策略；仅 TLS 1.3 完成握手且
读操作处理 NewSessionTicket 后可取，没有票据返回空 optional 而不消耗额度。
已消费但未收到替换票据时不能再次导出同一票据。`reload_server` 为新建引擎
轮转票据密钥及身份 scope，既有引擎仍保留旧快照。共享 Context 必须保持同一
服务语义与 ALPN 兼容配置，应用语义变化也必须 reload。

**存储与认证边界。** `MemoryReplayStore` 是线程安全、有界、进程内的原子
准入存储，不是分布式防重放。所有同票据域引擎须共享存储；重启后不能恢复旧
票据密钥并配一个空存储。本实现不提供票据密钥/会话导出、跨进程恢复或后台
会话缓存。客户端只有显式 CA 且未配置 mTLS、CRL、OCSP 才允许取票据及发送
早期数据；系统信任路径不参与此功能。服务端早期数据不能与 mTLS/CRL 共用。
这些组合明确拒绝而非关闭证书校验。接收的早期载荷直到完整握手成功才交付应用。

**回退、取消与资源。** 没有兼容票据时载荷仅在 1-RTT 发送；明确拒绝后仅对
本次保留的安全字节在同连接 1-RTT 补发一次。取消、超时、网络错误或认证失败
都终止会话，不自动另连重放。这里的“一次”不是跨连接业务 exactly-once。
早期载荷缓冲按需分配，额外最多预留 16 KiB ResourceBudget，分配或预留失败
不发送/交付早期数据；正常完成/读尽、取消或销毁后释放。普通关闭功能的 TLS
连接保持原有预算，OpenSSL 内部内存仍不计入该预算。

**验收。** Apple Clang 和 GCC 的 C++23 Release 覆盖接受、拒绝/禁用/轮转
回退、同票据重复使用、跨 Context/SNI 隔离、过期、安全配置负例、短密文 I/O、
取消与超时。`tls.early_data.openssl` 实际运行 OpenSSL `s_client` 到 Mira 的
接受/同票据拒绝及 Mira 到 `s_server` 的原生早期数据互操作；原 H3 0-RTT
测试随统一全协议回归继续验收。

### 请求状态、MQTT 与 DNS

- P2-1：`RedirectOptions::state` 显式启用有界 Cookie 与响应缓存，默认关闭。Cookie 只在严格同源范围内匹配，不实现浏览器公共后缀规则。仅缓存明确新鲜、无凭据的 GET/200 响应。清空状态也会使进行中的旧写入失效。
- P2-7：MQTT 5 出站主题别名按连接管理，同时受本地和对端配额限制。输出获准后才发布映射，重连清空；在途记录和检查点保留完整主题用于重建。消息代理与业务事务的恰好一次语义由应用实现。
- P2-6：可选 `MIRA_ENABLE_DNSSEC` 构建 `Mira::dnssec`，使用显式 DS 信任锚和有界查询验证 DNSKEY、DS、RRSIG 链，支持 ECDSA-P256/SHA-256 和 Ed25519，DS 摘要使用 SHA-256。未知算法、证据不足、否定应答证明与通配符展开均按失败处理。未实现完整的递归验证器或 RFC 5011 自动信任锚管理。`Mira::dns` 不依赖 OpenSSL；`transport::system_dns_config` 读取默认服务器快照，系统名称解析仍使用 `Resolver` 和 `getaddrinfo`。

### 平台与互操作边界

2026-10-26 的移动验收对象为 iOS arm64 模拟器和 Android arm64 模拟器，使用 `scripts/ci/run_mobile_tests.py` 运行基础、TCP/UDP、HTTP、TLS、MQTT、H2/H3 和 DNSSEC 测试。宿主机脚本单独统计，Android 环境禁止文件系统 Unix 套接字绑定时按跳过记录，不关闭系统安全策略。

原生 Windows IOCP、Unix-domain 和辅助数据的明确拒绝、链路本地作用域拨号见[架构记录](ARCHITECTURE.md)。P2-9 使用维护版 nghttp2 1.71.0-mira.1 / nghttp3 1.19.0-mira.1 的能力宏实现 CONNECT 204，不改写状态码；缺少对应能力的上游库保留 `not_supported`。详见[依赖维护](dependencies.md)。
