<a id="changelog"></a>

# 版本记录

版本来源、兼容策略和接入方法见[发布指南](docs/RELEASES.md)。下列标题只记载历史，不另行定义当前构建版本。

## [1.7.0] - 2026-12-30

### 新增

- 发布预编译产物包：macOS、iOS 真机、iOS 模拟器、Android、Linux、Windows（MSVC 与 MinGW UCRT64），每个包含 Mira 全部组件及其 OpenSSL、zlib、nghttp2、nghttp3、ngtcp2。使用方在依赖锁中写入 `"packages": "packages.json"` 即可使用；编译器、选项或版本不符时照常编译源码。见[使用产物包](docs/dependencies.md#packages)。
- Windows 客户端未指定 `ca_file` 时读取系统根证书，跳过仅限代码签名等用途及被系统列为不信任的证书。此前默认没有任何信任锚，公网 HTTPS 一律校验失败。链构建与吊销检查仍由 OpenSSL 执行。

### 修复

- 随配方构建的 OpenSSL 以系统的 `/etc/ssl` 为默认信任目录，不再指向构建机上的私有路径；macOS 与 Linux 不设 `SSL_CERT_FILE` 也能校验公网证书。`SSL_CERT_FILE` 和 `SSL_CERT_DIR` 仍优先生效。
- TLS 与 QUIC 静态库不再内嵌构建机的源码路径。
- MSVC 下随配方构建的 nghttp2 改用所选运行库。此前它固定为 `/MT`，链接 HTTP/2 的程序会混入两套 C 运行库（LNK4098）。
- iOS 与 Android 交叉编译能直接找到锁定的 OpenSSL 等依赖，无需逐个指定路径。

### 变更

- 锁定 OpenSSL 4.1.1（含多项安全修复）与 ngtcp2 1.27.1。构建工具为 ForgeDeps 0.5.0、ForgeRecipes 0.2.0。
- CI 只构建 Release；内存、线程检测和模糊测试改用 RelWithDebInfo。

## [1.6.0] - 2026-12-17

- 为 HTTP/1.1 的 `HttpClient` 和 `HttpsClient` 增加 `get`、`request`、`stream`。一次请求使用同一个取消令牌和截止时间；只回收完整读完的可复用连接。默认不重试、不自动跟随重定向。
- `stream` 支持同步或协程接收器，按块处理并等待消费完成；`get` 与 `request` 返回拥有正文的结果。两种方式都可单独设置响应字节上限，原有会话接口仍可用。
- 修正 `request_with_redirects` 在未配置 `RequestState` 时漏检客户端与初始协议不一致的问题。声明了协议的客户端在解析和建连前就拒绝不匹配的请求。
- 用独立项目接入已安装的 SDK，验证获取 HTTP 连接前已取消或截止时间已过的情况。无需 TLS 或网络，核对错误类型，并确认未调用解析器、未保留连接、事件循环没有未完成工作。
- 在安装包上实际运行 HTTP 与 HTTPS 回环测试，覆盖证书拒绝、请求体所有权、连接复用、累计大小限制、取消、超时、截断和错误恢复。新增[完整示例](examples/fetch.cpp)及[同机性能对照](docs/PERFORMANCE.md)。

## [1.5.0] - 2026-12-15

<a id="added"></a>

### 新增

- 共享连接预算耗尽时，回收该客户端持有的最早进入空闲状态的连接。将 `evict_fresh_idle` 设为 `false` 可限制为仅回收已过期连接。绝不驱逐使用中的租约。

<a id="changed"></a>

### 变更

- 解析器缓存按完整查询和过期时间建立索引，保留 LRU 顺序、正负缓存期限与显式失效机制。
- POSIX 与 Windows 均从专用队列排空已取消操作。
- 延后整理部分读取的 HTTP/2 CONNECT 正文；跟踪保留的 HTTP/3 输出块，无需扫描所有流。
- 验证已安装 SDK 的使用方时，沿用构建 SDK 的单配置构建类型，包括未指定配置名称的构建。

## [1.4.0] - 2026-11-30

<a id="changed-1"></a>

### 变更

- 沿用 Aria 的 ForgeDeps 布局。锁文件从 `scripts/protocol-dependencies.json` 移至根目录 `dependencies.json`，模块选择从 `scripts/ci/protocol_config.py` 移至 `scripts/dependency_config.py`，由 `scripts/dependencies.py`（`resolve` / `update`）维护。`docs/PROTOCOL-DEPENDENCIES.md` 更名为 `docs/dependencies.md`。
- CMake 接受 `MIRA_DEP_<NAME>_VERSION`、`MIRA_PIN_<NAME>_SOURCE_DIR`、`MIRA_DEPENDENCIES_FILE`、`MIRA_DEPENDENCIES_OFFLINE` 和 `FORGEDEPS_CMAKE_DIR`。覆盖值解析到构建目录，不改锁文件。`MIRA_DEPENDENCY_CONFIGURATION` 更名为 `MIRA_DEPENDENCIES_CONFIGURATION`，旧名仍可用并提示弃用。`scripts/build.py deps` 校验锁文件。
- 锁定当时最新的 OpenSSL 4.1.0、zlib 1.4、ngtcp2 1.26.0，以及维护分支 nghttp2 1.71.0-mira.1、nghttp3 1.19.0-mira.1（上游 1.71.0 / 1.19.0 加 CONNECT 2xx 隧道修复）。构建工具为 ForgeDeps 0.4.13、ForgeRecipes 0.1.11。
- TLS 模块及测试使用 OpenSSL 4.1 构建时无弃用警告，`MIRA_WARNINGS_AS_ERRORS` 仍可用，继续支持 OpenSSL 3.x。Windows 上 `OpenSSL::Crypto` 额外链接 `bcrypt`，这是 OpenSSL 4.1 静态 libcrypto 所需、MinGW 不自动添加的依赖。

<a id="fixed"></a>

### 修复

- `run_autobahn.py` 将官方工具 PyPy GC 的新生代区固定为 4 MB（仍可用 `PYPY_GC_NURSERY` 覆盖），记入 `summary.json`。PyPy 原按上报的 CPU 缓存估算该区大小，Intel Xeon 6 运行器上报 480 MB，得到 240 MB 的新生代区，工具内存涨至约 15 GB 后因内存不足被终止（退出码 137），所有用例缺失。原因不在 Mira。

## [1.3.0] - 2026-11-25

<a id="fixed-1"></a>

### 修复

- MQTT `Client`、`ws::ByteStream`、`observe()` 不再比较 `std::uncaught_exceptions()` 来判断操作是否抛出异常。此前在无关栈展开过程中恢复的正常返回被误记为异常，导致 MQTT/ByteStream 判定连接失败。现各操作自行记录正常退出，或捕获并重抛自身异常。
- WebSocket 自动回复受背压阻塞后，等待中的 `send()` 从事件循环继续，而非在读取方的 `read_frame()` 内恢复，避免 `send()` 后的调用方代码仍占用读方向。没有事件循环时，有界 `send()` 遇自动回复会先等待，再应用停止令牌与截止时间，不再因时序差异返回 `not_supported`。
- 缓冲式 HTTP/1 服务端在请求正文内存不足时先释放部分正文再响应。若连响应都无法分配，直接关闭连接，不让 `std::bad_alloc` 逃逸。
- `run_until_complete` 的终止诊断包含原定延迟至根任务结束才传播的投递回调错误。
- `Buffer` 只有已提交字节可读。消费可读前缀不会使尚未提交的可写视图失效，重复读取复用存储。
- HTTP 服务端允许请求行前有一个 CRLF。响应分帧仍严格执行，包括既有的 1xx 与 204 规则。
- WebSocket 升级按块读取，保留与握手一起到达的首帧字节。帧载荷随接收数据增长，按整片执行掩码操作。
- HTTP/1 和 WebSocket 清理操作时区分自身异常与恢复线程上无关的栈展开。
- `schedule_on(EventLoop&)` 能感知循环销毁，不执行被放弃的普通投递回调。`run_until_complete` 等根任务结束后再传播投递回调的异常。POSIX 排空后重置唤醒合并状态。
- 缓冲式 HTTP/1 服务端按声明的 Content-Length 预留请求正文时，最多预留 1 MiB。此前 `max_body_size` 很大或不限时，单个首部就能在正文到达前分配数 GB，导致 `std::length_error` / `std::bad_alloc` 逃出 `serve_connection` 并停止 `tcp::serve`。现缓冲正文时分配失败会回复 413/500 并关闭连接。
- `request_with_redirects` 与 curl、浏览器一致，只用 `max_redirects` 限制链长，不再拒绝重访 URL。同一 URL 的 POST → 303 → GET（Post/Redirect/Get）和设置 Cookie 的重新认证跳转可以完成，循环仍以 `limit_exceeded` 结束。
- `MultiplexClient` 淘汰无法再开流的连接（对端 GOAWAY、传输失败、应用异常后停止），下次请求重新拨号，不再让该源后续请求全部失败。失效源也不再占满配额阻塞其他源。GOAWAY 前获准的流在原会话完成，关闭仍停止并汇合全部会话。`Http2Connection` 和 `Http3Connection` 导出 `usable()`。
- WebSocket 自动 Pong 或 Close 受背压阻塞时，应用 `send()` 等待该帧，而非返回 `invalid_argument`。Pong 仍被阻塞时，排队发送可在循环线程超时或取消，不中断回复。无 `event_loop()` 的自定义流可把循环传给 `ws::Connection` 以支持有界等待。仍拒绝两个应用写入方并发写入。
- nghttp2 不来自 ForgeDeps 配方依赖图时配置失败。

<a id="changed-2"></a>

### 变更

- 文档明确 `schedule_on(EventLoop&)` 的跳转仍在队列中而循环被销毁时，会抛出 `std::system_error`（`Errc::cancelled`）。关闭期间等待跳转的代码须处理该异常。

<a id="performance"></a>

### 性能

- 循环线程自行提交的工作（post、yield/sleep 计时器、截止时间、取消）不再写入自唤醒管道。Apple 平台零超时轮询改用带 `KEVENT_FLAG_IMMEDIATE` 的 `kevent64`（零 timespec 在该平台耗时 12–20 微秒）。macOS 同线程 `yield()` 和从投递到恢复的速度约为原来的 2.5 倍，耗时从约 1.4 微秒降至 0.55 微秒。

## [1.2.1] - 2026-10-27

- 通过共享 ForgeDeps 产物库和外部 ForgeRecipes 构建可选协议依赖，覆盖锁定的 OpenSSL 和已安装 SDK。
- 构建、测试及独立 HTTP/3 curl 互操作期间保持依赖代次不变，应用源码与依赖产物分开存放。
- 支持 OpenSSL 4 证书 API，保留 OpenSSL 3.5 的 QUIC 支持。
- 在断言连接池应终止进程前先启动 HTTP/3 放弃请求探针，使多路复用回归观察到实际挂起的请求，修复 MinGW 超时。
- 从配方包读取锁定的许可原文，限制容器内 Sanitizer 构建并行度。在当时最新的稳定工具链上跑完整矩阵：GCC 16、Clang 23、VS 2026、Xcode 27、NDK r30、Python 3.14。

## [1.2.0] - 2026-10-26

<a id="added-1"></a>

### 新增

- 显式文件传输策略、原生/复制字节统计与有界回退，支持 Linux/macOS sendfile 和 Windows TransmitFile。
- 可选 TCP TLS 1.3 早期数据，显式声明可安全重放，并用独立 OpenSSL 检查接受与拒绝路径。
- 显式 HTTP 客户端 Cookie 和缓存状态、MQTT 出站主题别名、可选的本地验证 DNSSEC 查询。
- 维护版 nghttp2/nghttp3 支持成功的 CONNECT 204 隧道。按能力启用以兼容上游安装。测试覆盖双向 DATA、WebSocket 协商、半关闭和独立 aioquic。
- 共享 AriaDeps 0.3.0 依赖工具，锁定不可变的维护分支源码。

<a id="fixed-2"></a>

### 修复

- 异步获取密钥和证明期间扣减 DNSSEC 证据的 TTL。
- 验证挂起传输的取消、截止时间、截断和超过 4 GiB 的文件，保持测试插桩下共享库仍可构建。
- 避免 Windows Cookie 到期日历计算溢出和 MQTT 窄化警告。
- Windows TLS 互操作改为同步、逐字节精确检查。对中止的测试套接字分类，不放宽应用数据断言。
- 先应用 CONNECT 隧道语义，再处理普通无正文响应规则；失败的 CONNECT 响应仍正常校验 Content-Length。

README 和路线图仍明确列出真机验证以及 Linux io_uring、splice、MSG_ZEROCOPY 的限制。模拟器结果不代表真机验收。

## [1.1.1] - 2026-10-08

<a id="fixed-3"></a>

### 修复

- 恢复协议依赖迁移契约，包括源码锁定、配置、OpenSSL/工具链选择、静态库选项与声明。
- 锁定共享 AriaDeps 包，CI 覆盖离线构建、验证后复用及 Windows Python 安装。
- 与响应解析一致，HTTP/1 请求尾部字段拒绝分帧、路由和连接控制字段。缓冲和流式连接遇非法尾部字段后均停止分发流水线请求。
- 生成 `Expect: 100-continue` 字段时先检查单行首部上限，再修改序列化输出。

## [1.1.0] - 2026-10-07

<a id="added-2"></a>

### 新增

- 可选 H2/H3 结构化会话驱动，输入输出独立推进、单流取消、有界多请求客户端会话和双工扩展 CONNECT。按源管理的 H2/TLS 与 H3 客户端池显式限制源与活动请求数，关闭时汇合，不重试业务请求。旧调用方提供的驱动仍遵守独占契约。
- TLS 按名称选择证书，支持不可变代次快照、服务端原子重载、组合 mTLS/多 ALPN 策略及失败即拒绝的本地 CRL 检查。服务端 OCSP 装订发布调用方提供的 DER 响应；客户端按请求或要求策略严格验证签名、签发者/序列号绑定、有效期和状态，核对原始 CertificateStatus 与 OpenSSL 重新编码结果。
- 显式系统解析器策略缓存、在途查询合并、独立取消和缓存失效，以及独立的异步 DNS UDP/TCP 交换。
- UDP ASM 组播，按平台明确支持的包元数据和源选择。
- QUIC 可配置 PMTUD、包大小上限、拥塞控制；提供有界 RFC 9221 DATAGRAM 接收队列、qlog 接收器和连接统计。可选有界共享防重放存储拒绝重复早期报文，容量不足或存储失败即拒绝。分布式防重放策略由应用负责。
- MQTT 有界版本化会话检查点，绑定代理作用域、客户端和版本，处理过期。客户端有未交付事件时拒绝生成检查点。二进制 WebSocket 字节流可与 MQTT 客户端组合。
- SOCKS5 BIND 双响应协商、UDP ASSOCIATE、严格无分片 UDP 编解码，以及显式监控 TCP 的自管 UDP 关联。
- 可选操作观察、流装饰器、跨循环计数器与定长延迟直方图；定向 ThreadSanitizer 作业，独立 aioquic H3、早期数据接受/拒绝与 WebSocket 扩展 CONNECT 验证。
- 与协议无关的多路复用 DoH 映射。
- 可选 libuv TCP 对照基准与针对特定版本的较长故障稳定性测试。不能据此给出普适的跨库性能排名。

<a id="fixed-4"></a>

### 修复

- 修正 Android NDK bionic 的 ifindex 符号差异及 MSVC 异构 optional 比较，在 `-Wsign-conversion` 和 MSVC `/WX` 下无警告构建。
- MQTT 已缓冲的完成标识符保留至对应事件被消费。恢复过期通知不再阻塞仅有一个槽位的 CONNACK 握手。
- H2/H3 隧道消费输入不受输出刷出阻塞影响。
- 避免重复引入的 Apple SDK C 头文件优先于独立 libc++。

验证仅适用于对应修订版和配置。该开发条目本身不代表另有新发行版；移动端、广域网及不支持的平台扩展仍是明确的验收边界。

## [1.0.0] — 2026-09-30

本版包括下述开发工作与[九月审计修复](docs/AUDIT-2026-09-30.md)。此前开发里程碑只作历史记录，并未单独发布。

<a id="added-3"></a>

### 新增

- 可选经验证的 QUIC 迁移和 NAT 重绑定，输入输出带路径。默认仍固定对端。客户端发起迁移和分发器更新对端时使用 ngtcp2 路径验证，不能仅凭持有 CID 获准。
- 有界内存 QUIC `SessionCache` 与显式共享的 `ServerContext` 票据域。原始 QUIC 0-RTT 要求 `EarlyDataPolicy::replay_safe` 和 `open_early_stream` / `write_early`，不保证防重放。被拒的早期数据不会在 QUIC 层自动重放。
- 可选 H2/H3 扩展 CONNECT，按实际对端 SETTINGS 启用，校验 `:protocol` 并限制隧道 I/O。`ConnectStream` 借用驱动，串行推进和刷出连接并遵守取消/时限，每个适配器同时只允许一项操作。获准的隧道可组合 WebSocket 字段协商、子协议、permessage-deflate，无需 HTTP/1 升级。当时锁定的引擎把 204 当作无正文，204 隧道明确返回 `not_supported`。
- `tcp::dial` 对去重且按地址族交错的候选端点错时启动竞争，限制尝试数和并行度，共用一个截止时间，取消并汇合未胜出的任务。系统解析仍由有界 getaddrinfo 工作线程完成，不是独立异步 A/AAAA 查询。
- HTTP/1 `begin` / `send_body` / `finish` 支持定长或分块流式上传，单次交换共用预算，先发后收。
- HTTP/1 双工 `ClientConnection::exchange` 拉取正文上传，同时解析 1xx 和最终响应首部。启用 `Expect: 100-continue` 时，收到 100、最终响应（`skipped`）或达到 `continue_timeout` 前不发送正文。提前拒绝（≥ 300 或关闭）时停止发送剩余正文（`interrupted`）；提前到达的保活 2xx 允许传完。提前响应不会取消在途写。`serve_connection` 对缓冲处理器立即回应 100-continue，对流式处理器在首次读取时回应；拒绝正文时直接关闭而不排空，未知期望返回 417。
- HTTP/3 两端支持 0-RTT（`EarlyDataPolicy::replay_safe`）。客户端持票据即可 `early_ready()`，以默认 SETTINGS 用 0-RTT 发送完整正文的 GET/HEAD/OPTIONS。其他请求等待 1-RTT（由 `http3::Connection::request` 驱动握手）。早期请求被拒后，在握手结束时沿用原流 ID 重提。接受 0-RTT 的服务端用 0.5-RTT 响应，以 `Event::early_data` 标识早期请求；不安全的早期请求返回 `425 Too Early`，不交给应用。`ServerContext` 固定的 `quic::Options::early_data_context` 必须等于 `http3::early_data_context(limits)`，令每个票据域绑定相同 SETTINGS。测试覆盖一次往返完成、透明处理拒绝、手工客户端触发 425 和绑定失败。当时尚无防重放存储。
- `Mira::socks` 在任意有界流上为客户端和代理提供 RFC 1928 CONNECT、RFC 1929 密码认证。按精确长度读取，停在隧道首字节，严格处理地址并返回类型化响应错误。`client::dial_via_socks5` 在同一时限内组合 `tcp::dial`，绝不在本地解析目标域名。
- `Mira::dns` 实现 RFC 1035/6891 编解码，压缩指针严格后向，分配前限制名称和计数，支持常见类型化记录、带 RFC 8467 填充的 EDNS(0)、双向 RFC 8484 DoH GET/POST 映射，以及 TCP 或 TLS 上的 HTTP/1 `doh::query`。
- `Mira::mqtt` 为两种角色提供 MQTT 3.1.1 和 5.0 全包型编解码，严格检查标志、最短长度、UTF-8、主题语法、原因码和 5.0 逐包属性表。无套接字客户端 `Session` 支持 QoS 1/2、CONNACK 限制、入站主题别名、保活监控、增强 AUTH、按序恢复 DUP/PUBREL 或报告 `discarded`。双工 `Client<Stream>` 用定时写安全地在 TLS 上保活。`mira_mqtt_client` 与独立 Python 代理及 mosquitto 互操作。CI 必跑 mosquitto 用例并对编解码器做模糊测试。
- 独立的 `Mira::client` 和可选 `Mira::client_tls` 分别组合自管 HTTP/1 与 HTTPS 连接池。归一化的源和客户端/TLS 配置实例彼此隔离。回收须满足响应已排空且可复用、没有保留的会话任务。不自动重放业务请求。
- 线程安全的共享 `ResourceBudget`，有界应用准入 `try_post` / `BoundedExecutor`，以及使用独立线程所属循环的 `LoopGroup`，限制排队和未完成的根任务。可靠续体投递 `post` 单独保留，记账配额不是分配器或进程 RSS 上限。
- TCP 服务端支持停止准入、宽限排空、协作取消和汇合，处理器有独立截止时间。TLS/ALPN 托管服务示例限制握手，显式分派 H1/H2，拒绝缺失或未知 ALPN。
- Windows 独立 H3/MinGW 验证入口及 iOS 真机冒烟测试骨架；验证范围见下文。
- 区分大小写的 WebSocket 子协议协商、强制选择策略和已协商协议访问器。
- 可选 RFC7692 permessage-deflate，支持有界原始 zlib 编解码、分方向上下文复用与窗口协商、分片 UTF-8 校验、解压上限、WSS 双工覆盖和独立 Python zlib 对端。发送窗口位数 9–15，接收 8–15；ws 开始链接 zlib。
- 覆盖压缩的模糊测试、安装版 zlib 依赖隔离检查及官方 Autobahn 完整 `--compression` 模式。一致性以生成报告为准，不沿用此前无压缩计数。
- 可选无状态 QUIC Retry 准入，含 ngtcp2 AEAD 令牌、源地址绑定、严格过期、服务级密钥轮换和有界回复限流。
- 强制 Retry 的 HTTP/3 多客户端示例；独立 curl 在真实 UDP 上观察 Retry；带种子和限额的故障与频繁建连测试，提供 JSON 内容、公平性、资源排空和 RSS 采样证据。
- Windows MSVC QUIC/HTTP3 运行覆盖、锁定的多配置依赖构建、安装包静态库依赖传播。
- TLS 与 WSS 在同一事件循环双工收发，各请求有独立截止计时器。取消使会话永久失效，不做不安全的底层重试。TLS `Stream::create` 改为要求首个参数是 `EventLoop&`。
- QUIC 关闭和排空阶段的有界墓碑记录保留全部已签发 CID 达 3 个 PTO。按节奏重发由输入触发的关闭包，共享缓存记账。
- 官方 Autobahn 25.10.1 覆盖两端与压缩。`d3424f0` 每个角色执行 517 例（514 OK + 3 INFORMATIONAL），共 1,034 例（1,028 OK + 6 INFORMATIONAL）。失败、NON-STRICT、缺失与排除均为零。只对该实测修订版替代此前无压缩基线，后续修改须重新出具报告。
- WebSocket 分帧与握手 libFuzzer 测试程序；一致性报告检查和跨平台锁定依赖解压均有回归覆盖。
- 单端口按 CID 路由的 QUIC/H3 分发器、有界准入与资源预留、共享载荷预算、多客户端运行测试和示例。
- H2/H3 增量请求与响应正文，含有界分块队列、延后及恢复输出、H3 在 ACK 前后的安全生命周期和流公平性测试。
- 可选 RFC6455 WebSocket/WSS、安全掩码与握手原语、分帧与 UTF-8 反例、独立 Python 互操作及 TCP 双工。
- 可共享的 RAII 资源预算、有界连接租约、仅建连阶段的重连策略、带准入控制的 TCP 服务与协作关闭。
- SSE 续传示例、POSIX 文件系统本地流，以及报告吞吐量、延迟分位数和服务端实测 RSS 的真实套接字基准。

<a id="fixed-5"></a>

### 修复

- 结构化任务回收及事件循环关闭在取消、重入和分配失败时保护协程与续体生命周期。
- 循环中立即完成的任务即使在 GCC Debug 下也只用常量原生栈，所等待任务切换线程时同步完成状态。
- IOCP 关闭复用分发缓冲，避免 MSVC Debug STL 为空 vector 分配容器代理。分配失败测试直接输出致命诊断，不等待 CRT 对话框。
- HTTP 上传、DoH 和 MQTT 保留终止错误，安全释放响应或流的所有权。DoH 从 DNS TTL 扣除 HTTP 缓存已用时间。
- 协议解析器、事件队列和缓冲区在分配前检查限额。修正 WebSocket 终态处理与 QUIC/H3 握手测试驱动。
- 安装版本从 CMake 派生，检查主版本源码兼容性，以及精确版本与头文件是否一致。CI 测试代码在 MSVC 警告视为错误时干净编译。
- 协议依赖构建把 MSVC 编译器 PDB 保存在已安装静态库旁，避免清理临时目录时丢失调试信息。
- 协议依赖打包保留嵌入版权与许可声明，包括 sfparse、其 UTF-8 DFA、PCG 及 Chromium 窗口过滤器。SDK 将第三方许可清单与 Mira 的 MIT 许可一并安装。
- QUIC 会话票据改为绑定实际加载的 CA 信任材料（含 X509 AUX 信任/拒绝用途和 CRL），不只看文件路径。同路径替换 CA 后不再恢复旧会话或启用 0-RTT。直接对已加载的信任库计算指纹，避免分开计算哈希与加载路径产生竞态。默认系统信任可能按需加载来源，因此不存储或恢复票据，仍执行完整证书验证。
- 增量 UTF-8 校验发现不可能合法的文本前缀立即拒绝，不等待帧或分片消息剩余部分。
- 事件循环注册计时器和截止时间遇分配失败会回滚全部部分注册的操作，IOCP accept 也释放待处理的套接字。
- HTTP/2 TLS 测试在完成 TCP 关闭前先消费 close_notify，防止未读密文让成功响应变成连接重置。
- QUIC 轮转双向流输出，避免高 ID 流饥饿。
- 验证安装使用方时，多配置生成器仅使用实际安装的配置，包括 vcpkg 的配置映射。

<a id="verification-boundaries"></a>

### 验证边界

- 审计验证和限制见[审计记录](docs/AUDIT-2026-09-30.md)。下列测量是历史开发基线。发布 CI 与归档校验值见对应发行页。
- 2026-09-28 最终源码含信任域绑定票据缓存：本地 AppleClang Release、GCC 和 ASan+UBSan 各通过 85/85；安装使用方和依赖隔离检查通过。macOS 未运行 LeakSanitizer。远程 `d3424f0` CI 通过 17/17。后续结果见审计和发行记录。
- 当时 `ws.connect_network` 在同库两端的真实网络上通过 4 种场景：TCP 上 H2、UDP 上 H3，各测压缩开关。已移除首批 Initial 丢包设置，不证明 PTO 恢复或独立扩展 CONNECT 互操作。
- `build/all-main/sustained-600.json`：H3 真实 UDP 回环长稳 600 秒，请求 13,548/13,548，慢响应交叠期间完成 10,161 条短流。结束时连接、路由、墓碑、排队字节及预留载荷字节均归零。仅单机证据，不代表跨主机、广域网或 RSS 上限。
- 托管审计复查通过 Windows MSVC 独立 HTTP/3 curl 和 Retry 检查、MinGW H2/H3 运行及独立 curl 测试。MinGW 不自行从锁定源码构建 curl。iOS 宿主机冒烟与未签名交叉编译通过，真机执行缺少签名配置。Android 真机和跨主机验证当时没有证据。

<a id="050--2026-09-28-development-milestone"></a>

## [0.5.0] — 2026-09-28（开发里程碑）

<a id="added-4"></a>

### 新增

- 可运行的 TCP、UDP、HTTP/1.1、HTTP/2、HTTP/3 客户端和服务端配对示例。冒烟测试覆盖保活、并发流、零字节数据报、连接被拒和截止时间。H3 示例须显式提供证书。
- HTTP/3 `receive_events()` 用有界连接级队列按到达顺序暴露真实请求 ID。重置是错误，不是正常 EOF。对近期已消费的终态重复读取仍得到终态。
- 隔离的已安装 SDK 使用方测试，含必选与可选组件、小写版本头文件、H3 不依赖 H2、QUIC 不依赖 H3。
- 按哈希锁定的独立 HTTP/3 curl 构建脚本和严格 Linux 互操作门槛。其他环境缺少外部客户端时显式记为跳过，不计通过。

<a id="fixed-6"></a>

### 修复

- HTTP/1 分块结束符发现非法前缀立即拒绝，避免等待换行时无限积累数据。
- POSIX 就绪批次中的待处理操作在分发前始终可取消。关闭或复用另一个已就绪描述符不会把旧 I/O 转到新对象。套接字写入局部抑制 SIGPIPE，不修改进程全局处理方式。
- 分散写入跳过末尾空片段，不误报 EOF。
- 端点相等性比较地址族、IP、端口与 IPv6 作用域，不比较操作系统填充、BSD 长度字节或流标签。
- QUIC/H3 在等待下一数据报前处理已到期计时器，区分调用方截止时间与协议计时器，保持对端固定。
- 过载基准正确追加短读结果。可配置读取块大小，单独复现响应分片路径。
- 对解析器实现目标文件加入 libFuzzer 覆盖率插桩，不再只插桩测试程序的翻译单元。

<a id="changed-3"></a>

### 变更

- HTTP 共享字段类型移至无外部依赖的 `Mira::http_common`，HTTP/3 不再要求 nghttp2。H2/H3 字段别名保持源码兼容，但规范命名空间已变；**升级该次版本须重新构建使用方**。
- 包组件改用正确的 `Mira_*` 变量，QUIC 与 H3 分别导出。`mira_h3_server` 现接受端口、证书和密钥路径。

<a id="added-5"></a>

### 新增

- CI 增加 UCRT64 MinGW 作业（GCC 与 OpenSSL 来自 ucrt64 包，运行含 TLS 的全套测试）。0.4.0 只用 MSVC 覆盖 Windows，漏掉两个 MinGW 特有问题：解析器空诊断与 GCC 15 下协程条件表达式停滞。两种工具链各有盲区。

<a id="fixed-7"></a>

### 修复

- Windows 解析器诊断不再为空。不同工具链的 `gai_strerrorA` 行为不一，MinGW 对若干 WSA 错误码（含 `WSATYPE_NOT_FOUND`）返回空字符串。现先回退到 `getaddrinfo` 文档列出的静态错误码表，最后返回原始数值。
- Windows TLS 测试不再在条件运算符两个分支中各写 `co_await` 来选择连接步骤。GCC 15（MinGW）下操作已完成但等待器未恢复，导致每次回环交换都停到超时。普通 `if/else` 在各工具链均能正确生成代码。

## [0.4.0] — 2026-09-27

本版按审计结果加固：持续模糊测试解析器的非法输入，用基准测量事件循环自身开销，用 curl 与各示例服务器做真实互操作，并把基础接口落实为具名、可执行的契约。

<a id="changed-4"></a>

### 变更

- 代码注释、诊断和测试标签统一为英文，方便全球贡献者核对契约。README 保留双语，代码不采用双语。
- `post()` 接受 `mira::move_only_function<void()>`，投递对象无需可复制，可直接投递捕获 `Task` 的可调用对象。各平台共用库内同一实现。Android NDK 声明 `__cpp_lib_move_only_function`，所附 libc++ 却没有该类型，仅按宏选择会导致桌面编译通过、移动端失败。macOS/iOS/Android/Windows CI 发现了此问题。
- `Executor` 概念改为检查 `schedule_on` 实际投递的恢复闭包 `detail::PostedResumption`，而非函数指针。新增 `ExecutorFor<E, F>` 按具体可调用对象检查。
- **分散写入**：流接口新增 `AsyncVectorWriteStream` / `BoundedVectorWriteStream` 和 `writev_all`，由 `EventLoop::writev`（writev(2)/WSASend）及 `tcp::Socket::writev_some` 实现。响应首部与正文一次提交，无需拼接，省掉一次完整正文复制。`writev_all` 每次短写后重建剩余视图，但每次调用只分配一次，不逐轮 malloc。
- 解析出 Content-Length 后预留请求正文大小，一次分配后线性追加，避免 vector 倍增扩容。
- 新增 `Errc::internal`。跨越库边界的异常（如 HTTP 处理器抛出）以 `internal` 报告，不逃出连接循环。`serve_connection` 尚未发送任何内容时回应 500，首部已发时直接断开。
- `quic::Bytes` 定义为 `std::vector<std::byte>`。引擎 accept/receive/write、HTTP/3 request/respond、连接 serve/write 等线上接口统一字节类型。ngtcp2/nghttp3 的 C API 边界只在引擎自身翻译单元中做重解释转换。
- HTTP/2 和 HTTP/3 共用首部列表类型（`http2/headers.hpp`）。HPACK 与 QPACK 压缩的字段段落语义一致，`http3::Header` 改用 `http2::Header`，不再是两个字符串组成的对。限额仍按协议独立管理。
- 数据报契约命名为 `transport::DatagramTransport`（`mira/transport/datagram.hpp`），取代 QUIC 内同形概念。`udp::Socket` 满足该概念，刻意破坏的类型不满足。`transport/tests/test_datagram_concept.cpp` 用编译期断言双向验证。`quic::Connection` 与 `http3::Connection` 改用传输层概念约束。
- `tls::Stream` 有操作在途时销毁会输出诊断并终止，不留下悬空借用状态，与 `Task` 契约一致。
- `http2::Connection` 有操作在途时销毁会输出诊断并中止。同一连接重叠调用 `flush` / `read` / `pump` 返回 `invalid_argument`，不破坏会话。借用契约与 `tls::Stream`、`http::ClientConnection` 一致。
- 复用已解析的 `Request` / `Response` 时保留首部字符串容量。`HeaderMap::clear` 将条目转入有界备用池，`append` 复用，长连接不必为每个请求重新分配全部首部。
- 序列化请求和响应首部时一次预留总大小，避免反复重分配。
- 在 `bench/` 加入进程内基准（通过 `MIRA_BUILD_BENCH` 启用），覆盖 HTTP/1.1 保活小响应与 HTTP/2 并发流。标准运行方式见 `scripts/bench/run.sh`。
- 支持流式请求正文。处理器第三个参数为 `std::span<const std::byte>` 时仍接收完整缓冲正文，其他可调用对象接收 `RequestBodyReader`，运行中分片拉取，上传不再要求正文全部装入内存。两条路径在解析下一个请求前均排空正文或关闭连接，避免保活连接失步。分块正文的尾部字段在最后一次读取后可从读取器获取。
- 新增基准场景：`bench_h1_churn` 测接受连接、交换一次、关闭的完整生命周期；`bench_h1_cancel` 测截止时间和停止令牌的清理开销；`bench_h1_overload` 通过 512 B 读取窗口传输 4 KiB 正文，测量背压成本。
- 在 `fuzz/` 加入 libFuzzer 测试程序（clang，`MIRA_BUILD_FUZZERS` 启用）。以任意分片边界测试请求解析器，种子语料覆盖请求走私形态。Linux CI 运行短时冒烟测试。
- 对响应解析器同样加入 `fuzz_response_parser`，覆盖 1xx 重置循环、HEAD/CONNECT 正文规则及以关闭为边界的分帧。客户端解析不可信服务端字节与服务端解析不可信客户端字节同样需要验证。最小化种子语料 383 个输入，CI 与请求测试一并回放，各限 60 秒。
- 示例新增 `hello_world_server`（最小三步：接受连接、`serve_connection`、`run_until_complete`）和 `tiny_file_server`（双向流式传输：`RequestBodyReader` 上传到磁盘，分块 `send_head_chunked` / `write` / `finish` 下载，另有目录列表、拒绝路径穿越和 MIME 表）。两者都有进程外冒烟测试，文件服务器还用真实 curl 与 Mira 协议栈互操作并逐字节比较。
- 新增 `h2_prior_knowledge_server`（`MIRA_ENABLE_HTTP2=ON` 时构建）。以 TCP 监听器、服务端 `Session` 和每连接 `pump` 演示 HTTP/2。首部到达即响应，流结束后回收（`take_body` / `release`）。测试使用 curl 内的真实 nghttp2，以 HTTP/2 先验模式运行单流和 `--parallel` 并发流。不具备支持 HTTP/2 的 curl 时提示并跳过。
- 新增 `h3_server`（`MIRA_ENABLE_HTTP3=ON` 时构建），使用一个 UDP 套接字、启动时生成的 localhost 证书、`Connection::serve` 完成 QUIC 握手，按到达顺序响应请求流。测试用 curl 原生 QUIC 栈 ngtcp2 + nghttp3，指定 `--http3-only` 和 `--cacert`，端到端验证真实 H3 的 TLS 1.3、ALPN、QPACK 与响应分帧。

<a id="fixed-8"></a>

### 修复

- 明确 `RequestBodyReader::trailers()` 借用连接的解析器：视图随 `serve_connection` 结束失效，或随下一请求改变。需跨请求保留的值必须复制。流式测试自身曾触发该问题，ASan 构建现于连接结束前复制。
- CI 模糊测试改用 libc++。Ubuntu 的 clang 默认搭配缺少 `std::expected` 的系统 libstdc++，导致 `Result<T>` 不可用、全部核心翻译单元编译失败。使用 `-stdlib=libc++` 和 `libc++-dev` 获得完整 C++23 库；测试程序显式包含 `<cstdlib>` 以使用 `std::abort`，不依赖 libc++ 间接引入。
- `bench/CMakeLists.txt` 不再强制依赖 nghttp2。此前只设 `cmake -DMIRA_BUILD_BENCH=ON` 会因 `bench_h2_roundtrip` 无条件链接 `Mira::http2` 而在生成阶段失败。现退回 HTTP/1.1 场景，并提示参考 `scripts/bench/run.sh`。
- QUIC/HTTP/3 驱动循环不再把调用方已过期的截止时间误当成引擎计时器，操作返回 `timed_out`，避免对端静默时循环线程空转。
- 不可逆提交后注册停止回调若分配失败，改为降级注册，不再引发重复恢复。
- 对已移出的 `EventLoop` 执行操作（各后端的 sleep、wait、read、write、accept、connect、yield）返回 `cancelled`，不再解引用空后端。
- POSIX 后端为 `datagrams_` 记账加锁，与其他跨线程提交路径一致。
- `dispatch_depth_` 改为 `std::atomic<int>`，消除关闭诊断自身的数据竞争。
- HTTP 处理器异常不再逃出 `serve_connection`。
- 每版随发行附件提供源码包。v0.1.6 和 v0.3.0 发布时缺少接入示例锁定的归档，文档 URL 返回 404。两版均已补齐，本版同时附带 `Mira-0.4.0.tar.gz`，确保锁定地址发布当天即可用。

## [0.3.0]

<a id="renamed"></a>

### 更名

- 项目由 `continuo` 更名为 **Mira**。导出集、包配置和 CMake 选项同步更名，包括 `MiraConfig.cmake` 和 `MIRA_*` 选项。

## [0.2.0]

初始公开布局：核心协程引擎（任务、作用域、事件循环）、传输层（TCP/UDP）、HTTP/1.1，以及可选 TLS、HTTP/2、HTTP/3 模块。
