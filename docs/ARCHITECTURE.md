<a id="mira-architecture"></a>

# Mira 架构

<a id="what-this-library-is"></a>

## 库的定位

Mira 是独立的 C++23 协程网络库，由传输核心和构建在其上的协议组成。HTTP 只是其中一个协议族。本文描述所在修订版；版本政策和接入方式见[发布指南](RELEASES.md)。验证结论只适用于明示的修订版和配置。

<a id="design-mandate-2026-09-23-updated-2026-09-28"></a>

### 设计原则（2026-09-23，2026-09-28 更新）

- 以网络需求而非 cpp-httplib 功能清单或某个使用方的接口为准。宿主框架不约束公开接口；破坏源码兼容性的改动遵循发布指南的主版本规则。
- 最低要求为 C++23，`Result<T>` 直接别名到 `std::expected<T, Error>`。不再兼容 C++20，各目标工具链仍须单独验证。
- 明确所有权和结构化任务生命周期，支持取消、截止时间、有界缓冲、背压以及传输与协议组合。跨平台语义一致是验收目标，不表示代码已满足全部要求。
- 用可执行测试、互操作检查和可复现基准验证正确性、易用性、性能与资源上限。其他库仅作对比，不是规范。
- 每个公开发行版都提供带哈希的源码包。Aria、AriaAgent、AriaRead 等下游锁定这些包，不直接复制源码或使用子模块。

<a id="acceptance-criteria-not-a-completeness-score"></a>

## 验收条件与已知边界

类型存在或集成测试通过，不等于生命周期、并发与资源契约全部成立。

| 领域 | 已实现或实测 | 仍需验证或明确的限制 |
|---|---|---|
| 执行与所有权 | 惰性、只移动的 `Task` 支持常量栈内联完成循环；单线程 `TaskScope`；可靠续体投递与有界应用准入分离；`LoopGroup` 拥有绑定各自线程的独立事件循环和有界根任务 | 持续验证跨层汇合与排空；已绑定套接字不能跨工作线程迁移；分发期间拒绝销毁循环 |
| 取消与截止时间 | 核心、TCP 和 HTTP 接受 `OperationOptions`；TLS 为各应用请求独立计时，不重新发起底层 I/O；`BoundedStream` 表明可取消；分配失败时回滚注册 | 各后端的完成竞态须有运行证据；IOCP 读取消可能丢字节，连接不可复用；`stop()` 只停止驱动循环，不取消 I/O |
| 传输与组合 | TCP、UDP 和本地流使用完成式接口；`DatagramTransport` 一致性断言；按地址族交错的有界 `tcp::dial`；独立组合的 HTTP/HTTPS 连接池和可优雅排空的 TCP 服务 | 各后端的销毁过程须单独验证；系统 DNS 路径使用有界 getaddrinfo，不是独立异步解析 A/AAAA |
| 协议与数据流 | HTTP/1.1 解析、序列化和连接循环，缓冲或流式请求正文（`RequestBodyReader`）、分块尾部字段、连接排空、`Expect: 100-continue` 与双工提前响应；CI 对请求和响应解析器做模糊测试，另有下述互操作检查 | 协议一致性、慢消费方背压上限和总体内存上限仍须实测 |
| 安全与健壮性 | 取消即终止的双工 TLS、有界解析、共享记账预算、HTTP/WS/SOCKS/DNS/MQTT 模糊测试、可选的已验证 QUIC 路径、显式可安全重放的原始 QUIC 早期数据、HTTP/3 0-RTT 票据域绑定 SETTINGS，不安全的早期请求自动返回 425 | 不保证完全防重放或进程 RSS 上限；仍缺更长的资源耗尽测试与真机 TLS 证据 |
| 工程验证 | 桌面 CI、含压缩用例的 Autobahn 报告、Sanitizer 测试、Windows MSVC 独立 HTTP/3 curl 与 Retry、MinGW H2/H3 运行测试；2026-10-26 在 Windows 原生 MSVC VS2026 和 UCRT64 MinGW GCC 16 运行 Release 基础及全协议套件。逐版结果见[审计记录](AUDIT-2026-09-30.md) | 缺少 iOS 签名真机、Android 真机及跨主机/广域网证据；本地长稳测试只对应记录的快照；不承诺 ABI 稳定 |

进程外 curl 分别连接 HTTP/1.1 文件服务器、`examples/h2_prior_knowledge_server`（真实 nghttp2，先验模式，含并发流）和 `examples/h3_server`（原生 QUIC，ngtcp2 + nghttp3）。SOCKS5 与 DoH 使用 curl 和独立 Python 对端，MQTT 3.1.1/5.0 使用独立 Python 代理及 mosquitto。

拒绝歧义或畸形输入是协议正确性的一部分。例如 HTTP 解析器拒绝冲突的 `Content-Length`/`Transfer-Encoding`，但解析器限额无法约束所有队列、任务树或整条连接的内存；必须端到端定义并测量这些上限。

<a id="the-decision-everything-else-follows-from-completion-not-readiness"></a>

## 跨平台接口以完成为准，而非就绪

| 后端 | 模型 | 语义 |
|---|---|---|
| kqueue（macOS、iOS、BSD） | **reactor** | 句柄就绪后，调用方再读取 |
| epoll（Linux、Android） | **reactor** | 同上 |
| IOCP（Windows） | **proactor** | 先提交读取，完成后收到通知 |

IOCP 不回答句柄是否就绪，无法忠实模拟 `wait_readable(fd)`。完成式 `read(handle, buffer)` 则可直接映射到 IOCP 的提交与完成；在 POSIX 上先尝试系统调用，遇到 `EAGAIN` 再等待就绪并重试。取消、关闭与缓冲区生命周期须按后端分别处理。

因此所有平台统一使用完成式接口。就绪通知是 POSIX 后端的实现细节。未来的 io_uring 等后端还须满足同一组所有权、取消与完成契约，接口外形一致不足以证明可替换。

```cpp
std::size_t n = (co_await loop.read(handle, buffer)).value();   // all platforms
```

为接入其他库持有的描述符，`#if MIRA_HAS_READINESS_API` 下仍提供 `wait_readable` / `wait_writable`。调用它们的代码在 Windows 上不能编译，避免以悄然改变语义的方式模拟就绪。

<a id="http11-as-the-first-protocol-exercise"></a>

## 从 HTTP/1.1 验证传输核心

HTTP/1.1 用于验证增量解析、部分读写、连接复用与有界请求处理，不限定产品范围。共享 HTTP 语义遵循 RFC 9110，HTTP/1.1 分帧遵循 RFC 9112。HTTP/1.1 的连接和正文分帧不是通用 HTTP 契约。

HTTP/2、HTTP/3 同属第一阶段要求，可选的 nghttp2 与 nghttp3/ngtcp2 引擎各有分帧、多路复用、流控和传输需求。引擎往返测试不能替代传输调度、独立互操作、目标平台执行与资源验证。TLS 测试证明的是组合能力，不能据此推迟核心生命周期和背压工作。

<a id="layering"></a>

## 分层

```
composition       client / client_tls          application drivers
                      │                              │
protocol  HTTP/1.1 · HTTP/2 · WS · SOCKS5      HTTP/3 / QUIC
          DNS/DoH · MQTT
                      │                              │
adapter          optional TLS                  path-aware datagrams
                      │                              │
transport          TCP / local                      UDP
                      └──────────────┬───────────────┘
core       EventLoop · Buffer · Task · TaskScope · Executor · LoopGroup
                              │
backend                kqueue · epoll · IOCP
```

上图表示运行时组合，不是头文件依赖图。

- HTTP/1 和 TLS 使用核心流概念，不依赖 TCP。`Mira::http_common` 共享 HTTP 字段，并导出只依赖核心的会话调度；H3 不依赖 H2。
- `Mira::socks` 和 `Mira::mqtt` 只依赖核心，可运行在 TCP、TLS、本地流等任意有界流上。`Mira::dns` 为 DoH 映射额外引入 `Mira::http`。
- `Mira::client` 独立组合 HTTP、SOCKS5 和传输层；仅在 `MIRA_ENABLE_TLS=ON` 时由 `Mira::client_tls` 加入 TLS。安装组件名为 `client` / `client_tls`，基础客户端不会查找 OpenSSL。`get`、`request` 和 `stream` 都复用现有连接池与会话，使用方式见[客户端指南](CLIENT.md)。
- 协议只能组合具备所需语义的传输，不能把数据报当作字节流。

`scripts/ci/check_layering.py` 持续检查四项规则，防止逐个引入头文件造成耦合。静态检查不能证明生命周期安全或运行时可替换性。

1. **依赖只向下**：`core` 不包含传输或协议头文件，传输层不包含协议头文件。
2. **不依赖宿主框架**：Mira 不包含 `aria/…`。宿主通过执行器和流接口接入，库本身可独立使用。
3. **平台检测集中**：只有 `platform.hpp` 能检查 `_WIN32`、`__linux__`、`__APPLE__` 等宏。其他位置通过 `MIRA_*` 查询，不散布 `#ifdef _WIN32`。
4. **协议与平台无关**：协议模块不得包含操作系统头文件，解析器才能在内存管道中测试并运行于 TLS 之上。

<a id="tcp-and-udp-are-transport-not-more-protocols"></a>

### TCP 与 UDP 属于传输层

TCP 提供流连接。UDP 保留消息边界：`transport::udp::Socket` 提供可取消、带截止时间的完成式收发，报告截断而非静默裁剪。`transport::DatagramTransport`（`mira/transport/datagram.hpp`）定义数据报契约；QUIC 等协议约束此概念，而非具体套接字。确定性的内存传输也可实现该接口。DNS 同样可用数据报，但其需求不能强加给 TCP，也不能据此推断已有相应实现。

<a id="core-seams"></a>

## 核心接口

`modules/core` 提供执行器和流概念。仅满足概念还不能表达下文全部生命周期、取消、线程归属和背压契约。

<a id="executor--who-resumes-a-coroutine"></a>

### `Executor`：谁恢复协程

```cpp
template<typename E>
concept Executor = requires(E& executor, detail::PostedResumption&& work) {
    { executor.post(std::move(work)) } -> std::same_as<void>;
};
```

概念检查实际的恢复闭包，而非仅检查函数指针。`post` 是可靠、无界的控制与续体通道，应用队列满时也不得丢弃恢复请求。除 `post()`、`try_post()` 和 `stop()` 外，`EventLoop` 限单线程使用。操作的停止令牌可从其他线程请求，取消在循环线程交付。`stop()` 仅停止驱动循环。`schedule_on` 只改变续体调度，不改变循环对象的所有权和线程安全性。

`try_post` 和 `BoundedExecutor` 单独控制应用准入，饱和时返回 `would_block`。`BoundedExecutor` 刻意不满足 `Executor`。队列槽和调用方声明的成本预留在调用前释放，不覆盖回调创建的异步工作。

`LoopGroup` 的每个工作线程独立创建、驱动和销毁自己的循环，而非多线程共驱一个 `EventLoop`。配额覆盖排队中和未完成的根任务。已接纳的工厂比任务帧活得更久，但捕获的引用仍是借用。任务须配合工作线程的停止令牌，且不迁移；已绑定的套接字尤其是 IOCP 关联也不能跨线程迁移。停止时关闭准入，汇合时先排空再退出线程。不配合的任务可能阻塞关闭。

`ResourceBudget` 提供线程安全的共享记账、RAII 预留，以及限额、已用、峰值、拒绝次数等观测值。可统计选定的连接槽、HTTP 输入、TLS 缓冲、H2 队列或 QUIC 预留，不覆盖全部分配、第三方内部状态或 RSS。计数器独立读取，不构成事务快照，也不能用来发布内存变更。

<a id="asyncstream--what-a-protocol-reads-and-writes"></a>

### `AsyncStream`：协议读写什么

```cpp
template <typename S>
concept AsyncReadStream = requires(S& s, std::span<std::byte> d) {
    { s.read_some(d) } -> std::same_as<Task<Result<std::size_t>>>;
};
```

协议依赖允许部分读写的流契约，不依赖具体套接字。TCP、TLS、内存流和 POSIX 文件系统路径上的 Unix 域套接字均可实现；Windows 对后者报告 not_supported。可在最小接口上组合更丰富的操作，如 `write_all` 已用非套接字的 `MemoryStream` 测试。

`BoundedStream` 在 `AsyncStream` 之上要求接受 `OperationOptions`。参数有默认值，既有单参数调用与原有实现仍有效。只有实际等待的那一层能停止等待，外部包装器无法凭空为流添加取消能力。向不支持时限的流传入预算会在编译时报错，不会让截止时间静默失效。

异步字节流和流式 HTTP 正文是两回事。处理器第三个参数为 `std::span<const std::byte>` 时仍按原样接收缓冲正文；其他可调用对象接收 `RequestBodyReader`，边运行边拉取分片和分块尾部字段。连接循环排空未读数据，失败则断开。HTTP/1 客户端上传及 H2/H3 输出也支持增量背压，但不约束全部调用方缓冲、第三方状态或总 RSS；慢消费方和生命周期的端到端结论仍依赖实测配置。

<a id="task--lazy-execution-and-inline-completion"></a>

### `Task`：惰性执行与内联完成

等待惰性 `Task<T>` 时，任务体在调用线程启动。若内联完成，`await_suspend` 返回 `false`，等待它的协程直接继续，不嵌套恢复续体。固定等待嵌套深度下，反复内联完成只用常量大小的原生栈，包括不把对称转移优化成尾调用的 GCC Debug 构建。此保证只覆盖循环迭代，不覆盖任意递归深度。

若另一线程在 `await_suspend` 结束前完成任务，双方通过原子握手同步；若更晚完成，最终挂起时转移到等待方的续体。这不意味着 `TaskScope`、事件循环或绑定的 I/O 对象可并发使用。回归覆盖长内联循环、异常、外部挂起与跨线程完成竞态。

<a id="taskscope--implemented-single-threaded-child-ownership"></a>

### `TaskScope`：单线程管理子任务

`Mira/core/task_scope.hpp` 的 `TaskScope` 拥有子任务，不拥有它们借用的资源。它不可复制、不可移动。作用域操作、子任务完成和停止回调都须在同一线程执行；它不是跨线程调度器，也不是完整的服务启动设施。

- `spawn(Task<void>)` 接管尚未启动的非空任务并立即启动。传空任务抛出 `std::invalid_argument`，请求汇合后再启动则抛出 `std::logic_error`。子任务完成即回收帧，不等作用域析构。
- `join()` 只能调用一次，一经调用立即停止接纳新任务，即使返回的惰性 `Task<void>` 尚未被等待。须驱动该任务直到所有子任务完成并清理帧。第二次汇合抛出 `std::logic_error`。
- 记录首个观察到的子任务异常并请求协作停止，不丢弃兄弟任务。所有子任务结束且帧释放后，汇合才重新抛出该异常。`Result` 失败是值，不是异常；`Task<void>` 适配器须显式处理，例如抛出 `std::system_error`。
- `get_stop_token()` / `request_stop()` 暴露 `std::stop_token` 信号。子任务可检查令牌或注册回调，但不会自动取消在途 I/O 或传播截止时间。请求停止不关闭准入，也不替代汇合。回调重入可能同步完成最后一个子任务并恢复汇合续体。
- 只有从未启动子任务也从未汇合的空作用域可直接销毁。其他情况必须先完成汇合，即使子任务全部同步结束且 `pending() == 0`。清理后重新抛出异常也算完成汇合。提前销毁作用域、销毁等待中的汇合任务都会终止进程；丢弃尚未启动的汇合任务则在作用域析构时终止。这是为了避免静默释放仍被 I/O 引用的子任务帧，不是析构时自动异步清理。

借用的流、缓冲区、协程 lambda 闭包及其他子任务状态须存活到汇合结束，关联循环通常还要活得更久。不要销毁正在等待汇合的父任务。示例宜用自由函数协程，防止临时 lambda 留下悬空闭包。真实异步 I/O 或可能挂起的汇合不能用 `sync_get()`：为避免拆掉循环仍可能引用的帧，它会终止进程。等待空或已消费的 `Task<T>` 则只抛出可恢复的 `std::logic_error`，因为没有帧会被遗弃。

`EventLoop::yield()` 使用已到期的计时器，而非可丢弃的投递任务。它计入未完成工作，在下次驱动循环或关闭循环时恢复，使等待中的汇合可以结束。公开返回类型仍为 `Task<void>`，不暴露关闭时内部的取消结果。恢复不代表能向已关闭循环继续提交工作。`stop()` 仍只要求停止驱动循环，不取消 I/O。

<a id="required-lifetime-and-resource-contracts"></a>

### 生命周期与资源契约

以下是超出作用域基础实现的设计与验收要求：

- **结构化并发**：子操作归属显式作用域。按需请求停止，在离开作用域或释放借用资源前汇合并排空。`TaskScope` 管理启动、汇合并快速报告误用，不靠析构隐式取消 I/O，也不默认分离任务。
- **所有权**：区分持有的套接字、操作状态、协程帧和借用的流、区间视图。明确任务、流、循环的销毁顺序，以及哪些对象必须存活到内核完成操作。
- **取消与截止时间**：从 `EventLoop` 经 TCP、TLS 到 HTTP 连接循环传递停止令牌和绝对截止时间，各操作只结算一次。关闭、完成、取消与超时的优先级见下文。绝对时间无需逐层扣除已用时间。后端证据须绑定实测版本，旧 Windows CI 不证明后续工作区修改正确。
- **背压**：限制在途操作、缓冲字节与工作队列，说明达到各上限时是挂起还是拒绝生产者。实测慢对端与停滞的消费方。单个解析器大小限制或有界 TLS BIO 都不是端到端上限。
- **线程归属**：明确操作所属执行器和可交接点。切换调度位置后，回调不能恢复已销毁任务，也不能从错误线程访问绑定循环的对象。

<a id="per-operation-cancellation-and-deadlines"></a>

## 单次操作的取消与截止时间

`OperationOptions` 按值向每个 `core` 操作传递 `std::stop_token` 与基于 `steady_clock` 的**绝对截止时间**：

```cpp
co_await loop.read(handle, buffer, {.deadline = Clock::now() + 5s});
co_await loop.read(handle, buffer, {.stop = scope.get_stop_token()});
```

成员次序和按值传递都是源码契约。指定初始化器须按声明顺序书写；若以引用绑定 `{...}` 临时量，它会在创建协程的表达式结束时失效，早于协程首次恢复。复制也使停止状态能比持有 `stop_source` 的 `TaskScope` 活得更久，供作用域退出后仍在收尾的操作使用。

使用绝对时间可防止 `EAGAIN`、`EINTR` 或部分就绪唤醒引起的内部重试刷新预算，否则慢对端只要每次等待都不超时，就能无限占用连接。

<a id="resolution-rules"></a>

### 结果判定

| 情况 | 结果 |
|---|---|
| 提交前令牌已停止 | `Errc::cancelled`，不提交 |
| 提交前截止时间已过 | `Errc::timed_out`，不提交 |
| 两者同时成立 | `cancelled`，显式请求优先于预算耗尽 |
| 零长度操作遇到任一情况 | 返回相应原因，不虚报成功传输 0 字节 |
| 同一轮 `run_once` 中完成与超时或取消相遇 | 已实际发生的完成优先 |
| 重复取消 | 只结算一次，后续请求找不到该操作 |
| 循环关闭时仍有挂起操作 | 各操作已锁定的原因，未锁定则为 `cancelled` |

在首次系统调用前和每次挂起前检查选项，**不在就绪唤醒与对应重试之间检查**。旧版在此检查，导致同批次就绪与到期的读取在 POSIX 上超时、在 IOCP 上成功，因为后者先取出完成包，再检查计时器队列。

<a id="what-cancellation-does-not-do"></a>

### 取消的限制

- 不回滚已发生的 I/O。已经传输的字节不会撤回。
- 不撤销内核 `connect`，只放弃等待。套接字状态不确定，调用方必须关闭；循环不会关闭借用的句柄。
- **IOCP 可能丢字节。** 已取消或超时的操作须留在表中直至完成包抵达，此前内核仍可能写入 OVERLAPPED、AcceptEx 地址缓冲和调用方缓冲。即使完成包报告成功，也按已锁定的原因交付。读取消可能丢弃内核已写入的数据，使字节流不连续。**Windows 上取消读或写后须关闭连接，不可复用。** POSIX 在系统调用前取消，没有同样的问题。
- 同理，IOCP 上的 `timed_out` 可能晚于截止时间才交付，没有返回时间上限。
- `stop()` 只要求循环从 `run()` 返回，不取消任何操作。

<a id="threading"></a>

### 线程规则

任何线程均可请求停止，取消由循环线程交付。回调只记录操作 ID 并唤醒循环，不保存协程帧内等待器的指针。原因是：若令牌已停止，`std::stop_callback` 会在注册它的 `await_suspend` 内同步执行，直接恢复协程会重入自身挂起过程。这一间接机制也支持跨线程请求。

本地测试覆盖循环线程发起请求，以及其他线程请求后先汇合再驱动循环。两者均非并发压力测试，不能证明请求与结果判定竞态下的行为。

<a id="composition-through-the-stack"></a>

### 跨层传递

`Socket::read_some` / `write_some`、`Listener::accept` 和 `connect` 原样传递 `OperationOptions`。`connect` 将它与可复用的套接字配置 `ConnectOptions` 分开，避免后续调用误用首次调用的停止令牌或绝对截止时间。

TLS 接受同一绝对预算，但每项应用操作拥有独立的事件循环计时器。密文 I/O 不继承该请求的截止时间；修改预算时不能取消并重放底层 I/O，否则可能掩盖 IOCP 已传输的字节。超时或取消会永久作废 TLS 会话，唤醒另一方向，排空相关工作后再返回。部分传输不刷新时限，但内核完成与排空可能更晚，不保证硬性返回时间。

`tls::Stream` 在类型上要求底层满足 `BoundedStream`。一次 TLS 操作可能反复驱动传输，次数没有上限；底层等待无法中止会让握手无限挂起。

<a id="http-takes-durations-not-a-deadline"></a>

### HTTP 配置时长而非统一截止时间

`serve_connection` 每轮按当前时窗换算新的绝对截止时间，收到请求首字节时重新换算。不能给整条长连接设一个截止时间，否则后续请求只能继承第一个请求剩下的预算。

| 时窗 | 覆盖范围 | 到期处理 |
|---|---|---|
| `ServerOptions::idle_timeout` | 两次请求之间的静默等待 | 正常关闭空闲长连接，与对端正常关闭一样返回成功 |
| `request_timeout` | 从请求首字节到响应末字节，含处理器执行 | 返回 `Errc::timed_out` 并关闭连接 |

超时不发送 408：写响应需要第二份预算，调用方并未授权。两种时窗均默认 60 秒，显式设为零可单独关闭。放宽 `limits` 以适应大文件或慢速传输时，还应调整请求超时。报文大小和时限约束不同资源，不能相互替代。

<a id="current-main-branch-composition-contracts"></a>

## 主线组合契约

<a id="dialing-streaming-uploads-and-owned-clients"></a>

### 拨号、流式上传与自管连接的客户端

`tcp::dial` 接受去重后的端点列表，保留首选地址族和族内顺序，交错尝试 IPv4/IPv6。`fallback_delay` 错开启动时间，`max_attempts`、`max_parallel` 限制尝试次数与并发数。失败后立即推进下一次尝试。解析和连接共用一个绝对时限，返回前取消并汇合所有未胜出的任务，关闭迟到的成功套接字。解析器重载先等待有界工作线程执行系统 getaddrinfo，并非独立异步查询 A/AAAA；取消等待不能中断已进入的系统调用。

**先发后收**：HTTP/1 的 `ClientConnection::begin` 发送首部，`send_body` 每次借用一个分块直到发完，`finish` 完成分帧后读取最终响应首部。定长和分块上传都不收集整个正文，大小或分帧错误会使连接不可复用。上传与响应共用一个绝对时限，生产者耗时也计入其中。优先使用 `source(OperationOptions)` 并将选项传给异步等待；旧的无参数据源须自行配合取消。服务端处理器可接收额外的 `OperationOptions` 参数，或从 `writer.operation_options()` 获取。无法安全地强制停止忽略选项的用户代码。上述三步在正文发完前不读取响应。

**双工交换**：`ClientConnection::exchange` 先写首部，再从生产者拉取正文，同时解析 1xx 及最终响应首部。底层须允许一次读与一次写同时在途，Mira 的 TCP、TLS 和本地流均满足。

- 启用 `expect_continue` 后，在收到 `100 Continue`、最终响应（`skipped`）或达到 `continue_timeout` 前不发正文。上传中收到状态码 ≥ 300 的最终响应或遇到连接即将关闭时，停止发送剩余正文（`interrupted`）；提前收到仍保持连接的 2xx 则继续上传（RFC 9112 第 9.5 节）。
- 提前响应不会取消正在写入的分块，否则 TLS 会话将失效并丢失响应。对端既不读也不关闭时，由截止时间或停止请求限制等待。读失败会取消写，生产者失败会取消读。`skipped` / `interrupted` 都禁止复用连接，响应正文在上传结束后读取。
- `serve_connection` 对缓冲式处理器立即回应 `100-continue`，对流式处理器在首次读正文时回应。拒收正文时关闭连接而非排空，未知期望返回 417。客户端上传不发送请求尾部字段，也不自动重试业务请求。

**连接池**：`client::HttpClient` / `HttpsClient` 在不依赖具体传输的 HTTP 层之上管理解析、拨号与连接池。按归一化主机和端口区分源，匹配 Host 首部，限制源与连接数量，按需清理空闲过期项。即使共用固定 TLS 工厂，实例间也不共享池。HTTPS 只协商 HTTP/1.1，不隐式切换 H2。

从获取连接开始，DNS、TCP、TLS、上传及响应共用一个预算。会话把连接状态固定在堆上，惰性任务也能维持它的生命周期。正文视图仍是借用，已启动任务必须在所属循环结束。响应可复用、已排空且没有仍被持有的会话任务时才能回收；否则回收失败，析构时丢弃连接，绝不把未读完的连接默默放回池。没有后台读取来探测空闲对端关闭，复用失败也不重放请求。

<a id="quic-paths-tickets-and-raw-early-data"></a>

### QUIC 路径、票据与原始早期数据

`quic::Options::migration` 默认 `MigrationPolicy::fixed_peer`，丢弃来源变化的包。显式选 `validated` 后，ngtcp2 对迁移和 NAT 重绑定验证路径。仅匹配已知 CID 不足以授权新对端。请用带路径的 `receive(Path, ...)`、`poll_datagram`、`close_datagram`。客户端通过 `initiate_migration` 发起迁移，用 `validated_path` 和待定状态观察进展。应用须在验证期间维持所需的两条路径，按返回的路径发包。固定本地套接字的适配器不能将套接字迁到另一端点。分发器随已验证路径更新对端记录。

`SessionCache` 是单线程内存票据缓存，限制条目数、总字节、单票据大小和寿命，不导出到磁盘，移除时清除敏感内容。恢复会话和 0-RTT 须显式提供 `ca_file`。缓存键包含实际加载的信任库 SHA-256 指纹，覆盖证书 AUX 信任、拒绝属性和 CRL。不在 OpenSSL 加载之外另读路径，避免哈希与加载竞态。同路径替换信任材料不能恢复旧信任域。`ca_file` 为空时使用系统信任，其延迟加载的目录和提供方无法完整快照，因此不保存或恢复票据，必须重新完成认证握手。已加载连接保留原信任快照，修改文件不会撤销它。

`ServerContext` 显式共享证书、ALPN、作用域和限额均不可变的服务端票据域。常规 `open_stream` / `write` 不发送早期数据。原始 QUIC 0-RTT 还须设置 `EarlyDataPolicy::replay_safe`、持有兼容票据，并显式使用 `open_early_stream` / `write_early`。应用检查 `early_data_status` 并判断能否安全重放；QUIC 层绝不自动重放被拒数据。默认不保证防重放，显式防重放存储的边界见下节。Retry 令牌也不保证一次性或防重放。

当 TLS 接受早期数据、0-RTT 读密钥已安装且 1-RTT 写密钥可用时，服务端引擎报告 `accepted`，可开流发送 0.5-RTT 响应，但仍受 ngtcp2 防放大上限约束。`Options::early_data_context` 是由 `ServerContext` 固定的不透明应用兼容性状态，同一票据域内的引擎必须取值相同。

### HTTP/3 0-RTT

双方都须显式启用 `EarlyDataPolicy::replay_safe`。按 RFC 9114 第 7.2.4.2 节，客户端可记住服务端 SETTINGS 或使用默认值。Mira 客户端不记忆，早期请求使用所有合规服务端都能接受的默认值（QPACK 动态表容量 0，不启用扩展 CONNECT）。服务端只有在客户端可能记住的 SETTINGS 仍兼容时才能接受 0-RTT。

创建 `ServerContext` 前必须设置 `early_data_context = http3::early_data_context(limits)`，确保同一上下文只签发基于相同 SETTINGS 的票据。`http3::Engine::create` / `make_server` 会拒绝限额导出不同上下文的服务端。其他 `ServerContext` 的票据无法解密，因此旧票据不会搭配变化后的 SETTINGS。

- **客户端**：持有兼容票据时，`create` 后立即 `early_ready()`，控制流和 QPACK 流以 0-RTT 打开。`request()` 以 0-RTT 发送正文完整的 GET、HEAD、OPTIONS。其他方法、流式正文和扩展 CONNECT 在 `ready()` 前返回 `not_supported`。`http3::Connection::request` 则会在 `OperationOptions` 限制内驱动握手，改用 1-RTT 发送。0-RTT 可用时，`Connection::connect` 在发送任何数据报前返回。
- **服务端拒绝**：ngtcp2 丢弃所有早期流及分配的流 ID，TLS 保证服务端未处理这些数据。引擎按真实 SETTINGS 重建 nghttp3，依序重新提交安全请求，复现原流 ID，调用方每个请求只观察到一个正常响应。重发是 HTTP 层对限定安全方法作出的决定，不是 QUIC 层重放不透明字节。
- **服务端接受**：握手完成前就进入 `ready()`，以 0.5-RTT 响应。测试通过统计收发轮次验证早期请求一次往返完成。双向流带过 0-RTT 数据的请求标为 `Event::early_data`，安全方法能否执行两次由应用决定，不能则按 RFC 8470 返回 425。不安全方法（含扩展 CONNECT）由引擎直接回复 `425 Too Early`，消费并丢弃正文，不交给应用。
- **防重放**：没有显式存储时，捕获的早期报文可在票据域内重放。`Options::replay_store` 绑定 `ServerContext`，同域用户共享。`MemoryReplayStore` 对经认证的 ClientHello 身份执行有界、线程安全的原子准入；遇重复、容量已满、时钟回拨或存储失败即拒绝，不驱逐有效记录。跨进程或重启后防护须由应用提供原子持久存储和统一时钟基准，不能用全新内存存储恢复旧票据密钥。这不保证业务事务恰好一次，也不强制 Retry 令牌单次使用。

<a id="h2h3-extended-connect-and-websocket"></a>

### H2/H3 扩展 CONNECT 与 WebSocket

显式设置 `Limits::enable_connect_protocol`。客户端须等到对端实际发送 `SETTINGS_ENABLE_CONNECT_PROTOCOL`，再用 `request_stream` 提交 `:method=CONNECT`、`:protocol`、`:scheme`、`:authority` 和 `:path`。服务端用 `respond_stream` 接受。锁定的维护分支对所有成功的 2xx（含 204）建立隧道并保留状态码。相应库导出 `NGHTTP2_HAS_CONNECT_2XX_TUNNEL` / `NGHTTP3_HAS_CONNECT_2XX_TUNNEL`；使用缺少该能力的上游库构建时，204 仍返回 `not_supported`。不实现普通 CONNECT 代理。消费隧道数据即归还流控额度，未读输入与保留输出均有界。FIN 和 RESET 是不同的终态。

`http2::ConnectStream<Driver>` / `http3::ConnectStream<Driver>` 借用已接受的流以及位置稳定的引擎和驱动对象。驱动提供返回 `Task<Result<void>>` 的 `progress(OperationOptions)` / `flush(OperationOptions)`，串行化连接 I/O 并遵守预算。

- 旧驱动只允许一个操作。内置 `SessionDriver` 拥有独立读写任务，并处理 QUIC 到期事件。每个适配器允许一读一写并发。取消单流不会取消共享的底层 I/O；消费输入仅通知输出推进，不排在阻塞写入之后等待。
- 析构前须完成业务任务，停止并汇合驱动。借用对象的生命周期仍须显式管理，不得混用直接正文操作和适配器 I/O。`finish` 半关闭本地输出，关闭或取消则重置流。连接级驱动故障仍可波及其他流。操作未完成时销毁对象将中止进程。

WebSocket 的 `extended_connect_request`、`accept_extended_connect`、`validate_extended_connect` 校验完整字段，协商子协议和可选的 permessage-deflate。也有仅处理字段的底层协商工具。检查 SETTINGS、流已接受及传输安全后，将所得 `Negotiated` 传给 `Connection::adopt_extended_connect`。这一路径不做 HTTP/1 Upgrade、随机数或接受摘要交换。辅助函数不执行网络 I/O，也不改变所选驱动的并发契约。压缩默认关闭。

<a id="socks5-dnsdoh-and-mqtt"></a>

### SOCKS5、DNS/DoH 与 MQTT

**SOCKS5**。`Mira::socks` 在任意有界流上为客户端和代理端实现 RFC 1928 CONNECT 及 RFC 1929 明文用户名/密码认证。严格解析和格式化地址，失败响应转为类型化错误。逐条按精确长度读取，握手后流正好指向隧道首字节，可直接接 TLS 或 HTTP，无需回推缓冲。BIND 暴露两次响应，UDP ASSOCIATE 采用严格的无分片 UDP 分帧。

`client::Socks5UdpSession` 持有控制连接和套接字；控制监视任务须显式汇合，控制端 EOF 会关闭中继。它过滤中继源地址，不在本地解析目标名称，拒绝不支持的分片。中继授权和通用代理服务策略归应用。`client::dial_via_socks5` 在同一时限内组合 `tcp::dial` 与 `socks::connect`，直接发送未解析的目标域名，避免目标查询泄露到隧道外。

**DNS 与 DoH**。`Mira::dns` 按 RFC 1035 / RFC 6891 编解码，输入一律视为不可信：压缩指针必须严格向后指向首部之后的位置；域名在线上最多 255 字节；分配前按限额及可容纳的字节数检查记录数；强制固定 RDATA 大小并拒绝多余尾字节。A、AAAA、CNAME/NS/PTR、MX、TXT、SOA 和 EDNS(0)（扩展 RCODE、RFC 8467 填充）有类型表示，其他记录原样往返 RDATA。编码不压缩。

- RFC 8484 辅助函数双向映射 GET/POST，严格校验 base64url、媒体类型、状态并映射 HTTP 错误。`doh::query` 在 HTTP/1 `ClientConnection`（可含 TLS）上执行单次交换。`doh::query_multiplexed` 对有界 H2/H3 客户端请求执行相同的状态、媒体类型、大小、身份及 Age 校验，不耦合任何协议引擎。查询 ID 为 0，响应须回答对应问题。
- `query_udp` / `query_tcp` 在专用的借用传输上按显式截止时间异步交换报文。UDP 响应截断时，`query_with_tcp_fallback` 组合调用方提供的 TCP 连接器，不引入传输依赖。默认 DNS 服务器由 `transport::system_dns_config` 显式获取快照；NSS 与分域系统策略仍交给有界 getaddrinfo Resolver。
- 可选 `Mira::dnssec` 通过显式 DS 信任锚、DNSKEY 自签名和已签名的父区 DS 委派验证肯定回答的 RRset。支持算法 13（ECDSA-P256/SHA-256）、15（Ed25519）及 SHA-256 DS。限制记录数、字节、深度、查询次数和验签次数，从不信任 AD 位。算法未知、证明缺失、通配符展开或否定回答时一律拒绝。信任锚由可信带外策略显式替换，不做 RFC5011 自动学习。
- 各应答与每批 DNSKEY/DS 证据从各自接收时刻起计时，已用时间向上取整，TTL 最低降至零。收集验证证据不能延长缓存寿命。默认 DNS 组件不因此依赖 OpenSSL。

**MQTT**。`Mira::mqtt` 分三层支持 MQTT 3.1.1 和 5.0：

1. 编解码器支持两个角色的全部 15 类报文，不生成自身会拒绝的报文。校验固定首部标志、最短变长字节整数、不含 U+0000 的合法 UTF-8、主题名和过滤器语法（含 5.0 共享订阅）、报文标识符、各报文与版本的原因码，以及 5.0 的逐包属性表、属性值和重复项。解码区分方向，仅读固定首部即可拒绝超大包。
2. `Session` 是不依赖套接字的客户端状态机。管理 QoS 1/2 双向流程、报文 ID 分配、CONNACK 限制（Receive Maximum、Maximum Packet Size、Maximum QoS、Retain/Wildcard/Shared/Subscription Identifier 可用性、Server Keep Alive、Assigned Client Identifier）、入站主题别名、带 PINGRESP 监控的保活与增强 AUTH。恢复时按原序重发未确认 PUBLISH（DUP），或报告 `discarded`。重放遵守新连接的包大小和 Receive Maximum，PUBREL 控制包可越过受配额阻塞的 PUBLISH。保留包过大则新连接失败，不突破协商上限。达到服务端 Receive Maximum、标识符耗尽或输出满时返回 `would_block`，不隐式排队；对端违规则带 5.0 DISCONNECT 原因关闭会话。
3. `Client<Stream>` 借用调用方的双工流，单个读取方（`receive` / `wait_for`）与串行写入方并存。`keep_alive(loop)` 是计时器驱动的写入方，不依赖会使 TLS 会话失效的读取超时。客户端和会话共用事件上限，含重连时的丢弃通知。`connect` 接受异步认证回调 `(const Event&, OperationOptions)`，可在 CONNACK 前回应初始 AUTH 挑战。认证方法必须始终匹配 CONNECT，回调等待应遵守操作选项。收到的 QoS 1 消息在交付时确认。`ws::ByteStream` 将协商后的二进制 WebSocket 消息适配为客户端流。

带版本的 `checkpoint/restore` 序列化 QoS 1/2 在途状态与入站 QoS 2 释放 ID，绑定代理/租户作用域、客户端 ID 和版本。客户端持有的会话须走能检查队列的客户端快照入口，有未交付事件或在途 I/O 时拒绝。已过期的完成 ID 保留至被消费；恢复时过期通知与 CONNACK 握手预算分离。磁盘原子存储、机密性、业务事务和时钟持久化归调用方；这不是 WAL，也不保证业务恰好一次。

MQTT 5 出站主题别名受本地和对端显式上限约束。映射只在当前连接有效，输出获准后才提交，重连清空；保留的 QoS 和检查点记录始终保存完整主题名。`run_with_reconnect` 围绕现有客户端提供显式有界重连和退避策略。库不提供代理服务器。

<a id="explicit-request-state-and-file-transfer"></a>

### 显式请求状态与文件传输

只有 `RedirectOptions::state` 会启用 HTTP Cookie 与缓存，即使允许的重定向次数为零也一样。生命周期由调用方管理，作用域严格按协议、主机、端口划分。缓存要求显式新鲜度以及不带凭据的 GET/200 交换，所有请求首部都参与选择变体。清空状态会使在途 Cookie 和缓存写入失效。不实现浏览器 SameSite、公共后缀规则、启发式缓存或自动 304 再验证。

`tcp::Socket::send_file` 使用原生 sendfile/TransmitFile 或显式有界复制循环，分别报告两种路径的字节数。取消时可能已部分发送；接收方消费完毕前不可修改源文件。惰性共享传输令牌在包装器关闭或销毁后仍存活。并发竞争的多步传输会被拒绝，传输中不得混用普通写接口。未实现用户缓冲区的内核零复制或 Linux 管道 splice，`send_buffer` 明确报告复制路径。

2026-10-26 在一台 macOS 主机上用驻留内存的文件做回环测试（32 MiB，五轮）：复制 1430.53 MiB/s，原生 1883.08 MiB/s。这只是本机观测，不承诺跨平台吞吐量。

TCP TLS 1.3 早期数据须通过有界引擎或流接口显式启用，服务端强制执行 ReplayStore 准入。完整的重放、认证、票据轮换、取消及资源威胁模型见 ROADMAP.md。拒绝后转 1-RTT 重试仅限同一连接中明确可安全重放的字节，不保证业务恰好一次或跨进程防重放。

<a id="managed-serving-and-grace-shutdown"></a>

### 托管服务与优雅关闭

`tcp::serve(loop, listener, handler, options)` 停止准入，排空 accept，关闭监听器，让已有处理器在 `grace_period` 内完成，然后请求协作取消并汇合所有工作。准入的 `io.deadline` 与可选的 `handler_deadline` 独立。宽限期为零时立即取消；正值要求使用 EventLoop 重载。处理器抛出异常时跳过宽限，取消兄弟任务，清理后重抛。宽限期只约束何时发起取消，不强制销毁挂起的处理器，也不保证服务在固定时刻返回。

启用 TLS 和 H2 后，`mira_https_managed_server` 演示连接与握手分别准入、握手截止时间、显式 H1/H2 ALPN 分派、拒绝缺失或未知的 ALPN，以及排空、取消与汇合。每条连接只处理一个 H1 请求或一批 H2 请求，是组合示例而非完整生产服务器。`mira_loop_group_server` 演示独立工作循环，不在工作线程间移交已绑定套接字。

<a id="verification-snapshots-and-remaining-evidence"></a>

## 验证快照与证据缺口

[审计记录](AUDIT-2026-09-30.md) 给出当时的实测修订版和托管 CI 结果，含 Windows MSVC 独立 HTTP/3 与 Retry 互操作、MinGW H2/H3 运行覆盖及 Task 栈回归。Linux 和 macOS 协议作业也要求独立 HTTP/3 curl 与 Retry 检查。以下为历史开发快照，不替代候选版本验证。

**2026-10-26：桌面与移动端。** 启用 TLS、WebSocket、H2/H3 和 DNSSEC 后，AppleClang 21 与 GCC 16 的 C++23 Release 构建各通过 CTest 104/104。安装版 SDK 使用方、组件隔离检查通过。macOS Release 全协议配置也通过 ASan/UBSan 的 104 项验证。仅启用 DNSSEC（关闭 TLS、WebSocket、H2、H3）的独立配置通过测试及安装组件隔离检查。TLS 早期数据另有桌面端真实 OpenSSL 客户端和服务端互操作证据。

- iOS arm64 模拟器通过 100 项，跳过 3 项宿主机 Python 测试。Android arm64 模拟器通过 99 项，除同样 3 项外，还因 adb-shell 安全策略拒绝 bind 而跳过 1 项文件系统 Unix 套接字测试，未放宽安全策略。模拟器不等于真机。`scripts/ci/run_mobile_tests.py` 在所选构建目录的 `mobile-results/` 下保存逐项证据。上述本地结果不替代精确提交的后续 CI。
- 文件传输另测超过 4 GiB 的稀疏偏移和截断源文件。Android 在原生传输开始前和部分成功后注入仅供测试的 sendfile EINVAL/ENOSYS，核对原生/复制字节数；真实 EPIPE 用例检查线程信号掩码恢复和待处理 SIGPIPE 保留。故障注入只证明回退控制流，不证明所有文件系统或提供方可用。Windows 稀疏文件仍需原生 CI。
- Android 共享库配置也通过真实稀疏文件、EOF、SIGPIPE 用例。链接器故障注入只对静态核心启用，因为可执行文件级包装无法拦截共享库内已链接的 sendfile 调用。

**2026-10-26：新增文件传输 API 之前的原生 Windows 快照。** Windows x64、Ninja、Release 环境下，MSVC VS2026（cl 19.51，源码静态构建 OpenSSL 3.5.9）与 UCRT64 MinGW GCC 16.2（OpenSSL 3.6.5，nghttp2、nghttp3、ngtcp2 来自锁定依赖脚本）均通过基础配置 58/58。

- 两套工具链都执行了 `mira_local_tests` 2/2 和 `mira_udp_tests` 155/155。原生 Windows 的 Unix 域工厂、UDP 辅助元数据及发送选项返回 `not_supported`，不静默降级。MinGW 的 TLS/WebSocket/H2/H3 全配置通过 114/114，其中 4 项受环境影响（DoH 互操作、H2 互操作、两个进程终止测试），清除该次运行的 HTTP 代理变量并脱离并行批次后复测通过。
- 独立程序绑定真实 `fe80::` 链路本地区域地址，通过 `HttpClient` 和系统解析器拨号。两套工具链均确认线上 `Host` 不含区域标识。
- 原生 IOCP 上的 H3 故障测试持续 30 秒，3 个客户端、128 KiB 载荷、种子 20260928，注入丢包、重复和乱序。49 轮完成 588/588 个请求、441/441 条重叠短流，两个方向各 62,591 个 UDP 包。结束时连接、路由、墓碑记录、排队字节和预留字节计数均为零，峰值 RSS 21.8 MB。仅单机，不代表跨主机或广域网。

**2026-09-29：HTTP/3 0-RTT、MQTT 与文档同步。** 本地 AppleClang Release、GCC 16 和 ASan+UBSan 各跑 97 项，95 项通过、2 项外部 HTTP/3 curl 互操作因本地无支持 HTTP3 的 curl 跳过，0 项失败。GCC 13 基础配置 49/49；GCC 14 全协议通过 95 项、跳过 2 项。MinGW 交叉编译所有 MQTT 目标。安装使用方与分层检查通过。

- `http3_early` 统计收发轮次，验证已接受的 0-RTT 一次往返完成、拒绝后沿用流 ID 重提、手工构造客户端的不安全早期 POST 返回 425 且不交付应用、拒绝 SETTINGS 漂移。分别去掉 425、重新提交或 0.5-RTT 就绪逻辑的变异版本都未通过。`http3_early_udp` 通过真实 UDP 和 `http3::Connection` 重走客户端路径。当时尚无第三方 HTTP/3 0-RTT 对端证据。
- MQTT 编解码器 190 项检查、会话 160 项、真实 TCP 客户端 98 项、互操作 25 例（含 mosquitto 2.1.2 的 8 例）。ASan+UBSan 下 91 秒处理 145k 个模糊输入。

**其他快照与限制**：

- 提交 `d3424f0`：CI 17/17。官方 Autobahn 25.10.1 含压缩，每个角色 517 例（514 OK + 3 INFORMATIONAL），共 1,034 例（1,028 OK + 6 INFORMATIONAL），失败、NON-STRICT、缺失和排除均为零。
- 2026-09-28 含信任域绑定票据缓存的源码：本地 AppleClang Release、GCC 和 ASan+UBSan 各通过 85/85，安装使用方和依赖隔离检查通过。macOS 未运行 LeakSanitizer，本地证据不替代远程跨平台 CI。
- 信任缓存修复：Release 受影响的 QUIC/H3/CONNECT 回归 22/22；正常恢复加四项信任测试在 Release、GCC、ASan+UBSan 上各 5/5。覆盖同一路径轮换 CA（开关 0-RTT）、证书不变但 AUX 拒绝 serverAuth，以及默认系统信任不缓存。macOS 设置 `detect_leaks=0`，不构成 LeakSanitizer 证据。
- `ws.connect_network`：真实 TCP H2 和 UDP H3 各测压缩开关，共四种场景通过。两端同库，不是独立 CONNECT 对端。已移除首次 Initial 批次丢包设置，该测试不证明 PTO 恢复。
- `build/all-main/sustained-600.json`：真实 UDP H3 回环长稳 600 秒，慢响应交叠期间完成请求 13,548/13,548、短流 10,161/10,161。最终连接、路由、墓碑、排队字节和预留载荷字节均为零。单机结果不代表跨主机、广域网或 RSS 上限。
- iOS 宿主机冒烟与未签名交叉构建通过。仍缺 iOS 签名真机、Android 真机、跨主机/广域网及更长资源测量。MinGW 通过独立 HTTP/3 和 Retry 的 CTest，但作业内不从锁定源码构建 curl。更严格的 Windows 客户端配置由 MSVC 验证。

<a id="what-ci-found-that-local-testing-could-not"></a>

## 本地测试未发现的跨平台问题

前两项在开发机编译和测试均正常，只做 Windows 编译也发现不了。跨平台运行时要核对调用方实际判断的错误条件，不能只看构建是否成功。

1. **Winsock 与 Win32 错误号不同。** MSVC 的 `std::system_category()` 只映射部分 Winsock 错误，包含 `WSAEADDRINUSE`，因此独占绑定测试通过；却不含 `WSAECONNREFUSED`，导致 POSIX 上匹配 `std::errc::connection_refused` 的拒绝连接在 Windows 上无法匹配。`Mira::socket_error` 负责转换有可移植等价项的 Winsock 错误码。
2. **IOCP 完成报告第三套编号 NTSTATUS。** `OVERLAPPED_ENTRY::Internal` 存的是 NTSTATUS（`STATUS_CONNECTION_REFUSED` 为 `0xC0000236`），不是 Winsock 错误。仅修复第一项仍无法进入映射，须用 `WSAGetOverlappedResult` 取回 Winsock 编号。
3. **开发机不能运行 IOCP。** 逐操作取消涉及成功完成包到达后保留已锁定原因、`ERROR_NOT_FOUND`、回收接受套接字和排空后才释放缓冲区。审计时本地只能通过 mingw-w64 交叉编译，尽早发现类型和生命周期问题，不能代替 MSVC 或实际执行。2026-10-26 原生 Windows Release（MSVC VS2026、UCRT64 MinGW GCC 16）才补上 IOCP 端到端运行证据，含取消和截止时间套件。审计记录仍只对应原快照。
4. **CI 镜像默认工具链未必满足要求。** NDK 27 和 28（LLVM 18、19）的 libc++ 用 `_LIBCPP_HAS_NO_EXPERIMENTAL_STOP_TOKEN` 限制 `std::stop_token`，LLVM 20 才取消限制。因此使用默认 `$ANDROID_NDK_ROOT` 时，调整 Android API 级别无效，现已锁定 NDK。`TaskScope` 一开始就使用 `std::stop_source`，只是旧 Android 作业没编译包含该头文件的翻译单元。CI 否定了调高 API 级别的方案：libc++ 的可用性门槛只针对 Apple。检查具体宏并在本地换新 NDK 构建才确认原因。

交叉编译能把部分本需约 20 分钟 CI 往返才能发现的问题提前到本地，但不能算运行证据。

<a id="mainline-production-extensions"></a>

## 主线扩展

- `client::Http2Client` / `Http3Client` 按源管理多路复用传输、TLS/QUIC 及会话调度。同源共享建连，源和请求数量有显式上限，饱和时施加背压而非无限排队。每个请求独立取消和超时。停止、关闭、汇合会先排空建连中及活动请求，再销毁驱动和传输。可选 CMake 组件仅引入各自协议依赖闭包。不自动降级协议或重试业务请求。
- TLS 服务端依据当前 ClientHello 从不可变身份表选择身份。重载时在发布锁外加载、校验，新引擎使用替换后的快照，旧引擎保留原代次。各身份共用 mTLS、ALPN 和吊销策略。显式请求或要求 OCSP 时只验证叶证书随附响应，不在线抓取；原生操作系统信任是尚未实现的另一策略。
- QUIC 可配置 PMTUD、UDP 载荷上限和拥塞算法。RFC 9221 DATAGRAM 不可靠消息队列独立有界，溢出丢弃，不阻塞可靠流；并非 HTTP/3 DATAGRAM 或 WebTransport。qlog 接收器及连接统计按需启用，回调须满足生命周期和重入限制。
- 系统 Resolver 的缓存期限由调用方设定，不虚构 DNS TTL。合并在途查询不影响独立取消。直接报文查询没有解析工作线程需要汇合，也不自动替代 NSS。
- 操作观察器和流装饰器只报告元数据，不报告载荷。固定大小的指标可跨循环共享。接收器必须非阻塞、不得抛异常、不得重入或销毁被观察对象。
- 独立 aioquic 客户端到 Mira 服务端已验证早期数据接受、拒绝与 WebSocket 扩展 CONNECT。16 客户端、1,800 秒真实 UDP 故障快照完成 116,480 个请求，最终连接、路由、队列预留为零。仅为限定回环观测，不证明广域网表现、后续版本或进程 RSS 上限。

<a id="next-phase-goals"></a>

## 后续目标

2026-09-29 阶段交付 HTTP/3 0-RTT、HTTP/1 `Expect: 100-continue` 与双工提前响应，以及独立的 SOCKS5、DNS/DoH、MQTT 模块。后续主线增加 H2/H3 结构化双工调度、进程内防重放准入、多路复用 DoH 映射、MQTT WebSocket 和检查点、TLS 身份与吊销配置、UDP 元数据，以及独立 aioquic 早期数据和扩展 CONNECT 检查。

尚缺服务端 SETTINGS 记忆、原生系统信任、分布式持久防重放存储、Windows 辅助数据、真机与跨主机/广域网证据。gRPC、Redis 和 WebRTC 留在网络核心之上的生态层。发布和下游迁移与 Mira 自身开发分别决策。

<a id="production-composition-additions-unreleased-main"></a>

## 组合能力补充（当时尚未发布的主线）

- `tls::Context` 发布不可变证书与 SNI 快照。每个身份和代次的恢复作用域隔离，mTLS 与多 ALPN 可共用配置。本地 CRL、显式请求或要求 OCSP 均为有界离线策略。OpenSSL 信任不等于原生操作系统策略。
- Resolver 可选有界本地策略缓存，getaddrinfo 不提供 TTL。`dns::query_udp/query_tcp` 与截断后回退 TCP 的辅助函数不创建后台解析线程，服务器选择及重试由应用决定。UDP 支持 ASM 成员关系、POSIX 包元数据与源地址控制；Windows 明确不支持辅助数据，拒绝路径有 2026-10-26 原生运行证据。
- `ws::ByteStream` 承载 MQTT 等二进制流协议。MQTT 检查点绑定格式版本、客户端 ID 及调用方指定的代理/租户作用域。待交付通知会阻止不安全的快照与 ID 复用；磁盘原子持久化、业务事务不在格式范围内。SOCKS5 提供 BIND 响应和 UDP ASSOCIATE 分帧与生命周期组合，拒绝 UDP 分片。
- `observe` 装饰任意结果任务；`ObservedStream` 按放置位置观察线上数据或明文。通知只带关联信息、时长、结果、字节数，不含载荷。定长指标线程安全，外部接收器须满足其共享范围的安全要求。
- 上述 aioquic 到 Mira 的验证还覆盖经认证的 H3 以及 WebSocket 扩展 CONNECT 的二进制、控制和关闭帧。只适用于该方向与负载，不代表所有协议栈。

<a id="decisions-on-record"></a>

## 已记录的决策

| 事项 | 选择 | 边界 |
|---|---|---|
| I/O | 公开完成式接口 | IOCP 与 reactor 共享操作契约 |
| 平台 | 桌面运行，含 Windows MSVC 独立 H3/Retry、MinGW H2/H3、原生 Windows Release（MSVC VS2026、UCRT64 MinGW）；iOS/Android arm64 模拟器执行协议与交叉构建 | 不声称真机验证；BSD 无专用 CI 证据 |
| 就绪接口 | 仅 POSIX，显式宏保护 | 平台扩展，不属于可移植操作契约 |
| 执行 | 惰性 `Task<T>`、单线程 `TaskScope` 启动和汇合、独立工作线程 `LoopGroup` | 有界根任务准入不使单循环或套接字支持多线程；挂起任务不能随意销毁 |
| 库形态 | 编译库与模块化公开头文件 | 实现边界明确；[发布指南](RELEASES.md) 定义源码兼容性并要求使用方重新构建 |
| 错误 | 操作失败用 `std::error_code` + `Result<T>` | `Task` 仍可传播任务体异常，不保证无异常 |
| 语言 | 只支持 C++23，`Result<T>` 直接指代 `std::expected<T, Error>` | 各工具链和标准库分别验证，不要求兼容 C++20 |
| 缓冲 | 当前 `Buffer` 连续存储 | 分段或借用设计须有实测收益和明确所有权契约 |
| 框架 | 不依赖宿主框架，不承诺兼容旧 Aria API | 独立库契约确立后由使用方适配 |
| 协议 | 已实现 HTTP/1.1、TLS、WebSocket/WSS、HTTP/2、QUIC、HTTP/3、SOCKS5、DNS/DoH、MQTT | 实现、独立互操作与逐平台运行证据分别跟踪 |

<a id="staged-acceptance"></a>

## 分阶段验收

每阶段是验收条件，不是完成百分比或发布日期。须记录实测修订版、工具链、平台和配置，不能用历史里程碑代替。

1. **C++23 基础与契约**：构建基线及选用的标准库设施迁至 C++23。记录所有权、线程归属、错误和部分读写语义。编译不依赖 Aria 或兼容适配器的独立最小项目。
2. **生命周期与结构化执行**：验证作用域持有任务和显式汇合、跨层取消、截止时间与安全排空。覆盖读、写、接受、连接、计时器仍挂起时销毁与关闭，嵌套任务失败、重复取消和同时完成。在 kqueue、epoll、IOCP 上结合适用的 Sanitizer 与故障注入，要求仅完成一次，无悬空内核缓冲、失效恢复或资源泄漏。
3. **有界可组合数据流**：已交付正文增量消费、HTTP/1 上传和 H2/H3 有界输出，仍须端到端测量生产与消费。在内存流、TCP、TLS 上验证部分传输、部分失败、提前终止及慢对端，按配置上限测量峰值内存和在途工作。数据报语义已有定义及实现，UDP 模块须证明符合契约。
4. **跨平台与协议正确性**：执行反例、模糊和互操作检查，逐个桌面后端验证归一化错误、EOF、取消与关闭结果。移动端须实际运行后才可从交叉编译提升到运行支持。TLS、移动端、BSD 的缺口须单列，不挪用其他平台结果。
5. **性能与接口**：公布可复现的输入、硬件、编译器、选项和限额。在稳态、过载、频繁建连断连与取消下测量延迟分布、吞吐量、CPU、分配和峰值内存。以相同负载对比适当基线，不从协程语法或接口外形推断性能。考虑稳定化或增加协议族前，先运行独立客户端和服务端示例并审查接口是否清晰。

契约与证据齐备后，使用方迁移和公开发布还须分别审批。不承诺兼容旧 Aria 接口或与其他库的功能逐项对齐。

<a id="implementation-history-not-readiness-certification"></a>

## 实现沿革，不作就绪证明

以下计数仅为历史快照，不是当前总数，也不证明协议或生命周期已完全安全。

**阶段 1：基础接口。** 引入错误模型、`Task<T>`、`Buffer`、执行器与流概念、警告策略和分层约束。当时 CI 覆盖 C++20/C++23 和 Sanitizer。

**阶段 2：事件循环。** `EventLoop` 支持 kqueue、epoll、IOCP 后端，提供完成式 `read` / `write`、计时器、跨线程 `post`。`platform.hpp` 统一检测平台。CI 在三个后端构建并运行测试，另为 iOS、Android 交叉编译。本地 kqueue 历史运行在 C++20、C++23 与 ASan/UBSan 下共记录 118 项检查。桌面 epoll/IOCP 运行覆盖来自 CI；原生 Windows IOCP 另有 2026-10-26 的 MSVC VS2026 和 UCRT64 MinGW 本地 Release 证据。检查数和 CI 作业本身都不能证明当前版本健康或后端生命周期完全正确。

**阶段 3：解析器。** 严格增量解析 HTTP/1.1 请求。`message.hpp` 定义 HTTP 报文类型，其他协议复用前须评审；`limits.hpp` 规定解析上限。119 项检查主要来自已公开的请求走私测试向量，逐字节测试断言网络分片不改变解析结果。

**阶段 4：TCP。** 引入 `Endpoint`、`Listener`、`Socket`、`connect` 与显式独占绑定策略。`ListenOptions::exclusive` 表达拒绝第二次绑定已占用端点的意图。各后端须按平台选项分别实现和验证，不能直接照搬语义各异的 `SO_REUSEADDR`。回环结果不覆盖所有平台、地址族和选项组合。此前事件循环测试依赖 Winsock 不提供的 `socketpair()`，Windows 套接字用例全部跳过。跨平台 TCP 回环首次跑到 IOCP 读写路径，随即发现上文两处 Windows 错误码问题。

**阶段 5：可运行的服务器。** 响应序列化与泛型 `serve_connection` 在真实套接字上贯通。连接循环统一执行三条规则，避免破坏下一请求：排空正文、每个请求只发一个采用单一分帧方式的响应、HEAD 响应带 Content-Length 但不发正文字节。

集成时发现 `ParseStep::need_more` 曾同时表示“字节不足”和“状态已推进，请再调用”。调用方无法区分，导致缓冲已有完整请求时仍从套接字读取，遇 EOF 后关闭连接。现由解析器自行推进状态机，`need_more` 只表示还需字节。

**TLS/HTTPS 基础。** 当时可选的 `Mira::tls`（OpenSSL 3）只依赖核心，不依赖 TCP 或 HTTP。有界内存 BIO 对将同步 TLS 状态转换与异步密文读写分开。不用 SSL 套接字 BIO 或 `SSL_set_fd`，IOCP 与 POSIX 因此共用 TLS 驱动循环。

- 客户端强制校验信任链及 DNS/IP 身份；DNS 连接还发送 SNI。最低 TLS 1.2。在调用线程首次挂起前立即分类 OpenSSL 错误。致命错误使会话失效，未收到 close_notify 就遇到密文 EOF 视为截断。关闭只发送并刷出本地 close_notify，不证明双方已完成关闭。
- SSL 保持上下文存活。借用的传输、区间视图和显式传入的 EventLoop 须保持有效。握手后循环线程可重叠一读一写，拒绝同向并发及重叠握手/关闭。SSL 调用同步串行，密文读写分别使用有界缓冲。每个请求拥有可取消的截止计时器，修改时限不会取消重提底层 I/O，以免 IOCP 隐藏已传输字节。终止性错误永久停止双向操作。读只等待自身产生的输出，不等待无关且受背压的应用写。TLS 1.3 KeyUpdate 和 WSS 双工有专门回归。
- 测试在运行时生成私有 CA、证书和密钥，不提交私钥。HTTPS 复用原 HTTP 循环，覆盖可信/不可信链、DNS/IP 身份不符、加密短读写、大载荷、正常关闭和 TCP 截断。可选 TLS CI 与无依赖构建分开。移动基础库交叉编译、iOS 宿主机冒烟和未签名应用构建不等于实际执行；2026-10-26 模拟器快照补上 TLS/H2/H3 运行证据，仍不含真机。BSD 无专用 CI。
- 同期修复把请求首部未读完时的 EOF 误判为空闲断开的问题，拒绝零读取分块配置。HTTP/1 还提供流式 RequestBodyReader，H2/H3 提供有界增量输出正文。

**结构化任务。** `TaskScope` 接管任务并立即启动、只汇合一次、及时回收子任务帧、协作停止，全部子任务结束后传播首个异常。检查对空任务的等待；受跟踪的 `yield` 在循环关闭时恢复。

**逐操作取消与截止时间。** 操作 ID 永不复用，计时器可取消且不再保存等待器地址。每项 `core` 操作接受停止令牌和绝对截止时间，统一判定一次结果。修复了 `run_once` 重新启用唤醒管道失败时遗留已取出操作的问题，也统一了两份 HTTP 语法。选项贯穿传输、TLS 和 HTTP；TLS 用独立计时器限制应用请求而不转给密文 I/O。UDP 和系统解析等待复用同一机制。取消系统解析等待不中断 getaddrinfo；工作线程持有的状态可在等待结束后存活，不持有循环。

早期取消基线启用 TLS 时注册 8 套常规测试（`core`、`event_loop`、`task_scope`、`transport`、`http_parser`、`http_server`、`http_end_to_end`、`tls_https`），关闭 TLS 时 7 套。另有 8 项 CTest 各在独立进程中触发一次契约违规，要求退出码与终止处理器指定值完全一致，防止普通崩溃冒充主动终止：

- `task_scope_pending-destruction`、`task_scope_unobserved-failure`、`task_scope_abandoned-join`、`task_scope_unstarted-join`；
- `task_contract_sync-get-suspended`、`task_contract_abandoned-awaiter`；
- `event_loop_destroy-during-dispatch`、`event_loop_reentrant-run-once`。

合计启用 TLS 时 16 项，关闭时 15 项。注册数不表示本修订版已经通过。

**生命周期限制。** 销毁已启动但未完成的 `Task`（包括仍在等待的父 `Task`），或在批次分发期间销毁、替换、重入循环，都会终止进程。这是拒绝不安全操作而非恢复，避免释放后继续使用。Windows 取消最初只有 CI 证据，2026-10-26 本地 MSVC VS2026、UCRT64 MinGW 原生 Release 才补上取消套件与 H3 回环长稳测试。IOCP 取消读写仍可能丢弃已移动字节，连接不能复用。跨层支持取消不等于已证明生产就绪或完全安全。

**仍需验收的范围。** 已有 UDP、异步系统解析、HTTP/1 客户端、HTTP/2 引擎、流式请求正文。QUIC/HTTP3 已具备真实 UDP 调度、按 CID 路由的多客户端分发器、关闭与排空保护、可选 Retry 源地址校验，以及上文的路径验证迁移、有界票据恢复、原始 QUIC 早期数据和 H2/H3 扩展 CONNECT。真机协议证据、原生系统信任库集成和进程级内存上限仍不完整。`LoopGroup` 提供绑定各自线程的独立循环，不并发驱动单个循环。`tls::Context` 提供 mTLS 策略；协议队列和载荷预算不是进程 RSS 硬上限。判断当前实测状态请看对应版本的 CI 与测试，而非历史计数。
