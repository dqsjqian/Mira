<a id="modulestransport--tcp-udp-local-streams"></a>

# modules/transport — TCP、UDP 与本地流

`Socket` 满足 `Mira::AsyncStream`，协议无需引用具体套接字类型。传输层只能包含 `Mira/core/…`，不能依赖上层模块；违反时 `scripts/ci/check_layering.py` 会让构建失败。

| 接口 | 职责 |
| --- | --- |
| `Endpoint` | 表示数字形式的 IPv4 / IPv6 地址；不解析名称，DNS 有独立的协议模块 |
| `Listener` | 按显式的 `ListenOptions` 执行 `bind`，用 `accept` 接受连接 |
| `Socket` | `read_some` / `write_some` 允许部分读写；`shutdown_send` 关闭发送方向，`close` 关闭连接 |
| `connect` | 按 `ConnectOptions` 主动建立连接 |

各项异步操作把 `OperationOptions` 原样传给事件循环，因此 `Socket` 也满足 `BoundedStream`。`connect` 将这组选项与 `ConnectOptions` 分开：套接字配置可以复用，停止令牌和绝对截止时间只属于单次调用，不能沿用首次调用的时限。

<a id="why-listenoptionsexclusive-exists"></a>

## 为什么提供 `ListenOptions::exclusive`

POSIX 的 `SO_REUSEADDR` 允许重新绑定处于 `TIME_WAIT` 的端口；Windows 的同名选项却允许第二个进程抢占在用端口，两个服务器都能成功监听并分走连接。Mira 暴露的是独占监听的意图，而非跨平台的 `SO_REUSEADDR` 开关。各平台自行组合套接字选项，完整依据见 `tcp.hpp`。

<a id="additional-transports-and-composition"></a>

## 其他传输与组合

- **UDP**：`udp::Socket` 保留消息边界，支持有界收发、截断报告、停止令牌与截止时间。ASM 组播成员关系、出接口、跳数和回环均须显式操作。POSIX 可获取目的地址、接口、流量类别和内核接收时间戳，`send_message` 可为单个数据包选择平台支持的源信息。Windows 不支持的元数据选项会明确报错。不提供 SSM 或批量接口；`DatagramTransport` 与 `AsyncStream` 分离。
- **本地流**：`local::Socket` 和 `local::Listener` 在受支持的 POSIX 平台上实现 Unix 域流。
- **解析与拨号**：系统解析器与 `tcp::dial` 组合有界名称解析和按地址族交错的连接尝试。可选的有界正负缓存和在途查询合并不影响等待者独立取消。缓存期限由调用方指定，不等于 DNS TTL；`clear_cache` 防止旧查询回填缓存。已进入的 `getaddrinfo` 无法中断，析构时须等待工作线程结束。
- **直接 DNS 查询**：`dns::query_udp` / `query_tcp` 无需解析线程，按截止时间完成独立的线上报文交换，不自动执行 NSS 或发现服务器。
- **服务端**：`tcp::serve` 提供连接准入、结构化处理器和分阶段关闭。资源预留仅限制记账额度，不限制进程 RSS。

<a id="explicit-file-transfer-and-resolver-configuration"></a>

## 文件传输与解析器配置

`FileSource` 持有只读普通文件。`tcp::Socket::send_file` 用 Linux/macOS 的 `sendfile` 或 Windows 的 `TransmitFile` 发送指定区间。`TransferMode::copy` 走有界复制路径，`require_native` 不会悄悄回退。结果分别报告原生传输与复制字节数。`send_buffer` 目前只做复制并如实报告，尚未实现 Linux MSG_ZEROCOPY 和错误队列完成通知。`bench_file_transfer` 比较两条文件路径并逐字节校验。

普通文件缺页和回退读取可能阻塞，低延迟事件循环应使用驻留内存的文件。对端消费完字节前不得修改源文件。取消或超时时可能已发出部分数据，应关闭连接，不要重试原区间。

`system_dns_config` 在 Apple、Windows、Linux/BSD 上获取默认服务器配置快照；`parse_resolver_config` 对传入的 resolv.conf 快照施加大小限制并校验。两者均不实现分域 DNS 或 VPN 策略。需要原生 NSS/getaddrinfo 语义时使用 `Resolver`。Android 调用方须显式提供 Network LinkProperties 中的 DNS 服务器，不读取未公开的系统属性，也不回退到公共 DNS。

**移动端验证**：交叉编译、模拟器运行与真机实测是三类证据。`scripts/ci/run_mobile_tests.py` 在 iOS 模拟器或 Android 模拟器中运行已构建的 CTest 程序，保留逐项结果；宿主机测试程序记为跳过，不计为通过。
