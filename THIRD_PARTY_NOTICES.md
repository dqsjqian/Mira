<a id="third-party-licenses-and-redistribution"></a>

# 第三方许可与再分发

Mira 自有代码采用 [MIT](LICENSE) 许可。下列依赖各自保留原许可证；只要再分发源码或二进制文件时遵守相应条款，Mira 自有代码无需更改许可。Mira 的 MIT 声明不能替代上游声明。

本清单于 2026-11-30 对照 CMake 模块依赖和 [dependencies.json](https://github.com/dqsjqian/Mira/blob/main/dependencies.json) 锁定的源码包核查。它不能替代下游产品实际使用的软件包随附的许可原文。

<a id="runtime-libraries"></a>

## 运行时库

| 组件 | 用途 | 已核对的许可与源码 |
|---|---|---|
| OpenSSL（`libssl`、`libcrypto`） | TLS、WebSocket 密码学原语、QUIC ossl 适配器 | [Apache-2.0](https://openssl-library.org/source/license/)；源码构建锁定 [OpenSSL 4.1.0](https://github.com/openssl/openssl/blob/openssl-4.1.0/LICENSE.txt) |
| zlib | WebSocket permessage-deflate | [Zlib](https://zlib.net/zlib_license.html)；源码构建锁定 [zlib 1.4](https://github.com/madler/zlib/blob/v1.4/LICENSE) |
| nghttp2 | HTTP/2 与 HPACK | [MIT，锁定源码 1.71.0-mira.1](https://github.com/dqsjqian/nghttp2/blob/v1.71.0-mira.1/COPYING)（基于上游 1.71.0 的维护分支） |
| ngtcp2 及其 ossl 适配器 | QUIC 传输与 OpenSSL 集成 | [MIT，锁定源码 1.26.0](https://github.com/ngtcp2/ngtcp2/blob/v1.26.0/COPYING)，另见下方嵌入组件声明 |
| nghttp3 | HTTP/3 与 QPACK | [MIT，锁定源码 1.19.0-mira.1](https://github.com/dqsjqian/nghttp3/blob/v1.19.0-mira.1/COPYING)（基于上游 1.19.0 的维护分支），另见下方嵌入组件声明 |

基础核心、传输和 HTTP/1 模块不需要外部协议库。以上依赖由可选模块引入。OpenSSL 3.0 以前的 OpenSSL/SSLeay 双重许可不适用于 OpenSSL 3 或本项目锁定的 4.1.0。

<a id="embedded-code-in-the-pinned-protocol-libraries"></a>

### 锁定协议库中的嵌入代码

仅查看顶层 COPYING 文件无法识别全部上游贡献者：

| 嵌入组件 | 使用位置 | 许可 |
|---|---|---|
| sfparse 结构化字段解析器 | nghttp2 和 nghttp3 库源码 | MIT；见 nghttp3 [锁定的 sfparse 子模块修订版](https://github.com/ngtcp2/sfparse/blob/4b313cfd2e1b389ae632b36dcd50402307289af2/COPYING) |
| Bjoern Hoehrmann UTF-8 DFA | 两份 sfparse 实现 | MIT 声明内嵌在相应的 `sfparse.c` 源码中 |
| PCG 随机数生成器 | `ngtcp2_pcg.c` | Apache-2.0 OR MIT；Mira 打包依赖时选择 [MIT](https://github.com/imneme/pcg-c/blob/83252d9c23df9c82ecb42210afed61a7b42402d7/LICENSE-MIT.txt) |
| Chromium/QUICHE 窗口过滤器 | ngtcp2 1.26.0 之前版本的 `ngtcp2_window_filter.c`，锁定的 1.26.0 源码已不含此文件 | [上游对应修订版的 BSD-3-Clause](https://github.com/google/quiche/blob/5be974e29f7e71a196e726d6e2272676d33ab77d/LICENSE) |

协议依赖构建工具将顶层和嵌套目录中的许可原文、相关源码版权声明安装到其前缀下的 `share/licenses/`，并提供嵌入代码引用的 PCG MIT 和 Chromium BSD 许可原文。munit 等仅供上游测试的组件不参与这些库的构建。

<a id="what-distributors-must-retain"></a>

## 再分发时须保留的内容

- **MIT**：再分发副本或实质性部分时，保留原始版权和授权声明。
- **OpenSSL / Apache-2.0**：附上许可证，保留适用的上游版权、归属声明和 NOTICE 内容，并标记改过的上游文件。许可证还规定了专利和商标条款。通过库接口链接不要求 Mira 改用 Apache-2.0，见[第 1、3、4、6 节](https://www.apache.org/licenses/LICENSE-2.0)。
- **Zlib**：不得冒称原作者，须标明修改过的源码版本，在源码分发包中保留原声明。制作二进制包时也应附上软件包的许可信息。
- **BSD-3-Clause**：在源码及二进制分发材料中保留版权、条件和免责声明，不得暗示上游背书。

Mira 源码包只含自身源码和构建脚本，不捆绑 OpenSSL、zlib 或 ng 系列实现。CMake 解析外部依赖，安装 Mira 时不将独立的依赖库复制到 SDK。但 Mira 共享库或应用程序可能静态链接依赖代码，分发这类二进制文件也须附上相应声明。无论静态还是动态链接，都不会把上游代码变成 Mira 自有的 MIT 代码。

协议构建工具的许可目录只覆盖其锁定的协议库构建。若 OpenSSL、zlib 或其他包来自系统或供应商安装，请另行收集这些包实际附带的许可和声明。还须保留已启用的传递依赖功能及随包编译器运行库的许可。上表并非完整的二进制包物料清单。

<a id="build-and-validation-tools"></a>

## 构建与验证工具

以下外部开发工具不链接到 Mira，也不包含在源码发行包中：

| 工具 | 用途 | 上游许可 |
|---|---|---|
| curl（含锁定的 HTTP/3 客户端） | 独立互操作测试 | [curl license](https://curl.se/docs/copyright.html)，借鉴 MIT/X 但不完全相同 |
| Autobahn Testsuite | WebSocket 客户端和服务端一致性测试 | [Apache-2.0](https://github.com/crossbario/autobahn-testsuite/blob/v25.10.1/LICENSE) |
| Eclipse Mosquitto | 独立 MQTT 代理测试 | [EPL-2.0 OR BSD-3-Clause (EDL-1.0)](https://github.com/eclipse-mosquitto/mosquitto/blob/v2.1.2/LICENSE.txt) |
| LLVM/libFuzzer | 模糊测试和插桩 | [Apache-2.0 with LLVM exceptions](https://llvm.org/docs/DeveloperPolicy.html#license) |

独立运行测试工具不改变 Mira 的许可。再分发这些工具、其 Docker 镜像或自身依赖时，须分别遵守对应条款并附上声明；这些产物不在 Mira 源码包内。

工具链和操作系统库另有分发条款。例如 [GNU libstdc++ 使用 GPLv3 with the GCC Runtime Library Exception](https://gcc.gnu.org/onlinedocs/libstdc++/manual/license.html)，允许符合条件的编译产物与独立的非 GPL 模块组合。该例外不等于引入仅受 GPL 许可的网络依赖。Mira 的 MIT 许可也不授予任意编译器或运行时 SDK 的再分发权。

<a id="updating-dependencies"></a>

## 更新依赖

更换锁定版本、TLS 后端或二进制包组成时，重新核对上游顶层和嵌入组件的声明。须保留原文，不得以本摘要替代，也不得擅自变更第三方代码的许可。Mira 的版本来源和发布流程见[发布指南](https://github.com/dqsjqian/Mira/blob/main/docs/RELEASES.md)。
