<a id="dependency-versions-and-reproducible-builds"></a>

# 依赖版本与可复现构建

Mira 和 [Aria](https://github.com/dqsjqian/Aria) 使用相同格式的 [`dependencies.json`](../dependencies.json)。每项依赖只声明一次来源，可用 `version` 指定版本；工具将解析结果写入 `resolved`。版本缺省、为空或为 `"latest"` 时，仅在首次解析或主动更新时选择最新稳定版，日常构建复用已保存的结果。提交该文件，CI 才能复现同一选择。

| 库 | 版本策略 | 锁定版本 | 用途 |
| --- | --- | --- | --- |
| OpenSSL | latest | 4.1.1 | TLS、DNSSEC、WebSocket、QUIC |
| zlib | latest | 1.4 | WebSocket permessage-deflate |
| nghttp2 | `1.71.0-mira.1` | [1.71.0-mira.1](https://github.com/dqsjqian/nghttp2/releases/tag/v1.71.0-mira.1) | HTTP/2 报文与 CONNECT 隧道 |
| nghttp3 | `1.19.0-mira.1` | [1.19.0-mira.1](https://github.com/dqsjqian/nghttp3/releases/tag/v1.19.0-mira.1) | HTTP/3 报文与 CONNECT 隧道 |
| ngtcp2 | latest | [1.27.1](https://github.com/ngtcp2/ngtcp2/releases/tag/v1.27.1) | QUIC 传输与 OpenSSL 适配器 |

自动选择会跳过下游的 `-mira.N` 标签，维护分支因此固定版本。发布新版本后须显式更新，原因见 [CONNECT 204](#connect-204)。

<a id="cli-and-selection"></a>

## 命令行与版本选择

[ForgeDeps](https://github.com/dqsjqian/ForgeDeps) 负责解析依赖、校验源码和共享构建产物。独立发版的 [ForgeRecipes](https://github.com/dqsjqian/ForgeRecipes) 提供各库的构建脚本与补丁。Mira 只在 `scripts/dependency_config.py` 中选择模块。在构建环境用 Python 3.14+ 安装锁定版本：

```sh
python -m pip install -r requirements-build.txt
python -m forgedeps init /path/to/shared-dependencies
```

当前解释器缺少锁定版本时，`scripts/build.py` 首次运行会自动安装并将解释器传给 CMake。直接运行 CMake 时可用 `-DFORGEDEPS_PYTHON_EXECUTABLE=/path/to/python` 指定解释器。`FORGEDEPS_CMAKE_DIR` 可指定包的 CMake 目录，通常由 `python -m forgedeps cmake-dir` 定位。也可用已授权的 `gh` 访问 GitHub API。

```sh
python3 scripts/dependencies.py update --file dependencies.json
python3 scripts/dependencies.py update --file dependencies.json --only openssl
python3 scripts/dependencies.py update --file dependencies.json --only ngtcp2 --version ngtcp2=1.27.1
python3 scripts/dependencies.py resolve --file dependencies.json --offline
python3 scripts/build.py deps
```

- 本次指定的版本优先于文件声明。若文件固定版本，下次不带覆盖参数解析时恢复声明值；若用默认或 latest 策略，常规解析会保留上次命令行选择，直到再次明确指定或更新。
- `--only` 限制写入范围，与版本覆盖合用时须列出所有覆盖项。所有选中项原子更新，记录完整 GitHub 提交号和下载内容的 SHA256。
- `request_hash` 绑定来源字段与版本策略，任一变化都会使旧结果失效。不要手改 `resolved`。更新成功后仍须按下文验证兼容性。

<a id="cmake-integration"></a>

## CMake 集成

CMake 只为已启用模块准备依赖，并沿用实际编译器、构建配置和 ABI 参数。ForgeDeps 将各库构建到已注册的共享工作区；不同项目的编译器、SDK、架构、配置和 ABI 参数均相同时复用同一产物。构建目录记录 `forgedeps-environment.json`，不合并第三方安装前缀。可用 `FORGEDEPS_HOME` 切换到另一个已初始化的工作区。

OpenSSL 在依赖图中已锁定，不能任意用 `OPENSSL_ROOT_DIR` 替换；宿主机的 OpenSSL 可执行文件仍可独立用于生成证书或互操作测试。

| 选项 | 含义 |
| --- | --- |
| `MIRA_DEP_<NAME>_VERSION` | 指定 `OPENSSL`、`ZLIB`、`NGHTTP2`、`NGHTTP3` 或 `NGTCP2` 的版本 |
| `MIRA_PIN_<NAME>_SOURCE_DIR` | 可信本地源码树；创建快照并计算内容哈希，不与锁文件核验 |
| `MIRA_DEPENDENCIES_FILE` | 另一个完整的依赖文件；留空使用 Mira 的 `dependencies.json` |
| `MIRA_DEPENDENCIES_OFFLINE` | 强制使用已锁定的元数据和下载缓存，等同于 `FORGEDEPS_OFFLINE=1` |
| `MIRA_DEPENDENCIES_CONFIGURATION` | 依赖构建配置；多配置生成器须选其一，默认 Release |
| `FORGEDEPS_PYTHON_EXECUTABLE` / `FORGEDEPS_CMAKE_DIR` / `FORGEDEPS_HOME` | 工具解释器、桥接目录和共享工作区 |

```sh
cmake -S . -B build/custom -DMIRA_ENABLE_HTTP3=ON -DMIRA_DEP_OPENSSL_VERSION=4.0.3
```

覆盖项和缺失的解析结果写入构建目录下未纳入版本控制的 `mira-dependencies.json`，不改源码树。该文件绑定原依赖文件的完整指纹；原始要求或解析结果变化，旧选择即失效。清空缓存选项（如 `-DMIRA_DEP_OPENSSL_VERSION=`）可恢复项目策略与结果。团队共享的选择应由更新工具写入，不要改构建缓存。旧拼法 `MIRA_DEPENDENCY_CONFIGURATION` 仍可用，但已弃用，请改用 `MIRA_DEPENDENCIES_CONFIGURATION`。

<a id="leased-sessions-and-ci"></a>

## 产物租约与 CI

构建脚本在配置、编译和测试期间持有产物租约。直接执行 CI 命令时，`scripts/ci/dependency_session.py` 从构建目录查找产物记录，在持有所选代次租约时重新配置。单独构建或安装时，用下述方式防止并发替换依赖包：

```sh
python -m forgedeps run --environment build/custom/forgedeps-environment.json -- cmake --build build/custom
```

独立的 HTTP/3 curl 也是共享产物，构建时精确引用使用方环境中的协议库：

```sh
python scripts/ci/build_interop_curl.py --environment build/protocols/forgedeps-environment.json
```

可执行文件路径记录在 `build/interop-curl/binary.txt`；curl 自身的 `environment.json` 保留所有传递依赖的代次，供持有租约的测试命令使用。

<a id="packages"></a>

## 使用产物包

从 1.7.0 起，[Release](https://github.com/dqsjqian/Mira/releases) 附带预编译产物包和索引 `packages.json`。使用 ForgeDeps 的项目在 `dependencies.json` 的 `mira` 条目加一行，再重新解析：

```json
"packages": "packages.json"
```

```sh
python -m forgedeps resolve --file dependencies.json --update --only mira
```

锁文件会记录索引的 SHA256，索引再记录每个包的 SHA256。配置时 CMake 逐个说明依赖来自产物包还是源码。

| 包 | 最低系统或工具链 |
| --- | --- |
| `macos-arm64-appleclang21` | macOS 13.0 |
| `ios-arm64`、`iossimulator-arm64` | iOS 15.0 |
| `android24-arm64` | Android API 24，NDK r30 |
| `linux-x64-gcc16` | glibc 2.41 |
| `windows-x64-msvc<版本>` | 同一 `_MSC_VER`；其中的 C 库可用于更新的工具集 |
| `windows-x64-mingw-ucrt-gcc16` | MSYS2 UCRT64 |

只发布 Release 静态库。Mira 不承诺跨版本二进制兼容，因此每个包只对应一个 Mira 版本；其他编译器、C++ 标准或 ABI 选项自动改用源码。`FORGEDEPS_PACKAGES=off` 始终编译源码，`require` 则在没有可用包时报错。完整规则见 [ForgeDeps 文档](https://github.com/dqsjqian/ForgeDeps/blob/main/docs/PACKAGES.md)。

不使用 ForgeDeps 时，解压后把包内各库目录加入 `CMAKE_PREFIX_PATH`，并在 `find_package(Mira ...)` 中写明所需组件。

## CONNECT 204

2026-11-30 核对时，上游 nghttp2 v1.71.0 和 nghttp3 v1.19.0（含各自默认分支）先将 204 判为无正文响应，再处理 CONNECT 语义，导致成功的 CONNECT 204 之后的隧道 DATA 被拒绝。按 [RFC 9110 第 9.3.6 节](https://www.rfc-editor.org/rfc/rfc9110.html#section-9.3.6)，任何成功的 CONNECT 2xx 响应都应切换到隧道模式，接收方必须忽略该响应的 Content-Length。

维护分支优先应用上述规则。普通 204、HEAD 和 304 的内容限制不变；失败的 CONNECT 响应仍须校验 Content-Length。Mira 保留线上真实状态码，并继续拒绝在发出的成功 CONNECT 响应中设置 Content-Length。

公开头文件分别定义值为 1 的 `NGHTTP2_HAS_CONNECT_2XX_TUNNEL` 和 `NGHTTP3_HAS_CONNECT_2XX_TUNNEL`。Mira 仅在对应能力存在时启用 204 隧道；使用缺少该能力的上游库构建时，CONNECT 204 返回 `not_supported`。头文件与库文件必须来自同一安装。数字版本与 ABI 兼容上游基线，运行时版本字符串含 `-mira.N`，便于识别下游构建。

<a id="updating-and-verifying"></a>

## 更新与验证

1. 先用上游最新发行版验证所需能力。若缺陷仍可复现，按[共同维护策略](https://github.com/dqsjqian/ForgeDeps/blob/main/docs/DEPENDENCY-MAINTENANCE.md)维护最小改动的分支：提供上游无法通过的回归用例、受支持平台的 CI、不可变发行版和明确的上游同步流程。
2. 各分支的 `MIRA.md` 说明稳定基线与发布流程。`v<upstream>-mira.N` 在对应上游标签上叠加下游提交，`main` 跟随上游开发。使用发布附件 `.tar.xz`，其中含已提交源码、精确版本的递归子模块、许可证及 `MIRA-SOURCE.json` 来源清单。GitHub 自动生成的源码包不含子模块内容。
3. 改锁定版本前，先跑维护分支的库回归和归档 CI，再验证 Mira 的 H2/H3 CONNECT 矩阵、常规 HTTP 流量、运行时驱动及与独立 aioquic 的互操作。矩阵覆盖 200、201、204、双向 WebSocket DATA、半关闭、取消、背压和状态码保留。CI 的独立对端检查必须支持 204。
4. 同步更新 ForgeRecipes 默认值和本仓锁文件。`scripts/ci/test_protocol_deps.py` 核对每个固定配方版本及归档哈希与 `dependencies.json` 一致。不得改动已发布标签及归档哈希。上游稳定版通过这些回归后，再评估是否撤掉下游补丁。
