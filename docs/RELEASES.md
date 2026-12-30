<a id="versions-and-release-consumption--版本与发布"></a>

# 版本与发布

根目录 [CMakeLists.txt](../CMakeLists.txt) 的 `project(Mira VERSION ...)` 是库版本的唯一定义。CMake 据此生成 `mira/core/version.hpp`、安装包版本及各编译模块的版本。文档和 CI 路径不另存当前版本号，README 不重复记录源码包哈希。[版本记录](../CHANGELOG.md) 保留历史发布与开发里程碑。

<a id="compatibility"></a>

## 兼容性

Mira 按语义化版本维护源码兼容性：破坏公开 API 的变更须升主版本。已安装的 CMake 包使用 `SameMajorVersion`，`EXACT` 要求版本完全一致。稳定版之前的历史版本按次版本判断兼容性。协议版本、依赖锁定值和编译器要求各自独立，不随库版本号一同变更。

<a id="abi-policy-decision-2026-10-25"></a>

### ABI 策略（2026-10-25 决议）

**同一主版本承诺源码兼容，不承诺任何两个版本间的二进制兼容，包括补丁版本。** 使用方须锁定标签和 SHA256，每次更换 SDK 都重新构建自己的代码。[产物包](dependencies.md#packages)只对应一个 Mira 版本和一套工具链，由锁文件固定。`SameMajorVersion` 只检查源码层面的兼容性。

这一取舍与 Abseil、fmt 类似。模板、仅头文件模块和内联函数在使用方编译，协程帧布局、模板实例和内联实现都可能随头文件改变。编译模块以静态库交付，更换 SDK 本就需要重新链接，强求 ABI 稳定只会限制头文件演进。

若将来承诺 ABI，还须引入带版本号的内联命名空间、为编译模块提供稳定的 C ABI，并在 CI 检查 ABI 兼容性。主版本变更前不考虑该议题，这不是路线图承诺。

<a id="choosing-and-pinning-a-release"></a>

## 选择并锁定版本

从 [Releases](https://github.com/dqsjqian/Mira/releases) 选择标签、源码包和 SHA256，写入应用的依赖锁文件。按对应标签阅读 README 与 API，不用会变化的 `main` 或 `latest` 地址做可复现构建。校验值见发布附件 `SHA256SUMS` 和发布说明；放在包外可避免自引用，也无需在多语言 README 中重复维护。

**直接构建源码**：假设应用已定义 `my_app`，先从锁文件设置 `MIRA_SOURCE_URL` 和 `MIRA_SOURCE_SHA256`：

```cmake
include(FetchContent)
if(POLICY CMP0135)
    cmake_policy(SET CMP0135 NEW)
endif()
set(MIRA_BUILD_TESTS OFF CACHE BOOL "Build Mira tests" FORCE)
set(MIRA_BUILD_EXAMPLES OFF CACHE BOOL "Build Mira examples" FORCE)
FetchContent_Declare(Mira
    URL "${MIRA_SOURCE_URL}"
    URL_HASH "SHA256=${MIRA_SOURCE_SHA256}"
)
FetchContent_MakeAvailable(Mira)
target_link_libraries(my_app PRIVATE Mira::transport Mira::http)
```

也可在 CMake 外校验并解压源码包，再用 `add_subdirectory(vendor/Mira)`。

**使用已安装的 SDK**：同样从应用锁文件读取所需版本：

```cmake
find_package(Mira ${MIRA_REQUIRED_VERSION} EXACT REQUIRED COMPONENTS core transport http)
target_link_libraries(my_app PRIVATE Mira::transport Mira::http)
```

<a id="release-verification"></a>

## 发布验证

1. 更新版本和变更记录，编译使用已安装 SDK 的独立项目，再推送候选提交。逐项检查 CI 作业及警告。
2. 代码、构建配置或验证工具有变化时，必须等该候选提交的 CI 通过，并手动运行 [`packages`](../.github/workflows/packages.yml) 成功，再打标签、发布。后续若只改 Markdown，可复用先前的通过结果，但须核实完整差异仅含 Markdown 文件，并在发布说明同时记录实测提交和发布提交。
3. 推送标签后，[`packages`](../.github/workflows/packages.yml) 工作流构建各平台产物包，在独立工程中验证，再连同源码包、`packages.json` 和 `SHA256SUMS` 放入草稿 Release，并生成来源证明。检查附件、补全说明后手动发布草稿，重新下载并校验；可用 `gh attestation verify <文件> --repo dqsjqian/Mira` 核对来源。发布说明须链接成功的 CI 运行并写明验证边界。历史结果不能证明后续代码或构建改动有效。

再分发前请核对[第三方许可](../THIRD_PARTY_NOTICES.md)。源码包不捆绑外部依赖的实现。二进制包若包含这些实现，须保留相应许可证和声明，包括嵌入组件；Mira 的 MIT 许可不能替代它们。
