# 沙箱日志知识

本文只记录应用沙箱日志和页面切换日志的写入、缓冲、轮转和快照边界。日志写入主链路见 `log-pipeline.md`，隐私格式化见 `privacy-formatting.md`。

## 架构总览

沙箱日志代码位于 `frameworks/sandbox_log/`，编译为独立共享库 `libsandboxlog`（`interfaces/sandbox_log/BUILD.gn`）。公共 API 头文件位于 `interfaces/sandbox_log/include/`，内部实现头文件位于 `frameworks/sandbox_log/include/`。

### 类层次

```
AsyncLogWorker (async_log_worker.h/cpp)          BaseFileManager (base_file_manager.h/cpp)
  ├── AppLogger (app_logger.h/cpp)                 ├── AppLogFileManager (app_log_file_manager.h/cpp)
  │     ├── PRIVATE_SANDBOX 单例                   │     └── LogMmapManager (log_mmap_manager.h/cpp)
  │     └── PUBLIC_SANDBOX 单例                    └── PageSwitchLogFileManager (page_switch_log_file_manager.h/cpp)
  └── PageSwitchLogger (page_switch_logger.h/cpp)        └── LogMmapManager
```

- `AsyncLogWorker`：异步写入基类，内部维护 `std::thread` + `std::queue<std::string>` + `condition_variable`，子类实现 `WriteLogToBuffer`。
- `BaseFileManager`：文件管理基类，提供 `WriteLog`（先写 mmap，满则刷盘）、`Flush`、`WriteMmapToFd`、`CloseCurrentFile`，子类实现 `FlushMmapToFile`。
- `LogMmapManager`：mmap 缓冲管理，独立于文件管理器，可被临时实例化（快照刷新场景）。
- `sandbox_utils.h/cpp`：文件锁（`LockFile`/`UnlockAndCloseFd`/`IsFileWriteLocked`）、字符串分割（`SplitString`）、时间转换（`GetTimeString`/`TimeStrToTimestamp`）等工具函数。

### 接口分层

沙箱日志有两条接口路径，公共 API 和内部 API 分离：

**应用日志路径**（内部接口，`libhilog` → `libsandboxlog`）：

```
libhilog (hilog_printf.cpp)
  │  #include "app_sandbox_log_wrapper.h"   ← 内部头 (frameworks/sandbox_log/include/)
  │  调用 WritePrivateSandboxStr() 等       ← 自由函数，符号导出于 libsandboxlog.map
  ▼
app_sandbox_log_wrapper.cpp                 ← Facade 层，转发到 AppLogger
  │  #include "app_logger.h"
  ▼
AppLogger                                   ← 内部实现类，不导出符号
```

`app_sandbox_log_wrapper.h`/`app_sandbox_log_wrapper.cpp` 是 `libhilog` 与 `AppLogger` 之间的 Facade 层。10 个自由函数（`WritePrivateSandboxStr`、`WriteShareSandboxStr`、`FlushPrivateSandboxLog` 等）声明在内部头文件中，不在 `interfaces/` 公共接口层暴露，但符号在 `libsandboxlog.map` 中导出以支持跨 .so 链接。`AppLogger` 类方法不导出。

**页面切换日志路径**（公共接口，外部调用者 → `libsandboxlog`）：

```
外部调用者
  │  #include "page_switch_log.h"           ← 公共头 (interfaces/sandbox_log/include/)
  │  调用 WritePageSwitch() / WritePageSwitchStr() 等
  ▼
page_switch_log.cpp                         ← 公共 API 实现，转发到 PageSwitchLogger
  │  #include "page_switch_logger.h"
  ▼
PageSwitchLogger                            ← 内部实现类，不导出符号
```

### 公共 API 头文件结构

`interfaces/sandbox_log/include/` 下三个头文件：

| 头文件 | 内容 |
| --- | --- |
| `page_switch_log.h` | 伞头文件，include `_c.h` 和 `_cpp.h` |
| `page_switch_log_c.h` | C API：`WritePageSwitch`、`RegisterPageSwitchLogStatusCallback`、`UnregisterPageSwitchLogStatusCallback` |
| `page_switch_log_cpp.h` | C++ API：`WritePageSwitchStr`、`IsPageSwitchLoggable`、`SetPageSwitchStatus`、`CreatePageSwitchSnapshot`、`FlushPageSwitchLog` |

`libsandboxlog.map` 导出两类符号：C API 以 `extern "C"` 导出，C++ API 和应用日志 wrapper 以 `extern "C++"` 导出。

## 三条沙箱日志路径

| 路径 | 类 | 单例方法 | 日志目录 | mmap 大小 | 单文件最大 | 最大文件数 |
| --- | --- | --- | --- | --- | --- | --- |
| 应用日志（私有沙箱） | `AppLogger`（`PRIVATE_SANDBOX`） | `GetInstancePrivateSandbox()` | `/data/storage/el2/base/files/hiapplog/` | 16KB | 2MB | 50 |
| 应用日志（共享沙箱） | `AppLogger`（`PUBLIC_SANDBOX`） | `GetInstancePublicSandbox()` | `/data/storage/el2/log/hiapplog/` | 16KB | 2MB | 50 |
| 页面切换日志 | `PageSwitchLogger` | `GetInstance()` | `/data/storage/el2/log/page_switch/` | 8KB | 128KB | 2 |

应用日志沙箱由 `HiLogPrintSandboxLog`（`hilog_printf.cpp`）根据 `OutputType` 路由：
- `PRIVATE_SANDBOX_ONLY`：仅写私有沙箱。
- `SHARE_SANDBOX_ONLY`：仅写共享沙箱。
- `PRIVATE_SANDBOX_WITH_CONSOLE`：同时写私有沙箱和 hilogd。
- `SHARE_SANDBOX_WITH_CONSOLE`：同时写共享沙箱和 hilogd。
- `SANDBOXLOG_DEFAULT`：默认行为，仅写 hilogd。

页面切换日志由 `WritePageSwitch` / `WritePageSwitchStr` 直接调用，不经过 `HiLogPrintArgs`。

## 异步写入模型

`AsyncLogWorker` 提供异步写入能力，避免日志写入阻塞调用线程：

- **线程模型**：`AsyncWriteLog` 检测 `worker_` 未 joinable 时按需创建工作线程，线程名通过 `pthread_setname_np` 设置（`applog` 或 `switch_log`）。
- **队列**：`std::queue<std::string>` + `std::mutex` + `condition_variable`，生产者加锁入队后 `notify_one`，消费者 `wait` 后 `WriteLogToBuffer`。
- **停止**：`StopWorker` 设置 `stop_` 标志，`notify_one` 唤醒线程，`join` 等待退出。剩余队列中的日志会被处理完后才退出。
- **状态管理**：`loggable_`（`std::atomic<bool>`）控制日志开关，`initialized_` 标记文件管理器是否已初始化。

`AppLogger::SetStatus(true)` 在 `initialized_` 为 false 时初始化 `AppLogFileManager`；`SetStatus(false)` 时自动 `FlushLog` 刷盘。`PageSwitchLogger::SetStatus` 仅对 HAP 进程（`uid >= 10000`）生效，状态变更时通过回调通知注册者。

## mmap 缓冲模型

沙箱日志使用 mmap 映射的持久化文件作为缓冲：

- **持久化文件名**：
  - 应用日志私有沙箱：`.persist_sandbox_log_<pid>`
  - 应用日志共享沙箱：`.persist_sandbox_log_<pid>`
  - 页面切换日志：`.persist_sandbox_log_<processName>_<instanceIndex>`
- **mmap 布局**：头部 `METADATA_SIZE`（`sizeof(size_t)`，8 字节）存储 `currentOffset`，之后是数据区。
- **写入流程**：`BaseFileManager::WriteLog` → 检查容量 → `LogMmapManager::Write`（`memcpy_s` 到数据区）→ 递增 `currentOffset` → `UpdateMetadata`（写头部）→ `msync(MS_ASYNC)`。
- **刷新流程**：当 mmap 数据区满时，`FlushMmapToFile` 将 mmap 内容写入当前日志文件，然后 `LogMmapManager::Reset` 清空数据区。
- **崩溃安全**：mmap 映射为 `MAP_SHARED`，进程崩溃时数据不丢失；重启后通过 `FlushAbandonedPersistFiles` 恢复残留数据。

## 文件锁与并发

沙箱日志使用 `fcntl` 文件锁（`F_OFD_SETLK`）实现进程间互斥，工具函数位于 `sandbox_utils.cpp`：

- **锁操作**：`LockFile` 以 `O_WRONLY|O_APPEND|O_CREAT` 打开，设置 `F_WRLCK` 写锁。
- **fdsan 标签**：fd 通过 `fdsan_exchange_owner_tag` 标记为 `HILOG_FDSAN_TAG`（`0xd002d00`），防止 fd 泄漏误用。
- **解锁**：`UnlockAndCloseFd` 设置 `F_UNLCK` 后 `fdsan_close_with_tag` 关闭。
- **锁检测**：`IsFdWriteLocked` / `IsFileWriteLocked` 使用 `F_OFD_GETLK` 检测文件是否被锁。
- **轮转时跳过已锁文件**：`SeekFileIndexes`（页面切换）在扫描实例 ID 时跳过已锁文件；`DeleteOldestFiles`（应用日志）删除超出上限的旧文件时跳过已锁文件。

## 应用日志文件管理

`AppLogFileManager` 管理应用日志的文件创建、轮转和老化：

- **文件命名**：`hiapplog.<pid>.<index>.<timestamp>.log`（index 为 3 位序号，timestamp 格式 `%Y%m%d-%H%M%S`）。
- **轮转条件**：文件大小 + mmap 大小 >= `maxLogFileSize`（2MB），或跨天（`tm_mday` 变化）。
- **轮转策略**：`currentFileIndex_` 递增，达到 `maxLogNum`（50）后回绕到 0。
- **老化策略**：`DeleteOldestFiles` 保留 `MAX_RESERVED_LOG_FILE_NUM`（50）个文件，按修改时间从旧到新删除，跳过已锁文件。
- **崩溃恢复**：`FlushAbandonedPersistFiles` 扫描日志目录中 `.persist_sandbox_log` 前缀的文件，跳过已锁文件，从文件名提取 pid，将 mmap 残留数据追加到该 pid 最新日志文件，然后删除持久化文件。

## 页面切换日志的实例管理

`PageSwitchLogFileManager` 支持多进程多实例：

- **进程数上限**：`MAX_PROCESS_COUNT = 5`
- **实例数上限**：`MAX_INSTANCE_COUNT = 10`
- **文件命名**：`page_switch-<processName>-<instanceID>-<fileID>.log`（短横线分隔）
- **进程名处理**：`GetFormattedProcessName` 去除 `:数字` 后缀，将 `:`/`/`/`-` 替换为 `_`。
- **实例选择**：`SeekFileIndexes` 遍历 1~10 实例，跳过已锁实例，找到空闲实例后确定 `currentInstanceIndex_` 和 `currentFileIndex_`。
- **轮转策略**：文件满后 `currentFileIndex_` 递增；达到 `maxLogNum`（2）后，将后续文件 ID 前移（删除最旧，其余 ID 减 1），在最大 ID 位置创建新文件。
- **老化策略**：
  - 日志文件：保留 `MAX_RESERVED_LOG_FILE_NUM = 100` 个，超出的按组（processName-instanceID）删除最旧。
  - 快照文件：保留 `MAX_RESERVED_SNAPSHOT_FILE_NUM = 40` 个。
- **时间过滤**：快照收集时只包含与事件时间差不超过 24 小时的日志文件。

## 快照

`PageSwitchLogFileManager::CreateSnapshot` 生成日志快照：

1. 确保快照目录存在。
2. 格式化事件时间字符串（`%04d%02d%02d%02d%02d%02d%03d`，17 字符）。
3. 收集页面切换日志文件（默认跳过已锁文件，`enablePackAll` 时包含全部）。
4. 过滤：`|eventTime - modifyTime| <= 24h`。
5. 对最新日志文件，刷新其 mmap 残留数据到文件（`FlushTempMmapToFile`）。
6. 复制日志文件到快照目录（`<prefix>-<time>.log`）。
7. 老化快照文件，超出 `MAX_RESERVED_SNAPSHOT_FILE_NUM` 的从旧到新删除。
8. 返回 JSON 数组格式的快照文件路径列表（cJSON）。

## 不要混用的沙箱配置

| 配置 | 用途 | 常见误用 |
| --- | --- | --- |
| `OutputType` | 控制日志输出路由（沙箱/hilogd/both） | 混淆 `PRIVATE_SANDBOX_ONLY` 和 `SHARE_SANDBOX_ONLY` |
| `SetPageSwitchStatus` | 页面切换日志开关 | 当成应用日志开关 |
| `SetPrivateSandboxStatus` / `SetPublicSandboxStatus` | 应用日志沙箱开关（`app_sandbox_log_wrapper` 内部接口） | 混淆私有和共享沙箱 |
| `g_sandboxDomains` + `g_sandboxIsExclude` | 按 domain 路由到沙箱 | 忘记排除列表和包含列表的语义差异 |

## 修改前检查

- 修改 mmap 缓冲逻辑是否影响崩溃恢复（`FlushAbandonedPersistFiles` 依赖 mmap 数据区布局）？
- 修改文件锁逻辑是否影响多进程并发写入（锁检测用于轮转时跳过活跃文件）？
- 修改文件名格式是否影响老化策略和快照收集的文件匹配？
- 修改 `OutputType` 路由是否影响已有应用的日志输出行为？
- 新增沙箱日志类型是否需要同步修改 NAPI 和 ETS 绑定的 `OutputType` 枚举？
- mmap 的 `METADATA_SIZE` 是否被保留？修改会导致已有持久化文件的 `currentOffset` 读取错误。
- `app_sandbox_log_wrapper.h` 中的函数签名变更是否需要同步更新 `libsandboxlog.map` 导出符号？

## 代码和测试

应用日志沙箱从 `frameworks/sandbox_log/app_logger.cpp` 的 `AppLogger` 开始追踪。`AppLogger` 继承 `AsyncLogWorker`，持有 `AppLogFileManager`。文件管理从 `app_log_file_manager.cpp` 的 `AppLogFileManager` 开始追踪，继承 `BaseFileManager`。应用日志 Facade 层从 `app_sandbox_log_wrapper.cpp` 开始追踪，由 `libhilog` 的 `hilog_printf.cpp` 调用。

页面切换日志从 `frameworks/sandbox_log/page_switch_logger.cpp` 的 `PageSwitchLogger` 开始追踪。`PageSwitchLogger` 继承 `AsyncLogWorker`，持有 `PageSwitchLogFileManager`。文件管理从 `page_switch_log_file_manager.cpp` 的 `PageSwitchLogFileManager` 开始追踪，继承 `BaseFileManager`。公共 API 实现从 `page_switch_log.cpp` 开始追踪，由 `page_switch_log.h` 公共头文件声明。

mmap 缓冲从 `log_mmap_manager.cpp` 的 `LogMmapManager` 开始追踪。文件锁和工具函数从 `sandbox_utils.cpp` 开始追踪。异步写入基类从 `async_log_worker.cpp` 的 `AsyncLogWorker` 开始追踪。

沙箱路由从 `frameworks/libhilog/hilog_printf.cpp` 的 `HiLogPrintSandboxLog` 开始追踪。公共 API 从 `interfaces/sandbox_log/include/page_switch_log.h` 开始追踪。
