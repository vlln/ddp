# DDP v2 — Minimalist Verifiable Decision-Execution Provenance Infrastructure

`ddp` 是一个面向任意 AI Agent Harness（Claude Code、Gemini CLI、Codex、Cursor、DSH 等）的**可独立安装、可插拔规则、可离线核验**的决策—执行溯源基础设施。

项目以 **Kolmogorov 极简架构** 为目标，将整套系统压缩为不可约的三层协议栈 + 两条正交扩展轴（Checker 与 Executor），以单静态二进制分发，零运行时外部依赖。

## 核心架构一览

| 层级 / 模块 | 核心职责 | 不可约原语 |
| :--- | :--- | :--- |
| **Layer 1 · 因果密码学核** | 全序防删改、身份归属、无环因果 DAG、内容寻址 | 4 字段二进制信封（`prev`, `writer`, `body`, `refs`）+ Ed25519 严模式 `sig`；单文件 SQLite `.ddp` |
| **Layer 2 · 通用语义协议** | 身份引入、空间可见性隔离 $\mathcal{V}$、委托生命周期 $\mathcal{D}$ | 3 种封闭动作（`submit`, `register`, `deliver`）、单记录单项 `#seq` 唯一坐标 |
| **Layer 3 · 校验插件栈** | 过程时序（如 OODA）与领域语义对账（如论文复现） | 纯函数合取栈 = 内置声明式微引擎 + 无状态一次性外部 Checker + 单调 `rule_pins` |
| **TCB 执行层** | 现实世界命令隔离、零拷贝输入输出捕获、环境身份签名 | 可插拔 Executor 接口（v0.1 内置 `wrapper-cow`，v0.2 规划 `overlayfs-ns` / `oci-isolated`） |
| **外围适配与读面** | 多 Agent 接入、人机审批闭环、实时决策图观测 | `ddp init` / `mcp`（6 原子工具）/ `approve` / `gc` / `verify` / `ui`（本地只读 SSE + SVG DAG） |

## 能力边界与三条不变量

在诚实宿主 TCB、Ed25519（EUF-CMA）与 SHA-256 抗碰撞假设下，系统确定性保证：
1. **命题 1（执行出处不可伪造与防调包）**：`agent` 私钥永无法签出归属 `environment` 的产出；任何字节篡改均导致链或摘要失配（拦截 F1）。
2. **命题 2（执行前决策时序与防事后回填）**：启用 `ooda` Checker 时，任意正式执行前必有同委托内 `orient → decision` 因果链，且事后追加的记录无法进入更早记录的 `refs`（拦截记录级 F2）。
3. **命题 3（在线与离线校验等价）**：所有检查器均为无副作用纯函数，离线 `ddp verify` 对单文件 `delivery.ddp` 全链重放与在线写入判定完全等价（供审计暴露 F3/F4）。

## v0.1.0 已实现能力与诚实安全边界

- **核心协议与存储**：完整实现 Layer 1（RFC 8032 严格模式验签、单文件 SQLite + `flock` 单写者、全链离线导出与 `ddp unpack` 安全解包）、Layer 2（角色不可变表 $\mathcal{I}$、空间可见性 $\mathcal{V}$、委托状态机 $\mathcal{D}$、幂等键与字符净化）、Layer 3（内置声明式微引擎 + 外部 Checker Linux FD 执行防 TOCTOU、原始 `body_bytes` `blob_dir` 物化、Unix 插件目录权限检查、`PR_SET_NO_NEW_PRIVS` + `rlimit` + Landlock 尽力隔离及真实内核探测）。
- **TCB 与运行期安全**：内置 `wrapper-cow`（Linux `FICLONE` / 独立 inode 流式复制、禁止硬链入 CAS）、三态执行围栏（`started` / `committed` / `uncertain` → `resolved`）、离线孤儿 CAS Blob 回收（`ddp gc [--dry-run]`）；同 UID 下诚实标注为 `dev-same-uid`，不构成同 UID 对抗性隔离边界。
- **CLI / MCP / UI**：
  - `ddp init --strict` 为 Claude Code（`PreToolUse`）与 Gemini CLI（`BeforeTool`）生成并托管 `.ddp/hooks/deny-gate.sh` 与 `SKILL.md`，支持回滚、`--dry-run` 预览与 `--uninstall` 清理；
  - `.ddp/keys/` 与单个 `*.key` 加载时强制 `O_NOFOLLOW` + `0700`/`0600` 校验；`ddp approve` 支持 `--passphrase-stdin`、`DDP_PASSPHRASE` 与 Unix TTY 无回显口令输入；
  - `ddp doctor` 对密钥权限、`FICLONE`、托管 manifest 漂移与 Linux 沙箱能力执行真实探测；
  - `ddp ui` 提供本地只读 SSE、交互式 SVG DAG 拓扑图、`/api/blob/<hash>` 安全预览（`nosniff` + `CSP: default-src 'none'; sandbox`、HTML/SVG 中和）、双节点并排 Diff 与加密 `human.key` 弹窗审批。

## v0.2 显式延后路线图

以下能力按规格明确延后至 v0.2，当前 v0.1.0 不宣称支持：
- **强隔离 TCB 后端**：`overlayfs-ns`（Mount/PID/Net Namespace + `fanotify`）、`oci-isolated`（独立 OS UID 签名守护进程）与 Strict Mode Transparent Proxy；
- **跨平台专项优化**：macOS APFS `clonefile` 原生 CoW、OS Keychain 密钥集成、Windows 保留设备名/NTFS ADS 与 Unicode NFC/NFD 冲突检测；
- **因果切片导出**：`ddp export --targets` 与 `spine` 骨架表切片（v0.1.0 统一使用全链 `export_mode = 'full'`）。

## 文档索引

全部规范位于 [`docs/`](docs/README.md)：
- [`docs/01-layer1-envelope-and-store.md`](docs/01-layer1-envelope-and-store.md) — 4 字段二进制信封、Ed25519 严模式、`#seq` 唯一坐标与单文件 `.ddp` 存储
- [`docs/02-layer2-semantic-protocol.md`](docs/02-layer2-semantic-protocol.md) — 三动作语义载荷、空间可见性 $\mathcal{V}$ 与委托作用域 $\mathcal{D}$
- [`docs/03-layer3-checker-plugins.md`](docs/03-layer3-checker-plugins.md) — 合取 Checker 栈、声明式规则引擎、无状态一次性 Checker 与单调 `rule_pins`
- [`docs/04-tcb-and-executors.md`](docs/04-tcb-and-executors.md) — Executor 接口、`wrapper-cow` 后端、零拷贝策略、`flock` 崩溃围栏与严格模式边界
- [`docs/05-harness-cli-mcp-ui.md`](docs/05-harness-cli-mcp-ui.md) — `ddp init`、6 原子 MCP 工具、人类审批、实时 `ddp ui` 与安全 `ddp unpack`
