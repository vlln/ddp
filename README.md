# DDP v2 — Minimalist Verifiable Decision-Execution Provenance Infrastructure

`ddp` 是一个面向任意 AI Agent Harness（Claude Code、Gemini CLI、Codex、Cursor、DSH 等）的**可独立安装、可插拔规则、可离线核验**的决策—执行溯源基础设施。

项目以 **Kolmogorov 极简架构** 为目标，将整套系统压缩为不可约的三层协议栈 + 两条正交扩展轴（Checker 与 Executor），以单静态二进制分发，零运行时外部依赖。

## 工作方式：像 RTK 一样 *Install & Forget*

使用 `ddp` 时，**你留在自己的 AI Agent 对话框里正常干活和改稿**，只在密码学人机边界（首次起链、人工审批 Gate、离线验收收包）露面：

### 1. 一次接入与起链（人做一次）

```bash
# 编译单静态二进制并加入 PATH
cargo build --release
export PATH="$PWD/target/release:$PATH"

# 在目标项目自动探测 Agent 并注入 MCP、托管 SKILL.md 与原生 Deny Gate Hook
# （自动识别 .claude / .gemini / .codex / .cursor，也可显式传 --agent）
ddp init --strict

# 显式初始化账本并导入初始输入材料（如论文、数据或代码）
ddp start --input README.md --checker ooda
```

运行 `ddp doctor` 可即时检查私钥权限、CoW 支持、托管 `SKILL.md` 漂移与沙箱能力。

### 2. 在你的 Agent 里正常对话干活与改稿（日常 95% 时间）

重启或打开 Claude Code / Gemini CLI 后，直接用自然语言提需求，Agent 会按托管 `SKILL.md` 自动通过 MCP（`ddp_list` / `ddp_read` / `ddp_register` / `ddp_exec` / `ddp_submit` / `ddp_deliver`）把决策、受控执行与产出写入签名链：

- **干活**：“分析 `README.md`，写脚本跑一下统计并生成 `report.md`。”
- **改稿 / 补材料**：“第 2 节数字不对，我新放了 `extra.csv`，重算再改一版。”——Agent 在当前未闭合委托内继续多轮 `orient → decision → ddp_exec` 迭代，无需你切到终端手工开单。
- **封箱交付**：“这版没问题，可以交付了。”——此时 Agent 调用 `ddp_deliver` 永久闭合委托。

### 3. 实时看图、人工审批与离线收包

```bash
# 本地实时决策图 UI（127.0.0.1 只读 SSE + SVG DAG + 弹窗审批 Gate）
ddp ui .

# 导出全链包或因果切片单文件包
ddp export . --full -o delivery.ddp
ddp export . --targets "#2" -o slice.ddp

# 离线核验并安全解包（切片包默认解包 meta.targets；全链包默认解包最新 deliver）
ddp verify slice.ddp
ddp unpack slice.ddp -o ./verified-out
```

> 审计者收到 `delivery.ddp` 或 `slice.ddp` 后，也可直接 `ddp ui slice.ddp` 只读浏览因果图，或传 `--all-records` 按 `#seq` 目录展开全部记录。

## 领域插件（零内核改动）

`plugins/` 提供两个开箱即用的参考插件（复制目录到目标项目的 `.ddp/rules/<name>/` 即可启用）：

- **`plugins/code-audit/`（纯 Layer 3a 声明式规则）**：通过单个 `rule.toml` 强制 `audit/plan.md → audit/findings.json → audit/report.md` 槽位顺序与交付门禁。
- **`plugins/paper-repro/`（Layer 3b 外部 Checker）**：跨文件对账 `targets.json`、`scope.json` 与 `results/*.json`。

```bash
mkdir -p .ddp/rules && cp -r /path/to/ddp-v2/plugins/code-audit .ddp/rules/
ddp init --project --agent claude --strict --checker ooda --checker code-audit
ddp start --input README.md --checker ooda --checker code-audit
```

## 核心架构一览

| 层级 / 模块 | 核心职责 | 不可约原语 |
| :--- | :--- | :--- |
| **Layer 1 · 因果密码学核** | 全序防删改、身份归属、无环因果 DAG、内容寻址 | 4 字段二进制信封（`prev`, `writer`, `body`, `refs`）+ Ed25519 严模式 `sig`；单文件 SQLite `.ddp` |
| **Layer 2 · 通用语义协议** | 身份引入、空间可见性隔离 $\mathcal{V}$、委托生命周期 $\mathcal{D}$ | 3 种封闭动作（`submit`, `register`, `deliver`）、单记录单项 `#seq` 唯一坐标 |
| **Layer 3 · 校验插件栈** | 过程时序（如 OODA）与领域语义对账（如论文复现、代码审计） | 纯函数合取栈 = 内置声明式微引擎 + 无状态外部 Checker + 单调 `rule_pins` |
| **TCB 执行层** | 现实世界命令隔离、零拷贝输入输出捕获、环境身份签名 | 可插拔 Executor 接口（当前内置 `wrapper-cow`，v0.3 规划 `overlayfs-ns`） |
| **外围适配与读面** | 多 Agent 接入、人机审批闭环、实时决策图观测 | `ddp init` / `mcp`（6 原子工具）/ `approve` / `gc` / `verify` / `ui`（本地只读 SSE + SVG DAG） |

## 能力边界与三条不变量

在诚实宿主 TCB、Ed25519（EUF-CMA）与 SHA-256 抗碰撞假设下，系统确定性保证（严格无界归纳证明见 [`docs/06-formal-guarantees.md`](docs/06-formal-guarantees.md)）：
1. **命题 1（执行出处不可伪造与防调包）**：`agent` 私钥永无法签出归属 `environment` 的产出；任何字节篡改均导致链或摘要失配（拦截 F1）。
2. **命题 2（执行前决策时序与防事后回填）**：启用 `ooda` Checker 时，任意正式执行前必有同委托内 `orient → decision` 因果链，且事后追加的记录无法进入更早记录的 `refs`（拦截记录级 F2）。
3. **命题 3（在线与离线校验等价）**：所有检查器均为无副作用纯函数，离线 `ddp verify` 对单文件 `delivery.ddp` 全链重放与在线写入判定完全等价（供审计暴露 F3/F4）。

## v0.4.0 已实现能力与诚实安全边界

- **核心协议与存储**：完整实现 Layer 1（RFC 8032 严格模式验签、单文件 SQLite + `flock` 单写者、全链离线导出 `--full` 与 **因果切片导出 `--targets` + `spine` 骨架表防断链核验**、`meta.targets` 完整性校验、`ddp verify/unpack --rules-dir` 外部插件离线验证与安全解包）、Layer 2（角色不可变表 $\mathcal{I}$、空间可见性 $\mathcal{V}$、委托状态机 $\mathcal{D}$、幂等键与字符净化）、Layer 3（内置声明式微引擎 + 外部 Checker Linux FD 执行防 TOCTOU、原始 `body_bytes` `blob_dir` 物化、Unix 插件目录权限检查、`PR_SET_NO_NEW_PRIVS` + `rlimit` + Landlock 尽力隔离及真实内核探测）。
- **TCB 与运行期安全**：内置 `wrapper-cow`（Linux `FICLONE` / macOS APFS `fclonefileat` / 独立 inode 流式复制、禁止硬链入 CAS）、三态执行围栏（`started` / `committed` / `uncertain` → `resolved`）、离线孤儿 CAS Blob 回收（`ddp gc [--dry-run]`）；同 UID 下诚实标注为 `dev-same-uid`；支持 `ddp daemon`（Unix Domain Socket + `SO_PEERCRED`/`getpeereid` + 双向两阶段握手 + 4 重运行时证明门禁），满足独立 UID 与权限分离时诚实升级为 `isolated-uid`；另提供零特权 `ddp wrap [--require-landlock]`（内嵌私有 daemon + Linux Landlock LSM 沙箱），激活时诚实上报 `landlock-wrapped`。
- **CLI / MCP / UI**：
  - `ddp init --strict` 自动探测当前项目 Agent（`.claude` / `.gemini` / `.codex` / `.cursor`）并为 Claude Code（`PreToolUse`）与 Gemini CLI（`BeforeTool`）注册原生零依赖二进制钩子 `ddp hook claude` / `ddp hook gemini`（自动清理旧版 `.ddp/hooks/deny-gate.sh`）与托管 `SKILL.md`（含外部 Checker 契约、OODA 循环与多轮迭代交付纪律），支持回滚、`--dry-run` 预览与 `--uninstall` 清理；
  - `ddp_list` / `ddp_read` / `ddp_exec` 严格校验分页与超时参数边界（防 `limit=0` 死循环与整数截断），支持 `kind` / `exclude_logs` 过滤与 PNG/JPEG/WebP/GIF 图片读取；
  - `.ddp/keys/` 与单个 `*.key` 加载时强制 `O_NOFOLLOW` + `0700`/`0600` 校验；`ddp approve` 支持 `--passphrase-stdin`、`DDP_PASSPHRASE` 与 Unix TTY 无回显口令输入；
  - **零信任离机 Human 审批**：计算节点可移走 `human.key` 仅保留 `human.pub`（`ddp doctor` 标为 `offline-external`），通过 `ddp approve --prepare | ddp approve --sign - --key ~/.ddp/human.key | ddp approve --apply-sig -` 或 `ddp ui` 离机弹窗完成跨机审批，人类私钥零字节离开可信设备；
  - `ddp ui` 支持 `--port 0` 自动选端口、顶栏 L1/L2/L3 验签与切片徽章、本地只读 SSE、交互式 SVG DAG 拓扑图、`/api/blob/<hash>` 安全预览（`nosniff` + `CSP: default-src 'none'; sandbox`、HTML/SVG 中和）、双节点并排 Diff、切片包强制只读与加密/离机 `human.key` 弹窗审批。
- **形式化验证与质量门禁**：
  - **无界归纳证明**：[`docs/06-formal-guarantees.md`](docs/06-formal-guarantees.md) 证明切片重放等价性（及 `spine` 不抗隐瞒的反面边界）、权限与规则单调性、在线/离线等价与围栏至多一次提交。
  - **TLA+ / TLC 穷举检验与 Trace Checking**：[`formal/`](formal/README.md) 包含 `DDPLayer2Slice`（30,609 状态）、`DDPFenceCrash`（1,918 状态）、防伪绿色变异校准与 Rust → TLC 轨迹校验（`scripts/trace-check.py`）。
  - **随机属性与对抗测试**：107 项集成、属性与轨迹验证测试（含 `tests/prop_causal_slice_and_l2.rs` 支持 `DDP_PROP_CHAINS=100` 压测）+ `scripts/release-check.py` 正向架构不变量与兼容日落门禁。

## 后续路线图（v0.5+）

以下能力按规格延后至后续版本，当前 v0.4.0 不宣称支持：
- **强隔离 TCB 后端**：`overlayfs-ns`（Mount/PID/Net Namespace + `fanotify`）、`oci-isolated`（OCI 容器 / VM 级隔离 `isolated-vm`）与 Strict Mode Transparent Proxy；
- **跨平台专项优化**：OS Keychain 密钥集成、Windows 保留设备名/NTFS ADS 与 Unicode NFC/NFD 冲突检测。

## 文档索引

全部规范位于 [`docs/`](docs/README.md)：
- [`docs/01-layer1-envelope-and-store.md`](docs/01-layer1-envelope-and-store.md) — 4 字段二进制信封、Ed25519 严模式、`#seq` 唯一坐标与单文件 `.ddp` 存储
- [`docs/02-layer2-semantic-protocol.md`](docs/02-layer2-semantic-protocol.md) — 三动作语义载荷、空间可见性 $\mathcal{V}$ 与委托作用域 $\mathcal{D}$
- [`docs/03-layer3-checker-plugins.md`](docs/03-layer3-checker-plugins.md) — 合取 Checker 栈、声明式规则引擎、无状态一次性 Checker 与单调 `rule_pins`
- [`docs/04-tcb-and-executors.md`](docs/04-tcb-and-executors.md) — Executor 接口、`wrapper-cow` 后端、零拷贝策略、`flock` 崩溃围栏与严格模式边界
- [`docs/05-harness-cli-mcp-ui.md`](docs/05-harness-cli-mcp-ui.md) — `ddp init`、6 原子 MCP 工具、人类审批、实时 `ddp ui` 与安全 `ddp unpack`
- [`docs/06-formal-guarantees.md`](docs/06-formal-guarantees.md) — 威胁模型、无界结构归纳证明、反面信任边界与多层验证矩阵
- [`formal/README.md`](formal/README.md) — TLA+ 规约、TLC 穷举结果、变异校准与 Rust → TLC Trace Checking
