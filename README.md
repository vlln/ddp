# DDP v2 — Verifiable Decision–Execution Provenance

当 AI Agent 替你改代码、跑实验或生成报告时，单靠日志或最终文件无法回答三个硬问题：**这份产出真是从声明的输入和命令跑出来的吗？Agent 是先做决策再执行，还是事后补理由？关键节点的人类审批有没有被篡改？**

`ddp` 是面向任意 AI Agent Harness（Claude Code、Gemini CLI、Codex、Cursor、DSH 等）的**可独立安装、规则可插拔、单文件离线可核验**的决策—执行溯源基础设施。系统遵循 **Kolmogorov 极简架构**，将全部能力压缩为不可约的三层协议栈 + 两条正交扩展轴（Checker 与 Executor），以单文件命令行二进制分发（Linux 发布零动态库依赖的 musl 静态版；macOS 仅链接系统框架，体积约 4.1–4.4 MiB）。

## 安装

发布物按 RTK 模式分发（`v*` 标签触发 GitHub Actions 门禁与多平台构建；**不发 crates.io**，因 `ddp` 包名已被占用）：

```bash
# 方式 1：install.sh 一键脚本（下载预编译包、强制 SHA-256 校验、tar 防目录穿越检查、--version 自验）
curl -fsSL https://raw.githubusercontent.com/vlln/ddp/master/install.sh | sh
# 可选：DDP_VERSION=v0.4.1 固定版本；DDP_INSTALL_DIR=~/.local/bin 自定义目录

# 方式 2：cargo 直接从 Git 源码构建（绕开 crates.io 包名占用，输出约 4.1 MiB 二进制）
cargo install --git https://github.com/vlln/ddp --tag v0.4.1 --locked

# 方式 3：Homebrew（release 发布后 CI 会自动把对应版本的 sha256 写回 Formula/ddp.rb）
brew install https://raw.githubusercontent.com/vlln/ddp/master/Formula/ddp.rb

# 方式 4：从源码本地编译安装（开发调试推荐）
cargo install --path . --locked
```

预编译产物（GitHub Releases 页面附 `checksums.txt` 校验和）：
- macOS：`ddp-aarch64-apple-darwin.tar.gz`（Apple Silicon）、`ddp-x86_64-apple-darwin.tar.gz`（Intel）
- Linux（musl 静态，CI 用 `readelf` 验证零 `INTERP` / 零 `NEEDED`）：`ddp-aarch64-unknown-linux-musl.tar.gz`、`ddp-x86_64-unknown-linux-musl.tar.gz`，并附对应 `.deb` 与 `.rpm` 包

说明：macOS 预编译二进制为链接器默认 ad-hoc 签名（无 Apple Developer ID 公证）。通过 `curl`（install.sh）、Homebrew 或本地编译得到的二进制不携带 `com.apple.quarantine` 属性，可直接运行；若用浏览器手动下载 tarball，请先执行 `xattr -d com.apple.quarantine ddp` 去除隔离属性再运行。macOS 上若改用另一份重编译二进制读取此前创建的 Keychain 条目，macOS 会弹一次授权框（点「始终允许」即可）。

## 工作方式：*Install & Forget*

使用 `ddp` 时，**你留在自己的 AI Agent 对话框里正常干活和改稿**，只在密码学人机边界（首次起链、人工审批 Gate、离线验收收包）露面：

### 1. 一次接入与起链

```bash
# 若尚未通过上方任一方式安装，先本地编译并加入 PATH
cargo build --release
export PATH="$PWD/target/release:$PATH"

# 自动探测当前项目的 Agent（.claude / .gemini / .codex / .cursor）
# 并注入 MCP 配置、托管 SKILL.md 与原生零依赖 Deny Gate Hook
ddp init --strict

# 初始化账本并导入初始输入材料（可选 --passphrase 加密 human.key）
ddp start --input README.md --checker ooda

# 零特权隔离运行（Linux 5.13+ Landlock / macOS Seatbelt：内嵌私有 daemon 阻断 Agent 直读私钥与账本）
ddp wrap -- claude
```

随时运行 `ddp doctor` 可检查密钥权限、OS Keychain 托管状态、CoW（`FICLONE` / APFS `fclonefileat`）、Landlock ABI / Seatbelt 可用性、User/Net Namespace 能力与托管 `SKILL.md` 漂移。

### 2. 在你的 Agent 里正常对话干活与改稿（日常 95% 时间）

打开 Claude Code / Gemini CLI 后直接用自然语言提需求，Agent 会按托管 `SKILL.md` 自动通过 6 个原子 MCP 工具（`ddp_list` / `ddp_read` / `ddp_register` / `ddp_exec` / `ddp_submit` / `ddp_deliver`）将决策、受控执行与产出写入签名链：

- **干活**：“分析 `README.md`，写脚本跑一下统计并生成 `report.md`。”
- **改稿 / 补材料**：“第 2 节数字不对，我新放了 `extra.csv`，重算再改一版。”——Agent 在当前未闭合委托内继续多轮 `orient → decision → ddp_exec` 迭代，无需你切到终端手工开单。
- **封箱交付**：“这版没问题，可以交付了。”——此时 Agent 调用 `ddp_deliver` 永久闭合委托。

### 3. 实时看图、人工审批与离线收包

```bash
# 本地实时决策图 UI（127.0.0.1 只读 SSE + SVG DAG + Compare A/B Diff + 弹窗审批）
ddp ui --port 0 .

# 导出全链包或因果切片单文件包
ddp export . --full -o delivery.ddp
ddp export . --targets "#2" -o slice.ddp

# 离线核验并安全解包（切片包默认解包 meta.targets；全链包默认解包最新 deliver）
ddp verify slice.ddp
ddp unpack slice.ddp -o ./verified-out
```

> 审计者收到 `delivery.ddp` 或 `slice.ddp` 后，可直接 `ddp ui slice.ddp` 只读浏览因果图，或传 `--all-records` 按 `#seq` 目录展开全部记录。

## 诚实安全边界与隔离梯度（v0.4.1）

`ddp` 在每条执行见证（`exec_witness.tcb_claim`）与 `ddp doctor` 中只上报经内核/运行时实证成立的隔离等级，绝不虚标：

| 模式 / 声明 | 启动方式 | 真实防护边界 | 适用场景 |
| :--- | :--- | :--- | :--- |
| **`dev-same-uid`** | 直接运行 Agent / `ddp exec` | 防误操作与全链密码学溯源；同 UID 下不防恶意进程直读同目录文件 | 日常单机开发与快速验证 |
| **`landlock-wrapped`** | `ddp wrap [--require-landlock] -- <cmd>` | **零特权**：内嵌私有 daemon 隔离签名，Linux Landlock LSM（`O_PATH \| O_NOFOLLOW` + `fstat`）fail-closed 阻断 Agent 直读 `.ddp/keys` 与 `.ddp/chain.ddp` | 无 root / 无多账号权限的 Linux 开发机 |
| **`seatbelt-wrapped`** | `ddp wrap [--require-seatbelt] -- <cmd>` | **零特权**：内嵌私有 daemon + macOS Seatbelt（`sandbox-exec` fail-closed SBPL 白名单）阻断 `.ddp/keys/env_*.key` / `human.key` 读取与 `.ddp` 写入；`sandbox-exec` 不可用时诚实降级 | 无 root / 无多账号权限的 macOS 开发机 |
| **`isolated-uid`** | `ddp daemon --socket ... --allow-uid ... --exec-uid ...` | **4 重运行时证明**（`SO_PEERCRED`/`getpeereid` 跨 UID + 密钥/账本权限分离 + 独立执行 UID + `setgroups` 清空），双向两阶段握手杜绝盲签 | 共享服务器 / 生产主机（`systemd` 部署） |
| **`offline-external`**（人审） | `ddp approve --prepare \| --sign \| --apply-sig` 或 UI 离机弹窗 | 计算节点仅存 `human.pub`，人类私钥零字节离开可信设备；支持 Argon2id + ChaCha20-Poly1305 加密存储与内存 `ZeroizeGuard` 清零 | 高敏决策审批与零信任计算节点 |

可选在 Linux 沙箱执行时叠加 `--net-isolated`（`CLONE_NEWUSER | CLONE_NEWNET` 无网命名空间隔离）。

> **macOS `human` 私钥 Keychain 托管（v0.4.1）**：`ddp start --keychain` 或 `ddp keychain import` 可将 `human` 私钥迁入系统 Keychain（`WhenUnlockedThisDeviceOnly`，按项目根哈希命名服务项），由 `.ddp/keys/human.keychain` 非机密标记门控读取；`human.pub` 仍落盘，且 Keychain 托管属于密钥保管增强，**不改变上表 `tcb_claim` 隔离等级**。

## 领域插件（零内核改动）

`plugins/` 提供两个开箱即用的参考插件（复制到目标项目的 `.ddp/rules/<name>/` 即可启用）：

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
| **Layer 1 · 因果密码学核** | 全序防删改、身份归属、无环因果 DAG、内容寻址、因果切片 | 4 字段二进制信封（`prev`, `writer`, `body`, `refs`）+ RFC 8032 严模式 Ed25519；单文件 SQLite `.ddp` + `spine` 骨架表 |
| **Layer 2 · 通用语义协议** | 身份引入、空间可见性隔离 $\mathcal{V}$、委托生命周期 $\mathcal{D}$ | 3 种封闭动作（`submit`, `register`, `deliver`）、单记录单项 `#seq` 唯一坐标、单调 `rule_pins` |
| **Layer 3 · 校验插件栈** | 过程时序（如 OODA）与领域语义对账（代码审计、论文复现） | 纯函数合取栈 = 内置声明式微引擎 + Linux FD 防 TOCTOU 外部 Checker（`PR_SET_NO_NEW_PRIVS` + `rlimit` + Landlock） |
| **TCB 执行与隔离层** | 命令隔离、零拷贝物化、崩溃围栏、独立签名边界 | `wrapper-cow`（`FICLONE` / APFS `fclonefileat` / 流式复制）、三态围栏（`uncertain` / `committed` / `resolved`）、`ddp wrap`、`ddp daemon`、`--net-isolated` |
| **外围适配与读面** | 多 Agent 接入、离机人审、实时观测、安全解包与回收 | `ddp init` / `hook` / `mcp` / `approve` / `fence` / `gc` / `verify` / `unpack` / `doctor` / `ui` |

## 三条核心不变量与形式化验证

在诚实宿主 TCB、Ed25519（EUF-CMA）与 SHA-256 抗碰撞假设下，系统确定性保证（无界结构归纳证明见 [`docs/06-formal-guarantees.md`](docs/06-formal-guarantees.md)）：

1. **执行出处不可伪造与防调包**：`agent` 私钥永无法签出归属 `environment` 的产出；任何字节篡改均导致链或摘要失配。
2. **执行前决策时序与防事后回填**：启用 `ooda` Checker 时，任意正式执行前必有同委托内 `orient → decision` 因果链，事后追加的记录无法进入更早记录的 `refs`。
3. **在线与离线校验等价**：所有检查器均为无副作用纯函数，离线 `ddp verify` 对全链包或因果切片包（`spine`）的冷启动全链重放与在线写入判定完全等价。

- **TLA+ / TLC 穷举检验与 Trace Checking**：[`formal/`](formal/README.md) 包含 `DDPLayer2Slice`（30,609 状态）、`DDPFenceCrash`（1,918 状态）、防伪绿色变异校准与 Rust → TLC 轨迹校验（`scripts/trace-check.py`）。
- **自动化回归与压测**：macOS 112 项 / Linux 109 项集成、安全对抗、随机属性与轨迹测试（含平台专属 Keychain 与安全边界用例；Release 模式 `DDP_PROP_CHAINS=100` 压测覆盖 2,629 条记录 / 600 次切片验证）+ `scripts/release-check.py` 正向架构不变量与兼容日落门禁（活跃兼容垫片：`0`）。
- **Local-First 发布门禁**：日常 CI（`ci.yml`）仅手动触发，不与发版争抢 macOS runner；推送 `v*` tag 前在普通终端本地运行 `scripts/pre-release-check.sh --tag vX.Y.Z`（可加 `--with-linux-vm` 联动 OrbStack 验证 Linux 测试与 musl 静态属性），通过后 `release.yml` 只负责干净 runner 多架构打包、发布 Release 和回写 Homebrew Formula。

## 后续路线图（v0.5+）

以下能力按规格延后至后续版本，当前 `v0.4.1` 不宣称支持：
- **更强隔离 TCB 后端**：`overlayfs-ns`（Mount/PID/Net Namespace + `fanotify`）、`oci-isolated`（OCI 容器 / VM 级隔离 `isolated-vm`）与 Strict Mode Transparent Proxy；
- **跨平台专项优化**：Windows 保留设备名/NTFS ADS 与 Unicode NFC/NFD 冲突检测。

## 文档索引

全部规范位于 [`docs/`](docs/README.md)：
- [`docs/01-layer1-envelope-and-store.md`](docs/01-layer1-envelope-and-store.md) — 4 字段二进制信封、Ed25519 严模式、`#seq` 唯一坐标、因果切片与单文件 `.ddp` 存储
- [`docs/02-layer2-semantic-protocol.md`](docs/02-layer2-semantic-protocol.md) — 三动作语义载荷、空间可见性 $\mathcal{V}$ 与委托作用域 $\mathcal{D}$
- [`docs/03-layer3-checker-plugins.md`](docs/03-layer3-checker-plugins.md) — 合取 Checker 栈、声明式规则引擎、无状态一次性 Checker 与单调 `rule_pins`
- [`docs/04-tcb-and-executors.md`](docs/04-tcb-and-executors.md) — Executor 接口、`wrapper-cow`、零拷贝策略、`flock` 崩溃围栏、`ddp daemon` 与 `ddp wrap`
- [`docs/05-harness-cli-mcp-ui.md`](docs/05-harness-cli-mcp-ui.md) — `ddp init`、6 原子 MCP 工具、离机人类审批、实时 `ddp ui` 与安全 `ddp unpack`
- [`docs/06-formal-guarantees.md`](docs/06-formal-guarantees.md) — 威胁模型、无界结构归纳证明、反面信任边界与多层验证矩阵
- [`formal/README.md`](formal/README.md) — TLA+ 规约、TLC 穷举结果、变异校准与 Rust → TLC Trace Checking
