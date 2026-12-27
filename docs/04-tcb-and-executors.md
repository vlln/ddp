# Spec 04: 执行 TCB 后端、大文件零拷贝与严格模式边界

在 DDP 模型里，计算本身发生在链外，但**执行结果的归属与完整性**由独立的 `environment` 身份私钥背书（依据 Spec 02，`environment` 公钥仅可由 `host` 或 `human` 角色引入 $\mathcal{I}$）。本规范定义可插拔的 **Executor（TCB）接口**、大文件零拷贝策略、崩溃围栏以及可选严格模式的安全边界。

---

## 1. Executor（TCB）抽象接口与标准上链序列

```text
Execute(spec: ExecSpec) -> Result<ExecWitness, ExecError>

ExecSpec {
  env_identity: PubKey,             // 本次执行归属的 environment 公钥（I[pk] == "environment"）
  argv:         Vec<String>,        // 命令与参数（MUST 非空）
  inputs:       Vec<InputBinding>,  // 显式只读输入映射 (coord/#seq -> mount_relpath，禁止重名/大小写冲突)
  outputs:      OutputPolicy,       // Explicit(Vec<RelPath>) | ObservedDiff
  timeout_sec:  u32,
  env_vars:     BTreeMap<String, String>,
}

ExecWitness {
  exit_code:    i32,
  stdout_hash:  [u8; 32],
  stderr_hash:  [u8; 32],
  read_set:     Vec<ObservedFile>,  // 实际挂载或观测到的输入摘要
  write_set:    Vec<ObservedFile>,  // 实际产出文件摘要（已安全入 CAS blobs）
  tcb_claim:    TcbClaim,           // 如实声明本次运行的隔离与观测级别
}
```

### 标准三步记录序列（全量同事务原子提交）
单次 `ddp_exec` / `ddp exec` 在入参校验阶段 MUST 拒绝空 `argv`、重复或大小写冲突的 `inputs.mount_relpath`；若 `inputs` 引用了 `external != null` 的外部指针项，启动前 MUST 按 §3.4 路径安全规则（解析受控 OS 祖先软链后 `O_NOFOLLOW`、硬拒绝 `.ddp/`、全量重算核验 `SHA-256` 与 `size` 一致）只读挂载，任一失败则在启动子进程前拒绝执行；随后固定映射为以下记录序列：
1. **自动子委托 `submit`**：由当前调用方（`agent`）签发 `submit(parent_scope=scope, to=env_identity, refs=predecessors, rule=["execution"], contract={outputs: ["**"], required: [".ddp_logs/stdout.log", ".ddp_logs/stderr.log"], allow_passthrough: false})`（不将 `OutputPolicy::Explicit` 预期文件写入 `contract.required`，确保命令非零退出或超时未产出预期文件时仍能正常将失败 `ExecWitness` 与日志落链留证；依据 Spec 02 §2.1 #2，向 `environment` 切换为 `["execution"]` 为 Layer 2 内置受控转换，前提为 `"execution"` 位于有效 `rule_pins` 中）；
2. **受控沙盒执行与产出登记**：在沙盒中运行 `Execute(ExecSpec)`，宿主以 `environment` 私钥按确定性顺序（受控输出按相对路径升序，继而固定保留路径 `.ddp_logs/stdout.log` 与 `.ddp_logs/stderr.log`）逐条签发 `register`（`kind` 固定为 `"file"` 以匹配 `execution.toml`，信封 `refs` 固定设为规范化后的 `predecessors`，为空时为 `[]`）；输出收集阶段 MUST 拒绝任何占用 `.ddp_logs/` 保留命名空间或违反 Spec 02 §1 `Item.name` 规范的命令产出；若单输出文件超过 512 MiB 本地 CAS 上限，MUST 拒绝入库并维持 `fence.state = 'uncertain'`；
3. **闭合交付 `deliver`**：以 `environment` 私钥签发 `deliver`（信封 `refs` 为步骤 2 签发的全部 `register` 坐标集合）闭合该执行子委托，并将结构化 `ExecWitness` 写入 `deliver.meta.exec_witness`（含 `tcb_claim`）。

- **幂等键派生与参数一致校验**：当调用方提供 `idempotency_key = k` 时，三步序列的记录 `meta.idempotency_key` 使用保留前缀确定性派生为：子委托 `submit` 使用 `"ddp:exec:<k>:submit"`，第 $i$ 条 `register`（0-based）使用 `"ddp:exec:<k>:reg:<i>"`，闭合 `deliver` 使用 `"ddp:exec:<k>:deliver"`；同时 `fence.intent_id` 按 `(scope, writer, k)` 确定性派生（如 `SHA256(scope || writer || k)` hex），并记录规范化执行参数 `(scope, writer, predecessors, argv, inputs, outputs, env_profile, env_vars, timeout_sec)` 的摘要 `fence.request_hash`；省略 `idempotency_key` 时，宿主仍 MUST 生成单次随机 UUID 作为 `fence.intent_id` 以维持崩溃围栏保护（不注册可复用幂等键）。
- **串行提交与原子落链**：耗时沙盒执行完成后，宿主获取项目级 `.ddp/commit.lock`（Spec 01 §3.1），基于最新 `head` 一次性完成三步序列构造、Layer 2/3 校验、Ed25519 签发，并与 `fence.state = 'committed'` 在**同一 `BEGIN IMMEDIATE` 事务**内原子提交（杜绝 `SIGKILL` 遗留孤儿 `open` 子委托），`fence.record_hash` 固定写入闭合 `deliver` 的 `record_hash`。

---

## 2. v1 默认 TCB 后端与诚实安全声明

v1 面向 macOS / Linux 提供零外部依赖的 **`wrapper-cow`** 后端，同时保留上文 `Execute(ExecSpec)` 抽象槽位供 v2 扩展强隔离后端：

| 后端标识 | 适用平台 | 隔离与观测原理 | 大文件性能 | 安全级别声明 (`tcb_claim`) |
| :--- | :--- | :--- | :--- | :--- |
| **`wrapper-cow`**（v1 内置） | macOS / Linux | 临时沙盒目录 + 真 CoW（`clonefile`/`FICLONE`）或流式复制到独立 inode 映射只读输入 + 进程组超时回收（`killpg`）+ 声明式输出（`Explicit` 或沙盒目录 diff） | 同文件系统 **O(1) CoW**，流式并行 SHA-256 | `dev-same-uid`（**仅防误操作与合作型白盒 Agent，不构成同 UID 对抗性安全边界**） |

> **同 UID 诚实降级铁律**：只要 Agent 或原生 Bash 与签名端（`host`/`environment` 私钥）运行在**同一 OS UID** 下，任何后端在对抗模型下最高仅构成 `dev-same-uid`（强隔离前提是将签名守护进程部署于独立 OS UID 或 OS Keychain）。

---

## 3. 大文件零拷贝与 CAS 不可变性铁律

1. **控制面零字节传输**：MCP、CLI 与链上载荷永不传 Base64 大文件内容，只传本地路径或 `{hash, size}`。
2. **严禁 Hardlink 入 CAS、工作区边界与防 TOCTOU 入库**：
   - `register` 入库到 `.ddp/blobs/<hex[0:2]>/<hex>` **MUST NOT 使用 Hardlink**（即使 `chmod 0444`，同 UID 原路径仍可 `chmod 0644` 或通过已打开写 fd 原地篡改共享 inode，击穿 CAS 不变量）。
   - 所有接受本地路径的宿主入口（含 `ddp_register(item.source_path)`）MUST 从项目根目录起**逐级目录组件使用 `openat(..., O_NOFOLLOW)`** 打开源文件，校验解析路径严格位于项目工作区内且**硬拒绝 `.ddp/`（尤其 `.ddp/keys/`）**；同时在 `ddp_register` 入口即统一硬拒绝解析后落在 `.ddp/` 内的 `external.source`。
   - 打开源文件后，仅允许通过真正的 **CoW Reflink（macOS APFS `clonefile` / Linux `FICLONE`）** 或流式复制到**新分配 inode 的私有临时文件**，对私有临时文件计算 SHA-256、`fsync`、原子 `rename` 入 `.ddp/blobs/<hex[0:2]>/<hex>`，并 `fsync` 目标父目录。
   - `storage = 'local'` 单文件体积上限 **≤ 512 MiB**（对齐 SQLite `SQLITE_MAX_LENGTH` 与 `ddp unpack` 配额）；超过 512 MiB 的大文件 MUST 使用 `external` 指针。
3. **受控输出收集**：执行器将输出收集到受控目录，拒绝任何符号链接、硬链接、FIFO、Socket 或设备文件输出，计算硬件加速并行 SHA-256（SHA-NI / ARMv8 Crypto）后原子移入 CAS。
4. **外部大数据集指针**：GB 级只读原始数据使用 `external` 指针（仅存在 `records.body`，不入 `blobs` 表、不打进 `.ddp`）。需要校验或挂载位于项目根外的 `external.source` 时，先解析受控 OS 级祖先软链（如 macOS `/tmp → /private/tmp`）再以 `O_NOFOLLOW` 打开目标、硬拒绝解析后落在 `.ddp/` 内的路径，并全量流式重算 SHA-256 核对一致。

---

## 4. 严格模式（Strict Mode）与空间隔离边界

- **`dual-track`（默认双轨模式）**：原生 Bash 自由探索与调试（不上链 = 外部未见证声明）；正式计算显式走 `ddp_exec`（MCP）或 `ddp exec`（CLI）。
- **`strict`（可选 Deny Gate 严格模式）**：
  - **前置能力门禁**：仅支持具备 `hard_hook` 拦截能力的宿主（如 Claude Code `PreToolUse` / Gemini CLI `BeforeTool`）；对仅支持软规则的宿主，`ddp doctor` MUST 明确报告 `strict_unsupported`，严禁虚报 Strict Mode 已生效。
  - **拦截规则**：Hook 拦截原生 Bash 写操作与计算命令，引导改走显式 `ddp_exec`；可配置只读白名单（如 `ls`/`rg`/`cat`/`head`），并将 **`.ddp/keys/` 与私钥路径作为最高优先级硬黑名单禁止读取**。
  - **诚实边界声明**：在同 UID 下，基于命令行 Hook 的路径黑名单仅构成纵深防御（不防工作区内软链或通配符变形绕过）；对只读访问建议优先统一路由至内置逐级 `O_NOFOLLOW` 的 `ddp_read`。

---

## 5. 崩溃围栏与 `SIGKILL` 恢复（`flock` + Execution Fence）

利用 OS 独占文件锁（进程被 `SIGKILL`/OOM 终止时内核立即自动释放，零误判、无需心跳或跨平台进程启动时间探测）与 SQLite 持久 `fence` 表协同：

1. **原子抢占与三态冲突处理**：受控执行启动前，宿主先对 `.ddp/locks/<intent_id>.lock` 尝试非阻塞独占锁 `flock(LOCK_EX | LOCK_NB)`：
   - 若加锁失败（`EWOULDBLOCK`），说明同 `intent_id` 正在执行中，立即返回 `FENCE_IN_PROGRESS`（禁止双重执行）；
   - 若加锁成功，在同一 `BEGIN IMMEDIATE` 事务内执行 `INSERT INTO fence (intent_id, state, request_hash, record_hash, updated_at) VALUES (?, 'uncertain', ?, NULL, ?) ON CONFLICT(intent_id) DO NOTHING`。若冲突未插入，则读取既有行并按三态确定性处理：
     - `'committed'`：比对 `request_hash`，一致则幂等返回闭合 `deliver` 的 `#seq` 与 `ExecWitness`，不一致则返回 `IDEMPOTENCY_CONFLICT`；
     - `'uncertain'`：直接返回 `FENCE_UNCERTAIN`（说明前次持有进程已异常崩溃，绝不自动重放）；
     - `'resolved'`：拒绝复用并要求换用新的 `idempotency_key`。
2. **启动前清晰失败**：若在**启动子进程之前**即明确失败且保证零外部副作用（如非法 `ExecSpec`、缺失输入、沙盒初始化失败），宿主原子更新 `UPDATE fence SET state = 'resolved' WHERE intent_id = ? AND state = 'uncertain'`，释放 `flock` 并返回 `ExecError`。
3. **提交时原子转正（CAS 守卫）**：沙盒执行完成后，持 `.ddp/commit.lock` 与 `flock`，将本次三步序列记录与 `UPDATE fence SET state = 'committed', record_hash = ? WHERE intent_id = ? AND state = 'uncertain'` 在**同一 `BEGIN IMMEDIATE` 事务**内原子提交（更新行数不为 1 则 `ROLLBACK` 并返回 `FENCE_UNCERTAIN`），随后释放锁。若沙盒已启动执行但最终 Layer 2/3 校验拒签（如父 `scope` 已被并发闭合），维持 `fence.state = 'uncertain'` 并返回对应错误。
4. **崩溃恢复与人工核销**：若执行期间发生 `SIGKILL`、OOM 或宿主机断电，内核自动释放 `flock`，而 `fence` 表中该 `intent_id` 已在启动前持久落盘为 `'uncertain'`。处于 `'uncertain'` 的 `intent_id` **永不自动重置或自动重放**；人类或运维通过 `ddp fence list` 核查外部副作用后，执行 `ddp fence resolve <intent_id>`（先尝试非阻塞 `flock` 确认无活跃执行，再推进至 `'resolved'`），再以新 `idempotency_key` 发起新意图。
5. **孤儿 CAS Blob 离线回收**：提交事务前原子 `rename` 入 `.ddp/blobs/` 的实体若遇崩溃或回滚，不影响链完整性；运维清理未被 `blobs` 表引用的孤儿 Blob 文件时，MUST 确保处于**独占离线维护态**（无任何活跃 `ddp_register`、`ddp_exec` 或其他写连接，且 `.ddp/locks/` 无活跃锁、`fence` 无 `'uncertain'` 未核销记录）。

---

## 6. 独立 UID 签名与执行守护进程（`ddp daemon`，v0.3.0）

为消除单机同 UID 下 Agent 进程直接读取 `env_<profile>.key` 或篡改 `.ddp/chain.ddp` 的同权风险，v0.3.0 引入基于 Unix Domain Socket（`DDP_DAEMON_SOCK`）的独立 UID TCB 守护进程：

### 6.1 非盲签边界与双向抗抵赖握手
- **禁止盲签 Oracle**：守护进程不暴露任意字节签名接口，仅开放 3 个受控协议动词：`ping`、`append_record`、`exec_and_attest`，并施加 16 MiB 帧长上限、10s 握手超时与 32 并发 worker 上限防 DoS。
- **两阶段双向握手**：
  - `append_record`：Daemon 持有 `.ddp/commit.lock` 并先校验 L2/L3，再将 `(seq, prev, body_hash, refs)` 下发给 Agent 客户端签名，回传签名后由 Daemon 验签并原子落盘；Daemon **从不持有 `agent.key`**。
  - `exec_and_attest`：Daemon 在沙盒内以 `--exec-uid`/`--exec-gid` 降权执行命令并采集 `ExecWitness`，随后在持锁提交阶段仅请求 Agent 签发 `submit` 帧（客户端签名前强校验 `body_hash`、`op == "submit"`、`parent_scope` 与 `argv` 一致以防 confused-deputy），再由 Daemon 用 `env_<profile>.key` 签发产出 `register` 与闭合 `deliver`；Agent **从不接触 `env_<profile>.key`**。
- **内核级鉴权**：每次连接均通过 `SO_PEERCRED`（Linux）或 `getpeereid`（macOS）提取对端真实 UID，非 `--allow-uid` 白名单一律 fail-closed 拒连。

### 6.2 诚实 `tcb_claim: "isolated-uid"` 四重证明门禁
仅当以下 4 项运行时条件**同时成立**时，`ddp doctor` 与链上 `deliver.meta.exec_witness.tcb_claim` 才上报 `"isolated-uid"`；任一项不满足即诚实降级为 `"dev-same-uid"`：
1. 对端连接 UID 与守护进程 UID 严格不同（`peer_uid != daemon_uid`）；
2. `.ddp/keys/env_<profile>.key` 为常规文件、属主为 `daemon_uid` 且权限位满足 `mode & 0o077 == 0`（如 `0600`/`0400`）；
3. `.ddp/chain.ddp` 为常规文件、属主为 `daemon_uid` 且非组/全局可写（`mode & 0o022 == 0`，推荐 `0644` 读写分离，允许 Agent / `ddp ui` / `ddp verify` 直接只读）；
4. 守护进程配置了非 TCB 的子进程降权 UID（`--exec-uid` 存在且 `exec_uid != daemon_uid`）。

### 6.3 三 UID 权限矩阵与 `systemd` 部署示例

| 路径 / 资源 | 属主 | 权限 | 说明 |
| :--- | :--- | :--- | :--- |
| `.ddp/keys/env_default.key` | `ddp-tcb:ddp-tcb` | `0600` | 仅 Daemon 可读；Agent 与子进程不可见 |
| `.ddp/keys/agent.key` | `ddp-agent:ddp-agent` | `0600` | 仅 Agent 可读；Daemon 不可见 |
| `.ddp/chain.ddp` | `ddp-tcb:ddp-tcb` | `0644` | Daemon 独占写；Agent / UI / `verify` 直接只读 |
| `.ddp/blobs/` | `ddp-tcb:ddp-tcb` | `0755` / `0644` | CAS 实体文件，Daemon 写、只读客户端直读 |
| `/run/ddp/tcb.sock` | `ddp-tcb:ddp-tcb` | `0666` | 跨 UID 连接入口，由 `SO_PEERCRED --allow-uid` 精确鉴权 |

```ini
# /etc/tmpfiles.d/ddp-daemon.conf
d /run/ddp 0755 ddp-tcb ddp-tcb -
```

```ini
# /etc/systemd/system/ddp-daemon.service
[Unit]
Description=DDP Separate-UID TCB Signer & Executor Daemon
After=local-fs.target

[Service]
Type=simple
User=ddp-tcb
Group=ddp-tcb
# 若需 --exec-uid 降权到 ddp-exec，赋予最小 CAP_SETUID/CAP_SETGID 能力
AmbientCapabilities=CAP_SETUID CAP_SETGID
CapabilityBoundingSet=CAP_SETUID CAP_SETGID
ExecStart=/usr/local/bin/ddp daemon \
  --project /srv/project \
  --socket /run/ddp/tcb.sock \
  --allow-uid <ddp-agent-uid> \
  --exec-uid <ddp-exec-uid> \
  --exec-gid <ddp-exec-gid>
Restart=on-failure
NoNewPrivileges=yes

[Install]
WantedBy=multi-user.target
```

Agent 侧只需导出 `DDP_DAEMON_SOCK=/run/ddp/tcb.sock`，所有 `ddp mcp serve` 与 `ddp exec` 调用自动经由守护进程路由，未设置时保持本地直连模式零破坏。

---

### 6.4 零特权内核隔离降级：`ddp wrap`（Linux Landlock / macOS Seatbelt + `PR_SET_DUMPABLE(0)`）与跨平台 CoW
当本机无 root 权限或无法配置独立 OS UID 时，`ddp wrap [--project <dir>] [--require-landlock|--require-seatbelt|--require-sandbox] -- <cmd...>` 提供免特权内核级隔离方案：
- 父进程在 Linux 调用 `prctl(PR_SET_DUMPABLE, 0)` 阻断同 UID `ptrace` / `/proc/<pid>/mem`，在 `0700` 临时目录启动内嵌 Daemon，并通过 `DDP_DAEMON_SOCK` 透明代理子进程树内的全部 `ddp mcp serve` / `ddp exec` 请求；
- **Linux**：若内核支持 Landlock LSM（5.13+），子进程 `pre_exec` 自动施加白名单规则，从 VFS 层剥夺 `.ddp/keys/env_*.key` 读权限与 `.ddp/chain.ddp` / `.ddp/blobs/` 写权限，诚实上报 `tcb_claim: "landlock-wrapped"`；
- **macOS**：若 `/usr/bin/sandbox-exec` 可实际施加策略（真实探测，不假定可用），以 fail-closed SBPL 白名单包裹子进程（子进程退出码按 `128+signal` 透传）：
  - 放行 dyld 启动所需的最小运行时权限（`file-map-executable`、`file-test-existence`、`/` 元数据、`/dev/null`/`/dev/fd` 等），以及私有 socket 目录的读写和 `network-outbound (remote unix-socket ...)`（**不放行任何 TCP/IP 网络**）；
  - 工作区根目录允许读写与 `file-write-times`（支持新建文件、时间戳修改与读回），但用 SBPL 优先级更高的显式 `deny` 封死 `.ddp` 一切写入（含 `chain.ddp` 修改/追加/utimes）；`.ddp/blobs`、`.ddp/rules` 与公钥仅放行只读；
  - `.ddp` 只读策略由 `collect_ddp_read_policy` 统一收敛（与 Linux Landlock 同源）：`.ddp/chain.ddp`、`agent.key`、`agent.pub`、`human.pub` 及动态枚举的 `env_*.pub`、`.ddp/blobs`、`.ddp/rules` 放行只读；`human.key`（含后缀变体）与所有 `env_*.key` 通过正则 `deny` 拒绝，且 `.ddp/keys/` 下当前已存在的其他非白名单文件逐个以 `literal` 拒绝读取（SBPL 中 `deny` 恒优先于 `allow`，故不使用会连坐拒绝白名单的整目录读 `deny`；子进程对 `.ddp` 无写权限，无法新建私钥文件绕过枚举）；
  - 上报 `tcb_claim: "seatbelt-wrapped"`（要求 `--require-seatbelt` 不可用时 fail-closed 拒启，绝不静默降级）。普通终端一键实机验证：`scripts/verify-seatbelt-macos.sh`（已在 macOS 真机验证全部通过）；
- 若平台无可用零特权后端，默认诚实降级为 `"dev-same-uid"`（`--require-landlock` / `--require-seatbelt` / `--require-sandbox` 均 fail-closed 拒启）；
- `wrapper-cow` 后端同时在 `pre_exec` 阶段对 `ddp exec` 子进程叠加 Landlock 沙盒（仅放行系统只读库与当前 `sandbox_dir`/`/tmp`），并在 Linux（`FICLONE`）与 macOS APFS（`fclonefileat(2)`）上统一支持 O(1) 独立 inode 零拷贝物化。

---

## 7. v2 预留扩展

以下强隔离与平台扩展保持在 `Execute(ExecSpec)` 接口之后，不污染 v1 核心实现：
- **`overlayfs-ns`（Linux）**：Mount/PID/Net Namespace + OverlayFS 只读 `lowerdir` + 可选 `fanotify` 读集观测（`tcb_claim: linux-ns-upperdir-only | linux-ns-observed`）；
- **`oci-isolated`**：OCI 容器只读 bind-mount + 独立 OS UID / VM 签名守护进程（`tcb_claim: isolated-uid | isolated-vm`）；
- **Transparent Proxy 模式**与 **Windows 平台专项路径约束**（保留设备名与 NTFS ADS）。
