# Spec 05: CLI、MCP 原子工具、多 Agent 适配与实时决策图 UI

本规范定义 `ddp` 单静态二进制面向开发者、AI Agent Harness 与人类审计者的外部接口。所有入口（CLI / MCP / UI）共享同一份 Core 实现与提交互斥锁协议（`.ddp/commit.lock` + `PRAGMA busy_timeout = 5000`），并严格执行人机权限隔离（`human` lane 永不挂 MCP）。

---

## 1. 命令行接口总览（Single Binary `ddp`）

| 命令 | 权限通道 | 职责 |
| :--- | :--- | :--- |
| `ddp init [-g\|--project] [--agent <name>] [--strict] [--checker <id>...] [--print-config]` | 宿主配置 | 自动探测宿主（`.claude`/`.gemini`/`.codex`/`.cursor`/`.pi`）并幂等注入 MCP 配置、托管 `SKILL.md` 与原生二进制 Hook，或输出标准配置片段；`--global` 与 `--project` 互斥；支持 `--dry-run`、`--uninstall`、`--force` |
| `ddp start [--input <path>...] [--checker <id>...] [--env <profile>] [--instructions <text>] [--passphrase <pw>] [--keychain]` | `host` + `human` | 显式初始化 `.ddp/chain.ddp`：以 `host` 私钥签发 `#1`（在 `meta.bootstrap.environments` 中预置 `environment` 公钥及 `{profile, tcb_claim}`），以 `human` 私钥在 `#1` 内逐项 `register` 初始外部材料并向主 `agent` 发起根任务 `submit`；macOS `--keychain` 将 `human` 私钥托管至 OS Keychain（仍落盘 `human.pub`，不升级 `tcb_claim`） |
| `ddp hook [claude\|gemini\|deny-gate]`（顶层 `--help` 隐藏） | 宿主 Hook | 由 Claude Code（`PreToolUse`）或 Gemini CLI（`BeforeTool`）自动调用的零依赖原生二进制 Deny Gate（`0` 放行，`2` 拦截：硬禁 `.ddp/keys` 访问并在存在未闭人工 Gate 或 DB 损坏时 fail-closed） |
| `ddp mcp serve [--project-root <dir>]` | **`agent` only** | 手写零依赖 JSON-RPC 2.0 stdio MCP Server（仅暴露 6 个原子工具，冷启动 < 2ms，**严禁静默建链**） |
| `ddp exec [--scope <#seq>] [--predecessors <coord...>] [--decision <#seq>] [--env-profile <name>] [--inputs <spec>] [--outputs <spec>] [--env-var <K=V>]... [--timeout <sec>] [--idempotency-key <k>] [--net-isolated] -- <cmd...>` | `environment` | 受控执行入口（`--decision` 为 `--predecessors` 语法糖别名，参数语义与 MCP `ddp_exec` 1:1 对齐） |
| `ddp daemon [--project <dir>] [--socket <path>] [--allow-uid <uid>...] [--exec-uid <uid>] [--exec-gid <gid>]` | `tcb` (`ddp-tcb`) | 启动独立 UID Unix Domain Socket 签名与执行守护进程（`SO_PEERCRED` 鉴权 + 双向两阶段握手；客户端设 `DDP_DAEMON_SOCK` 自动路由） |
| `ddp wrap [--project <dir>] [--require-landlock\|--require-seatbelt\|--require-sandbox] -- <cmd...>` | 零特权内嵌 TCB | 在私密临时 socket 上拉起内嵌 Daemon，对子进程施加 Linux Landlock 或 macOS Seatbelt 白名单（支持时上报 `landlock-wrapped` / `seatbelt-wrapped`，否则诚实降级为 `dev-same-uid`；三类 `--require-*` 强制 fail-closed） |
| `ddp keychain status [--project <dir>] [--verify-key]` / `import [--project <dir>] [--passphrase <pw>] [--passphrase-stdin] [--keep-file]` / `delete [--project <dir>]` | **`human` 托管（macOS）** | 查看 / 迁移 / 删除按项目根哈希命名的 OS Keychain `human` 私钥条目；托管状态由非机密标记 `.ddp/keys/human.keychain` 显式记录，`delete` 同步清理条目与标记；`import` 校验 `human.pub` 后先写条目与标记再默认移除 disk key |
| `ddp approve [root] [--scope <coord>] [--decision approved\|rejected] [--passphrase-stdin] [--note <text>] [--prepare \| --sign <path> --key <key> \| --apply-sig <path>]` | **`human` only** | 本地或离机审批待确认人类委托（Gate）：计算节点可仅保留 `human.pub`，通过 `--prepare` → 人类可信机 `--sign` → 计算节点 `--apply-sig` 完成零私钥留存的离机签名入链 |
| `ddp fence list\|resolve <intent_id>` | `host` / 运维 | 查看或人工核销处于 `uncertain` 状态的崩溃围栏记录（推进至 `resolved`） |
| `ddp ui [root\|bundle.ddp] [--port 4321\|0] [--read-only] [--rules-dir <dir>]` | 只读观测 (+ 独立 `human` 写通道) | 启动本地实时决策图服务（仅绑 `127.0.0.1` / `::1`，`--port 0` 自动分配空闲端口），顶栏展示 L1/L2/L3 验签与切片徽章，支持本地口令解锁与离机签名弹窗 |
| `ddp verify <bundle.ddp\|root> [--expect-head <hex>] [--expect-target <hex>] [--rules-dir <dir>]` | 纯离线只读 | 完整校验全链连续性（含切片 `spine` 骨架表）并重放 Layer 1 → Layer 2 → Layer 3（仅用本地受信任 Checker） |
| `ddp export [root] [--full \| --targets <#seq...>] -o <bundle.ddp>` | 只读导出 | 导出自包含单文件离线交付包（全链 `--full` 或因果切片 `--targets`，剔除 `fence`、物化所需 `local` Blob、转 `DELETE` 模式） |
| `ddp unpack <bundle.ddp> -o ./out [--target <#seq\|hash> \| --all-records] [--force] [--rules-dir <dir>]` | 只读验签落盘 | 在私有临时副本上先完整 `verify`，再按安全落盘不变式提取交付文件（省略范围时：切片包默认解包 `meta.targets`，全链包默认解包最新 `deliver`） |
| `ddp doctor [root]` | 只读诊断 | 校验密钥权限、TCB 后端与 Linux `userns_netns_supported` 可用性、托管文件漂移、宿主拦截能力、外部 Checker 沙盒状态以及 `DDP_DAEMON_SOCK` 守护进程探活与有效 `tcb_claim` |
| `ddp gc [root] [--dry-run]` | 离线维护 | 清理 `.ddp/blobs/` 中不被链上任何记录引用的孤儿 CAS Blob（存在活跃围栏时拒绝执行） |

---

## 2. 多 Agent 适配（`ddp init`）

v1 为 Claude Code、Gemini CLI 与 Pi 提供自动配置写入（前两者具备硬拦截 Hook；Pi 为软规则宿主，但 `--strict` 仍通过 MCP `ddp_deliver` 服务端强制严格交付门禁），其余宿主通过 `--print-config` 输出标准配置片段与 `SKILL.md`：

| Agent | 集成方式（v1） | 拦截能力 | 协议规则 / Skill 位置 |
| :--- | :--- | :--- | :--- |
| **Claude Code** | 自动合并 `.mcp.json` / `.claude/settings.local.json`（`--strict` 注册 `ddp hook claude`） | `hard_hook`（`PreToolUse`） | `.claude/skills/ddp/SKILL.md` + `CLAUDE.md` |
| **Gemini CLI** | 自动合并 `.gemini/settings.json`（`--strict` 注册 `ddp hook gemini`） | `hard_hook`（`BeforeTool`） | `.gemini/skills/ddp/SKILL.md` + `.gemini/GEMINI.md` |
| **Pi** | 自动合并 `.pi/mcp.json`（`exposure: "direct"`；`--global` 写 `~/.pi/agent/mcp.json`）与托管 `AGENTS.md`（`--strict` 落盘 `.ddp/managed_manifest.json` 的 `strict: true`） | `soft_rule_only`（无原生 pre-tool 硬 Hook；`--strict` 由 MCP `ddp_deliver` 服务端拒绝待审批 Gate 下的交付） | `.pi/skills/ddp/SKILL.md` + `AGENTS.md`；Pi 暴露的工具名为 `mcp__ddp__ddp_list` 等，生成的 SKILL/AGENTS 已使用带前缀工具名 |
| **Codex / Cursor / Generic / DSH** | `ddp init --print-config` 输出标准 MCP stdio JSON 片段 | `soft_rule_only`（`strict_unsupported`） | 手工接入 MCP + 参考仓库协议规范 |

### 安装卫生与密钥边界
1. **默认 `--project` 作用域**：自动写配置前备份 `.bak`，临时文件 `fsync` + `rename` 原子替换；部分失败时自动回滚。
2. **托管区块更新**：对 `CLAUDE.md` / `GEMINI.md` 仅更新 `<!-- DDP:BEGIN --> ... <!-- DDP:END -->` 托管区块，绝不覆写区块外用户内容。
3. **目录与私钥保护**：`.ddp/keys/` 强制 `0700`、私钥 `0600`；禁止软链检查限定在项目根 `.ddp/` 及其全部子路径，并**逐级目录组件使用 `openat(..., O_NOFOLLOW)`**（避免中间目录软链绕过，同时避免误杀 macOS `/tmp → /private/tmp` 等系统祖先软链）。
4. **`human` 私钥保护**：支持 OS Keychain 或审批时交互式口令解锁（口令加密采用 Argon2id KDF + AES-256-GCM / ChaCha20-Poly1305）；明文无口令落盘在同 UID 下仅标记为 `dev-same-uid` 安全级。
   - **Keychain 弹窗边界**：条目带可识别的 `kSecAttrLabel`（`ddp human key (ddp-v2:<hash8>)`）与创建者专属 ACL，默认 `WhenUnlockedThisDeviceOnly`；只有带 `.ddp/keys/human.keychain` 标记的项目才走 Keychain 读取，`offline-external` 项目绝不探测 Keychain。若本机以未固定签名的 ad-hoc 方式重新编译 `ddp`，新二进制首次读取旧二进制创建的私钥时，macOS 会弹一次授权确认（点「始终允许」后该二进制后续静默）；自动化测试不得跨二进制混用同一条 Keychain 记录，也不得并行争抢同一 Keychain 条目。

---

## 3. MCP 极简 6 原子工具面（`ddp mcp serve`）

与 Layer 2 三动作（`submit`/`register`/`deliver`）+ 读/列/执行 1:1 严格对齐，全部走 `agent` lane：

### 3.0 错误契约
`ddp mcp serve` 按 `--project-root` 或向上查找 `.ddp/chain.ddp` 定位项目，**MUST NOT 静默建链**。未就绪或校验失败时统一返回结构化错误码：
- 启动态：`NOT_INITIALIZED`、`NOT_STARTED`、`WRONG_ROOT`、`KEY_MISSING`；
- 协议与运行态：`LAYER2_REFUSAL`、`LAYER3_REFUSAL(code, hint)`、`IDEMPOTENCY_CONFLICT`、`FENCE_IN_PROGRESS`、`FENCE_UNCERTAIN`、`DB_BUSY`。

### 3.1 六个原子工具
1. **`ddp_list(scope?, status?, limit?, cursor?)`**
   - 列出当前 `agent` 空间内可见坐标（`#seq`）、`name`、`kind`、`author`、`origin_in_scope`、`size`；
   - 支持特殊视图：`scope="environments"`（从 $\mathcal{I}$ 确定性读取所有已注册的 `env_profile`、公钥与 `tcb_claim`）、`scope="gates"`（列出 Spec 02 定义的人类审批门禁派生视图，枚举：`pending | approved | rejected`）；支持分页防上下文溢出。
2. **`ddp_read(ref, mode?, offset?, limit?)`**
   - `ref` 接受 `#seq` 或 64-hex `record_hash`；`mode ∈ {"auto", "meta", "text", "image"}`；文本/JSON 按 `offset`/`limit` 分页返回；图片类 MIME（PNG/JPEG/WebP）直接返回 MCP `image` content block 供视觉核查；`external` 指针仅返回元数据与来源提示。
3. **`ddp_register(scope, kind, predecessors, item, idempotency_key?, validate_only?)`**
   - 登记单个 `Item`：`item` 接受 `{name, content_utf8 | source_path | external, mime?}`（支持直接内联写入短文本/代码、从工作区本地路径真 CoW/流式零拷贝入 CAS，或传入 `external: {source, note?}` 由宿主按 Spec 04 §3.4 流式计算 `hash`/`size`）；
   - **路径安全边界**：`source_path` MUST 按 Spec 04 §3.2 从项目根起逐级 `openat(..., O_NOFOLLOW)`，严格落在项目工作区内并**硬拒绝 `.ddp/`（尤其 `.ddp/keys/`）**；`external.source` 同样统一硬拒绝解析后落在 `.ddp/` 内的路径；
   - 支持可选 `idempotency_key`（按 Spec 02 幂等去重）；`validate_only: true` 时仅跑 Layer 2/3 校验并返回 `Ok` 或 `Refusal(code, hint)`，**不上链**。
4. **`ddp_submit(parent_scope?, to, to_role?, refs, rule?, rule_pins?, contract?, instructions?, idempotency_key?)`**
   - 与 Spec 02 `submit` 1:1 对齐，统一覆盖向人类发起审批门禁（`to="human"`，推荐 `rule: []`）以及向子 Agent（Worker/Reviewer）发起委托；**仅当 `to ∉ I_{k-1}` 且未传 `to_role` 时**由宿主默认填入 `meta.to_role = "agent"`（当 `to ∈ I_{k-1}` 时省略 `meta.to_role` 或按 `I[to]` 填入；在 `agent` 通道下对新公钥传入 `"environment"` 按 Spec 02 拒绝）；`instructions` 存入 `meta.instructions`；返回新委托坐标 `#seq` 与状态（对 `human` 返回 `pending`）。
5. **`ddp_exec(scope, predecessors, argv, inputs, outputs?, env_profile?, env_vars?, timeout?, idempotency_key?, net_isolated?)`**
   - 按 Spec 04 §1 标准三步序列自动完成子委托 `submit` → 沙盒执行 → `register` → `deliver` 原子落链；拒绝空 `argv` 及重名/大小写冲突的 `inputs` 路径；提供 `idempotency_key = k` 时按 `ddp:exec:<k>:submit`、`ddp:exec:<k>:reg:<i>`、`ddp:exec:<k>:deliver` 确定性派生，按 Spec 04 §5 #1 执行三态冲突处理；
   - `env_profile` 解析为已注册的 `environment` 公钥身份（省略时：若无已注册环境直接报错；仅 1 个时取该环境；多个时取 `#1` `bootstrap.environments` 首个，若 `#1` 未预置则要求显式指定）；`env_vars` 为显式允许的环境变量字典（自动过滤敏感密钥变量）；
   - `inputs` 为 `{coord -> sandbox_relpath}` 映射，其键 MUST 为 `predecessors` 的子集，拒绝路径穿越、软链与访问 `.ddp/keys`；省略 `outputs` 时按 TCB 策略走 `ObservedDiff`；超时以进程组（`killpg`）彻底回收并返回退出码、截断日志与 `tcb_claim`。
6. **`ddp_deliver(scope, refs, idempotency_key?)`**
   - 专职闭合当前委托并向 `scope.caller` 回交 `refs`（支持 `idempotency_key` 幂等重试）。

---

## 4. 实时决策图服务（`ddp ui`）

- **双视图薄投影与零盲签边界**：
  - 单文件零外链前端（`assets/ui.html`，完整设计规范见 `docs/ui-design-tokens.md`）提供 **Dossier**（默认平级阶段审阅视图，Genesis 输入、独立执行阶段与非折叠人工审批卡分块呈现并支持内联展开证据）与 **Lineage**（按因果序排列的 `Swimlanes` 身份泳道 + `Files` 产物血缘双模式 DAG，配右侧 `Inspector` 证据预览与 A/B Diff）两个互补切面；
  - 人工审批 Gate 采用渐进披露两步确认：点击 `Approve` / `Reject` 后在确认区内完整展示 **Signed Scope Boundary**（待签 Scope 哈希及所有绑定 `refs` 记录与哈希），并支持离机签名（`Approve` / `Reject` 双决策切换）。
- **严格读写分离**：
  - 查询与 SSE 推送始终使用 `SQLITE_OPEN_READONLY`（`mode=ro`）连接，监听 `MAX(seq)` 实时推送因果 DAG、一键反向依赖高亮与任意双节点并排对比（支持图片/Markdown/JSON/Diff）；
  - 页面触发人类审批时，**不通过只读连接直接写库**，而是经独立受控短事务写通道（持 `.ddp/commit.lock` 并经 OS Keychain 或交互式口令提示解锁 `human` 私钥，或派生 `ddp approve` 子进程）完成签发；
  - 凡打开**任何离线交付包**（含 `meta.export_mode == 'full'`、非项目活跃运行态 `.ddp/chain.ddp`，或显式传入 `--read-only` / 只读介质），**彻底禁用所有审批入口且严禁加载/解锁任何本地私钥**。
- **本地网络安全边界**：
  - v1 强制仅绑定 `127.0.0.1`（或 `::1`），禁止暴露到局域网/公网（远程查看一律建议走 SSH 端口转发）；
  - 所有请求强制校验 `Host` 白名单（`127.0.0.1:<port>` / `localhost:<port>` / `[::1]:<port>`）；
  - 状态变更 `POST` 审批端点强制校验同源 `Origin`、`Sec-Fetch-Site: same-origin`、`Content-Type: application/json`，以及启动时生成的仅驻留内存随机 Session Token（防跨站请求伪造与本机其他网页静默触发审批）。

---

## 5. 安全落盘不变式（`ddp unpack`）

`ddp unpack <bundle.ddp> -o ./out [--target <#seq|hash> | --all-records] [--force] [--rules-dir <dir>]` MUST 严格执行以下顺序与不变式：
1. **消除 verify 与解包间 TOCTOU 及不可信日志模式防护**：跨平台统一先将输入 `delivery.ddp` 流式复制到私有 `0600` 临时文件（同时消除路径替换 TOCTOU 与同 UID 并发覆写原 inode 风险），并检查原文件同目录不附带 `-wal`/`-shm`；随后在该私有副本上校验 `journal_mode == 'delete'`、断言 `SELECT COUNT(*) FROM blobs WHERE storage = 'local'` 等于 `0` 并完整执行 `ddp verify`；任一校验失败直接退出且不创建输出文件；
2. **解包范围与全量预检**：`--target` 与 `--all-records` 严格互斥；两者均省略时走安全默认范围（切片包默认解包 `meta.targets` 中声明的目标集合，全链包默认解包最新一条 `deliver` 记录；若全链包尚无已闭合的 `deliver` 记录则显式报错）。对 `deliver`（或已闭合委托 `submit`）目标解包其 `delivered_refs`，对 `register` 目标直接提取其单个 `item`，**显式拒绝处于 `open` 状态的 `submit` 目标**；在创建首个输出文件**之前**完成全部目标路径的同名/大小写冲突、**文件与目录前缀冲突**（任意目标路径不得为另一目标路径的祖先目录前缀）及配额总计预检（任一失败直接退出不留半套文件；多目标同名冲突需改用 `--all-records` 按 `#seq` 目录隔离展开）；遇到 `external != null` 条目时默认跳过并输出清单摘要（不尝试外联拉取）；
3. **逐级防穿越与安全写入**：仅允许 Spec 02 定义的归一化安全相对路径，校验最终目标严格落在 `realpath(./out)` 内；中间目录逐级 `mkdirat`（忽略 `EEXIST`）+ `openat(..., O_DIRECTORY | O_NOFOLLOW)`；叶子文件默认以 `openat(..., O_NOFOLLOW | O_CREAT | O_EXCL)` 创建并强制非可执行权限（`0644`/`0600`），指定 `--force` 时先写同目录私有临时文件再 `renameat` 原子覆盖（拒绝覆盖目录）；
4. **类型与配额防护**：禁止创建软链、硬链、FIFO、Unix Socket 或设备文件；强制默认配额上限（单文件 ≤ 512 MiB、总落盘 ≤ 2 GiB、文件数 ≤ 10,000，防磁盘耗尽 DoS）。
