# Spec 03: Layer 3 — 可插拔校验栈（声明式微引擎与一次性 Checker）

Layer 3 负责在 Layer 1（密码学链）与 Layer 2（空间与委托）之后，校验**过程时序规则**（如 OODA）与**领域语义约束**（如论文复现的 targets/scope/results 对账、代码审计门禁）。

---

## 1. 纯函数契约与合取组合

每个 Checker 插件在数学上都是同一个无副作用纯函数：

$$\mathsf{Check}: (\text{StateView}_{\text{pre}}(\mathcal{I}, \mathcal{V}, \mathcal{D}),\; \text{Record},\; \text{Body},\; \text{BlobReader}) \longrightarrow \text{Ok} \mid \text{Refusal}(\text{code},\; \text{hint})$$

- **触发时机与前态视图**：`Check` 始终接收应用当前候选 `Record` **之前**的 `StateView`（pre-state）。对 `register`/`deliver`，执行 `scope.rule`；对非创世 `submit (seq > 1)`，执行其**有效父作用域**（`parent_scope` 或 `#1`）的 `rule`，而非候选 `submit` 自身新声明的 `rule`（防止通过自设空规则绕过父策略）。
- **人类 Gate 驳回短路**：向 `I[to] == "human"` 发起人类审批 Gate 时允许直接设 `rule = []`；若人类 Gate 仍显式挂载了非空规则，当 `op == "deliver" && I[scope.to] == "human" && scope != #1 && deliver.meta.gate_decision == "rejected"` 时，内核统一短路跳过 Layer 3a 与 Layer 3b 的交付校验。
- **合取栈（AND / Fail-Fast）**：规则列表按顺序依次执行；全部返回 `Ok` 才允许追加记录；任一返回 `Refusal` 立即中止并拒绝写入。子委托的规则继承与 `human`/`environment` 两类受控转换由 Layer 2（Spec 02 §2.1 #2）统一硬约束，Layer 3 无需维护双向转换握手。
- **纯函数禁令**：Checker MUST NOT 读取时钟、环境变量、网络或任意宿主文件，只允许读 `StateView`、待追加记录和授权只读 `BlobReader`，以确保在线写入与离线 `ddp verify` 判定严格等价（命题 3）。
- **唯一提示源与注入防护**：`Refusal(code, hint)` 的 `hint` 直接面向 Agent 给出纠偏指令，外壳原样透传；内核 MUST 对 `hint` 按 **UTF-8 字符边界**截断（≤ 2000 字节）并清洗控制字符与 Unicode Bidi 控制符（`U+202A..U+202E`, `U+2066..U+2069`），且插件 MUST NOT 将未校验的外部文件正文原样回显进 `hint`。

---

## 2. 90/10 分层实现：内置声明式微引擎 + 无状态一次性外部 Checker

### 2.1 Layer 3a：内置声明式微引擎（TOML 规则文件）

内核内置 ~120 行声明式解释器，零外部进程开销，支持 3 类原语：
1. **前驱矩阵（`[predecessors]`）**：**仅作用于 `op == "register"`**（`submit`/`deliver` 无 `kind` 字段，不触发 `[predecessors]` 拒签），定义合法 `kind` 集合、允许的前驱 `(origin_in_scope, kind)` 组合，以及可选 `allow_empty = true`（显式放行 Spec 02 §2.2 的空 `refs` 登记，默认为 `false`）。
2. **保留槽位与锁定状态机（`[[slots]]`）**：最小字段集：`pattern`（路径通配，同一规则文件内禁止重复 `pattern`）、`writer_role`（`"human"|"host"|"agent"|"environment"`，绑定内容项原始 `I[author]`）、`cardinality`（`"once"|"many"`）、`requires`（前置槽位 `pattern` 列表，可选）、`lock_after`（某槽位 `pattern` 写入后锁定本槽位，可选）。槽位状态与 `slot_heads` 严格按当前有效作用域 `scope` 隔离（`seq < current_seq`），聚合范围为 **当前 `scope` 内直接 `register` 记录 ∪ `delivered_from_child_of(scope)`**（保留每项原始 `author` 与 `I[author]`，按声明顺序首次命中并取同槽位最大 `seq`）；在 `op == "register"` 时校验命中槽位的 `writer_role`、`cardinality`、`requires` 与 `lock_after`（未命中任何模式默认放行）。
3. **交付门禁（`[delivery]`）**：作用于 `op == "deliver"`，字段 `required_slots = [...]` 直接引用 `[[slots]].pattern` 键名，定义闭合委托时 `deliver.refs` 必须覆盖的槽位——对每个 `p ∈ required_slots`，`slot_heads[p]` MUST 存在、满足对应槽位的 `writer_role`（可直接由 `ddp_exec` 的 `environment` 或人类 Gate 回交满足，无需重登记覆盖 `author`）且 `slot_heads[p].coord ∈ deliver.refs`（在 `cardinality = "many"` 下强制覆盖同槽位最新最大 `seq` 记录；人类 Gate 驳回按 §1 统一短路豁免）。

```toml
# 示例：ooda.toml
name = "ooda"
version = "1"

[predecessors]
orient   = ["external:*", "internal:orient"]
decision = ["internal:orient"]
file     = ["internal:decision"]
```

```toml
# 示例：execution.toml
name = "execution"
version = "1"

[predecessors]
allow_empty = true
file = ["external:*", "internal:*"]
```

### 2.2 Layer 3b：无状态一次性外部 Checker（复杂跨文件对账）

对于复杂跨文件集合对账（如 `paper-repro` 的 targets/scope/results/delivery 一致性检查），v1 采用**无状态一次性子进程**模型（单次调用、天然零跨请求状态污染、无双工 RPC 死锁风险）：

- **进程生命周期与安全边界**：
  - 每次校验启动前先校验可执行文件句柄哈希与 `pin_hash` 一致（Linux 优先 `fexecve` 防 TOCTOU；macOS 在只读 fd 验签后执行并要求插件目录仅属主/root 可写，显式标注非 Linux 残留 TOCTOU 边界），并以清洗后的最小环境运行；在支持平台（如 Linux userns/seccomp）施加断网与禁读 `.ddp/keys/` 隔离，未沙盒化平台在 `ddp doctor` 中如实标注；
  - 默认超时 5s（超时以 `killpg` 强杀整个进程组）；崩溃、超时、非零退出码或非法输出 JSON 一律 **Fail-Closed 直接中止当次操作/验证**。
- **输入协议（`stdin` 单份 JSON + 授权只读 `blob_dir`）**：
  - 内核为本次调用按四步权限时序准备 `blob_dir`：以 `0700` 创建临时目录 → **仅**将本次授权集合内的受控实体（`external == null`）以 `<blob_dir>/<64-hex-hash>`（权限 `0400`，CoW 或复制，禁止软硬链）物化进去 → 启动子进程前 `chmod 0500` 设为只读 → 子进程退出后 `chmod 0700` 并立即递归删除；
  - **授权集合**：`{candidate.body, candidate.item.hash (if op == "register" && external == null)} ∪ {r.body, r.item.hash (if external == null) | r ∈ candidate.refs} ∪ {s.hash | s ∈ slot_heads, s.external == false}`；
  - `slot_heads` 汇总当前有效作用域 `delegation.scope`（`register`/`deliver` 为 `scope`，`submit` 为有效父作用域 `parent_scope` 或 `#1`）内 `seq < current_seq` 的**直接 `register` 记录 ∪ `delivered_from_child_of(delegation.scope)`**（保留原始 `author`）；依赖跨文件对账的 3b 插件 SHOULD 在插件清单声明精确 `slot_patterns` 过滤键集合，同键按最大 `seq` 选取；
  - 内核向子进程 `stdin` 写入完整 JSON 并关闭 `stdin`：
  ```json
  {
    "seq": 12,
    "blob_dir": "/tmp/ddp-chk-xxxxxx",
    "record": { "prev": "...", "writer": "...", "body": "...", "refs": ["..."] },
    "body": { "op": "register", "scope": "...", "kind": "file", "item": { "...": "..." } },
    "state": {
      "bootstrap": { "chain_id": "...", "human": "...", "host": "..." },
      "writer_role": "agent",
      "delegation": {
        "scope": "...", "parent_scope": "...", "caller": "...", "to": "...",
        "input_refs": ["..."], "rule": [...], "rule_pins": {...}, "contract": {...}, "status": "open"
      },
      "ref_meta": {
        "<ref_hash>": {
          "author": "...", "role": "agent", "produced_in_scope": "...",
          "kind": "decision", "origin_in_scope": "internal",
          "name": "...", "hash": "<item_sha256>", "size": 512, "mime": "text/markdown", "external": false
        }
      },
      "slot_heads": {
        "targets.json": { "coord": "<64-hex-record-hash>", "hash": "<64-hex-item-sha256>", "author": "<64-hex-pk>", "external": false },
        "scope.json":   { "coord": "<64-hex-record-hash>", "hash": "<64-hex-item-sha256>", "author": "<64-hex-pk>", "external": false }
      }
    }
  }
  ```
- **输出协议（`stdout` 单行 JSON，上限 64 KiB）**：
  - 通过：`{"ok": true}`
  - 拒绝：`{"ok": false, "code": "scope_unaccounted_target", "hint": "..."}`

---

## 3. 离线信任锚定与单调扩展（`rule_pins`）

- **创世与子委托单调扩展**：
  - 创世 `submit` 的 `meta.rule_pins` 钉死基础规则集；
  - 子委托 `submit` 的 `meta.rule_pins` 沿 `parent_scope` 委托树**单调追加**新的版本化规则（如 `"paper-repro@2": "<sha256>"`），MUST NOT 覆盖或删除祖先委托已钉死的同名 pin。
- **离线验证铁律**：
  1. 声明式规则（3a）：`ddp verify` 从验证者本地规则库加载对应 `.toml`，核对其字节 SHA-256 与 `rule_pins` 一致后执行；
  2. 外部 Checker（3b）：`ddp verify` **MUST NOT 执行交付包内附带的任何代码**，只调用验证者本机白名单注册且哈希匹配 `rule_pins` 的可信 Checker；缺失对应可信 Checker 时直接非零退出（Fail-Closed）。

---

## 4. 一个用途 = 一个插件

每个用途只需提供一个自包含目录：`rule.toml`（或外部 `checker` 可执行文件 + 摘要清单）+ `SKILL.md`（纯文本工作流协议）。增删用途无需改动内核或 MCP 工具面。

---

## 5. v2 预留扩展

若未来超长链离线验证中一次性子进程冷启动成为瓶颈，可在保持同一纯函数语义与输入输出 schema 不变的前提下，在 v2 引入常驻 Worker 进程池或嵌入式 WASM 沙盒运行时。
