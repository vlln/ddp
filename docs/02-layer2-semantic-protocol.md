# Spec 02: Layer 2 — 通用语义协议（三动作、空间与委托）

Layer 2 运行在 Layer 1 的 `blobs/<body>` 之上，定义**与具体领域无关的最小完备协作语义**：三动作语法、单记录单项内容诞生、角色绑定（$\mathcal{I}$）、空间可见性隔离（$\mathcal{V}$）与委托生命周期（$\mathcal{D}$）。

Layer 2 **不认识任何领域文件名**（如 `targets.json`、`scope.json`）或具体过程规则名（如 `ooda`），只维护身份角色、可见性与委托不变量。

---

## 1. 通用内容项（`Item`）

每条 `register` 记录精确诞生**单个 `Item`**（与 `#seq ≡ record_hash` 1:1 严格对齐，彻底消除 `#seq.i` 复合坐标）：

```json
{
  "name": "scripts/analyze.py",
  "hash": "<64-hex-sha256>",
  "size": 4096,
  "mime": "text/x-python",
  "external": null
}
```

- `name`：MUST 为安全相对路径——非空 UTF-8、长度 ≤ 256 字节、使用 `/` 分隔、禁止前导/尾部 `/`、禁止空段（`//`）、禁止 `.` 或 `..` 段、禁止 `\`、NUL、ASCII 控制字符及 Unicode Bidi 双向控制符（`U+202A..U+202E`, `U+2066..U+2069`）。
- `hash` / `size` / `mime`：原始文件字节的 64 位小写 hex SHA-256、非负整数大小，以及 UTF-8 长度 **≤ 128 字节**的 MIME 类型字符串（禁止 ASCII 控制字符及 Unicode Bidi 双向控制符）。
- `external`：
  - `null`：受控实体内容。Layer 2 MUST 校验该 `hash` 存在于 `blobs` 表（`storage IN ('inline', 'local')`）、实际字节 `SHA256 == hash` 且 `length == size`。
  - 对象 `{"source": "<non-empty-str>", "note"?: "<str>"}`：外部大文件指针（`source` 与 `note` UTF-8 长度上限各 **≤ 1024 字节**）。指针元信息仅保存在本条 `records.body` 中，**不写入 `blobs` 表**、不拷贝实体字节、不打进交付包（宿主入口 MUST 统一硬拒绝解析后落在 `.ddp/` 内的 `source`）。

---

## 2. 三种封闭动作载荷（`blobs/<body>`）

每条记录的 `body` 指向一份严格 UTF-8 JSON 对象：长度上限 ≤ 1 MiB、嵌套深度 ≤ 32，解析时 MUST 拒绝重复键、非有限数（`NaN`/`Infinity`）与孤立 UTF-16 代理项。协议 JSON 内所有公钥与哈希字段一律采用 **64 位小写 hex**；所有标识符与路径模式字段（`meta.chain_id`、`meta.env_profile`、`meta.tcb_claim`、`meta.idempotency_key`、`contract.outputs[*]`、`contract.required[*]`）均 MUST 满足 UTF-8 长度 ≤ 256 字节且禁止 ASCII 控制字符与 Unicode Bidi 控制符（`U+202A..U+202E`, `U+2066..U+2069`）。信封层已携带 `writer` 与 `refs`，载荷中不再重复。

- **通用幂等保护（`meta.idempotency_key`）**：三种动作（`submit`、`register`、`deliver`）均支持可选非空字符串 `meta.idempotency_key`（前缀 **`ddp:exec:`** 保留供 `ddp_exec` 内部序列派生，禁止直调接口传入以防命名空间碰撞）。宿主在执行 `status == "open"` 校验**之前**，按三元组 `(scope_or_parent_scope, writer, idempotency_key)` 查重（`host`/`human` 顶层 `submit` 省略 `parent_scope` 时 MUST 归一化为 `#1` 的 `record_hash`）：若链上已存在同三元组记录且规范化二元组 **`(body_hash, refs)` 完全一致**，直接幂等返回既有 `#seq`（不追加重复记录，从而支持 `deliver` 等闭合操作的重试）；若 `body_hash` 或信封 `refs` 任一不同，MUST 拒绝并返回 `IDEMPOTENCY_CONFLICT`。离线 `ddp verify` MUST 拒绝链上出现任何重复的 `(scope_or_parent_scope, writer, idempotency_key)` 三元组。

### 2.1 `submit`（开启委托 + 显式输入移交）

```json
{
  "op": "submit",
  "parent_scope": "<64-hex-parent-submit-hash>",
  "to": "<64-hex-ed25519-pubkey>",
  "rule": ["ooda", "paper-repro"],
  "contract": {
    "outputs": ["**"],
    "required": [],
    "allow_passthrough": false
  },
  "meta": {
    "to_role": "agent",
    "instructions": "..."
  }
}
```

- **统一输入通道**：`submit` 不设独立的 `inputs` 数组，所有要移交给 `to` 的输入全部通过信封 `refs` 引用 `writer` 空间内已登记的记录（确保链上每个内容项均唯一诞生于某条 `register` 记录）。
- **创世记录（`seq == 1`）**：
  - MUST 为 `op == "submit"`、`refs == []`、无 `parent_scope`、`rule == []`（根引导委托不施加过程约束，且**永久保持 `open` 不可闭合**）；
  - `meta` MUST 包含：`chain_id`（全局唯一非空随机标识，防跨账本重放）、`bootstrap: {"human": "<pk>", "host": "<pk>", "host_label"?: "<non-empty-str>", "human_label"?: "<non-empty-str>", "environments"?: [{"profile": "<non-empty-str>", "pk": "<pk>", "tcb_claim": "<str>"}]}`（所有公钥均 MUST 通过 RFC 8032 严格公钥校验且两两互异；`environments` 中 `profile` 唯一；可选 `host_label`/`human_label` MUST 为非空且非纯空白的有界 UTF-8 字符串 ≤ 128 字节）以及 `rule_pins: {"<name>": "<sha256>", ...}`；
  - `writer` MUST 等于 `host`，`to` MUST 等于 `human`（开启根引导委托 `#1`，允许 `human` 在 `#1` 内 `register` 初始外部论文与数据文件，再向主 `agent` 发起任务 `submit`）；
  - 身份角色表初始化为 $\mathcal{I}_1 = \{\texttt{host} \mapsto \texttt{host},\; \texttt{human} \mapsto \texttt{human}\} \cup \{e.\texttt{pk} \mapsto \texttt{environment} \mid e \in \texttt{bootstrap.environments}\}$。
- **非创世 `submit`（`seq > 1`）**：
  - **基线鉴权与角色绑定**：`writer` MUST 属于 $\mathcal{I}_{k-1}$；`to` MUST 通过 RFC 8032 严格公钥校验且 `writer != to`。若 `to ∉ I_{k-1}`，则 `meta.to_role` MUST 显式声明为 `"agent"` 或 `"environment"`，且**仅 `host` 或 `human` 角色有权引入 `"environment"` 公钥**（引入新 `"environment"` 公钥时，`meta.env_profile` **MUST 为非空字符串且在 $\mathcal{I}_{k-1}$ 环境目录中唯一**，可附带 `meta.tcb_claim`，否则 Layer 2 拒绝）；若 `to ∈ I_{k-1}` 且显式传入了 `meta.to_role`，则 MUST 满足 `meta.to_role == I_{k-1}[to]`，否则拒绝；角色一经写入 $\mathcal{I}$ 永久不可变。
  - **父作用域（`parent_scope`）**：省略 `parent_scope` 仅限 `host`/`human`（归一化为永不闭合的 `#1`）；一旦显式提供 `parent_scope`，则一律校验其存在于 $\mathcal{D}_{k-1}$ 且状态为 `open`，且若 `writer` 角色不是 `host`/`human` 则还须满足 `writer == parent_scope.to`（`writer == host && parent_scope == #1` 特例允许）。本条 `submit` 记录本身受其有效父作用域（`parent_scope` 或 `#1`）的 `rule` 校验。
  - **单调规则钉死、规则继承与契约一致性**：
    1. 有效 `rule_pins` 沿 `parent_scope` 树继承，`meta.rule_pins`（可选）仅允许追加未在祖先中出现的规则名，MUST NOT 覆盖或删除祖先 pin；`rule` 中全部规则名 MUST 存在于当前有效 `rule_pins` 中；
    2. **单调规则继承与两类内置受控豁免**：若 `writer` 角色不是 `host` 或 `human`，则子委托 MUST 满足 `parent_scope.rule ⊆ submit.rule`（阻断 Agent 自设空规则或弱规则逃逸），仅以下两类目标除外：
       - 向人类发起审批门禁（`I[to] == "human"`）：允许直接设 `submit.rule == []`（人类私钥签发即为最高信任锚点）；
       - 向已注册执行环境发起受控执行（`I[to] == "environment"`）：允许直接切换为 `submit.rule == ["execution"]`（前提为 `"execution"` 位于当前有效 `rule_pins` 中）。
    3. **透传单调收紧与契约可满足性**：若 `writer` 角色不是 `host` 或 `human` 且 `parent_scope.contract.allow_passthrough == false`，则子委托的 `contract.allow_passthrough` **MUST 为 `false`**（杜绝经子委托开启透传洗白父委托输入）；`contract.required` 中的每一项精确文件名 MUST 至少被 `contract.outputs` 中的一个模式覆盖（防止创建永不可交付的死契约）。
  - **输入移交**：信封 `refs` 中的每项 MUST 位于 $\mathcal{V}_{k-1}[\text{writer}]$ 内（若提供了 `parent_scope`，还须满足 `r.produced_in_scope == parent_scope || r ∈ parent_scope.input_refs || r ∈ delivered_from_child_of(parent_scope)`），并全部进入 $\mathcal{V}_k[\text{to}]$（不改变其原始 `author` 与 `produced_in_scope`）。
- **委托创建**：本条记录的 `record_hash` 成为新委托 `scope` ID，状态为 `open`，记录 `caller = writer`、`parent_scope`、`to`、`input_refs = refs`、`rule`、`contract`、`rule_pins`。

### 2.2 `register`（在未闭合委托内登记单个内容项）

```json
{
  "op": "register",
  "scope": "<64-hex-submit-record-hash>",
  "kind": "decision",
  "item": { "name": "decisions/01.md", "hash": "...", "size": 512, "mime": "text/markdown", "external": null },
  "meta": {}
}
```

- **权限与生命周期**：`scope` MUST 存在于 $\mathcal{D}_{k-1}$ 且状态为 `open`，且 `writer == scope.to`；`kind` MUST 为非空 UTF-8 字符串、长度 **≤ 64 字节**，且禁止 ASCII 控制字符与 Unicode Bidi 控制符。
- **前驱可见性与作用域隔离**：信封 `refs` 即本次登记的 `predecessors`，每项 `r ∈ refs` MUST 位于 $\mathcal{V}_{k-1}[\text{writer}]$ 内，且 MUST 满足 **`r.produced_in_scope == scope || r ∈ scope.input_refs || r ∈ delivered_from_child_of(scope)`**（防止同一公钥跨并行/历史委托间接洗白）；**仅当 `scope == #1`、`scope.rule == []`（无过程规则约束的委托，含无规则人类审批 Gate），或 `scope.rule` 显式允许（`allow_empty = true`）时 `refs` 可为空**，否则 MUST 非空。
- **空间更新**：本条记录以唯一坐标 `#seq`（`record_hash`）进入 $\mathcal{V}_k[\text{writer}]$，绑定不可变元数据 `{coord: #seq, author: writer, produced_in_scope: scope, kind, item}`。

### 2.3 `deliver`（回交成果并永久闭合委托）

```json
{
  "op": "deliver",
  "scope": "<64-hex-submit-record-hash>",
  "meta": {}
}
```

- **权限与生命周期**：`scope` MUST 存在、**`scope != #1`（禁止闭合创世引导委托 `#1`）**、状态为 `open`，且 `writer == scope.to`。
- **交付项校验**：信封 `refs` 为本次交付的坐标集合，每项 MUST 位于 $\mathcal{V}_{k-1}[\text{writer}]$ 内，且满足：
  1. **防跨委托洗白**：当 `scope.contract.allow_passthrough == false` 时，每项 `r ∈ refs` MUST 满足 **`(r.produced_in_scope == scope || r ∈ delivered_from_child_of(scope)) && r ∉ scope.input_refs`**（允许回交由 `ddp_exec` 或子 Agent 新产出的成果并保持其原始 `author` 与 `produced_in_scope` 不变，同时封死经子委托透传回交父输入）；仅当 `scope.contract.allow_passthrough == true` 时，额外允许 `r ∈ scope.input_refs`（仍严格禁止泄露其他无关委托数据）；
  2. **契约匹配与无重名**：每项 `r ∈ refs` 的 `item.name` MUST 匹配 `scope.contract.outputs` 中至少一个路径通配模式（区分大小写、POSIX `/` 分隔、`*` 匹配单层不跨 `/`、`**` 匹配跨多层目录，且 `**/` 匹配**零层或多层**目录），不匹配的多余 `ref` MUST 拒绝；`refs` 中不得出现重复 `item.name`；`scope.contract.required` 中列出的每个精确 `item.name` 均 MUST 被 `refs` 覆盖；
  3. **Gate 决策枚举与空交付规则**：当 `I[scope.to] == "human" && scope != #1` 时，`deliver.meta.gate_decision` **MUST 存在且严格属于 `{"approved", "rejected"}`**，否则 Layer 2 直接拒绝；当 `contract.required` 为空时允许 `refs == []`；当 `I[scope.to] == "human" && scope != #1` 且 `deliver.meta.gate_decision == "rejected"` 时，同步豁免 `contract.required` 覆盖校验与 `contract.outputs` 路径通配匹配（且按 Spec 03 §1 短路豁免 Layer 3 交付校验）并允许 `refs == []`（避免人类附带驳回意见文件时被产出路径模式拒签；审批类 Gate 推荐设 `rule: []` 与 `required: []`）。
- **空间移交与闭合**：所有交付坐标进入 $\mathcal{V}_k[\text{scope.caller}]$（**保留原始 `author` 与 `produced_in_scope` 不变**）；`scope` 状态永久变为 `closed` 并记录 `delivered_refs`，此后拒绝任何针对该 `scope` 的 `register` 或 `deliver`。

---

## 3. 纯函数派生状态（`StateView`）与人类审批视图（Gates）

任意合法前缀 $r_{1\dots k-1}$ 重放后纯函数式导出三张只读视图与辅助派生集合：

1. **统一身份表 $\mathcal{I}_{k-1}[\text{pk}]$**：映射每个已引入 Ed25519 公钥至不可变身份条目 `{pk, role: host|human|agent|environment, label?: string, env?: {profile, pk, tcb_claim, from_genesis}}`（保留注册顺序）；创世 `bootstrap` 可选携带 `host_label` / `human_label`，引入新身份时 `submit.meta` 可选携带 `to_label`（均为非空、非纯空白、无控制/Bidi 字符的有界 UTF-8 字符串 ≤ 128 字节，不要求唯一；`environment` 未显式指定时默认等于其必填唯一的 `profile`；身份已存在时若重复传入 `to_label` 则 MUST 与已绑定值一致），外加创世锚定的 `{chain_id, human, host}`。
2. **空间可见表 $\mathcal{V}_{k-1}[\text{pk}]$**：每个身份可见的内容坐标集合，每条记录仅保存不可变元数据 `{coord, author, produced_in_scope, kind, item}`（**不存储随视角变化的 `origin`**）。
3. **委托表 $\mathcal{D}_{k-1}[\text{scope}]$**：每项记录包含 `{scope, parent_scope, caller, to, input_refs, rule, rule_pins, contract, status: "open"|"closed", delivered_refs}`。
4. **直接子委托已交付集合 $\text{delivered\_from\_child\_of}(S)$**：
   $$\text{delivered\_from\_child\_of}(S) = \bigcup_{c \in \mathcal{D}_{k-1}:\; c.\texttt{parent\_scope} = S \;\wedge\; c.\texttt{status} = \texttt{"closed"}} c.\texttt{delivered\_refs}$$

- **人类审批门禁（Gates）**：不是独立底层表，而是对 $\mathcal{D}$ 中 `to == human && scope != #1` 的委托的纯派生视图：
  - `pending`：`status == "open"`；
  - `approved` / `rejected`：`status == "closed"`，由 `human` 使用私钥对该 `scope` 签发 `deliver`（MUST 标明 `deliver.meta.gate_decision ∈ {"approved", "rejected"}`，必要时可先 `register` 审批意见/修改文件）永久闭合。

---

## 4. 前驱内外口径（动态计算，防跨委托借用）

在委托 $S$ 中校验 `writer` 签发的记录引用可见前驱 $p \in \mathcal{V}[\text{writer}]$ 时（`writer` 固定取当前待校验记录的 `record.writer`），Layer 2 动态计算：

$$\text{origin\_in\_scope}(p, S, \text{writer}) = \begin{cases} \texttt{internal} & \text{if } p.\texttt{author} == \text{writer} \;\wedge\; p.\texttt{produced\_in\_scope} == S \\ \texttt{external} & \text{otherwise} \end{cases}$$

由此彻底阻断跨任务借用旧 `decision`，且消除静态 `origin` 字段在二次转发时的覆盖歧义。
