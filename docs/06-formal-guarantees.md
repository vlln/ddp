# Spec 06: 形式化保证、无界归纳证明与信任边界

本文档给出 DDP v2 核心状态机（Spec 01–04）的**无界理论证明（Unbounded Proofs）**、显式信任公理与反面边界刻画，与 `formal/` 中的有界穷举 TLC 模型及 `tests/prop_causal_slice_and_l2.rs` 随机属性测试互为补充。

---

## 1. 威胁模型与信任公理（Axioms）

### 1.1 对抗模型
- **$\mathcal{A}_{\text{agent}}$（受损 / 提示词注入的 Agent 或子 Agent）**：持有自身 Ed25519 私钥，可构造任意合法或非法 JSON 载荷、尝试跨委托引用旧记录、尝试自设宽松子规则或伪造 `environment` 身份；在 `isolated-uid` / `isolated-vm` 部署下无法读取 `host` / `human` / `environment` 私钥（同 OS UID 下按 Spec 04 §2 诚实降级为 `dev-same-uid`）。
- **$\mathcal{A}_{\text{exporter}}$（恶意或故障的离线导出者）**：可任意构造、篡改、删除或重排 `delivery.ddp` 中的 `records` / `spine` / `blobs` / `meta` 表，试图欺骗离线验证者（`ddp verify`）。
- **$\mathcal{A}_{\text{crash}}$（崩溃对抗者）**：可在任意指令或系统调用边界触发 `SIGKILL`、OOM 或断电，并在重启后发起任意次幂等重试或并发请求。

### 1.2 显式公理（位于证明边界之下）
本协议不对底层密码学原语或关系型存储引擎做机械化重构，直接以以下三条标准假设为公理：
- **公理 A1（密码学原语）**：RFC 8032 严格模式 Ed25519 满足 EUF-CMA 不可伪造性与签名不可延展性；SHA-256 满足抗碰撞性与抗第二原像性。
- **公理 A2（存储原子性与持久性）**：SQLite 在 `WAL` + `synchronous = FULL` + `BEGIN IMMEDIATE` 下提供跨崩溃可串行化 ACID 事务。
- **公理 A3（Checker 纯函数性）**：所有受信任的 Layer 3a/3b 校验器均为 $(\text{StateView}_{\text{pre}}, \text{Record}, \text{Body}, \text{BlobReader})$ 上的确定性纯函数，不依赖时钟、环境变量、网络或宿主文件系统。

---

## 2. 定理 1：因果切片重放等价性与隐瞒边界（Unbounded Slice Soundness）

设 $L = (r_1, \dots, r_N)$ 为任意长度 $N \ge 1$、任意 `refs` 扇入的合法全链（通过 Layer 1/2/3 验证），设目标集合 $T \subseteq \{1, \dots, N\}$ 非空。

### 2.1 闭包算子的存在性与唯一性
定义有限幂集格 $(\mathcal{P}(\{1..N\}), \subseteq)$ 上的算子 $F$：
$$F(S) = S \cup E_{\text{refs}}(S) \cup E_{\text{scope}}(S) \cup E_{\text{intro}}(S) \cup E_{\text{vis}}(S) \cup E_{\text{pins}}(S) \cup E_{\text{prior}}(S)$$
其中 6 组依赖边对应 Spec 01 §3.2 的 6 条反向闭包规则（`refs`、`scope`/`parent_scope`、角色与环境目录首次引入、可见性迁移与直接子委托 `deliver`、祖先 `rule_pins`、以及同 `scope` 前置 `register` 与同三元组 `idempotency_key`）。

- **引理 1.1（唯一最小不动点）**：对任意 $S_1 \subseteq S_2$，每条边算子仅按存在量词取并集，故 $F(S_1) \subseteq F(S_2)$（$F$ 单调）；由 Knaster-Tarski 定理及格的有限性，从 $S_0 = T \cup \{1\}$ 迭代 $S_{m+1} = F(S_m)$ 必在至多 $N$ 步内收敛于唯一最小不动点 $C(T) \subseteq \{1..N\}$，且满足 $1 \in C(T)$、$T \subseteq C(T)$ 与 $F(C(T)) = C(T)$。

### 2.2 定理 1a（无界因果切片重放等价性）
**命题**：将 $C(T)$ 按原序写入 `records`、将 $\{1..N\} \setminus C(T)$ 写入 `spine` 并物化 $C(T)$ 引用到的非外部 Blob，所得切片包 $B_T$ 必然通过离线 `ddp verify`，且对所有 $t \in T$，切片重放后的 `entries_by_coord[t]`（若为 `register`）或委托终态（若为 `submit`/`deliver`）与全链 $L$ 重放结果严格一致。

**证明（对 $k \in C(T)$ 按升序做强结构归纳）**：
设 $L_{<k}$ 与 $B_{T,<k}$ 分别表示全链与切片在位置 $k$ 之前的重放状态视图 $(\mathcal{I}, \mathcal{V}, \mathcal{D})$。
- **基例（$k = 1$）**：由引理 1.1，$1 \in C(T)$ 且 `records.seq ∩ spine.seq = ∅`、`records.seq ∪ spine.seq = {1..N}`。全链各跳 `prev == record_hash(seq-1)` 在 `records ∪ spine` 合并序列中逐字节不变，故 Layer 1 连续性与创世记录 `#1` 校验在 $B_T$ 中成立，且 $\mathcal{I}_1^{B_T} = \mathcal{I}_1^L$。
- **归纳步（$k \in C(T),\, k > 1$）**：假设所有 $j \in C(T) \cap \{1..k-1\}$ 均已在 $B_T$ 中通过 Layer 1/2/3 且保持各自元数据不变：
  1. **Layer 1 闭合性**：由 $E_{\text{refs}}(C(T)) \subseteq C(T)$，$r_k.\texttt{refs}$ 全部位于 $C(T) \cap \{1..k-1\}$，且签名帧字节与 `blobs` 实体未变，故 Ed25519 验签与 `refs` 升序无环校验必然通过。
  2. **身份与作用域**：由 $E_{\text{intro}}$ 与 $E_{\text{scope}}$，引入 $r_k.\texttt{writer}$（及 `submit.to`、此前全部 `environment` 公钥）的首次 `submit` 记录与 $r_k$ 所属的 `scope`/`parent_scope` 均在 $C(T) \cap \{1..k-1\}$ 中。若该作用域在 $L_{<k}$ 为 `open`，由于 $B_{T,<k}$ 是 $L_{<k}$ 的子序列，不会凭空多出关闭它的 `deliver`，故在 $B_{T,<k}$ 中仍为 `open`。
  3. **可见性与 `origin_in_scope`**：对每项 $p \in r_k.\texttt{refs}$，由 $E_{\text{vis}}$，首次将 $p$ 迁入 $\mathcal{V}[\text{writer}]$ 的 `submit`/`deliver`（及必要的直接子委托 `deliver`）均在 $C(T) \cap \{1..k-1\}$ 中，因此 $p \in \mathcal{V}_{k-1}^{B_T}[\text{writer}]$ 且 $p \in \text{delivered\_from\_child\_of}^{B_T}(S) \iff p \in \text{delivered\_from\_child\_of}^{L}(S)$。又因为 `author` 与 `produced_in_scope` 为不可变绑定，动态 $\text{origin\_in\_scope}(p, S, w)$ 与全链严格相同。
  4. **Layer 3 预态一致性**：由 $E_{\text{pins}}$ 与 $E_{\text{prior}}$，有效 `rule_pins`、同 `scope` 内位于 $k$ 之前的所有影响 `[[slots]]` 与 `slot_heads` 的 `register` 记录、以及同三元组 `idempotency_key` 记录均完整保留在 $C(T) \cap \{1..k-1\}$ 中。由公理 A3（纯函数性），Layer 3a/3b 对 $r_k$ 的判定结果与 $L$ 严格一致，故 $r_k$ 必然被接纳。
- 归纳完成：所有 $t \in T \subseteq C(T)$ 的最终派生状态与全链 $L$ 完全一致。$\blacksquare$

### 2.3 定理 1b（反面信任边界：切片不抗同作用域冲突隐瞒）
**命题**：在 `export_mode = 'slice'` 下，`spine` 仅能密码学锚定全链长度与 `head_hash`（防篡改、防截断），**无法**阻止恶意导出者 $\mathcal{A}_{\text{exporter}}$ 隐瞒同 `scope` 内早先存在的冲突记录。

**构造性反例**：设某 `scope` $S$ 启用了 `[[slots]]` 规则 `cardinality = "once"`（例如 `targets.json` 仅允许写入一次）。假设全链中 $r_a$ 与 $r_b$（$a < b$）均在 $S$ 中写入了 `targets.json`（或 $r_a$ 触发了 `lock_after` 锁定了某槽位），若合法全链只有 $r_a$ 而 $\mathcal{A}_{\text{exporter}}$ 构造切片包时仅以 $T = \{r_b\}$ 为目标并故意将 $r_a$ 放入 `spine`（不放入 `records`），由于 `spine` 不含 `body`，离线验证者无法从 `spine[a]` 的 `(seq, prev, record_hash)` 反推出 $r_a$ 的 `op`/`scope`/`item.name`（由公理 A1 SHA-256 单向性），从而无法察觉 $r_a$ 与 $r_b$ 共享同一槽位。

**推论**：因果切片适用于“可信导出者裁剪无关探索分支、向审计方证明目标产出 $T$ 的完整因果前因”；当审计方不信任导出者且需要**强抗隐瞒（Anti-Concealment）**时，MUST 使用 `export_mode = 'full'`（Spec 01 §3.2 断言 `COUNT(*) FROM spine == 0`）。$\blacksquare$

---

## 3. 定理 2：委托树权限与规则单调性（Monotonic Authority & Anti-Laundering）

### 3.1 定理 2a（角色与环境绑定单调性）
**命题**：对任意合法链 $L$ 与任意序号 $k \ge 1$：（1）任意公钥一旦写入 $\mathcal{I}$，其角色永久不可变；（2）不存在非 `host`/`human` 签发的记录能够向 $\mathcal{I}$ 引入新的 `environment` 公钥。

**证明**：对 $k$ 做归纳。创世记录 `#1` 强制 `writer == host`（Spec 02 §2.1），初始化 $\mathcal{I}_1$。对 $k > 1$，仅 `op == "submit"` 且 `to ∉ I_{k-1}` 可扩展 $\mathcal{I}$；Spec 02 §2.1 硬约束当 `to ∈ I_{k-1}` 时不改写既有映射，且当 `meta.to_role == "environment"` 时强制要求 $\mathcal{I}_{k-1}[\text{writer}] \in \{\texttt{host}, \texttt{human}\}$。结合公理 A1（$\mathcal{A}_{\text{agent}}$ 无法伪造 `host`/`human` 的 Ed25519 签名），归纳成立。$\blacksquare$

### 3.2 定理 2b（规则与透传单调收紧）
**命题**：设 $S_0 \to S_1 \to \dots \to S_d$ 为任意深度 $d \ge 1$ 的委托树路径，且每跳均为非 `host`/`human` 发起并指向非 `human` 角色。则：
1. 若 $S_0.\texttt{contract.allow\_passthrough} = \texttt{false}$，则 $\forall i \in \{1..d\},\; S_i.\texttt{contract.allow\_passthrough} = \texttt{false}$；
2. 对 $S_0.\texttt{rule}$ 中的任意规则 $R$，若 $R \notin S_d.\texttt{rule}$，则路径上必存在某跳 $S_{i-1} \to S_i$ 获得了规则 $R$ 自身的显式授权（Layer 3a `allow_env_rule` 或 Layer 3b `allow_rule_transition: true`）；
3. 任意祖先 `rule_pins[name]` 在全子树内不可被覆盖或删除。

**证明**：对深度 $i = 1 \dots d$ 归纳。每一跳 `submit` 在 Spec 02 §2.1 #1–#3 与 Spec 03 §1 中均被其父作用域 $S_{i-1}$ 的规则栈逐条校验：任一待移除规则 $R$ 必须由 $R$ 自身放行（同栈其他规则无权豁免 $R$）；`allow_passthrough = false` 禁止子委托设为 `true`；`meta.rule_pins` 仅允许追加未出现键名。归纳即得。$\blacksquare$

### 3.3 定理 2c（跨委托防洗白 / Anti-Laundering）
**命题**：在 `allow_passthrough == false` 的委托 $S$ 中，`writer = S.\texttt{to}` 永远无法：（a）将历史/平行委托 $S' \ne S$ 中自己产出的记录作为 $S$ 的 `internal` 前驱使用；（b）直接或经由任意深度的子委托将 $S.\texttt{input\_refs}$ 原样回交为 $S$ 的交付产出。

**证明**：
- 对（a）：Spec 02 §2.2 要求 `register` 的每个前驱 $p$ 满足 $p.\texttt{produced\_in\_scope} = S \lor p \in S.\texttt{input\_refs} \lor p \in \text{delivered\_from\_child\_of}(S)$，直接排除无关平行/历史委托 $S'$ 的私有产出；即便 $p$ 经输入移交进入 $S.\texttt{input\_refs}$，由于 $p.\texttt{produced\_in\_scope} = S' \ne S$，动态公式 $\text{origin\_in\_scope}(p, S, w)$ 恒返回 `external`，无法满足 `internal:orient` 或 `internal:decision` 约束。
- 对（b）：Spec 02 §2.3 硬约束 `deliver` 中每项 $r \in \texttt{refs}$ 满足 $(r.\texttt{produced\_in\_scope} = S \lor r \in \text{delivered\_from\_child\_of}(S)) \land r \notin S.\texttt{input\_refs}$。由于空间移交保留原始 `produced_in_scope` 不变且子委托同样继承 `allow_passthrough = false`（定理 2b），$S.\texttt{input\_refs}$ 中的坐标在任意深度子委托中均被排斥在交付集之外。$\blacksquare$

---

## 4. 定理 3：在线/离线等价性与崩溃围栏安全性

### 4.1 定理 3a（在线写入与离线验证等价性）
**命题**：对任意已提交前缀 $r_{1..k-1}$ 与候选记录 $r_k$，在相同受信任规则库与 `rule_pins` 下，在线 `append` 接纳 $r_k$ 当且仅当离线 `ddp verify` 在重放至 $k$ 时接纳 $r_k$。

**证明**：`StateView` $(\mathcal{I}, \mathcal{V}, \mathcal{D})$ 是前缀 $r_{1..k-1}$ 的纯函数折叠（不含墙钟时间；`expired` 仅为运行期 UI/MCP 观测态，不影响链上状态转移）。Layer 1 仅检验 `SignFrame` 字节与 Blob SHA-256；Layer 2 仅检验 `StateView` 与 `Body`；Layer 3 由公理 A3 保证为纯函数且使用相同的预态 `StateView` 与授权 `BlobReader`。两者输入与转移函数完全同构，故接纳集合严格相等。$\blacksquare$

### 4.2 定理 3b（执行围栏至多一次提交与无静默副作用丢失）
**命题**：在公理 A2 与任意 `SIGKILL`/重启/幂等重试交错下，对任意由 `(scope, writer, idempotency_key)` 派生的 `intent_id`：
1. **终态不可逆（Monotone Lattice）**：`fence.state` 沿偏序 $\texttt{none} \prec \texttt{uncertain} \prec \{\texttt{committed},\; \texttt{resolved}\}$ 单调推进（写前即落 `uncertain` 作为崩溃默认态），`committed` 与 `resolved` 为吸收终态；
2. **至多一次提交（At-Most-Once Commit）**：同一 `intent_id` 在链上至多产生 1 条闭合 `deliver` 记录；
3. **无静默副作用丢失（No Silent Loss）**：只要受控子进程曾经被启动（`SpawnChild`），即使在 SQLite 提交前任意时刻发生 `SIGKILL`，重启恢复后该 `intent_id` 必处于 `uncertain`（直至运维人工 `resolve`），绝不会被静默丢弃或自动重放。

**证明**：
- 由 Spec 04 §5 #1，启动子进程之前必先在 `WAL FULL` 耐久事务中完成 `INSERT INTO fence (..., state='uncertain') ON CONFLICT DO NOTHING`（公理 A2 保证落盘后才可能执行 `SpawnChild`）。因此一旦子进程启动后发生 `SIGKILL`/断电崩溃，重启时磁盘上必然已处于 `state = 'uncertain'`，无需依赖额外后台清理或易受 PID 复用干扰的存活探测即满足（3）。
- 由 Spec 04 §5 #2，上链记录与 `UPDATE fence SET state = 'committed', record_hash = ? WHERE intent_id = ? AND state = 'uncertain'` 在同一 `BEGIN IMMEDIATE` 事务中执行（公理 A2 保证全局串行化）。若更新行数为 0（已被人工 `resolved`），事务回滚；若更新行数为 1，状态进入吸收态 `committed`，后续所有同 `intent_id` 重试在入口即命中 `committed`（参数一致返回既有 `#seq`，不一致返回 `IDEMPOTENCY_CONFLICT`），不可能二次落链，满足（1）与（2）。$\blacksquare$

---

## 5. 多层机器验证矩阵

无界纸面证明覆盖全状态空间与理论边界，以下机器验证层分别封住建模错误、实现缺陷与规约-代码漂移：

| 验证层 | 位置 | 覆盖目标 | 局限与互补 |
| :--- | :--- | :--- | :--- |
| **无界归纳证明** | `docs/06-formal-guarantees.md` | 任意链长 $N$、任意扇入、任意委托深度 | 依赖手工校对，不直接执行 Rust 代码 |
| **有界穷举模型检验** | `formal/DDPLayer2Slice.tla`, `formal/DDPFenceCrash.tla` | 全状态空间穷举 + 变异校准（反例捕获） | 受限于有界参数（`MaxSeq = 6`） |
| **规约-实现 Trace Checking** | `formal/DDPLayer2Trace.tla`, `scripts/trace-check.py` | 校验真实 Rust 运行轨迹是 TLA+ 规约的合法行为（含篡改轨迹反例校准） | 覆盖抽样轨迹，防止实现与规约漂移 |
| **随机状态机属性测试** | `tests/prop_causal_slice_and_l2.rs` | 100 链 / 2,629 记录 / 600 切片真实全栈压测 | 概率采样，补足大深度与多扇入组合 |
| **对抗与端到端集成测试** | `tests/*.rs`（macOS 112 项 / Linux 109 项） | 密码学篡改、路径穿越、TOCTOU、Hook、UI 安全、发版正交门禁 | 针对具体工程与 OS 安全边界 |
