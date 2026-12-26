# Spec 01: Layer 1 — 因果密码学信封与单文件存储

Layer 1 是整个 `ddp` 基础设施永久冻结的密码学与存储底座。它**不解析任何 JSON，不认识任何业务动作、文件名、角色或领域规则**，只保证全序防删改、身份归属、无环因果 DAG 与内容寻址完整性。

---

## 1. 不可约记录信封（4 字段 + 签名）

每条上链记录由精确的 4 个核心字段与 1 个签名组成：

```text
Record {
  prev:   [u8; 32],       // 前一条记录的 record_hash；创世记录全为 0x00 * 32
  writer: [u8; 32],       // 写入方 Ed25519 公钥（同时直接作为身份 ID）
  body:   [u8; 32],       // 载荷 Blob 的 SHA-256 摘要（原字节存 inline 或 .ddp/blobs/<h[0:2]>/<h>）
  refs:   Vec<[u8; 32]>,  // 因果前驱列表（每项 MUST 为更早记录的 record_hash，严格升序去重，上限 4096）
  sig:    [u8; 64],       // Ed25519 签名
}
```

### 1.1 二进制编码与 Sign-Exact-Bytes（零 JCS）

为彻底消除跨语言 JSON 规范化（JCS）分歧，签名与哈希均直接作用于**确定性二进制拼接帧**：

```text
SignFrame =
    "DDP2"              // 4 字节协议魔数与版本域分离标签
 || prev                // 32 字节
 || writer              // 32 字节
 || body                // 32 字节
 || u16_be(len(refs))   // 2 字节大端无符号整数（MUST <= 4096）
 || refs[0] || ... || refs[n-1]  // 32 * n 字节

sig         = Ed25519_Sign(writer_sk, SignFrame)   // 64 字节
record_hash = SHA256(SignFrame || sig)             // 32 字节
```

### 1.2 Layer 1 硬不变量（链检查器）

对任意待追加记录 $r_k$（前缀为 $r_1 \dots r_{k-1}$），Layer 1 MUST 逐条校验，任一失败即拒绝：
1. **全序衔接**：$k = 1$ 时 `prev == 0^32`；$k > 1$ 时 `prev == record_hash(r_{k-1})`。
2. **Ed25519 严格模式验签**：MUST 遵循 **RFC 8032 严格模式**——拒绝非规范编码的公钥 `writer` 或点 `R`、拒绝小阶点（torsion points）、拒绝 `S >= L` 的可塑签名，并校验 `Ed25519_Verify(writer, SignFrame, sig) == true`。
3. **无环前驱、严格升序与长度界**：`len(refs) <= 4096`，`records.refs` 字节长度 MUST 等于 `len(refs) * 32`，按 32 字节无符号字节序严格递增（`refs[i] < refs[i+1]`，自动保证无重复且确定性规范化），且 $\forall h \in \texttt{refs},\; h \in \{\text{record\_hash}(r_1), \dots, \text{record\_hash}(r_{k-1})\}$。
4. **载荷完整性**：`body` 对应的 `blobs` 行 MUST 存在（`storage IN ('inline', 'local')`）；按 `storage` 读取原始字节（`inline` 读 `blobs.data`，`local` 读 `.ddp/blobs/<hex[0:2]>/<hex>`），MUST 满足 `SHA256(bytes) == body` 且 `length(bytes) == size`。

---

## 2. 唯一坐标系：`#seq`

- `seq` 不写入签名帧，而是由 `prev` 链唯一派生的 1-based 整数（创世记录为 `#1`，第 $k$ 条为 `#k`）。
- 全栈仅使用单一粒度坐标 **`#k`（等价于 `record_hash(r_k)`）**，**不存在 `#k.i` 复合子坐标**。每条产出内容的 `register` 记录精确对应单个内容项，使记录级 `refs` 与内容级引用 1:1 严格对齐。
- **编码约定**：协议 JSON 层（Spec 02）一律使用 64 位小写 hex `record_hash`；CLI 与 MCP 参数层接受 `#seq` 简写并在入口确定性解析为对应 `record_hash`。

---

## 3. 单文件存储与离线交付格式（`.ddp`）

运行态存储（`.ddp/chain.ddp`）与离线交付包（`delivery.ddp`）采用**同一种单文件 SQLite 格式**。所有数据库连接初始化时 MUST 执行 `PRAGMA foreign_keys = ON`。

```sql
-- 1. 完整签名记录表
CREATE TABLE records (
    seq         INTEGER PRIMARY KEY CHECK (seq >= 1),
    record_hash BLOB    NOT NULL UNIQUE CHECK (length(record_hash) = 32),
    prev        BLOB    NOT NULL CHECK (length(prev) = 32),
    writer      BLOB    NOT NULL CHECK (length(writer) = 32),
    body        BLOB    NOT NULL CHECK (length(body) = 32) REFERENCES blobs(hash),
    refs        BLOB    NOT NULL CHECK (length(refs) % 32 = 0 AND length(refs) <= 4096 * 32),
    sig         BLOB    NOT NULL CHECK (length(sig) = 64)
) STRICT;

-- 2. 内容寻址 Blob 存储（仅存受控实体：内嵌 inline 或本地 CAS local；外部大文件指针仅存在 records.body 中）
-- storage='local' 时实体位于运行态 .ddp/blobs/<hex[0:2]>/<hex>（单文件 <= 512 MiB，导出交付包时须转存 inline）
CREATE TABLE blobs (
    hash        BLOB    PRIMARY KEY CHECK (length(hash) = 32),
    size        INTEGER NOT NULL CHECK (size >= 0),
    storage     TEXT    NOT NULL CHECK (storage IN ('inline', 'local')),
    data        BLOB,
    CHECK ((storage = 'inline') = (data IS NOT NULL)),
    CHECK (data IS NULL OR length(data) = size)
) STRICT;

-- 3. 执行围栏（仅运行态使用，不进入交付包；配合 OS 独占文件锁 flock 防并发与崩溃恢复）
-- intent_id 由 (scope, writer, idempotency_key) 确定性派生（未传幂等键时为随机 UUID）
-- request_hash 存规范化执行请求参数的 SHA-256，用于 committed 幂等命中时校验参数一致
CREATE TABLE fence (
    intent_id    TEXT    PRIMARY KEY,
    state        TEXT    NOT NULL CHECK (state IN ('uncertain', 'committed', 'resolved')),
    request_hash BLOB    CHECK (request_hash IS NULL OR length(request_hash) = 32),
    record_hash  BLOB    CHECK (record_hash IS NULL OR length(record_hash) = 32),
    updated_at   INTEGER NOT NULL,
    CHECK ((state = 'committed') = (record_hash IS NOT NULL))
) STRICT;

-- 4. 元信息表
-- 必备键：schema_version, chain_id, head_seq, head_hash
-- 离线交付包额外包含：export_mode IN ('full', 'slice')（切片模式另含 spine 表与 targets 列表）
CREATE TABLE meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
) STRICT;
```

### 3.1 并发与锁模型（提交互斥锁 + WAL 并发读）
- **写串行化**：运行态所有连接 MUST 设置 `PRAGMA journal_mode = WAL; PRAGMA synchronous = FULL; PRAGMA busy_timeout = 5000; PRAGMA wal_autocheckpoint = 1000;`。耗时的链外工作（如 `Execute(ExecSpec)` 沙盒运行、文件哈希与 CoW 入 CAS）在无锁状态下完成；最终“读取最新 `head` → Layer 2/3 校验 → 签名 → `BEGIN IMMEDIATE` 提交”的毫秒级临界区由项目级独占文件锁（`.ddp/commit.lock`）串行化，彻底消除多记录批次级联重签循环与 `DB_BUSY` 抖动。
- **并发只读**：`ddp ui` 查询与 SSE 对运行态 `.ddp/chain.ddp` 以 `SQLITE_OPEN_READONLY` + `PRAGMA query_only = ON` 打开。离线静态交付包导出后 MUST 转为 `PRAGMA journal_mode = DELETE`，确保在只读介质/目录中零副作用只读打开。

### 3.2 离线交付包导出与校验（`delivery.ddp`）
- **导出机制**：禁止直接复制运行态 `.ddp/chain.ddp` 文件（会丢失未 checkpoint 的 WAL 帧）。导出 MUST 在一致性只读快照事务内读取源库并构建独立目标库（可用 `VACUUM INTO` 或按表复制）：
  1. **剔除运行态表**：对目标库执行 `DROP TABLE IF EXISTS fence`（严禁将本地运行态围栏数据带入交付包）；
  2. **物化 `local` Blob**：将目标库内被引用且非外部的 `storage = 'local'` Blob 强制物化转为 `storage = 'inline'`，写入 `meta.export_mode = 'full'`（全链）或 `'slice'`（因果切片，非闭包记录写入 `spine` 表）；
  3. **静态封装**：对目标文件执行 `PRAGMA journal_mode = DELETE`、`VACUUM` 与 `PRAGMA integrity_check`。
- **离线与运行态校验（`ddp verify`）**：区分两种输入模式：
  - **离线交付包模式（传入 `.ddp` 文件，默认）**：MUST 严格断言：(1) SQLite `journal_mode == 'delete'` 且同目录**不得附带 `-wal` / `-shm` 旁路文件**；(2) `meta.export_mode IN ('full', 'slice')` 且不存在 `fence` 表（`full` 模式下 `spine` 表为空或不存在，`slice` 模式下 `records ∪ spine == {1..head_seq}` 且互不相交、创世 `#1 ∈ records`）；(3) `SELECT COUNT(*) FROM blobs WHERE storage = 'local'` 等于 `0`（严禁离线包残留本机外置指针）；
  - **运行态目录模式（传入项目根目录）**：以只读快照打开 `.ddp/chain.ddp`（允许 `WAL`、`local` Blob 与 `fence` 表）；
  - **通用全链断言（两种模式均执行）**：断言 `head_seq >= 1`、`meta.chain_id == #1.meta.chain_id`、`meta.head_seq == MAX(seq)` 且 `meta.head_hash == record_hash(head_seq)`；断言 `records.seq` 精确覆盖 `{1, 2, ..., head_seq}` 无空洞，按 `seq = 1..head_seq` 逐条校验 `prev` 连续性（支持 `--expect-head` / `--expect-target` 带外锚定）、Ed25519 严格验签、`refs` 闭合性与完整 Layer 2/3 重放。

---

## 4. v2 预留扩展

全链模式（`export_mode = 'full'`）保留完整 `records` 链以提供强抗隐瞒保证；因果切片模式（`export_mode = 'slice'`）仅导出目标闭包 $C(T)$ 的完整 `records` 并将跳过记录写入 `spine` 骨架表（信任边界见 Spec 06 §1.2）。
