# DDP v2 文档

按依赖由底向上阅读：

1. [01 — Layer 1: 因果密码学信封与单文件存储](01-layer1-envelope-and-store.md)
2. [02 — Layer 2: 通用语义协议（三动作、空间与委托）](02-layer2-semantic-protocol.md)
3. [03 — Layer 3: 可插拔校验栈（声明式微引擎与一次性 Checker）](03-layer3-checker-plugins.md)
4. [04 — 执行 TCB 后端、大文件零拷贝与严格模式边界](04-tcb-and-executors.md)
5. [05 — CLI、MCP 原子工具、多 Agent 适配与实时决策图 UI](05-harness-cli-mcp-ui.md)
6. [06 — 形式化保证、无界归纳证明与信任边界](06-formal-guarantees.md)

约定：**MUST / SHALL** 为硬不变量（违反即拒绝或验包失败）；**SHOULD** 为默认推荐行为；**MAY** 为可选扩展。
