<div align="center">

# ddp

**Verifiable decision–execution provenance for AI coding agents.**

[![CI](https://github.com/vlln/ddp/actions/workflows/ci.yml/badge.svg)](https://github.com/vlln/ddp/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/vlln/ddp)](https://github.com/vlln/ddp/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
![Platforms](https://img.shields.io/badge/platform-Linux%20%7C%20macOS-lightgrey)

[English](README.md) · **简体中文**

[安装](#安装) · [快速开始](#快速开始) · [隔离边界](#隔离边界) · [文档](#文档)

</div>

Agent 说“测试已通过”，怎么证明它真跑过、且理由不是事后补写的？`ddp` 是面向 Claude Code、Gemini CLI、Codex、Cursor、Pi 的单二进制溯源账本——把输入、决策、受控执行与人类审批写入同一条 Ed25519 签名因果链，支持离线核验与切片交付（适合高风险修改与可审计交付；一次性脚本通常不需要）。

- **防伪造与篡改**：Agent 与执行环境分离密钥，任意字节改动均导致验签失败。
- **防事后补理由**：启用 `ooda` 后，执行前必须先登记决策，后续内容无法回溯进更早引用。
- **离线判定一致**：校验规则为纯函数，`ddp verify` 脱离原项目重放即可得到相同结论。

## 安装

```bash
curl -fsSL https://raw.githubusercontent.com/vlln/ddp/master/install.sh | sh
```

```bash
brew install https://raw.githubusercontent.com/vlln/ddp/master/Formula/ddp.rb
```

安装后运行 `ddp --version` 与 `ddp doctor` 检查二进制、密钥权限与沙箱能力。

<details>
<summary>更多安装方式、踩坑提示与平台说明</summary>

```bash
# 指定版本与目录（环境变量传给 sh 而非 curl）
curl -fsSL https://raw.githubusercontent.com/vlln/ddp/master/install.sh \
  | DDP_VERSION=v0.4.1 DDP_INSTALL_DIR=~/.local/bin sh

# 从源码构建（crates.io 的 ddp 是无关同名包，请勿 cargo install ddp）
cargo install --git https://github.com/vlln/ddp --tag v0.4.1 --locked
```

- 新版 Homebrew 若限制远程 URL 安装，先下载 `Formula/ddp.rb` 再执行 `brew install ./ddp.rb`。
- GitHub Releases 提供 macOS（`aarch64`/`x86_64`）与 Linux musl 静态包（附 `.deb`/`.rpm` 与 `checksums.txt`）；Windows 请使用 WSL2。
- macOS 手动解压需执行 `xattr -d com.apple.quarantine ddp`；重新编译后读取 Keychain 条目会弹一次授权。

</details>

## 快速开始

```bash
# 1. 接入并启动（自动备份 .bak 并保格式合并配置；Cursor 等 GUI 直接走 MCP）
ddp init --strict --agent claude             # 注入 MCP / SKILL.md / Hook（agent 支持 claude、gemini、pi、codex、cursor）
ddp start --input README.md --checker ooda  # 导入初始输入到 CAS 并启用 ooda
ddp wrap -- claude                          # 在隔离边界内启动 CLI Agent

# 2. 协作完成后查看、导出并离线核验（#seq 可在 ddp ui 或 ddp_list 中查看）
ddp ui --port 0 .                           # 随机端口启动本地决策图 UI（打开 .ddp 包时纯只读）
ddp export . --targets "#2" -o slice.ddp    # 导出因果切片（--full 导出全链）
ddp verify slice.ddp                        # 离线核验（unpack 会自动先执行 verify）
ddp unpack slice.ddp -o ./verified-out      # 安全解包交付物（--all-records 按 #seq 展开）
```

启动后 Agent 通过 6 个 MCP 工具协作：`ddp_list`、`ddp_read`、`ddp_register`、`ddp_exec`、`ddp_submit`、`ddp_deliver`。参考插件（`code-audit`、`paper-repro`）位于 `plugins/`，复制到 `.ddp/rules/<name>/` 后通过 `--checker <name>` 启用。`ddp init` 也提供 Pi 适配器（写入 `.pi/mcp.json`、`.pi/skills/ddp/SKILL.md` 与 `AGENTS.md`）。Pi 无原生 pre-tool 硬 Hook（标注 `soft_rule_only`），但 `--strict` 仍由 MCP `ddp_deliver` 服务端强制生效；Pi 中工具暴露为 `mcp__ddp__ddp_list`、`mcp__ddp__ddp_read`、`mcp__ddp__ddp_register`、`mcp__ddp__ddp_submit`、`mcp__ddp__ddp_exec`、`mcp__ddp__ddp_deliver`，生成的说明也已使用这些带前缀名称。需在 Pi 中信任项目文件夹后才会加载 `.pi/mcp.json` 与 skill。

## 隔离边界

```mermaid
flowchart LR
  U["用户 / 审核者"] --> A["AI Agent"]
  A -->|"MCP"| D["ddp"]
  U -.->|"ui / approve"| D
  D -->|"受控执行"| W["沙箱工作区"]
  D -->|"写入"| L[".ddp 账本与密钥"]
  A -.->|"wrap 拦截直读"| L
```

| 模式 | 启动方式 | 防护边界 |
| :--- | :--- | :--- |
| `dev-same-uid` | 直接运行 Agent / `ddp exec` | 防误操作与全链溯源；不防同 UID 直读，绕过 `ddp_exec` 的操作不上链 |
| `landlock-wrapped` | `ddp wrap -- <cmd>`（Linux 5.13+） | 无 root，Landlock 阻断 Agent 直读私钥与 `.ddp` |
| `seatbelt-wrapped` | `ddp wrap -- <cmd>`（macOS） | 无 root，Seatbelt 阻断私钥读取与 `.ddp` 写入 |
| `isolated-uid` | `ddp daemon --socket ... --allow-uid ... --exec-uid ...` | 跨 UID 权限分离与双向握手，避免盲签 |
| `offline-external` | `ddp approve --prepare \| --sign \| --apply-sig` | 人类私钥不离开可信设备，计算节点仅存公钥 |

硬 Hook 宿主（Claude Code / Gemini CLI）在 `--strict` 下会拦截原生 Bash 写操作与计算命令。Linux 可在 `ddp exec` 加 `--net-isolated`（MCP 对应 `net_isolated`）叠加无网隔离；macOS 可用 `ddp start --keychain` 或 `ddp keychain import` 托管私钥（`ddp keychain status --verify-key` 校验可读性，不改变运行时隔离等级）。

## 文档

| 路径 | 内容 |
| :--- | :--- |
| [`docs/01-layer1-envelope-and-store.md`](docs/01-layer1-envelope-and-store.md) | 二进制信封、Ed25519 严格验签、切片与 `.ddp` 存储 |
| [`docs/02-layer2-semantic-protocol.md`](docs/02-layer2-semantic-protocol.md) | 语义载荷、空间可见性与委托作用域 |
| [`docs/03-layer3-checker-plugins.md`](docs/03-layer3-checker-plugins.md) | 声明式规则引擎、外部 Checker 与 `rule_pins` |
| [`docs/04-tcb-and-executors.md`](docs/04-tcb-and-executors.md) | Executor 接口、崩溃围栏、`ddp daemon` 与 `ddp wrap` |
| [`docs/05-harness-cli-mcp-ui.md`](docs/05-harness-cli-mcp-ui.md) | `ddp init`、MCP 工具、离机审批、`ddp ui`、`ddp keychain` 与解包 |
| [`docs/06-formal-guarantees.md`](docs/06-formal-guarantees.md) | 威胁模型、结构归纳证明与非目标 |
| [`formal/README.md`](formal/README.md) | TLA+ 规约、TLC 检验与 Trace Checking |

本地开发运行 `cargo test --locked`；CI 与发布门禁见 [CONTRIBUTING.md](CONTRIBUTING.md)。

<div align="center">
<sub><a href="LICENSE">MIT</a> · <a href="CHANGELOG.md">CHANGELOG</a> · <a href="CONTRIBUTING.md">CONTRIBUTING</a> · <a href="SECURITY.md">SECURITY</a></sub>
</div>
