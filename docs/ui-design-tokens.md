# DDP UI Design System & Semantic Token Specification

This document is the single source of truth for the visual language, design tokens, iconography, and view architecture of `assets/ui.html`.

## 1. Aesthetic Direction: Architectural Neutral & Calm Provenance Ledger

- **Single-File Dumb Terminal**: `assets/ui.html` is a zero-dependency, zero-build-step projection of `/api/graph`, `/api/blob/{hash}`, `/api/approve`, `/api/approve/prepare`, `/api/approve/apply-sig`, and `/events`. DOM construction uses `document.createElement` / `document.createElementNS` exclusively (zero `.innerHTML`, `.outerHTML`, or `insertAdjacentHTML`; zero `localStorage` / `sessionStorage`).
- **Architectural Neutral Surfaces**: Deep slate global topbar (`--nav-bg: #16181d`) paired with crisp white canvas (`--canvas-bg: #ffffff`), whisper-quiet neutral surfaces (`--surface-subtle`, `--surface-muted`), hairline borders (`--border: #e7e9ee`), matte obsidian primary buttons (`--primary-bg: #181a20`), and restrained slate-ink selection (`--accent: #2f43a8`).
- **Two-View Division of Labor**:
  - **`Dossier` (Default Primary View)**: Flat peer stage cards (`Genesis` inputs card → independent execution step cards → non-collapsible `Human Approval Gate` decision card, indenting only genuine `depth >= 2` sub-delegations) with inline expandable evidence previews and a single-line trust summary.
  - **`Lineage` (Secondary Topology View)**: Interactive SVG causal DAG with two modes — **`Swimlanes`** (horizontal identity/trust bands ordered by `(roleTier, minSeq)`: `Human / Host` → `Agent` → `Environment`, with collapsible scope groups) and **`Files`** (artifact-to-artifact provenance lineage) — paired with a left identity tree sidebar and a right **Inspector** drawer (`Evidence` expanded by default, `Metadata` collapsed by default, plus `Diff` A/B comparison).
- **Progressive Disclosure for Signing Security**: Pending Human Approval Gates stay visually calm at rest (instructions, persistent draft review note, `Approve` / `Reject` / `Off-host Sign…`). Clicking `Approve` or `Reject` enters a mandatory confirmation step that reveals the **Signed Scope Boundary** (scope hash + every cryptographically bound `refs` record and hash) before signing or unlocking an encrypted key.

## 2. Semantic Visual Encoding Map

### 2.1 Trust & Status Semantics (`:root`)

| Semantic Channel | Meaning | Background Token | Ink Token | Border / Dot Token |
| :--- | :--- | :--- | :--- | :--- |
| **Verified / Witnessed** | Chain verified, Env-witnessed artifact, or Approved gate | `--ok-bg` (`#eef7f2`) | `--ok-ink` (`#1b6b46`) | `--ok-border` (`#d2eadc`) / `--ok-dot` (`#1f8a57`) |
| **Pending / Warning** | Pending Human Approval Gate or unverified chain warning | `--warn-bg` (`#fdf6e9`) | `--warn-ink` (`#8f540c`) | `--warn-border` (`#f2dcba`) / `--warn-dot` (`#c97a16`) |
| **Rejected / Error** | Rejected gate, non-zero exit, or inline action error | `--err-bg` (`#fdf0f0`) | `--err-ink` (`#a62626`) | `--err-border` (`#f3cece`) / `--err-dot` (`#c93b3b`) |
| **Neutral / Anchor** | Root Anchor, Human-pinned input, or Agent-authored file | `--neutral-bg` (`#f3f4f6`) | `--neutral-ink` (`#4b5260`) | `--neutral-border` (`#e2e5eb`) |

- **Trust Dot Differentiation**: `anchor` solid dark dot (`--ink`) for `Human / Host`, `ok` solid green dot (`--ok-dot`) for `Environment`-witnessed execution, and hollow `open` dot (`--surface` fill + `--ink-muted` stroke) for `Agent`-authored records.
- **Monochrome Identity Chips**: `--role-human-*`, `--role-agent-*`, and `--role-env-*` use quiet monochrome neutral fills (`#f2f4f7`) with subtle green ink (`#1f5c43`) reserved for verified execution environments.

### 2.2 Causal Edge Semantics (`Lineage` SVG)

| Edge Token | Value | Meaning |
| :--- | :--- | :--- |
| `--edge` | `#b9c0ce` | Default causal `refs` link |
| `--edge-env` | `#7fb39c` | Edge incident to an environment-witnessed execution |
| `--edge-in` / `--edge-active` | `#2f43a8` | Highlighted incoming upstream ancestor lineage |
| `--edge-out` | `#475569` | Highlighted outgoing downstream descendant lineage |

## 3. Core Scale Tokens (`:root`)

- **Typography**: `--font-sans` (UI prose & controls) and `--font-mono` (paths, commands, hashes, seq numbers, `tabular-nums`), with 6-tier scale: `--text-2xs: 10.5px`, `--text-xs: 11.5px`, `--text-sm: 12.5px`, `--text-base: 13.5px`, `--text-md: 15px`, `--text-lg: 17px`.
- **Radii**: `--radius-xs: 4px`, `--radius-sm: 6px`, `--radius-md: 8px`, `--radius-lg: 10px`, `--radius-pill: 999px`.
- **Spacing & Layout**: `--gap-0: 2px`, `--gap-1: 4px`, `--gap-2: 8px`, `--gap-3: 12px`, `--gap-4: 16px`, `--nav-h: 48px`, `--subbar-h: 46px`, `--sidebar-w: 256px`, `--inspector-w: 392px`.
- **Elevation**: `--shadow-xs`, `--shadow-sm`, `--shadow-md`, `--backdrop`.

## 4. Unified Iconography Standard

- All UI controls, dismiss buttons, zoom rail actions (`+`, `−`, fit, orientation), expand/collapse carets, lineage direction indicators, and verification status marks use crisp inline vector SVGs (`16×16` viewBox, `fill="none"`, `stroke="currentColor"`, `stroke-width="1.6–1.8"`, `stroke-linecap="round"`, `stroke-linejoin="round"`), rendered via the `uiIcon(name)` DOM helper (`.ic` `15×15px` for rail/toolbar controls, `.ic-sm` `12×12px` for inline carets and badges).
- Raw Unicode arrow/symbol glyphs (`×`, `›`, `▸`, `▾`, `↕`, `↑`, `↓`, `→`, `✓`, `⚠`, `−`) MUST NOT be used as UI chrome or button icons.

## 5. Enforcement Invariant

All CSS rules outside `:root` in `assets/ui.html` MUST reference tokens only: **0 stray hex colors, 0 stray `rgba(...)`, 0 raw `border-radius`, 0 raw `font-size`, and 0 raw `gap` literals**.

## 6. Interaction Contract

- **Zero-Rebuild Hover (`applyDagHighlights`)**: Hovering a Lineage card or left-tree item toggles `.hi-in` / `.hi-out` / `.dim` classes in place via `DAG_RENDER_META` without rebuilding the SVG DOM.
- **Lineage Cards**: Single-click selects and opens Inspector; `Shift + Click` assigns A/B Diff slots; double-click centers and focuses (`focusNodeInDag`) or expands a collapsed scope card.
- **Lineage Scope Groups**: Single-click on header selects the scope in Inspector; double-click collapses/expands the group.
- **Lineage Blank Canvas**: Drag > 4px pans without triggering clicks; single-click clears selection & highlights and collapses Inspector; double-click resets zoom (`fitDagZoom`).
- **Dossier**: Single-click on a stage card header collapses/expands that stage only (root `Genesis` does not swallow sibling execution stages or the pending `Human Approval Gate`, which stays non-collapsible); clicking the right-side `panel-right` icon on any stage card or file row opens it in Inspector without toggling collapse. Single-click on a file row toggles inline evidence preview (deduplicated footer); double-click opens the node in Inspector in place; clicking `Inspect & Lineage` inside the expanded preview switches to `Lineage`, selects the node, and centers it (`focusNodeInDag`).
