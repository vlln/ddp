# DDP UI Design System & Semantic Token Specification

This document is the single source of truth for the visual language, design tokens, and orthogonal semantic encoding of `assets/ui.html`.

## 1. Aesthetic Direction: Archival Provenance Ledger

- **Paper & Ink**: Warm neutral paper grounds (`--bg`, `--well`) paired with crisp white record cards (`--surface`) and charcoal ink (`--text`). No dark-mode neon or decorative gradients.
- **Low-Saturation Mineral Pigments**: All functional hues stay muted (indigo, slate, pine, ochre, brick, muted plum) for long-session audit legibility and WCAG AA contrast.
- **Orthogonal Visual Channels (Strict Separation)**:
  1. **Color (Hue)** encodes *only* action (`op`), gate/system status, and causal lineage direction.
  2. **Border / Stroke Pattern** encodes *only* `writer_role` (never competing with hue).
  3. **Edge Dash Pattern** encodes *only* causal edge relationship type.

## 2. Orthogonal Semantic Mapping Tables

### 2.1 Color Channel: Action (`op`), Gate Status, and Causal Direction

*Precedence on node accent bars: `Gate status > Op type`.*

| Domain | Entity / State | Primary Token | Hex | Surface / Tint Token | Usage |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Op** | `submit` (intent / gate) | `--op-submit` | `#334e68` | — | Node accent bar, legend dot |
| **Op** | `register` (artifact / evidence) | `--op-register` | `#4a5568` | — | Node accent bar, legend dot |
| **Op** | `deliver` (final delivery) | `--op-deliver` | `#1f6f5f` | — | Node accent bar, legend dot |
| **Status** | `pending` (awaiting human gate) | `--status-pending` | `#a85d00` | `--status-pending-bg` (`#fcf1dc`) | Gate banner accent, pending badge, confirm ring |
| **Status** | `approved` / `verified` | `--status-approved` | `#1e6b43` | `--status-approved-bg` (`#e7f4ed`) | Approve CTA, verified pill, live SSE dot, diff added |
| **Status** | `rejected` / `error` | `--status-rejected` | `#a62c2b` | `--status-rejected-bg` (`#fbeaea`) | Reject CTA, error banner, diff removed |
| **Causal** | `selected` / `incoming` (ancestors) | `--causal-in` | `#1d5bbf` | `--causal-in-bg` (`#eef4fc`) | Selected node, ancestor highlight & in-edges, `refs` chips |
| **Causal** | `outgoing` (descendants) | `--causal-out` | `#6b5280` | `--causal-out-bg` (`#f4f0f8`) | Descendant highlight & out-edges, `children` chips |
| **System** | `encrypted` / `offline key` / SSE off | `--status-pending` | `#a85d00` | — | Header key badges, reconnecting indicator |
| **Auxiliary** | `.ddp_logs/*` log records | `--text-dim` | `#63635a` | opacity `0.62` | De-emphasized execution log rows and nodes |

### 2.2 Stroke Channel: Writer Role (`writer_role`)

| Role | DAG Card Stroke | Rail / Inspector Text |
| :--- | :--- | :--- |
| `human` | `1.9px` solid `--role-human` (`#2d2d28`) | Charcoal bold (`600`) |
| `agent` | Double frame: `1.1px` outer + `1px` inner `--role-agent-inner` (`#b8b8ae`) | Muted ink (`500`) |
| `coordinator` | `1.3px` solid `--role-coordinator` (`#4e5d6c`) | `--op-submit` (`500`) |
| `reviewer` | `1.1px` dashed (`5 3`) | `--op-submit` italic |
| `executor` | `1.4px` dotted (`2 2.5`) | Dim ink (`500`) |
| `unknown` | `1.1px` sparse dotted (`2 3`) | Dim ink (`500`) |

### 2.3 Edge Dash Channel: Causal Relation

| Edge Class | `stroke-dasharray` | Meaning |
| :--- | :--- | :--- |
| `ref` (default) | `none` | Direct explicit causal `refs` link |
| `e-gate` | `5 4` | Causal edge incident to a gate record |
| `e-log` | `2 3` (opacity `0.78`) | Edge targeting an auxiliary log record |
| `e-bridge` | `4 4` (opacity `0.80`) | Transitive bridge shown when logs are hidden |

## 3. Core Scale Tokens (`:root` in `assets/ui.html`)

- **Surfaces**: `--bg` (`#f7f7f5`), `--well` (`#fafaf8`), `--surface` (`#ffffff`), `--surface-2` (`#f1f1ee`), `--surface-hover` (`#f4f4f1`), `--glass`, `--glass-strong`, `--backdrop`, `--dot-grid`.
- **Borders**: `--border` (`#e4e4df`), `--border-ctl` (`#d4d4cc`), `--border-ctl-hover` (`#b4b4aa`), `--border-strong` (`#8a8a80`), `--border-hover` (`#40403a`), `--edge` (`#7b7b72`).
- **Radii (3-tier scale)**: `--r-none: 0`, `--r-sm: 4px`, `--r-md: 6px`, `--r-pill: 999px`.
- **Typography**: `--fs-xs: 11px`, `--fs-sm: 11.5px`, `--fs-md: 12.5px`, `--fs-lg: 14px`, `--fs-xl: 17px`, paired with `--sans` and `--mono` (`tabular-nums` for sequence numbers and counts).
- **Elevation**: `--shadow-xs`, `--shadow-hud`, `--shadow-pop`, `--shadow-modal`, `--shadow-node`, `--shadow-node-hover`, `--shadow-node-sel`, `--ring-confirm`.

## 4. Enforcement Invariant

All CSS rules outside `:root` in `assets/ui.html` MUST reference semantic tokens rather than raw hex colors, raw `rgba(...)` values, or ad-hoc `border-radius` literals. JavaScript accent tables (`OP_ACCENT`, `STATUS_ACCENT`) read exclusively from `:root` tokens via `cssVar(...)`.
