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

## 5. Converged Component Primitives & Usage Rules

To prevent visual sprawl, all UI primitives are restricted to the finite set below. No ad-hoc one-off styles are permitted.

### 5.1 Typography Scale (4 Tiers × 2 Families)

| Token | Size | Family Rule | Allowed Usage |
| :--- | :---: | :--- | :--- |
| `--fs-xs` | `11px` | `--mono` (or `--sans` for DAG sub-label) | Badges, `#seq` in list, `op`, Legend, canvas hint, compact buttons, SVG node text, table notes |
| `--fs-sm` | `12px` | `--sans` for controls; `--mono` for data | Standard buttons, tabs, KV keys, `<pre>` JSON/code, diff/preview tables, banners |
| `--fs-md` | `13px` | `--sans` | Default body, record titles, Inspector prose (`statement`/`rationale`), gate instructions, modal copy |
| `--fs-lg` | `16px` | `--sans` (header) / `--mono` (`#seq`) | Top bar title (`Decision Graph`), Inspector primary `#seq` anchor |

- **Font Family Rule**: `--mono` (+ `tabular-nums`) is strictly for verifiable/machine identifiers (`#seq`, `op`, hashes, `chain_id`, counts, JSON/code, shortcuts, `DDP` mark). `--sans` is strictly for human prose, navigation, and action labels.

### 5.2 Buttons (4 Semantic Variants × 2 Heights)

| Variant | Selector | Visual Contract | Allowed Scenarios |
| :--- | :--- | :--- | :--- |
| **Primary (Positive)** | `button.approve` | Solid `--status-approved` fill, `--surface` text | Committing a positive signed decision (`Approve`, `Sign & Submit`, `Verify & Commit`). Max 1 per group. |
| **Danger (Negative)** | `button.reject` | `--surface` fill, `--status-rejected-border`, `--status-rejected` text | Negative/irreversible gate decision (`Reject`). |
| **Secondary (Outlined)** | `button`, `.btn-secondary`, `a.btn-link`, `.canvas-legend-btn` | `--surface`/`--well` fill, `1px solid --border-ctl` | Standalone actions (`Preview`, `Download`, `Cancel`, `Legend`, `Reset filters`, `Hide logs`). Active toggle uses `--causal-in-bg` + `--causal-in`. |
| **Ghost (Quiet)** | `button.mini` | Transparent bg/border; `--surface-2` on hover | High-frequency inline/toolbar controls (zoom, `Fit`, `↔/↕`, `All/Artifacts/Gates`, `Copy`, `✕`, `Set A/B`, collapse `‹/›`). |

- **2 Heights**: `--ctl-h-md` (`28px` desktop / `34px` mobile) for Primary, Danger, and Secondary buttons; `--ctl-h-sm` (`24px` desktop / `30px` mobile) for Ghost/compact inline controls.
- **Orthogonal States**: `.active` (toggle selected), `.confirming` (`--ring-confirm` 2-step gate confirmation), `:disabled` (`opacity: 0.48`).

### 5.3 Tags, Chips & Quiet Metadata (3 Types)

1. **Status Badge** (`.badge.gate-*`, `.hdr-badge-verified`): Tinted fill (`--status-*-bg`), `--fs-xs`, `--mono` weight `600`. Used exclusively for verification/gate state.
2. **Lineage Chip** (`.ref-chip`): Interactive `#seq` jump chip, `--causal-in-bg` (refs) or `--causal-out-bg` (children), `--r-sm`.
3. **Quiet Metadata** (`.badge.role-*`, `.pill`): No box/background (anti-box-soup); clickable items (`.clickable`, `.copy-chip`) use a dotted bottom border.

### 5.4 Navigation Tabs (1 Pattern)

- Both `#mobileTabs` and `.tab-group` use a unified `2px` bottom-border underline tab (`--fs-sm`, inactive `--text-muted`, active `--text` weight `600` + `2px solid var(--text)`).

### 5.5 Surface Elevation (3 Levels)

1. **Level 0 — Recessed (`--well`)**: Infinite DAG canvas, blob preview box, filter bar, `<pre>` blocks.
2. **Level 1 — Flat Panel (`--surface` + `1px solid --border`)**: Header, Left Records Rail, Right Inspector.
3. **Level 2 — Floating Overlay (`--glass` / `--glass-strong` + `--shadow-*`)**: Canvas HUD, Legend popover, Auth modals.

### 5.6 Spacing Scale (5 Tiers)

| Token | Value | Allowed Usage |
| :--- | :---: | :--- |
| `--sp-1` | `4px` | Compact inline clusters (badges, A/B chips, icon gaps) |
| `--sp-2` | `8px` | Control groups, KV row gap, form label-to-input gap, callout vertical padding |
| `--sp-3` | `12px` | Rail/preview padding, HUD edge inset, KV column gap, banner internal spacing |
| `--sp-4` | `16px` | Header horizontal padding, Inspector/Diff pane padding, tab spacing |
| `--sp-5` | `20px` | Modal dialog internal padding |

### 5.7 Banners & Callouts (2 Types)

- **Global Strip** (`#uiBanner`, `.gate-banner`): Full-width below header, `--r-none`, `1px` bottom border, `3px` semantic left accent (`--status-rejected` for errors, `--status-pending` for gates), right-aligned actions. Reserved for chain-level blockers or connection loss.
- **Inline Callout** (`.trunc-warn`, `.preview-err`, `.modal-err`): `--r-sm`, `padding: var(--sp-2) var(--sp-3)`, `--fs-sm`, tinted semantic surface + matching border. Reserved for local preview warnings, fetch errors, or form validation.

### 5.8 Data Display (3 Types)

- **KV Grid** (`.kv-grid`): Fixed `88px` key column (`--fs-xs`, `--mono`, `--text-dim`) + `1fr` value column (`--sans` for prose, `--mono` for hashes/commands), `gap: var(--sp-2) var(--sp-3)`.
- **Data Table** (`table.pv-tbl`, `table.diff`): Sticky header (`--surface-2`, `--fs-sm`, weight `600`), `6px 10px` cell padding, `--mono`, `1px solid --border` row dividers. Row background tints are restricted to diff states (`added`, `removed`, `changed`).
- **Code / Monospace Block** (`pre`, `.modal-cmd`): `--well` background, `1px solid --border`, `--r-sm`, `--mono`, `--fs-sm`, `line-height: 1.5`. Nested inside `.preview-box`, outer border and background are stripped to prevent double-boxing.

### 5.9 Ledger Rows & Disclosure (1 Each)

- **Ledger Row** (`.node`): Fixed 2-line ledger layout (`#seq` + `op` left, `gate` + `role` right; full-width title on line 2), `2.5px` left `--node-accent`, `1px solid --border` bottom rule, 4 surface states (`--surface`, `--well`, `--causal-in-bg*`, `--causal-out-bg`).
- **Disclosure** (`details.raw-json`): Borderless, top-rule separated, inline leading `▸/▾` chevron (`--fs-sm`, `--mono`). Reserved for secondary raw JSON/debug inspection.

### 5.10 Forms & Modals (1 Each)

- **Input / Textarea**: Full-width, `padding: var(--sp-2) var(--sp-3)`, `1px solid --border-ctl`, `--r-sm`, `--mono`, `--fs-sm`; `[readonly]` fields use `--well` background; focus uses global `:focus-visible` (`2px solid --causal-in`).
- **Modal Dialog** (`.modal-card`): `--backdrop` overlay, centered `--surface` card (`--r-md`, `--shadow-modal`, `padding: var(--sp-5)`), strict 4-part flow (`h3` → `p` → input/command → right-aligned `.modal-actions` with `Cancel` left and Primary CTA right), 2 widths (`400px` standard, `580px` off-host signature).

### 5.11 Empty States & Floating HUD (1 Each)

- **Empty State** (`.empty-hint`): Centered, `--text-muted`, `--fs-md`, `padding: 28px var(--sp-4)`, at most 1 Secondary recovery action (e.g., `Reset filters`).
- **Floating HUD** (`.canvas-hud-tr`, `.canvas-legend-btn`, `.canvas-legend-pop`): Frosted `--glass` / `--glass-strong`, `1px solid --border`, `--r-md`, `--shadow-hud` / `--shadow-pop`, inset `var(--sp-3)` from canvas edges.
