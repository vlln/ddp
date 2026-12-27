# DDP UI Design System & Semantic Token Specification

This document is the single source of truth for the visual language, design tokens, and component primitives of `assets/ui.html`.

## 1. Aesthetic Direction: Floating Tactile Canvas (Borderless Archival Ledger)

- **Tonal Separation Over Borders**: Eliminate nested `1px` box-in-box borders. Use warm continuous canvas paper (`--bg` / `--well` `#f4f4f1`), elevated white floating sheets (`--surface` + `--shadow-sheet`), recessed tonal wells, and soft translucent fills (`--surface-fill`) to create hierarchy.
- **Full-Card Semantic Tinting**: DAG nodes express their action or gate status across the **entire card surface** (soft low-saturation mineral wash + matching hairline rim + leading status dot) so types are legible at a glance even when zoomed out.
- **Quiet Role Attribution**: Instead of harsh double/dashed/dotted card borders, `writer_role` is shown cleanly as a quiet right-aligned monospace micro-tag on the card header.

## 2. Semantic Visual Encoding Map

### 2.1 Full-Card Node Tints (`data-kind` precedence: `Gate status > Log > Op`)

| `data-kind` | Meaning | Card Surface (`--node-*-bg`) | Card Rim (`--node-*-rim`) | Accent Dot |
| :--- | :--- | :--- | :--- | :--- |
| `register` | Registered artifact / evidence | `#ffffff` (Pure Paper) | `rgba(24,24,22,0.09)` | `--op-register` (`#4b5563`) |
| `submit` | Submitted intent / proposal | `#eef3fa` (Indigo Mist) | `rgba(45,74,110,0.22)` | `--op-submit` (`#2d4a6e`) |
| `deliver` | Final delivery milestone | `#e6f5ef` (Pine Wash) | `rgba(23,107,86,0.26)` | `--op-deliver` (`#176b56`) |
| `pending` | Pending human approval gate | `#fef4de` (Amber Glow) | `rgba(168,93,0,0.36)` | `--status-pending` (`#a85d00`) |
| `approved` | Approved gate decision | `#e7f6ed` (Forest Mint) | `rgba(27,107,67,0.30)` | `--status-approved` (`#1b6b43`) |
| `rejected` | Rejected gate decision | `#fdecec` (Rose Wash) | `rgba(166,44,43,0.30)` | `--status-rejected` (`#a62c2b`) |
| `log` | Auxiliary `.ddp_logs/*` record | `#efefeb` (Stone Wash, opacity `0.72`) | `rgba(24,24,22,0.07)` | `--text-dim` (`#78786e`) |

- **Causal Selection & Lineage**: Selected card adds a crisp `2px` `--causal-in` (`#1d5bbf`) ring + `--shadow-node-sel` halo while preserving its semantic card fill. Incoming ancestors highlight in `--causal-in`; outgoing descendants highlight in `--causal-out` (`#6b5280`).

### 2.2 Causal Edge Dash Channel

| Edge Class | `stroke-dasharray` | Meaning |
| :--- | :--- | :--- |
| `ref` (default) | `none` | Direct explicit causal `refs` link |
| `e-gate` | `5 4` | Causal edge incident to a gate record |
| `e-log` | `2 3` (opacity `0.65`) | Edge targeting an auxiliary log record |
| `e-bridge` | `4 4` (opacity `0.72`) | Transitive bridge shown when logs are hidden |

## 3. Core Scale Tokens (`:root`)

- **Radii (4-tier tactile scale)**: `--r-none: 0`, `--r-sm: 6px`, `--r-md: 8px`, `--r-lg: 12px`, `--r-pill: 999px`.
- **Spacing (5-tier scale)**: `--sp-1: 4px`, `--sp-2: 8px`, `--sp-3: 12px`, `--sp-4: 16px`, `--sp-5: 20px`.
- **Typography (4-tier scale)**: `--fs-xs: 11px`, `--fs-sm: 12px`, `--fs-md: 13px`, `--fs-lg: 16px`, paired with `--sans` (prose/controls) and `--mono` + `tabular-nums` (identifiers/data/hashes/code).
- **Control Heights (2-tier scale)**: `--ctl-h-sm: 26px` (`30px` mobile), `--ctl-h-md: 30px` (`34px` mobile).
- **Ambient Elevation**: `--shadow-xs`, `--shadow-hud`, `--shadow-sheet`, `--shadow-pop`, `--shadow-modal`, `--shadow-node`, `--shadow-node-hover`, `--shadow-node-sel`, `--ring-confirm`.

## 4. Converged Component Primitives

- **Buttons (4 Variants × 2 Heights)**: Primary (`button.approve`, solid pine), Danger (`button.reject`, soft rose fill, borderless), Secondary (`button` / `.btn-secondary`, borderless `--surface-fill`), Ghost (`button.mini`, transparent until hover).
- **Segmented Controls**: Filter group (`.filter-group`) and mobile view switcher (`#mobileTabs`) use a recessed `--surface-fill` capsule with a lifted `--surface` active pill (`--shadow-xs`).
- **Floating Sheets**: Desktop `#left` and `#right` float with `--sp-3` canvas margin, `--r-lg` corners, `1px solid --rim`, and `--shadow-sheet`; mobile collapses cleanly to edge-to-edge sheets.
- **Borderless Lists & Preview Wells**: Ledger rows (`.node`) use rounded hover/selected fills + a `7px` semantic dot with zero row divider lines; `.preview-box` and `<pre>` use borderless `--well` tonal containers (`--r-lg`).
- **Global Strips & Callouts**: `#uiBanner` and `.gate-banner` float as soft rounded tonal strips (`--r-lg`); `.trunc-warn`, `.preview-err`, and `.modal-err` use borderless tinted callouts (`--r-md`).

## 5. Enforcement Invariant

All CSS rules outside `:root` in `assets/ui.html` MUST reference tokens only: **0 stray hex colors, 0 stray `rgba(...)`, 0 raw `border-radius`, 0 raw `font-size`, and 0 raw `gap` literals**.
