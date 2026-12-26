#!/usr/bin/env python3
"""DDP Release & Positive-Invariant Gate (zero external dependencies).

Checks 4 positive invariants:
1. Version consistency: Cargo.toml == Cargo.lock (`ddp` package) and, with `--release`,
   `CHANGELOG.md` contains `## [X.Y.Z]`.
2. Compatibility sunset: every `DDP-COMPAT(remove-in: X.Y.Z): <reason>` marker in
   `src/` and `plugins/` is well-formed and not expired (`target_version < remove-in`).
3. Layer 1 boundary whitelist: `src/layer1.rs` internal `crate::` dependencies stay
   within `{"crypto", "error", "path_safety"}` and remain JSON-free.
4. Plugin package integrity: every directory under `plugins/` has a valid `manifest.json`
   (`name`, `version`, `summary`, `slot_patterns`) and an executable `checker`.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from pathlib import Path

SEMVER_RE = re.compile(r"^(\d+)\.(\d+)\.(\d+)$")
COMPAT_ANY_RE = re.compile(r"DDP-COMPAT\b")
COMPAT_VALID_RE = re.compile(
    r"DDP-COMPAT\(remove-in:\s*(\d+\.\d+\.\d+)\):\s*(\S.+)$"
)
CARGO_VER_RE = re.compile(r'(?m)^version\s*=\s*"(\d+\.\d+\.\d+)"\s*$')
LOCK_PKG_RE = re.compile(
    r'\[\[package\]\]\s*\nname\s*=\s*"ddp"\s*\nversion\s*=\s*"(\d+\.\d+\.\d+)"'
)
CRATE_MOD_RE = re.compile(r"\bcrate::([a-zA-Z0-9_]+)\b")
LAYER1_ALLOWED_CRATE_MODS = frozenset({"crypto", "error", "path_safety"})


def parse_semver(s: str) -> tuple[int, int, int]:
    m = SEMVER_RE.match(s.strip())
    if not m:
        raise ValueError(f"invalid SemVer '{s}' (expected X.Y.Z)")
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)))


def read_cargo_version(root: Path) -> str:
    cargo_toml = root / "Cargo.toml"
    text = cargo_toml.read_text(encoding="utf-8")
    m = CARGO_VER_RE.search(text)
    if not m:
        raise RuntimeError(f"could not parse package version from {cargo_toml}")
    return m.group(1)


def check_version_consistency(root: Path, cargo_ver: str, target_ver: str, release: bool) -> list[str]:
    errors: list[str] = []
    lock_path = root / "Cargo.lock"
    if lock_path.is_file():
        m = LOCK_PKG_RE.search(lock_path.read_text(encoding="utf-8"))
        if not m:
            errors.append("[VERSION] Cargo.lock missing `ddp` package version entry")
        elif m.group(1) != cargo_ver:
            errors.append(
                f"[VERSION] Cargo.lock ddp version ({m.group(1)}) != Cargo.toml ({cargo_ver})"
            )
    if release:
        cl = root / "CHANGELOG.md"
        if not cl.is_file():
            errors.append("[RELEASE] CHANGELOG.md not found")
        elif f"## [{target_ver}]" not in cl.read_text(encoding="utf-8"):
            errors.append(f"[RELEASE] CHANGELOG.md missing release heading `## [{target_ver}]`")
    return errors


def iter_source_files(root: Path) -> list[Path]:
    files: list[Path] = []
    for sub in ("src", "plugins"):
        base = root / sub
        if not base.exists():
            continue
        for p in sorted(base.rglob("*")):
            if p.is_file():
                files.append(p)
    return files


def check_compat_markers(root: Path, target_ver: tuple[int, int, int]) -> tuple[list[str], list[tuple[str, str, int, str]]]:
    errors: list[str] = []
    active: list[tuple[str, str, int, str]] = []

    for path in iter_source_files(root):
        try:
            lines = path.read_text(encoding="utf-8").splitlines()
        except UnicodeDecodeError:
            continue
        rel = path.relative_to(root).as_posix()
        for lineno, line in enumerate(lines, start=1):
            if not COMPAT_ANY_RE.search(line):
                continue
            m = COMPAT_VALID_RE.search(line)
            if not m:
                errors.append(
                    f"[MALFORMED] {rel}:{lineno}: invalid DDP-COMPAT marker "
                    f"(expected `DDP-COMPAT(remove-in: X.Y.Z): <reason>`)"
                )
                continue
            remove_in_str, reason = m.group(1), m.group(2).strip()
            remove_in = parse_semver(remove_in_str)
            if target_ver >= remove_in:
                errors.append(
                    f"[EXPIRED] {rel}:{lineno}: compat shim expired at v{remove_in_str} "
                    f"(target=v{target_ver[0]}.{target_ver[1]}.{target_ver[2]}): {reason}"
                )
            else:
                active.append((remove_in_str, rel, lineno, reason))
    return errors, active


def check_layer1_whitelist(root: Path) -> list[str]:
    l1 = root / "src" / "layer1.rs"
    if not l1.is_file():
        return []
    code_lines = [
        re.sub(r"//.*$", "", ln) for ln in l1.read_text(encoding="utf-8").splitlines()
    ]
    text = "\n".join(code_lines)
    errors: list[str] = []
    if re.search(r"\bserde_json\b", text):
        errors.append("[LAYER1] src/layer1.rs must remain JSON-free (found `serde_json`)")
    found_mods = set(CRATE_MOD_RE.findall(text))
    for grp in re.findall(r"\buse\s+crate::\{([^}]+)\}", text):
        for item in grp.split(","):
            head = item.strip().split("::")[0].split(" as ")[0].strip()
            if head and head != "self":
                found_mods.add(head)
    for mod in sorted(found_mods - LAYER1_ALLOWED_CRATE_MODS):
        errors.append(
            f"[LAYER1] src/layer1.rs references `crate::{mod}`, outside whitelist {sorted(LAYER1_ALLOWED_CRATE_MODS)}"
        )
    if re.search(r"\bsuper::", text):
        errors.append("[LAYER1] src/layer1.rs must not use `super::` imports")
    return errors


def check_plugins(root: Path) -> list[str]:
    plugins_dir = root / "plugins"
    if not plugins_dir.is_dir():
        return []
    errors: list[str] = []
    for entry in sorted(plugins_dir.iterdir()):
        if not entry.is_dir():
            continue
        rel = entry.relative_to(root).as_posix()
        manifest_p = entry / "manifest.json"
        checker_p = entry / "checker"
        if not manifest_p.is_file():
            errors.append(f"[PLUGIN] {rel}: missing manifest.json")
        else:
            try:
                data = json.loads(manifest_p.read_text(encoding="utf-8"))
            except Exception as exc:
                errors.append(f"[PLUGIN] {rel}/manifest.json: invalid JSON ({exc})")
                data = None
            if isinstance(data, dict):
                for key in ("name", "version", "summary"):
                    if not isinstance(data.get(key), str) or not data[key].strip():
                        errors.append(f"[PLUGIN] {rel}/manifest.json: missing non-empty string `{key}`")
                if not isinstance(data.get("slot_patterns"), list):
                    errors.append(f"[PLUGIN] {rel}/manifest.json: missing array `slot_patterns`")
            elif data is not None:
                errors.append(f"[PLUGIN] {rel}/manifest.json: root must be a JSON object")
        rule_toml_p = entry / "rule.toml"
        if checker_p.is_file():
            if not os.access(checker_p, os.X_OK):
                errors.append(f"[PLUGIN] {rel}/checker: missing executable permission (+x)")
        elif not rule_toml_p.is_file():
            errors.append(f"[PLUGIN] {rel}: must provide either `rule.toml` (Layer 3a) or executable `checker` (Layer 3b)")
    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description="DDP release & positive-invariant gate")
    parser.add_argument(
        "--root",
        type=Path,
        default=Path(__file__).resolve().parent.parent,
        help="Repository root directory",
    )
    parser.add_argument(
        "--target-version",
        type=str,
        default=None,
        help="Override Cargo.toml version (e.g. to simulate an upcoming release like 0.3.0)",
    )
    parser.add_argument(
        "--release",
        action="store_true",
        help="Enforce release-only checks (e.g. CHANGELOG.md heading for target version)",
    )
    args = parser.parse_args()

    root = args.root.resolve()
    cargo_ver = read_cargo_version(root)
    ver_str = args.target_version or cargo_ver
    target_ver = parse_semver(ver_str)

    errors: list[str] = []
    errors.extend(check_version_consistency(root, cargo_ver, ver_str, args.release))
    compat_errors, active = check_compat_markers(root, target_ver)
    errors.extend(compat_errors)
    errors.extend(check_layer1_whitelist(root))
    errors.extend(check_plugins(root))

    print(f"DDP release-check (target=v{ver_str}, release_mode={args.release})")
    if active:
        print(f"Active compatibility shims ({len(active)}):")
        for rem, rel, lineno, reason in sorted(active):
            print(f"  - [remove-in: {rem}] {rel}:{lineno} — {reason}")
    else:
        print("Active compatibility shims: 0")

    if errors:
        print(f"\nFAILED ({len(errors)} issue(s)):", file=sys.stderr)
        for e in errors:
            print(f"  {e}", file=sys.stderr)
        return 1

    print("PASS: all positive invariants and release checks succeeded.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
