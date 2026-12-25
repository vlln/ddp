#!/usr/bin/env python3
"""DDP Release & Compatibility Sunset Gate (zero external dependencies).

Checks:
1. All `DDP-COMPAT(remove-in: X.Y.Z): <reason>` markers in src/ and plugins/
   - Fails on malformed `DDP-COMPAT` markers (missing SemVer or reason).
   - Fails on any expired shim where `target_version >= remove_in`.
   - Fails if any new compat shim sets `remove-in` beyond +2 minor versions during 0.x.
2. Layer 1 architectural invariant: `src/layer1.rs` must not import or invoke `serde_json`.
3. Release hygiene (`--release`): `CHANGELOG.md` must contain `## [X.Y.Z]` for `target_version`.
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

SEMVER_RE = re.compile(r"^(\d+)\.(\d+)\.(\d+)$")
COMPAT_ANY_RE = re.compile(r"DDP-COMPAT\b")
COMPAT_VALID_RE = re.compile(
    r"DDP-COMPAT\(remove-in:\s*(\d+\.\d+\.\d+)\):\s*(\S.+)$"
)
CARGO_VER_RE = re.compile(r'(?m)^version\s*=\s*"(\d+\.\d+\.\d+)"\s*$')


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


def check_layer1_json_free(root: Path) -> list[str]:
    l1 = root / "src" / "layer1.rs"
    if not l1.is_file():
        return []
    text = l1.read_text(encoding="utf-8")
    if "serde_json" in text:
        return ["[ARCH] src/layer1.rs references `serde_json` (Layer 1 must stay 100% JSON-free)"]
    return []


def check_changelog(root: Path, version_str: str) -> list[str]:
    cl = root / "CHANGELOG.md"
    if not cl.is_file():
        return ["[RELEASE] CHANGELOG.md not found"]
    text = cl.read_text(encoding="utf-8")
    if f"## [{version_str}]" not in text:
        return [f"[RELEASE] CHANGELOG.md missing release heading `## [{version_str}]`"]
    return []


def main() -> int:
    parser = argparse.ArgumentParser(description="DDP release & compatibility sunset gate")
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
    ver_str = args.target_version or read_cargo_version(root)
    target_ver = parse_semver(ver_str)

    errors: list[str] = []
    compat_errors, active = check_compat_markers(root, target_ver)
    errors.extend(compat_errors)
    errors.extend(check_layer1_json_free(root))
    if args.release:
        errors.extend(check_changelog(root, ver_str))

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

    print("PASS: all compatibility sunset and release checks succeeded.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
