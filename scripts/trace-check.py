#!/usr/bin/env python3
"""
DDP v2 Rust -> TLC Trace Checker (Spec-Implementation Refinement Guard).

1. Runs `cargo test --offline --test trace_export_for_tlc` to export a live,
   verified Rust execution trace into a temporary `TraceData.tla` module.
2. Runs TLC on `DDPLayer2Trace.tla` against that trace and asserts exit 0
   (every Rust step is a legal DDPLayer2Slice transition and all invariants hold).
3. Anti-false-green calibration: mutates the exported trace so Agent attempts
   to register `file` directly from `orient` (skipping `decision`) and asserts
   TLC rejects it with a non-zero exit code.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FORMAL_DIR = ROOT / "formal"


def find_tla2tools() -> Path:
    env_jar = os.environ.get("TLA2TOOLS_JAR")
    if env_jar and Path(env_jar).is_file():
        return Path(env_jar)
    default_jar = FORMAL_DIR / "tla2tools.jar"
    if default_jar.is_file():
        return default_jar
    raise SystemExit(
        "ERROR: tla2tools.jar not found. Set TLA2TOOLS_JAR=/path/to/tla2tools.jar."
    )


def run_tlc(workdir: Path, jar: Path, cfg_text: str) -> subprocess.CompletedProcess[str]:
    cfg_path = workdir / "DDPLayer2Trace.cfg"
    cfg_path.write_text(cfg_text, encoding="utf-8")
    return subprocess.run(
        [
            "java",
            "-XX:+UseParallelGC",
            "-cp",
            str(jar),
            "tlc2.TLC",
            "-workers",
            "auto",
            "-cleanup",
            "-config",
            "DDPLayer2Trace.cfg",
            "DDPLayer2Trace.tla",
        ],
        cwd=workdir,
        capture_output=True,
        text=True,
    )


def main() -> int:
    jar = find_tla2tools()
    with tempfile.TemporaryDirectory(prefix="ddp-trace-check-") as td:
        work = Path(td)
        shutil.copy2(FORMAL_DIR / "DDPLayer2Slice.tla", work / "DDPLayer2Slice.tla")
        shutil.copy2(FORMAL_DIR / "DDPLayer2Trace.tla", work / "DDPLayer2Trace.tla")

        trace_tla = work / "TraceData.tla"
        env = os.environ.copy()
        env["DDP_EXPORT_TRACE_PATH"] = str(trace_tla)
        # Ensure dependencies are fetched on clean machines/CI runners before offline test run.
        fetch = subprocess.run(["cargo", "fetch", "--locked"], cwd=ROOT, env=env, capture_output=True, text=True)
        if fetch.returncode != 0:
            sys.stderr.write(fetch.stdout + "\n" + fetch.stderr + "\n")
            raise SystemExit("ERROR: cargo fetch failed")
        export = subprocess.run(
            ["cargo", "test", "--offline", "--test", "trace_export_for_tlc"],
            cwd=ROOT,
            env=env,
            capture_output=True,
            text=True,
        )
        if export.returncode != 0 or not trace_tla.is_file():
            sys.stderr.write(export.stdout + "\n" + export.stderr + "\n")
            raise SystemExit("ERROR: failed to export Rust trace")

        cfg = "\n".join(
            [
                "SPECIFICATION TraceSpec",
                "CONSTANTS",
                "    MaxSeq = 10",
                "INVARIANTS",
                "    TypeOK",
                "    InvRoleSeparation",
                "    InvOodaPrecedence",
                "    InvClosedImmutability",
                "    InvSliceCompleteness",
                "",
            ]
        )

        # 1. Valid live Rust trace MUST PASS TLC
        res_ok = run_tlc(work, jar, cfg)
        if res_ok.returncode != 0:
            sys.stderr.write(res_ok.stdout + "\n" + res_ok.stderr + "\n")
            raise SystemExit(
                f"FAIL: valid Rust trace was rejected by DDPLayer2Slice.tla (exit={res_ok.returncode})"
            )
        print("PASS: live Rust trace (10 records, multi-ref deliver) validated against DDPLayer2Slice.tla")

        # 2. Anti-false-green calibration: mutate trace (Agent registers `file` directly from `orient` #4)
        orig = trace_tla.read_text(encoding="utf-8")
        bad = orig.replace(
            'kind |-> "file", refs |-> {5}',
            'kind |-> "file", refs |-> {4}',
            1,
        )
        assert bad != orig, "mutation target not found in exported trace"
        trace_tla.write_text(bad, encoding="utf-8")

        res_bad = run_tlc(work, jar, cfg)
        if res_bad.returncode == 0:
            raise SystemExit(
                "FAIL (false green): TLC accepted a mutated trace that skipped OODA decision!"
            )
        print(
            f"PASS (anti-false-green): mutated trace (file->orient skipping decision) rejected by TLC (exit={res_bad.returncode})"
        )

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
