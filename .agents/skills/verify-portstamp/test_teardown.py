#!/usr/bin/env python3
"""Proves manual teardown rejects stale/mismatched records and preserves replacement paths."""

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

SKILL_DIR = Path(__file__).resolve().parent
DEFAULT_ROOT = SKILL_DIR.parents[2]


def run(argv, cwd):
    return subprocess.run(argv, cwd=str(cwd), text=True, capture_output=True)


def process_runs(info, pid_key):
    """Check a launched process by pid liveness and its recorded process group/session."""
    pid = info[pid_key]
    pgid = info[pid_key.replace("_pid", "_pgid")]
    try:
        os.kill(pid, 0)
        return os.getpgid(pid) == pgid and os.getsid(pid) == pgid
    except (ProcessLookupError, PermissionError):
        return False


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", default=str(DEFAULT_ROOT))
    args = parser.parse_args()
    root = Path(args.root).resolve()
    tmp = Path(tempfile.mkdtemp(prefix="portstamp-teardown-test-"))
    scratch = tmp / "scratch"
    evidence = tmp / "evidence"
    scratch2 = tmp / "scratch2"
    evidence2 = tmp / "evidence2"
    launch = ["bash", str(SKILL_DIR / "launch.sh")]
    teardown = ["bash", str(SKILL_DIR / "teardown.sh")]
    original_launch2 = None
    try:
        first = run([*launch, "--workspace", str(scratch), "--artifacts-dir", str(evidence)], root)
        if first.returncode != 0:
            raise AssertionError(f"launch failed ({first.returncode}):\n{first.stdout}\n{first.stderr}")
        info = json.loads((evidence / "launch.json").read_text(encoding="utf-8"))
        marker_dir = Path(info["marker_dir"])
        marker_file = Path(info["marker_file"])
        if marker_dir != scratch / ".verify-portstamp-owner":
            raise AssertionError(f"unexpected marker dir: {marker_dir}")
        if marker_file.read_text(encoding="ascii").strip() != info["marker_nonce"]:
            raise AssertionError("marker nonce does not match launch.json")
        for pid_key in ("jobd_pid", "mediad_pid"):
            pgid_key = pid_key.replace("_pid", "_pgid")
            started_key = pid_key.replace("_pid", "_started_unix")
            if info.get(pgid_key) != info.get(pid_key):
                raise AssertionError(f"launch record process group mismatch for {pid_key}")
            if not isinstance(info.get(started_key), (int, float)):
                raise AssertionError(f"launch record is missing the start for {pid_key}")
            if not process_runs(info, pid_key):
                raise AssertionError(f"{pid_key} is not running under its recorded group")

        cleaned = run([*teardown, "--evidence", str(evidence)], root)
        if cleaned.returncode != 0:
            raise AssertionError(f"first teardown failed:\n{cleaned.stdout}\n{cleaned.stderr}")
        if scratch.exists():
            raise AssertionError("first teardown left the scratch workspace behind")
        for pid_key in ("jobd_pid", "mediad_pid"):
            if process_runs(info, pid_key):
                raise AssertionError(f"first teardown left {pid_key} running")

        # The old scratch path is now free for a replacement directory with a sentinel.
        scratch.mkdir()
        sentinel = scratch / "replacement-sentinel.txt"
        sentinel.write_text("replacement data that repeated teardown must preserve\n", encoding="utf-8")

        repeated = run([*teardown, "--evidence", str(evidence)], root)
        output = repeated.stdout + repeated.stderr
        if repeated.returncode == 0 or "TEARDOWN REFUSED" not in output or "marker" not in output:
            raise AssertionError(f"repeated teardown was not refused cleanly:\n{output}")
        if not sentinel.is_file() or sentinel.read_text(encoding="utf-8") != (
            "replacement data that repeated teardown must preserve\n"
        ):
            raise AssertionError("repeated teardown deleted or changed the replacement sentinel")

        # A retained record whose nonce matches neither the marker nor the directory is rejected
        # before any process is stopped or path is touched.
        second = run([*launch, "--workspace", str(scratch2), "--artifacts-dir", str(evidence2)], root)
        if second.returncode != 0:
            raise AssertionError(f"second launch failed:\n{second.stdout}\n{second.stderr}")
        original_launch = (evidence2 / "launch.json").read_text(encoding="utf-8")
        original_launch2 = original_launch
        info2 = json.loads(original_launch)
        tampered = dict(info2)
        tampered["marker_nonce"] = "0" * 64
        (evidence2 / "launch.json").write_text(
            json.dumps(tampered, indent=2) + "\n", encoding="utf-8"
        )
        mismatched = run([*teardown, "--evidence", str(evidence2)], root)
        mismatch_output = mismatched.stdout + mismatched.stderr
        if mismatched.returncode == 0 or "TEARDOWN REFUSED" not in mismatch_output:
            raise AssertionError(f"mismatched record was not refused:\n{mismatch_output}")
        if not scratch2.exists() or not Path(info2["marker_file"]).is_file():
            raise AssertionError("mismatched teardown changed scratch or marker before refusing")
        for key in ("jobd_pid", "mediad_pid"):
            if not process_runs(info2, key):
                raise AssertionError(f"mismatched teardown stopped {key} before refusing")
        dead = run([*teardown, "--evidence", str(evidence2)], root)
        if dead.returncode == 0:
            raise AssertionError("mismatched teardown should still refuse while nonce is wrong")
        (evidence2 / "launch.json").write_text(original_launch, encoding="utf-8")
        recovered = run([*teardown, "--evidence", str(evidence2)], root)
        if recovered.returncode != 0:
            raise AssertionError(f"restored record teardown failed:\n{recovered.stdout}\n{recovered.stderr}")
        if scratch2.exists():
            raise AssertionError("restored teardown did not remove scratch2")
        print(
            "PASS: repeated teardown refuses stale record and preserves replacement sentinel; "
            "mismatched nonce rejected before changes",
            flush=True,
        )
        return 0
    finally:
        if evidence2.is_dir() and (evidence2 / "launch.json").is_file():
            if original_launch2 is not None:
                (evidence2 / "launch.json").write_text(original_launch2, encoding="utf-8")
            run([*teardown, "--evidence", str(evidence2)], root)
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
