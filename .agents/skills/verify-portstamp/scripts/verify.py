#!/usr/bin/env python3
"""Drive the real Portstamp product and capture reviewer-openable evidence.

The `run` subcommand builds the debug binaries, starts jobd and a real portstamp-mediad with
fixture sysfs/USBGuard (from tests/usb.py), opens the operator and approver TUIs in two 80x24
tmux panes, walks the README happy path, and fails loudly on the first unobserved README claim.
`doctor` is read-only; `launch`/`teardown` support driving one feature interactively.
"""

import argparse
import base64
import hashlib
import json
import os
import re
import shlex
import shutil
import signal
import sqlite3
import stat
import subprocess
import sys
import tempfile
import time
import traceback
from pathlib import Path

SKILL_DIR = Path(__file__).resolve().parent
DEFAULT_ROOT = SKILL_DIR.parents[3]
LEGACY_CLAMAV_ROOT = Path("/var/tmp/portstamp-pinned-tools/clamav-1.5.4/usr/local")
REQUIRED_BINARIES = (
    "portstamp-jobd",
    "portstamp-tui",
    "portstamp-mediad",
    "portstamp-device-allowlist",
    "portstamp-worker-extract",
)
REQUEST_TTL_SECS = 7 * 24 * 3600


def sha256_file(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def key_sha256(public_pem):
    der = base64.b64decode(
        "".join(line for line in public_pem.splitlines() if not line.startswith("-----"))
    )
    return hashlib.sha256(der).hexdigest()


def parse_json_stream(text):
    decoder = json.JSONDecoder()
    out = []
    index = 0
    while True:
        while index < len(text) and text[index].isspace():
            index += 1
        if index >= len(text):
            return out
        value, index = decoder.raw_decode(text, index)
        out.append(value)


def snapshot_sqlite(source, destination):
    destination.parent.mkdir(parents=True, exist_ok=True)
    src = sqlite3.connect(f"file:{source}?mode=ro", uri=True)
    dst = sqlite3.connect(str(destination))
    try:
        src.backup(dst)
    finally:
        dst.close()
        src.close()


def cli_env():
    env = os.environ.copy()
    lib = env.get("PORTSTAMP_LIB_DIR", "")
    if lib:
        env["LD_LIBRARY_PATH"] = lib + (f":{env['LD_LIBRARY_PATH']}" if env.get("LD_LIBRARY_PATH") else "")
    return env


def default_pinned_clamav_root():
    if os.access(LEGACY_CLAMAV_ROOT / "bin/clamscan", os.X_OK):
        return LEGACY_CLAMAV_ROOT
    cache = os.environ.get("PORTSTAMP_PREFLIGHT_ROOT") or str(
        Path.home() / ".local/share/portstamp-clamav"
    )
    return Path(cache) / "usr/local"


def require_pinned_env():
    missing = [
        name
        for name in ("PORTSTAMP_CLAMSCAN", "PORTSTAMP_CLAMD", "PORTSTAMP_LIB_DIR")
        if not os.environ.get(name)
    ]
    if missing:
        raise AssertionError(
            "missing pinned ClamAV environment: "
            + ", ".join(missing)
            + "; export them or run bash scripts/preflight.sh "
            + f"(expected under {default_pinned_clamav_root()})"
        )
    return Path(os.environ["PORTSTAMP_CLAMSCAN"]), Path(os.environ["PORTSTAMP_CLAMD"]), Path(
        os.environ["PORTSTAMP_LIB_DIR"]
    )


def load_helpers(root):
    sys.path.insert(0, str(root / "tests"))
    sys.path.insert(0, str(root / "dev-harness"))
    import jobd_client  # noqa: PLC0415
    import pipeline  # noqa: PLC0415
    import usb  # noqa: PLC0415

    return usb, pipeline, jobd_client


def fixture_tree(root, usb):
    """Fixture sysfs from tests/usb.py with one blocked candidate and rejected devices."""
    sysfs, dev = root / "sys", root / "dev"
    dev.mkdir()
    usb.attr(sysfs / "bus/usb/devices/usb1/idVendor", "1d6b")
    usb.add_device(sysfs, "1-2", block=None)
    usb.add_device(sysfs, "1-3", interfaces=(("08", "06", "50"), ("03", "01", "01")), block=None)
    usb.add_device(sysfs, "1-4", interfaces=(("02", "06", "00"),), block=None)
    usb.add_device(sysfs, "1-5", interfaces=(("03", "01", "01"),), block=None)
    usb.add_device(sysfs, "1-6.1", block=None)
    (dev / "sda").write_bytes(b"fixture device node; deliberately not a block device")
    return sysfs, dev


class Claims:
    def __init__(self, evidence):
        self.evidence = evidence
        self.items = []

    def check(self, claim_id, claim, condition, observed):
        ok = bool(condition)
        item = {"id": claim_id, "claim": claim, "ok": ok, "observed": observed}
        self.items.append(item)
        if ok:
            print(f"PASS [{claim_id}] {claim}", flush=True)
        else:
            print(f"FAIL [{claim_id}] {claim}: observed {observed!r}", flush=True)
            raise AssertionError(f"{claim_id}: {claim}; observed {observed!r}")
        return observed

    def write(self):
        (self.evidence / "claims.json").write_text(
            json.dumps(self.items, indent=2, sort_keys=True, default=str) + "\n", encoding="utf-8"
        )
        lines = [
            f"{'PASS' if item['ok'] else 'FAIL'} [{item['id']}] {item['claim']}"
            for item in self.items
        ]
        (self.evidence / "claims.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")


class Recorder:
    def __init__(self, evidence):
        self.evidence = evidence
        self.commands = []

    def run(self, argv, name, cwd, env=None, check=True):
        argv = [str(arg) for arg in argv]
        command = " ".join(shlex.quote(arg) for arg in argv)
        result = subprocess.run(
            argv, cwd=str(cwd), env=env, text=True, capture_output=True
        )
        (self.evidence / f"{name}.command").write_text(command + "\n", encoding="utf-8")
        (self.evidence / f"{name}.stdout").write_text(result.stdout, encoding="utf-8")
        (self.evidence / f"{name}.stderr").write_text(result.stderr, encoding="utf-8")
        self.record_exit(name, command, result.returncode, result.stdout, result.stderr)
        if check and result.returncode != 0:
            raise AssertionError(
                f"command failed (exit {result.returncode}): {command}\nstderr:\n{result.stderr}"
            )
        return result

    def record_exit(self, name, command, exit_code, stdout="", stderr="", note=""):
        self.commands.append(
            {
                "name": name,
                "command": command,
                "exit_code": exit_code,
                "stdout": stdout,
                "stderr": stderr,
                "note": note,
            }
        )
        return exit_code

    def write(self):
        (self.evidence / "exit-codes.json").write_text(
            json.dumps(self.commands, indent=2, default=str) + "\n", encoding="utf-8"
        )
        lines = []
        for entry in self.commands:
            suffix = f" ({entry['note']})" if entry.get("note") else ""
            lines.append(f"{entry['exit_code']}  {entry['name']}: {entry['command']}{suffix}")
        (self.evidence / "exit-codes.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")


def tmux_socket_path(tmpdir, socket_name):
    """The path tmux itself derives from TMUX_TMPDIR and -L on this host."""
    return Path(tmpdir) / f"tmux-{os.getuid()}" / socket_name


def prepare_tmux_socket(tmpdir, socket_name):
    """Pre-create the tmux socket path before tmux connects.

    With nono's af_unix_mediation=pathname, connect() to a not-yet-existing socket path is
    refused with EACCES instead of ENOENT. Pre-creating the file inside a private TMUX_TMPDIR
    lets tmux start normally; tmux replaces it with the real socket when the server binds.
    """
    tmpdir = Path(tmpdir)
    uid_dir = tmux_socket_path(tmpdir, socket_name).parent
    uid_dir.mkdir(mode=0o700, exist_ok=True)
    path = uid_dir / socket_name
    try:
        descriptor = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    except FileExistsError:
        pass
    else:
        os.close(descriptor)
    return path


class Tmux:
    def __init__(self, root):
        self.tmpdir = root / "tmux-tmp"
        self.tmpdir.mkdir(mode=0o700, exist_ok=True)
        self.socket_name = f"portstamp-verify-{os.getpid()}-{os.urandom(3).hex()}"
        self.socket_path = prepare_tmux_socket(self.tmpdir, self.socket_name)
        self.base = ["tmux", "-L", self.socket_name, "-f", "/dev/null"]
        self.env = dict(os.environ, TMUX_TMPDIR=str(self.tmpdir))
        self.panes = []
        self.sizes = {}

    def tmux(self, *args, check=True, timeout=15):
        args = [str(arg) for arg in args]
        try:
            result = subprocess.run(
                [*self.base, *args], capture_output=True, text=True, env=self.env,
                timeout=timeout,
            )
        except subprocess.TimeoutExpired as error:
            raise RuntimeError(
                f"tmux {' '.join(args)} timed out after {timeout}s; "
                "check that the socket path was pre-created and the sandbox grants /run/utmp read"
            ) from error
        if check and result.returncode != 0:
            raise RuntimeError(
                f"tmux {' '.join(args)} failed ({result.returncode}): {result.stderr.strip()}"
            )
        return result

    def new_session(self, name, cwd, command):
        self.tmux(
            "new-session", "-d", "-s", name, "-c", str(cwd), "-x", "80", "-y", "49",
            *command,
        )

    def split_vertical(self, target, height, cwd, command):
        self.tmux(
            "split-window", "-v", "-t", target, "-l", str(height), "-c", str(cwd),
            *command,
        )

    def verify_panes_80x24(self):
        output = self.tmux(
            "list-panes", "-t", "verify",
            "-F", "#{pane_index} #{pane_id} #{pane_width}x#{pane_height}",
        ).stdout
        rows = []
        for line in output.strip().splitlines():
            index, pane, size = line.split()
            rows.append((int(index), pane, size))
        rows.sort()
        if len(rows) != 2:
            raise AssertionError(f"expected two tmux panes, saw {rows}")
        self.panes = [pane for _, pane, _ in rows]
        self.sizes = {pane: size for _, pane, size in rows}
        if any(size != "80x24" for size in self.sizes.values()):
            raise AssertionError(f"tmux panes are not 80x24: {rows}")
        return rows

    def send_keys(self, pane, *keys):
        self.tmux("send-keys", "-t", pane, *keys)

    def capture(self, pane):
        return self.tmux("capture-pane", "-p", "-t", pane).stdout

    def wait(self, pane, needles, timeout=20, label=""):
        deadline = time.monotonic() + timeout
        last = ""
        while time.monotonic() < deadline:
            last = self.capture(pane)
            if all(needle in last for needle in needles):
                return last
            if self.pane_dead(pane):
                raise AssertionError(
                    f"pane {label or pane} exited before {needles} appeared (status "
                    f"{self.pane_status(pane)}):\n{last}"
                )
            time.sleep(0.05)
        raise AssertionError(
            f"timed out waiting for {needles} in pane {label or pane}:\n{last}"
        )

    def pane_status(self, pane):
        out = self.tmux("display-message", "-p", "-t", pane, "#{pane_dead} #{pane_dead_status}").stdout
        parts = out.strip().split()
        return parts[0] if parts else "", (parts[1] if len(parts) > 1 else "")

    def pane_dead(self, pane):
        dead, _ = self.pane_status(pane)
        return dead == "1"

    def wait_dead(self, pane, timeout=8):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            dead, status = self.pane_status(pane)
            if dead == "1":
                return int(status) if status else None
            time.sleep(0.05)
        raise AssertionError(f"pane {pane} did not exit; screen:\n{self.capture(pane)}")

    def kill_server(self):
        self.tmux("kill-server", check=False)


class Workspace:
    def __init__(self, root, scratch, evidence, usb, pipeline, jobd_client,
                 root_folders=False, capacity_hold=False):
        self.root = root
        self.scratch = scratch
        self.evidence = evidence
        self.usb = usb
        self.pipeline = pipeline
        self.jobd_client = jobd_client
        self.root_folders = root_folders
        self.capacity_hold = capacity_hold
        self.daemon = None
        self.mediad = None
        self.tmux = None
        self.mediad_log = None
        self.usbguard_log = None
        self.operator = None
        self.approver = None

    def setup(self):
        self.scratch.chmod(0o700)
        self.ws = self.scratch / "ws"
        self.ws.mkdir(mode=0o700)
        self.daemon = self.pipeline.Daemon(self.ws)
        if self.root_folders:
            intake = self.daemon.intake
            notes = (intake / "notes.txt").read_bytes()
            nested = (intake / "nested.zip").read_bytes()
            self.pipeline.replace_intake(self.daemon, {
                "batch-a": [("nested.zip", nested), ("notes.txt", notes)],
                "batch-b": [("empty.txt", b""), ("notes.txt", notes)],
            })
        keys_dir = self.scratch / "keys"
        keys_dir.mkdir(mode=0o700)
        self.keys_dir = keys_dir
        self.keys = self.usb.Keys(keys_dir)
        self.keys.signing.chmod(0o600)
        self.device_trust = self.usb.trust_file(self.scratch, self.keys)
        self.waiver_trust = self.scratch / "waiver-trust.json"
        self.waiver_trust.write_text(
            json.dumps(
                {
                    "policy_id": "waiver-policy-1",
                    "approver": "approver-fixture",
                    "public_key_pem": self.keys.public,
                    "file_classes": ["sql-dump"],
                    "allow_limited_chunk_evidence": False,
                },
                separators=(",", ":"),
            ),
            encoding="utf-8",
        )
        self.waiver_trust.chmod(0o600)
        self.sysfs, self.dev = fixture_tree(self.scratch, self.usb)
        self.usbguard, self.usbguard_log = self.usb.fake_usbguard(self.scratch)
        self.mediad, self.mediad_sock, self.mediad_log = self.usb.start_mediad(
            self.scratch, sysfs=self.sysfs, dev=self.dev, usbguard=self.usbguard,
            new_session=True,
        )
        self.mediad_pgid = os.getpgid(self.mediad.pid)
        self.mediad_started_unix = time.time()
        self.usb.wait_socket(self.mediad, self.mediad_sock, self.mediad_log)
        start_extra = ("--intake-mode", "root-folders") if self.root_folders else ()
        expanded_limit = 262144
        if self.capacity_hold:
            stat = os.statvfs(self.ws)
            expanded_limit = stat.f_bavail * stat.f_frsize
        self.daemon.start(
            *start_extra,
            "--mediad-socket", str(self.mediad_sock),
            "--device-trust", str(self.device_trust),
            "--waiver-trust", str(self.waiver_trust),
            expanded_limit=expanded_limit,
            clamd=self.pipeline.CLAMD,
            timeout=30,
            definitions_age=3600,
            preexec_fn=os.setsid,
        )
        self.jobd_pgid = os.getpgid(self.daemon.proc.pid)
        self.jobd_started_unix = time.time()
        self.tmux = Tmux(self.scratch)
        tui = str(self.pipeline.BINS / "portstamp-tui")
        self.tmux.new_session(
            "verify", self.scratch, [tui, "--socket", str(self.daemon.socket)]
        )
        self.tmux.split_vertical(
            "verify",
            24,
            self.scratch,
            [tui, "--socket", str(self.daemon.socket), "--approver-key", str(self.keys.signing)],
        )
        self.tmux.tmux("set-option", "-w", "-t", "verify", "remain-on-exit", "on")
        self.pane_rows = self.tmux.verify_panes_80x24()
        self.operator, self.approver = self.tmux.panes
        first_entry = "[ ] batch-a" if self.root_folders else "[ ] nested.zip"
        self.tmux.wait(
            self.operator,
            ["PORTSTAMP  DEVELOPMENT / REPORT-ONLY", "intake", first_entry],
            timeout=20,
            label="operator TUI",
        )
        self.tmux.wait(
            self.approver,
            ["PORTSTAMP / APPROVER CONSOLE", "pending waiver requests"],
            timeout=20,
            label="approver TUI",
        )

    def save_screen(self, pane, filename):
        screen = self.tmux.capture(pane)
        (self.evidence / filename).write_text(screen, encoding="utf-8")
        return screen

    def copy_logs(self):
        if not getattr(self, "ws", None):
            return
        for source, name in (
            (self.ws / "jobd.log", "jobd.log"),
            (self.mediad_log, "mediad.log"),
            (self.usbguard_log, "usbguard-calls.log"),
        ):
            if source and Path(source).exists():
                shutil.copy2(source, self.evidence / name)
        jobs = self.ws / "state"
        if jobs.exists():
            ledger = jobs / "ledger.sqlite3"
            if ledger.exists():
                try:
                    snapshot_sqlite(ledger, self.evidence / "ledger.sqlite3")
                except Exception:
                    pass
            receipts = jobs / "receipts"
            if receipts.exists():
                target = self.evidence / "receipts"
                target.mkdir(exist_ok=True)
                for item in receipts.iterdir():
                    if item.is_file():
                        shutil.copy2(item, target / item.name)

    def close(self):
        if self.tmux is not None:
            try:
                self.tmux.kill_server()
            except Exception:
                pass
            self.tmux = None
        if self.daemon is not None:
            try:
                self.daemon.close()
            except Exception:
                pass
            self.daemon = None
        if self.mediad is not None:
            try:
                self.usb.stop_process(self.mediad)
            except Exception:
                pass
            self.mediad = None
        self.copy_logs()

    def launch_record(self):
        return {
            "pid": os.getpid(),
            "scratch": str(self.scratch),
            "workspace": str(self.ws),
            "evidence": str(self.evidence),
            "uid": os.geteuid(),
            "jobd_socket": str(self.daemon.socket),
            "jobd_pid": self.daemon.proc.pid,
            "jobd_pgid": self.jobd_pgid,
            "jobd_started_unix": self.jobd_started_unix,
            "mediad_socket": str(self.mediad_sock),
            "mediad_pid": self.mediad.pid,
            "mediad_pgid": self.mediad_pgid,
            "mediad_started_unix": self.mediad_started_unix,
            "mediad_log": str(self.mediad_log),
            "usbguard_log": str(self.usbguard_log),
            "device_trust": str(self.device_trust),
            "waiver_trust": str(self.waiver_trust),
            "approver_key": str(self.keys.signing),
            "tmux_socket": self.tmux.socket_name,
            "tmux_socket_path": str(self.tmux.socket_path),
            "tmux_tmpdir": str(self.tmux.tmpdir),
            "tmux_session": "verify",
            "operator_pane": self.operator,
            "approver_pane": self.approver,
            "root_folders": self.root_folders,
            "capacity_hold": self.capacity_hold,
        }


def check_prerequisites():
    checks = []
    require_pinned_env()
    clamscan, clamd, lib_dir = (
        Path(os.environ["PORTSTAMP_CLAMSCAN"]),
        Path(os.environ["PORTSTAMP_CLAMD"]),
        Path(os.environ["PORTSTAMP_LIB_DIR"]),
    )
    for label, path, kind in (
        ("PORTSTAMP_CLAMSCAN", clamscan, "file"),
        ("PORTSTAMP_CLAMD", clamd, "file"),
        ("PORTSTAMP_LIB_DIR", lib_dir, "dir"),
    ):
        ok = path.is_dir() if kind == "dir" else path.is_file()
        if not ok:
            raise AssertionError(f"{label} points at a missing {kind}: {path}")
        checks.append(f"{label}={path}")

    if sys.version_info < (3, 10):
        raise AssertionError(f"Python 3.10+ required, found {sys.version.split()[0]}")
    checks.append(f"python {sys.version.split()[0]}")

    for tool in ("cargo", "rustc", "tmux", "openssl"):
        path = shutil.which(tool)
        if not path:
            raise AssertionError(f"required tool not on PATH: {tool}")
        if tool in ("cargo", "rustc"):
            version = subprocess.run([path, "--version"], capture_output=True, text=True, check=True).stdout.strip()
            match = re.search(r"(\d+)\.(\d+)\.(\d+)", version)
            if not match or tuple(map(int, match.groups())) < (1, 88):
                raise AssertionError(f"{tool} must be 1.88+; found {version}")
            checks.append(version)
        else:
            checks.append(f"{tool}={path}")
    bwrap = Path("/usr/bin/bwrap")
    if not (bwrap.is_file() and os.access(bwrap, os.X_OK)):
        raise AssertionError("/usr/bin/bwrap is required for extraction isolation")
    checks.append(f"bwrap={bwrap}")

    check_tmux_socket()
    checks.append("tmux-session=ok")

    env = cli_env()
    scan_version = subprocess.run(
        [str(clamscan), "--version"], env=env, capture_output=True, text=True, check=True
    ).stdout.strip()
    if scan_version != "ClamAV 1.5.4":
        raise AssertionError(f"pinned clamscan must report ClamAV 1.5.4, got {scan_version!r}")
    checks.append(f"clamscan: {scan_version}")
    daemon_version = subprocess.run(
        [str(clamd), "--config-file=/dev/null", "--version"],
        env=env,
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip().splitlines()[-1]
    if daemon_version != "ClamAV 1.5.4":
        raise AssertionError(f"pinned clamd must report ClamAV 1.5.4, got {daemon_version!r}")
    checks.append(f"clamd: {daemon_version}")
    return checks


def check_tmux_socket():
    """Prove a session can start on a pre-created socket path in an isolated TMUX_TMPDIR."""
    tmpdir = Path(tempfile.mkdtemp(prefix="portstamp-doctor-tmux-"))
    try:
        os.chmod(tmpdir, 0o700)
        prepare_tmux_socket(tmpdir, "doctor")
        env = dict(os.environ, TMUX_TMPDIR=str(tmpdir))
        base = ["tmux", "-L", "doctor", "-f", "/dev/null"]
        try:
            started = subprocess.run(
                [*base, "new-session", "-d", "-s", "doctor", "/bin/true"],
                capture_output=True, text=True, env=env, timeout=10,
            )
        except subprocess.TimeoutExpired as error:
            raise AssertionError(
                "tmux did not create a session within 10s on a pre-created socket path; "
                "check the sandbox grants (tmux needs /run/utmp read) and that "
                "TMUX_TMPDIR is writable"
            ) from error
        if started.returncode != 0:
            raise AssertionError(
                f"tmux could not create a session: "
                f"{started.stderr.strip() or started.stdout.strip()}"
            )
        try:
            subprocess.run(
                [*base, "kill-server"], capture_output=True, text=True, env=env, timeout=10
            )
        except subprocess.TimeoutExpired:
            pass
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)


def check_binaries(root):
    checks = []
    binary_dir = root / "target" / "debug"
    for name in REQUIRED_BINARIES:
        path = binary_dir / name
        if not (path.is_file() and os.access(path, os.X_OK)):
            raise AssertionError(f"missing debug binary {path}; run cargo build --locked --bins")
        checks.append(f"{path}")
    return checks


def build_binaries(root, evidence, recorder):
    result = subprocess.run(
        ["cargo", "build", "--locked", "--bins"],
        cwd=str(root),
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
    )
    (evidence / "build.log").write_text(result.stdout, encoding="utf-8")
    recorder.record_exit(
        "build-debug-binaries", "cargo build --locked --bins", result.returncode,
        note="stdout and stderr in build.log",
    )
    if result.returncode != 0:
        print(result.stdout[-4000:], file=sys.stderr)
        raise AssertionError(f"cargo build --locked --bins failed (exit {result.returncode})")


def wait_text(path, needle, timeout=5):
    deadline = time.monotonic() + timeout
    text = ""
    while time.monotonic() < deadline:
        if Path(path).exists():
            text = Path(path).read_text(encoding="utf-8", errors="replace")
            if needle in text:
                return text
        time.sleep(0.05)
    raise AssertionError(f"never observed {needle!r} in {path}; last text:\n{text[-2000:]}")


def db_query(path, sql, params=()):
    with sqlite3.connect(f"file:{path}?mode=ro", uri=True) as conn:
        conn.row_factory = sqlite3.Row
        return [dict(row) for row in conn.execute(sql, params)]


def dump_ledger(path, evidence):
    tables = (
        "jobs",
        "job_files",
        "objects",
        "job_scan",
        "device_grants",
        "device_allowlist_requests",
        "device_allowlist_decisions",
        "waiver_requests",
        "waiver_decisions",
    )
    dump = {}
    for table in tables:
        try:
            dump[table] = db_query(path, f"SELECT * FROM {table}")
        except sqlite3.Error:
            dump[table] = []
    (evidence / "ledger-dump.json").write_text(
        json.dumps(dump, indent=2, default=str) + "\n", encoding="utf-8"
    )
    snapshot_sqlite(path, evidence / "ledger.sqlite3")
    return dump


def drive(h, root, evidence, claims, recorder):
    usb, pipeline, jobd_client = h.usb, h.pipeline, h.jobd_client
    op, ap = h.operator, h.approver
    uid = os.geteuid()

    claims.check(
        "tmux-panes-80x24",
        "operator TUI and approver TUI run in tmux panes at 80x24",
        len(h.tmux.sizes) == 2
        and all(size == "80x24" for size in h.tmux.sizes.values()),
        h.tmux.sizes,
    )

    intake_screen = h.save_screen(op, "operator-01-intake.txt")
    approver_screen = h.save_screen(ap, "approver-01-queue-open.txt")
    claims.check(
        "operator-console-report-only",
        "operator console identifies the development report-only console and shows intake",
        "PORTSTAMP  DEVELOPMENT / REPORT-ONLY" in intake_screen and "intake" in intake_screen,
        [line for line in intake_screen.splitlines() if "PORTSTAMP" in line or "intake" in line],
    )
    claims.check(
        "approver-console-opens",
        "approver console opens at 80x24 with --approver-key and loads the queue screen",
        "PORTSTAMP / APPROVER CONSOLE" in approver_screen
        and "pending waiver requests" in approver_screen,
        approver_screen.splitlines()[:5],
    )

    entry_names = re.findall(r"^\s*\[[ x]\] (.+?)\s{2,}\S", intake_screen, re.M)
    claims.check(
        "intake-lists-fixtures",
        "operator intake lists the fixture originals",
        all(name in entry_names for name in ("empty.txt", "nested.zip", "notes.txt", "oversized.bin")),
        entry_names,
    )
    targets = ["nested.zip", "notes.txt"]
    indices = sorted(entry_names.index(name) for name in targets)
    keys = ["c"]
    cursor = 0
    for index in indices:
        if index > cursor:
            keys.extend(["j"] * (index - cursor))
        elif index < cursor:
            keys.extend(["k"] * (cursor - index))
        keys.append("Space")
        cursor = index
    h.tmux.send_keys(op, *keys)
    selected = h.tmux.wait(
        op, ["[x] nested.zip", "[x] notes.txt"], timeout=10, label="operator selection"
    )
    h.save_screen(op, "operator-02-intake-selected.txt")
    claims.check(
        "intake-selects",
        "operator selects the archive and leaf originals in the intake screen",
        "[x] nested.zip" in selected and "[x] notes.txt" in selected,
        [line for line in selected.splitlines() if "[x]" in line],
    )

    h.tmux.send_keys(op, "Enter")
    review = h.tmux.wait(
        op, ["review selection", "nested.zip", "notes.txt"], timeout=10, label="operator review"
    )
    h.save_screen(op, "operator-03-review.txt")
    claims.check(
        "intake-review",
        "operator review screen names the selected originals before starting",
        "review selection" in review and "2 files selected" in review,
        [line for line in review.splitlines() if "selected" in line or "review" in line],
    )
    h.tmux.send_keys(op, "Enter")
    confirm = h.tmux.wait(
        op, ["Start the job for the selected files? y/n"], timeout=10, label="start confirm"
    )
    h.save_screen(op, "operator-04-start-confirm.txt")
    claims.check(
        "intake-confirm",
        "starting a job requires explicit operator confirmation",
        "Start the job for the selected files? y/n" in confirm,
        [line for line in confirm.splitlines() if "Start the job" in line],
    )

    h.tmux.send_keys(op, "y")
    active = h.tmux.wait(op, ["active job"], timeout=15, label="active job")
    h.save_screen(op, "operator-05-active-start.txt")
    match = re.search(r"active job (\d+)", active)
    if not match:
        raise AssertionError(f"could not read active job id from screen:\n{active}")
    job_id = int(match.group(1))
    reported = h.tmux.wait(
        op,
        [
            "processing  reported",
            "COMPLETE_CONFIGURED_INSPECTION",
            "AWAITING_AUTHORIZATION",
            "this job is finished; its state is final",
        ],
        timeout=45,
        label="scan result",
    )
    h.save_screen(op, "operator-06-reported.txt")
    claims.check(
        "scan-reports",
        "real ClamAV scan completes and the console shows coverage and disposition",
        "processing  reported" in reported
        and "COMPLETE_CONFIGURED_INSPECTION" in reported
        and "AWAITING_AUTHORIZATION" in reported,
        {
            "job": job_id,
            "coverage_line": next(line for line in reported.splitlines() if "coverage" in line),
            "disposition_line": next(line for line in reported.splitlines() if "disposition" in line),
        },
    )

    # --- USB allowlist request-and-approve flow -------------------------------
    broker_devices = jobd_client.call(h.mediad_sock, "Devices")["Devices"]["devices"]
    (evidence / "broker-devices.json").write_text(
        json.dumps(broker_devices, indent=2) + "\n", encoding="utf-8"
    )
    broker_status = jobd_client.call(h.mediad_sock, "Status")
    (evidence / "broker-status.json").write_text(
        json.dumps(broker_status, indent=2) + "\n", encoding="utf-8"
    )
    by_port = {device["via_port"]: device for device in broker_devices}
    candidate = by_port.get("1-2", {})
    rejections = {
        port: by_port.get(port, {}).get("rejected")
        for port in ("1-3", "1-4", "1-5", "1-6.1")
    }
    claims.check(
        "broker-classifies-fixtures",
        "real portstamp-mediad selects one unlisted device and refuses composite, network, non-storage and hub fixtures",
        candidate.get("allowlisted") is False
        and candidate.get("rejected") is None
        and candidate.get("block_device") is None
        and all(rejections[port] for port in rejections),
        {"candidate": candidate, "rejections": rejections},
    )
    mediad_log = wait_text(
        h.mediad_log, "no signed device allowlist provisioned; every grant is refused"
    )
    claims.check(
        "broker-unprovisioned",
        "broker starts without a signed allowlist and reports that every grant is refused",
        broker_status == {"Status": None} and "every grant is refused" in mediad_log,
        {"status": broker_status, "log": mediad_log.strip().splitlines()},
    )

    h.tmux.send_keys(op, "w")
    allowlist_screen = h.tmux.wait(
        op, ["device allowlist request", "recorded;"], timeout=20, label="allowlist capture"
    )
    h.save_screen(op, "operator-07-allowlist-request.txt")
    match = re.search(r"device allowlist request ([0-9a-f]{32}) recorded;", allowlist_screen)
    if not match:
        raise AssertionError(f"request id missing from console notice:\n{allowlist_screen}")
    request_id = match.group(1)
    claims.check(
        "operator-w-captures",
        "operator w key on the job screen captures one allowlist request and names it",
        bool(re.match(r"^[0-9a-f]{32}$", request_id)),
        {"request_id": request_id, "notice": next(
            line.strip() for line in allowlist_screen.splitlines() if "device allowlist" in line
        )},
    )

    allowlist_bin = pipeline.BINS / "portstamp-device-allowlist"
    queue_result = recorder.run(
        [allowlist_bin, "--socket", h.daemon.socket, "queue"],
        "approver-cli-queue",
        root,
    )
    queue = json.loads(queue_result.stdout)
    claims.check(
        "approver-queue",
        "approver CLI queue lists the captured request for the job",
        any(
            entry["id"] == request_id and entry["job"] == job_id and entry["requested_by_uid"] == uid
            for entry in queue.get("entries", [])
        ),
        queue,
    )
    show_result = recorder.run(
        [allowlist_bin, "--socket", h.daemon.socket, "show", "--id", request_id],
        "approver-cli-show",
        root,
    )
    record = json.loads(show_result.stdout)
    (evidence / "request-record.json").write_text(
        json.dumps(record, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    request = record["request"]
    breakdown = request["evidence"]
    candidate_entry = json.loads(request["candidate"])
    trust_sha = sha256_file(h.device_trust)
    pinned_key_sha = key_sha256(h.keys.public)
    claims.check(
        "request-capture-evidence",
        "captured request records the observed port/hash, block_device null, pinned policy/key and 7-day window",
        record["state"] == "pending"
        and request["id"] == request_id
        and request["job"] == job_id
        and request["requested_by_uid"] == uid
        and request["policy_id"] == usb.POLICY
        and request["policy_sha256"] == trust_sha
        and request["approver_key_sha256"] == pinned_key_sha
        and request["expires_unix"] - request["observed_unix"] == REQUEST_TTL_SECS
        and breakdown["via_port"] == "1-2"
        and breakdown["descriptor_sha256"] == candidate["descriptor_sha256"]
        and breakdown["vendor_id"] == "0781"
        and breakdown["product_id"] == "5567"
        and breakdown["serial"] == "0123456789"
        and breakdown["block_device"] is None
        and candidate_entry["via_port"] == "1-2"
        and candidate_entry["descriptor_sha256"] == candidate["descriptor_sha256"]
        and "block_device" not in candidate_entry,
        {
            "state": record["state"],
            "evidence": breakdown,
            "candidate": candidate_entry,
            "ttl": request["expires_unix"] - request["observed_unix"],
            "policy_sha256": request["policy_sha256"],
            "approver_key_sha256": request["approver_key_sha256"],
        },
    )
    ledger_db = h.ws / "state" / "ledger.sqlite3"
    decision_count_before = db_query(
        ledger_db, "SELECT COUNT(*) AS n FROM device_allowlist_decisions"
    )[0]["n"]
    grant_count = db_query(ledger_db, "SELECT COUNT(*) AS n FROM device_grants")[0]["n"]
    usbguard_calls = (
        h.usbguard_log.read_text(encoding="utf-8") if h.usbguard_log.exists() else ""
    )
    (evidence / "usbguard-calls.log").write_text(usbguard_calls, encoding="utf-8")
    claims.check(
        "capture-authorizes-nothing",
        "a capture records no decision, mounts nothing and does not authorize the device through USBGuard",
        decision_count_before == 0
        and grant_count == 0
        and "allow-device" not in usbguard_calls
        and "block-device" not in usbguard_calls,
        {
            "decisions": decision_count_before,
            "grants": grant_count,
            "usbguard_calls": usbguard_calls.splitlines(),
        },
    )

    decision_dir = h.scratch / "decision"
    decision_dir.mkdir(mode=0o700)
    body = usb.allowlist_body([candidate_entry])
    signature = h.keys.sign(body)
    body_path = decision_dir / "device-allowlist.json"
    sig_path = decision_dir / "device-allowlist.sig"
    body_path.write_bytes(body)
    sig_path.write_bytes(signature)
    body_path.chmod(0o600)
    sig_path.chmod(0o600)
    (evidence / "allowlist-body.json").write_bytes(body)
    (evidence / "allowlist-signature.bin").write_bytes(signature)
    digest = hashlib.sha256(body).hexdigest()

    impostor_sig = h.keys.sign(body, h.keys.impostor)
    impostor_path = decision_dir / "impostor.sig"
    impostor_path.write_bytes(impostor_sig)
    impostor_result = recorder.run(
        [
            allowlist_bin, "--socket", h.daemon.socket, "import",
            "--request", request_id, "--allowlist", body_path, "--signature", impostor_path,
        ],
        "approver-cli-import-impostor-signature",
        root,
        check=False,
    )
    decisions_after_impostor = db_query(
        ledger_db, "SELECT COUNT(*) AS n FROM device_allowlist_decisions"
    )[0]["n"]
    claims.check(
        "import-verifies-signature",
        "jobd refuses an allowlist body signed by the impostor key and records no decision",
        impostor_result.returncode != 0
        and "signature verification failed" in impostor_result.stderr
        and decisions_after_impostor == 0,
        {
            "exit_code": impostor_result.returncode,
            "stderr": impostor_result.stderr.strip(),
            "decisions": decisions_after_impostor,
        },
    )

    import_result = recorder.run(
        [
            allowlist_bin, "--socket", h.daemon.socket, "import",
            "--request", request_id, "--allowlist", body_path, "--signature", sig_path,
        ],
        "approver-cli-import",
        root,
    )
    imported = json.loads(import_result.stdout)
    (evidence / "imported-record.json").write_text(
        json.dumps(imported, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    decision = imported.get("decision") or {}
    claims.check(
        "approver-import-records",
        "approver CLI import verifies and records the exact signed bytes, digest, policy, approver label, entry count and uid",
        imported.get("state") == "imported"
        and decision.get("allowlist_sha256") == digest
        and decision.get("allowlist_bytes") == body.decode()
        and decision.get("signature_hex") == signature.hex()
        and decision.get("policy_id") == usb.POLICY
        and decision.get("approver") == usb.APPROVER
        and decision.get("key_sha256") == pinned_key_sha
        and decision.get("entries") == 1
        and decision.get("imported_by_uid") == uid,
        {
            "state": imported.get("state"),
            "allowlist_sha256": decision.get("allowlist_sha256"),
            "signature_hex_prefix": (decision.get("signature_hex") or "")[:16],
            "policy_id": decision.get("policy_id"),
            "approver": decision.get("approver"),
            "key_sha256": decision.get("key_sha256"),
            "entries": decision.get("entries"),
            "imported_by_uid": decision.get("imported_by_uid"),
        },
    )

    install_dir = h.scratch / "install"
    reimport_result = recorder.run(
        [
            allowlist_bin, "--socket", h.daemon.socket, "import",
            "--request", request_id, "--allowlist", body_path, "--signature", sig_path,
            "--out-dir", install_dir,
        ],
        "approver-cli-reimport-and-publish",
        root,
    )
    documents = parse_json_stream(reimport_result.stdout)
    again = documents[0] if documents else {}
    published = documents[-1] if len(documents) > 1 else {}
    installed_body = install_dir / "device-allowlist.json"
    installed_sig = install_dir / "device-allowlist.sig"
    claims.check(
        "approver-reimport-idempotent",
        "re-importing identical signed bytes is idempotent and records no second decision",
        again.get("decision") == imported.get("decision")
        and db_query(ledger_db, "SELECT COUNT(*) AS n FROM device_allowlist_decisions")[0]["n"] == 1,
        {"same_decision": again.get("decision") == imported.get("decision"), "documents": len(documents)},
    )
    claims.check(
        "approver-publish-out-dir",
        "--out-dir writes device-allowlist.json and device-allowlist.sig (0644) with the exact signed bytes",
        installed_body.is_file()
        and installed_sig.is_file()
        and installed_body.read_bytes() == body
        and installed_sig.read_bytes() == signature
        and stat.S_IMODE(installed_body.stat().st_mode) == 0o644
        and stat.S_IMODE(installed_sig.stat().st_mode) == 0o644
        and published.get("allowlist_sha256") == digest,
        {
            "files": [str(installed_body), str(installed_sig)],
            "modes": [
                oct(stat.S_IMODE(installed_body.stat().st_mode)),
                oct(stat.S_IMODE(installed_sig.stat().st_mode)),
            ],
            "published": published,
        },
    )

    changed_entry = dict(candidate_entry)
    changed_entry["label"] = "different decision"
    changed_body = usb.allowlist_body([changed_entry])
    changed_sig = h.keys.sign(changed_body)
    changed_body_path = decision_dir / "changed.json"
    changed_sig_path = decision_dir / "changed.sig"
    changed_body_path.write_bytes(changed_body)
    changed_sig_path.write_bytes(changed_sig)
    changed_result = recorder.run(
        [
            allowlist_bin, "--socket", h.daemon.socket, "import",
            "--request", request_id, "--allowlist", changed_body_path,
            "--signature", changed_sig_path,
        ],
        "approver-cli-import-different-body",
        root,
        check=False,
    )
    claims.check(
        "approver-different-body-refused",
        "a different signed allowlist body for the same request is refused and nothing is replaced",
        changed_result.returncode != 0
        and "a different decision was already imported" in changed_result.stderr
        and db_query(ledger_db, "SELECT COUNT(*) AS n FROM device_allowlist_decisions")[0]["n"] == 1
        and db_query(
            ledger_db, "SELECT allowlist_sha256 FROM device_allowlist_decisions WHERE request_id = ?",
            (request_id,),
        )[0]["allowlist_sha256"]
        == digest,
        {"exit_code": changed_result.returncode, "stderr": changed_result.stderr.strip()},
    )

    # --- Receipt export through the operator TUI ------------------------------
    h.tmux.send_keys(op, "e")
    receipt_screen = h.tmux.wait(
        op, ["receipt exported:"], timeout=15, label="receipt export"
    )
    h.save_screen(op, "operator-08-receipt-exported.txt")
    match = re.search(r"receipt exported: (job-\d+-[0-9a-f]+\.json)", receipt_screen)
    if not match:
        raise AssertionError(f"receipt filename missing from console:\n{receipt_screen}")
    receipt_name = match.group(1)
    receipt_path = h.ws / "state" / "receipts" / receipt_name
    deadline = time.monotonic() + 5
    while not receipt_path.exists() and time.monotonic() < deadline:
        time.sleep(0.05)
    if not receipt_path.is_file():
        raise AssertionError(f"console named {receipt_path} but the file is absent")
    shutil.copy2(receipt_path, evidence / "receipt.json")
    receipt = json.loads(receipt_path.read_text(encoding="utf-8"))

    claims.check(
        "receipt-exported",
        "operator e exports a portstamp-receipt/1 evidence receipt and the console names it",
        receipt.get("format") == "portstamp-receipt/1"
        and receipt.get("job") == job_id
        and receipt.get("processing") == "reported"
        and receipt.get("coverage") == "complete_configured_inspection"
        and receipt.get("disposition") == "awaiting_authorization",
        {
            "file": receipt_name,
            "format": receipt.get("format"),
            "job": receipt.get("job"),
            "processing": receipt.get("processing"),
            "coverage": receipt.get("coverage"),
            "disposition": receipt.get("disposition"),
        },
    )
    claim_text = receipt.get("claim", "")
    claims.check(
        "receipt-report-only",
        "receipt states the report-only claim (not a malware-free certification)",
        "no detections is not a clean claim" in claim_text
        and "release requires authentic authorization" in claim_text,
        claim_text,
    )
    scanner = receipt.get("scanner") or {}
    claims.check(
        "receipt-pinned-clamd",
        "receipt records the default private clamd backend, pinned ClamAV 1.5.4 engine and captured limits",
        scanner.get("backend") == "clamd"
        and scanner.get("chunk_backend") == "clamd_chunked"
        and scanner.get("engine") == "1.5.4"
        and len(scanner.get("definitions_digest", "")) == 64
        and (scanner.get("effective") or {}).get("max_file_bytes") == 65536,
        {
            "engine": scanner.get("engine"),
            "backend": scanner.get("backend"),
            "chunk_backend": scanner.get("chunk_backend"),
            "definitions_digest": scanner.get("definitions_digest"),
            "max_file_bytes": (scanner.get("effective") or {}).get("max_file_bytes"),
        },
    )

    source_hashes = {
        name: sha256_file(h.ws / "intake" / name) for name in ("nested.zip", "notes.txt")
    }
    originals = receipt.get("originals") or []
    claims.check(
        "receipt-originals",
        "receipt originals match the selected local intake files and their exact bytes",
        {item["name"]: item["sha256"] for item in originals} == source_hashes
        and all(
            item["bytes"] == (h.ws / "intake" / item["name"]).stat().st_size
            for item in originals
        ),
        {item["name"]: {"bytes": item["bytes"], "sha256": item["sha256"]} for item in originals},
    )
    objects = receipt.get("objects") or []
    extracted = [
        item for item in objects
        if any("item.txt" in part for part in item.get("ancestry", []))
    ]
    claims.check(
        "receipt-nested-extraction",
        "receipt records the extracted nested archive member alongside the originals",
        bool(extracted)
        and all(item.get("coverage") == "complete_configured_inspection" for item in objects)
        and (receipt.get("derived") or {}).get("status") == "verified",
        {
            "object_count": len(objects),
            "extracted": [
                {"relpath": item.get("relpath"), "ancestry": item.get("ancestry"),
                 "coverage": item.get("coverage")}
                for item in extracted
            ],
            "derived_status": (receipt.get("derived") or {}).get("status"),
        },
    )

    h.tmux.send_keys(op, "o")
    objects_screen = h.tmux.wait(
        op, [f"objects of job {job_id}", "nested.zip", "item.txt"], timeout=15, label="objects screen"
    )
    h.save_screen(op, "operator-09-objects.txt")
    h.tmux.send_keys(op, "d")
    detail_screen = h.tmux.wait(op, ["sha256"], timeout=10, label="object detail")
    h.save_screen(op, "operator-10-objects-detail.txt")
    claims.check(
        "objects-screen",
        "operator object tree view shows the original archive and the extracted member detail",
        "nested.zip" in objects_screen
        and "item.txt" in objects_screen
        and "sha256" in detail_screen,
        {
            "screen_lines": [line for line in objects_screen.splitlines() if "item.txt" in line or "nested.zip" in line],
            "detail_shown": "sha256" in detail_screen,
        },
    )

    intake_evidence = (receipt.get("intake") or {}).get("device_allowlist_requests") or []
    claims.check(
        "receipt-no-device-grants",
        "receipt records no media grant for this local-intake job",
        (receipt.get("intake") or {}).get("device_grants") == [],
        (receipt.get("intake") or {}).get("device_grants"),
    )
    ev = intake_evidence[0] if len(intake_evidence) == 1 else {}
    ev_decision = ev.get("decision") or {}
    claims.check(
        "receipt-allowlist-evidence",
        "receipt intake evidence carries the request policy/key digests, device evidence and imported decision",
        len(intake_evidence) == 1
        and ev.get("id") == request_id
        and ev.get("job") == job_id
        and ev.get("state") == "imported"
        and ev.get("policy_sha256") == trust_sha
        and ev.get("approver_key_sha256") == pinned_key_sha
        and (ev.get("evidence") or {}).get("via_port") == "1-2"
        and (ev.get("evidence") or {}).get("block_device") is None
        and ev_decision.get("allowlist_sha256") == digest
        and ev_decision.get("signature_hex") == signature.hex()
        and ev_decision.get("policy_id") == usb.POLICY
        and ev_decision.get("approver") == usb.APPROVER
        and ev_decision.get("key_sha256") == pinned_key_sha
        and ev_decision.get("entries") == 1
        and ev_decision.get("imported_by_uid") == uid
        and isinstance(ev_decision.get("entries"), int)
        and "allowlist_bytes" not in ev_decision,
        {
            "count": len(intake_evidence),
            "id": ev.get("id"),
            "state": ev.get("state"),
            "policy_sha256": ev.get("policy_sha256"),
            "approver_key_sha256": ev.get("approver_key_sha256"),
            "evidence": ev.get("evidence"),
            "decision": ev_decision,
        },
    )

    # --- Ledger rows ----------------------------------------------------------
    ledger = dump_ledger(ledger_db, evidence)
    jobs = ledger["jobs"]
    job_row = jobs[0] if len(jobs) == 1 else {}
    claims.check(
        "ledger-job",
        "ledger stores the terminal job row with reported coverage and disposition",
        job_row.get("job") == job_id
        and job_row.get("processing") == "reported"
        and job_row.get("coverage") == "complete_configured_inspection"
        and job_row.get("disposition") == "awaiting_authorization"
        and job_row.get("done") == job_row.get("total")
        and (job_row.get("total") or 0) > 0,
        job_row,
    )
    job_files = ledger["job_files"]
    claims.check(
        "ledger-job-files",
        "ledger stores the exact staged original digests",
        {row["name"]: row["sha256"] for row in job_files} == source_hashes,
        [{"name": row["name"], "sha256": row["sha256"]} for row in job_files],
    )
    ledger_objects = ledger["objects"]
    ledger_extracted = [
        row for row in ledger_objects
        if "item.txt" in row.get("ancestry", "")
    ]
    claims.check(
        "ledger-objects",
        "ledger stores original and derived object rows with complete coverage and no detections",
        bool(ledger_extracted)
        and any(row["sha256"] == source_hashes["nested.zip"] for row in ledger_objects)
        and any(row["sha256"] == source_hashes["notes.txt"] for row in ledger_objects)
        and all(row["coverage"] == "complete_configured_inspection" for row in ledger_objects)
        and all(row["detection"] == 0 for row in ledger_objects),
        {
            "count": len(ledger_objects),
            "extracted": [{"ancestry": row["ancestry"], "coverage": row["coverage"]}
                          for row in ledger_extracted],
            "detections": sum(row["detection"] for row in ledger_objects),
        },
    )
    scan_row = ledger["job_scan"][0] if len(ledger["job_scan"]) == 1 else {}
    claims.check(
        "ledger-scan-decision",
        "ledger stores the fresh scan decision with captured effective config",
        scan_row.get("job") == job_id
        and scan_row.get("decision") == "fresh"
        and scan_row.get("reasons") == "[]"
        and (scan_row.get("effective") or ""),
        {"decision": scan_row.get("decision"), "reasons": scan_row.get("reasons"),
         "effective": scan_row.get("effective")},
    )
    allow_rows = ledger["device_allowlist_requests"]
    decisions = ledger["device_allowlist_decisions"]
    claims.check(
        "ledger-allowlist-rows",
        "ledger stores one request and one exact-byte decision row with digests, signer and uid",
        len(allow_rows) == 1
        and allow_rows[0]["id"] == request_id
        and allow_rows[0]["job"] == job_id
        and hashlib.sha256(allow_rows[0]["request_bytes"].encode()).hexdigest()
        == allow_rows[0]["request_sha256"]
        and len(decisions) == 1
        and decisions[0]["request_id"] == request_id
        and decisions[0]["allowlist_sha256"] == digest
        and decisions[0]["allowlist_bytes"] == body.decode()
        and decisions[0]["signature_hex"] == signature.hex()
        and decisions[0]["policy_id"] == usb.POLICY
        and decisions[0]["approver"] == usb.APPROVER
        and decisions[0]["key_sha256"] == pinned_key_sha
        and decisions[0]["entries"] == 1
        and decisions[0]["imported_by_uid"] == uid,
        {
            "requests": len(allow_rows),
            "decisions": len(decisions),
            "allowlist_sha256": decisions[0]["allowlist_sha256"] if decisions else None,
            "imported_by_uid": decisions[0]["imported_by_uid"] if decisions else None,
        },
    )
    claims.check(
        "ledger-no-device-grants",
        "ledger device_grants remains empty: capture and import mounted nothing",
        ledger["device_grants"] == [],
        ledger["device_grants"],
    )

    after_screen = h.save_screen(ap, "approver-02-queue-after-decision.txt")
    claims.check(
        "approver-console-still-up",
        "approver console stays connected after the allowlist decision (single-account dev queue is empty)",
        "PORTSTAMP / APPROVER CONSOLE" in after_screen
        and "pending waiver requests" in after_screen,
        after_screen.splitlines()[:5],
    )

    h.tmux.send_keys(ap, "q")
    approver_exit = h.tmux.wait_dead(ap)
    recorder.record_exit(
        "approver-tui", f"portstamp-tui --socket {h.daemon.socket} --approver-key {h.keys.signing}",
        approver_exit, note=f"tmux pane {ap}",
    )
    claims.check(
        "approver-tui-exit",
        "approver TUI exits cleanly on q",
        approver_exit == 0,
        approver_exit,
    )
    h.tmux.send_keys(op, "q")
    operator_exit = h.tmux.wait_dead(op)
    recorder.record_exit(
        "operator-tui", f"portstamp-tui --socket {h.daemon.socket}", operator_exit,
        note=f"tmux pane {op}",
    )
    claims.check(
        "operator-tui-exit",
        "operator TUI exits cleanly on q",
        operator_exit == 0,
        operator_exit,
    )


def prepare_evidence_dir(root, requested):
    if requested:
        evidence = Path(requested).resolve()
    else:
        stamp = time.strftime("%Y%m%d-%H%M%S", time.gmtime())
        evidence = root / "artifacts" / "verify-portstamp" / f"{stamp}-{os.getpid()}"
    evidence.mkdir(parents=True, exist_ok=True)
    return evidence


def write_environment(evidence, root):
    info = {
        "root": str(root),
        "uid": os.geteuid(),
        "PORTSTAMP_CLAMSCAN": os.environ.get("PORTSTAMP_CLAMSCAN", ""),
        "PORTSTAMP_CLAMD": os.environ.get("PORTSTAMP_CLAMD", ""),
        "PORTSTAMP_LIB_DIR": os.environ.get("PORTSTAMP_LIB_DIR", ""),
        "PATH": os.environ.get("PATH", ""),
    }
    (evidence / "environment.json").write_text(json.dumps(info, indent=2) + "\n", encoding="utf-8")


def cmd_doctor(args):
    root = Path(args.root).resolve()
    try:
        checks = check_prerequisites() + check_binaries(root)
    except Exception as error:
        print(f"DOCTOR FAILED: {error}", file=sys.stderr)
        return 1
    for item in checks:
        print(f"PASS [doctor] {item}")
    print("DOCTOR OK")
    return 0


def cmd_run(args):
    root = Path(args.root).resolve()
    evidence = prepare_evidence_dir(root, args.artifacts_dir)
    claims = Claims(evidence)
    recorder = Recorder(evidence)
    scratch = Path(tempfile.mkdtemp(prefix="portstamp-verify-"))
    workspace = None
    try:
        write_environment(evidence, root)
        doctor_checks = check_prerequisites()
        for item in doctor_checks:
            print(f"PASS [doctor] {item}", flush=True)
        (evidence / "doctor.txt").write_text(
            "\n".join(doctor_checks) + "\n", encoding="utf-8"
        )
        build_binaries(root, evidence, recorder)
        check_binaries(root)
        selftest = subprocess.run(
            ["bash", str(SKILL_DIR / "test_teardown.sh")],
            cwd=str(root),
            text=True,
            capture_output=True,
        )
        selftest_text = selftest.stdout + selftest.stderr
        (evidence / "teardown-selftest.txt").write_text(selftest_text, encoding="utf-8")
        recorder.record_exit(
            "teardown-selftest",
            "bash .agents/skills/verify-portstamp/test_teardown.sh",
            selftest.returncode,
            note="output in teardown-selftest.txt",
        )
        claims.check(
            "teardown-marker",
            "manual teardown rejects stale/mismatched owner markers before touching processes or paths",
            selftest.returncode == 0
            and "PASS: repeated teardown refuses stale record" in selftest.stdout,
            {"exit_code": selftest.returncode, "output": selftest_text.strip()},
        )
        usb, pipeline, jobd_client = load_helpers(root)
        workspace = Workspace(root, scratch, evidence, usb, pipeline, jobd_client)
        workspace.setup()
        drive(workspace, root, evidence, claims, recorder)
        claims.write()
        recorder.write()
        print(f"VERIFICATION PASSED: {evidence}", flush=True)
        return 0
    except BaseException as error:
        claims.write()
        recorder.write()
        failure = f"{type(error).__name__}: {error}\n\n{traceback.format_exc()}"
        (evidence / "failure.txt").write_text(failure, encoding="utf-8")
        print(f"VERIFICATION FAILED: {error}", file=sys.stderr, flush=True)
        print(f"Evidence preserved at {evidence}", file=sys.stderr, flush=True)
        return 1
    finally:
        if workspace is not None:
            workspace.close()
        shutil.rmtree(scratch, ignore_errors=True)


MARKER_DIR_NAME = ".verify-portstamp-owner"
MARKER_FILE_NAME = "nonce"


class TeardownRefused(RuntimeError):
    pass


def create_owner_marker(scratch):
    """Create the harness-owned child marker that proves a scratch path belongs to this launch."""
    marker_dir = scratch / MARKER_DIR_NAME
    marker_dir.mkdir(mode=0o700)
    nonce = os.urandom(32).hex()
    marker_file = marker_dir / MARKER_FILE_NAME
    marker_file.write_text(nonce + "\n", encoding="ascii")
    marker_file.chmod(0o600)
    return marker_dir, marker_file, nonce


def validate_owner_marker(info):
    """Refuse stale or mismatched teardown records before any process or path is touched."""
    try:
        scratch = Path(info["scratch"])
        marker_dir = Path(info["marker_dir"])
        marker_file = Path(info["marker_file"])
        nonce = info["marker_nonce"]
    except (KeyError, TypeError) as error:
        raise TeardownRefused(f"launch record is missing owner marker fields: {error}") from error
    if not (scratch.is_absolute() and marker_dir.is_absolute() and marker_file.is_absolute()):
        raise TeardownRefused("launch record owner marker paths must be absolute")
    if marker_dir != scratch / MARKER_DIR_NAME or marker_file != marker_dir / MARKER_FILE_NAME:
        raise TeardownRefused("launch record owner marker paths do not match the scratch child")
    if not isinstance(nonce, str) or not re.fullmatch(r"[0-9a-f]{64}", nonce):
        raise TeardownRefused("launch record owner marker nonce is malformed")
    uid = os.geteuid()
    for label, path, kind in (
        ("scratch", scratch, stat.S_ISDIR),
        ("owner marker directory", marker_dir, stat.S_ISDIR),
        ("owner marker file", marker_file, stat.S_ISREG),
    ):
        try:
            meta = os.lstat(path)
        except FileNotFoundError as error:
            raise TeardownRefused(
                f"{label} is missing at {path}; refusing stale teardown record"
            ) from error
        if not kind(meta.st_mode):
            raise TeardownRefused(
                f"{label} at {path} is not the expected harness-created object; refusing"
            )
        if meta.st_uid != uid:
            raise TeardownRefused(
                f"{label} at {path} is not owned by current uid {uid}; refusing"
            )
    meta = os.lstat(marker_file)
    if meta.st_size > 128:
        raise TeardownRefused(f"owner marker file {marker_file} is unexpectedly large; refusing")
    try:
        observed = marker_file.read_text(encoding="ascii")
    except (OSError, UnicodeDecodeError) as error:
        raise TeardownRefused(f"owner marker file {marker_file} is unreadable: {error}") from error
    if observed != nonce + "\n":
        raise TeardownRefused(
            f"owner marker nonce mismatch at {marker_file}; refusing stale or mismatched teardown record"
        )
    return scratch, marker_dir, marker_file, nonce


def cmd_launch(args):
    root = Path(args.root).resolve()
    evidence = prepare_evidence_dir(root, args.artifacts_dir)
    check_binaries(root)
    check_prerequisites()
    if args.workspace:
        scratch = Path(args.workspace).resolve()
        if scratch.exists() and any(scratch.iterdir()):
            raise SystemExit(f"workspace must be empty: {scratch}")
        scratch.mkdir(parents=True, exist_ok=True)
    else:
        scratch = Path(tempfile.mkdtemp(prefix="portstamp-launch-"))
    workspace = None
    try:
        marker_dir, marker_file, nonce = create_owner_marker(scratch)
        write_environment(evidence, root)
        usb, pipeline, jobd_client = load_helpers(root)
        if args.capacity_hold and not args.root_folders:
            raise SystemExit("--capacity-hold requires --root-folders")
        workspace = Workspace(
            root, scratch, evidence, usb, pipeline, jobd_client,
            root_folders=args.root_folders, capacity_hold=args.capacity_hold,
        )
        workspace.setup()
    except BaseException:
        if workspace is not None:
            workspace.close()
        shutil.rmtree(scratch, ignore_errors=True)
        raise
    info = workspace.launch_record()
    info.update(
        {
            "marker_dir": str(marker_dir),
            "marker_file": str(marker_file),
            "marker_nonce": nonce,
        }
    )
    (evidence / "launch.json").write_text(json.dumps(info, indent=2) + "\n", encoding="utf-8")
    print(f"SCRATCH: {scratch}")
    print(f"WORKSPACE: {workspace.ws}")
    print(f"EVIDENCE: {evidence}")
    print(f"SOCKET: {workspace.daemon.socket}")
    print(f"OPERATOR_PANE: {workspace.operator} ({workspace.tmux.sizes[workspace.operator]})")
    print(f"APPROVER_PANE: {workspace.approver} ({workspace.tmux.sizes[workspace.approver]})")
    print(f"TMUX: TMUX_TMPDIR={workspace.tmux.tmpdir} tmux -L {workspace.tmux.socket_name}")
    print(
        "TEARDOWN: bash "
        + shlex.quote(str(SKILL_DIR / "teardown.sh"))
        + " --evidence "
        + shlex.quote(str(evidence))
    )
    return 0


def process_alive(pid):
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def group_alive(pgid):
    try:
        os.killpg(pgid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def stop_pid(pid, pgid):
    """Stop a harness-launched process group without reading another process's procfs.

    Each harness child is launched with setsid() so its pid, process-group id and session id
    are the same value recorded in launch.json. Liveness uses kill(pid, 0) and the group is
    signalled only when the live pid still reports that recorded group and session.
    """
    if not process_alive(pid):
        return
    try:
        if os.getpgid(pid) != pgid or os.getsid(pid) != pgid:
            return
    except (ProcessLookupError, PermissionError):
        return
    try:
        os.killpg(pgid, signal.SIGTERM)
    except ProcessLookupError:
        return
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline and group_alive(pgid):
        time.sleep(0.05)
    if group_alive(pgid):
        try:
            os.killpg(pgid, signal.SIGKILL)
        except ProcessLookupError:
            pass


def validate_process_records(info):
    """Validate the harness-launched process-group records before touching anything."""
    processes = []
    for pid_key, pgid_key, started_key, binary in (
        ("jobd_pid", "jobd_pgid", "jobd_started_unix", "portstamp-jobd"),
        ("mediad_pid", "mediad_pgid", "mediad_started_unix", "portstamp-mediad"),
    ):
        pid = info.get(pid_key)
        if not pid:
            continue
        pgid = info.get(pgid_key)
        started = info.get(started_key)
        if (
            not isinstance(pid, int)
            or pid <= 0
            or not isinstance(pgid, int)
            or pgid != pid
            or not isinstance(started, (int, float))
            or started <= 0
            or started > time.time() + 60
        ):
            raise TeardownRefused(
                f"launch record has invalid process identity for {pid_key} ({binary})"
            )
        processes.append((pid, pgid))
    return processes


def cmd_teardown(args):
    evidence = Path(args.evidence).resolve()
    launch_file = evidence / "launch.json"
    if not launch_file.is_file():
        raise SystemExit(f"no launch.json in {evidence}")
    try:
        info = json.loads(launch_file.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise SystemExit(f"TEARDOWN REFUSED: unreadable launch record: {error}") from error
    try:
        scratch, marker_dir, marker_file, nonce = validate_owner_marker(info)
        processes = validate_process_records(info)
    except TeardownRefused as error:
        raise SystemExit(f"TEARDOWN REFUSED: {error}") from error
    tmux_base = ["tmux", "-L", info["tmux_socket"], "-f", "/dev/null"]
    tmux_env = dict(os.environ, TMUX_TMPDIR=info["tmux_tmpdir"])
    prepare_tmux_socket(info["tmux_tmpdir"], info["tmux_socket"])
    try:
        subprocess.run(
            [*tmux_base, "kill-server"],
            capture_output=True,
            env=tmux_env,
            check=False,
            timeout=15,
        )
    except subprocess.TimeoutExpired:
        pass
    for pid, pgid in processes:
        stop_pid(pid, pgid)
    workspace = info["workspace"]
    ws = Path(workspace)
    for source, name in (
        (ws / "jobd.log", "jobd.log"),
        (Path(info["mediad_log"]), "mediad.log"),
        (Path(info["usbguard_log"]), "usbguard-calls.log"),
    ):
        if source.exists():
            shutil.copy2(source, evidence / name)
    ledger = ws / "state" / "ledger.sqlite3"
    if ledger.exists():
        snapshot_sqlite(ledger, evidence / "ledger.sqlite3")
    receipts = ws / "state" / "receipts"
    if receipts.exists():
        target = evidence / "receipts"
        target.mkdir(exist_ok=True)
        for item in receipts.iterdir():
            if item.is_file():
                shutil.copy2(item, target / item.name)
    shutil.rmtree(scratch, ignore_errors=False)
    (evidence / "teardown.json").write_text(
        json.dumps(
            {
                "workspace": workspace,
                "removed": str(scratch),
                "marker_file": str(marker_file),
                "marker_nonce_sha256": hashlib.sha256(nonce.encode("ascii")).hexdigest(),
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    print(f"TEARDOWN COMPLETE: scratch removed; evidence preserved at {evidence}")
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", default=str(DEFAULT_ROOT), help="portstamp repository root")
    sub = parser.add_subparsers(dest="command", required=True)
    doctor = sub.add_parser("doctor", help="read-only prerequisite check")
    doctor.set_defaults(func=cmd_doctor)
    run = sub.add_parser("run", help="build, launch, drive the happy path and clean up")
    run.add_argument("--artifacts-dir", help="evidence directory (default artifacts/verify-portstamp/...)")
    run.set_defaults(func=cmd_run)
    launch = sub.add_parser("launch", help="launch jobd, mediad and both TUI panes for manual driving")
    launch.add_argument("--workspace", help="scratch workspace path (must be empty)")
    launch.add_argument("--artifacts-dir", help="evidence directory")
    launch.add_argument("--root-folders", action="store_true",
                        help="use root-folder intake fixtures and --intake-mode root-folders")
    launch.add_argument("--capacity-hold", action="store_true",
                        help="with --root-folders, force the first child held at the capacity gate")
    launch.set_defaults(func=cmd_launch)
    teardown = sub.add_parser("teardown", help="stop a launched instance and preserve evidence")
    teardown.add_argument("--evidence", required=True, help="evidence directory holding launch.json")
    teardown.set_defaults(func=cmd_teardown)
    args = parser.parse_args()
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
