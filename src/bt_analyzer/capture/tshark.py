"""TShark integration: discovery, interface/field enumeration, streaming JSON decode, live capture.

All subprocess calls use argument arrays (never a shell string). ``Runner``/``PopenFactory`` are
injected so tests can run without Wireshark installed.
"""

from __future__ import annotations

import json
import logging
import os
import platform
import re
import shutil
import subprocess
import threading
import time
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import IO, Any, Protocol

from bt_analyzer.capture.base import Emit, ThreadedBackend

log = logging.getLogger(__name__)

Runner = Callable[[list[str], float], "subprocess.CompletedProcess[str]"]


class PopenLike(Protocol):
    stdout: IO[bytes] | None
    stderr: IO[bytes] | None
    returncode: int | None

    def poll(self) -> int | None: ...
    def wait(self, timeout: float | None = None) -> int: ...
    def terminate(self) -> None: ...
    def kill(self) -> None: ...


PopenFactory = Callable[[list[str]], PopenLike]


def default_runner(args: list[str], timeout: float) -> subprocess.CompletedProcess[str]:
    return subprocess.run(args, capture_output=True, text=True, timeout=timeout, check=False)


def default_popen(args: list[str]) -> PopenLike:
    return subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE)  # noqa: S603


# Fields the TShark normalizer relies on. ``verify_fields`` checks them against ``tshark -G fields``.
REQUIRED_FIELDS = [
    "frame.number",
    "frame.time_epoch",
    "frame.len",
    "frame.cap_len",
    "frame.protocols",
    "hci_h4.type",
    "hci_h4.direction",
    "bthci_acl.chandle",
    "btl2cap.cid",
    "btatt.opcode",
    "btatt.handle",
    "btatt.value",
]

_MAC_CANDIDATES = [
    "/Applications/Wireshark.app/Contents/MacOS/tshark",
    "/opt/homebrew/bin/tshark",
    "/usr/local/bin/tshark",
]
_WIN_CANDIDATES = [r"C:\Program Files\Wireshark\tshark.exe", r"C:\Program Files (x86)\Wireshark\tshark.exe"]


def find_tshark(explicit: str | None = None) -> str | None:
    if explicit:
        return explicit if Path(explicit).exists() else None
    env = os.environ.get("BT_ANALYZER_TSHARK")
    if env and Path(env).exists():
        return env
    found = shutil.which("tshark")
    if found:
        return found
    cands = _MAC_CANDIDATES if platform.system() == "Darwin" else _WIN_CANDIDATES if os.name == "nt" else []
    return next((c for c in cands if Path(c).exists()), None)


@dataclass
class TsharkInterface:
    number: str
    name: str
    description: str

    @property
    def looks_bluetooth(self) -> bool:
        text = f"{self.name} {self.description}".lower()
        return any(k in text for k in ("bluetooth", "hci", "btle", "bluetooth-monitor", "packetlogger"))


def tshark_version(tshark: str, runner: Runner = default_runner) -> str:
    cp = runner([tshark, "--version"], 15)
    if cp.returncode != 0:
        raise RuntimeError(f"tshark --version failed: {cp.stderr.strip()}")
    return cp.stdout.splitlines()[0].strip() if cp.stdout else "unknown"


def parse_version_tuple(version_line: str) -> tuple[int, ...]:
    m = re.search(r"(\d+)\.(\d+)\.(\d+)", version_line)
    return tuple(int(x) for x in m.groups()) if m else ()


def list_interfaces(tshark: str, runner: Runner = default_runner) -> tuple[list[TsharkInterface], str]:
    """Enumerate interfaces with ``tshark -D``. Returns (interfaces, stderr)."""
    cp = runner([tshark, "-D"], 30)
    ifaces = []
    for line in cp.stdout.splitlines():
        m = re.match(r"\s*(\d+)\.\s+(\S+)(?:\s+\((.*)\))?", line)
        if m:
            ifaces.append(TsharkInterface(m.group(1), m.group(2), m.group(3) or ""))
    return ifaces, cp.stderr.strip()


def list_fields(tshark: str, runner: Runner = default_runner, prefixes: tuple[str, ...] = ()) -> set[str]:
    cp = runner([tshark, "-G", "fields"], 120)
    if cp.returncode != 0:
        raise RuntimeError(f"tshark -G fields failed: {cp.stderr.strip()}")
    names = set()
    for line in cp.stdout.splitlines():
        parts = line.split("\t")
        if len(parts) >= 3 and parts[0] == "F" and (not prefixes or parts[2].startswith(prefixes)):
            names.add(parts[2])
    return names


def verify_fields(tshark: str, runner: Runner = default_runner, required: list[str] | None = None) -> list[str]:
    """Return the required field names that this TShark build does NOT know."""
    req = required or REQUIRED_FIELDS
    prefixes = tuple(sorted({f.split(".")[0] + "." for f in req}))
    known = list_fields(tshark, runner, prefixes)
    return [f for f in req if f not in known]


def check_readable(tshark: str, path: str, runner: Runner = default_runner) -> tuple[bool, str]:
    """Ask TShark to read the first packets of ``path`` (validates format support, e.g. .pklg)."""
    cp = runner([tshark, "-r", str(path), "-c", "5", "-T", "json"], 60)
    if cp.returncode != 0:
        return False, cp.stderr.strip() or f"exit code {cp.returncode}"
    try:
        json.loads(cp.stdout or "[]")
    except json.JSONDecodeError as exc:
        return False, f"unparseable JSON from tshark: {exc}"
    return True, ""


# ----------------------------------------------------------------------------- streaming JSON
class JsonArrayStream:
    """Incrementally split a top-level JSON array of objects (``tshark -T json`` output)."""

    def __init__(self) -> None:
        self._buf = ""
        self._pos = 0
        self._started = False
        self._depth = 0
        self._in_str = False
        self._esc = False
        self._obj_start = -1

    def feed(self, text: str) -> list[dict[str, Any]]:
        self._buf += text
        out: list[dict[str, Any]] = []
        buf = self._buf
        i = self._pos
        while i < len(buf):
            c = buf[i]
            if self._in_str:
                if self._esc:
                    self._esc = False
                elif c == "\\":
                    self._esc = True
                elif c == '"':
                    self._in_str = False
            elif c == '"':
                self._in_str = True
            elif c in "{[":
                if not self._started:
                    if c == "[":
                        self._started = True
                        self._depth = 1
                    i += 1
                    continue
                if self._depth == 1 and c == "{":
                    self._obj_start = i
                self._depth += 1
            elif c in "}]":
                self._depth -= 1
                if self._depth == 1 and c == "}" and self._obj_start >= 0:
                    out.append(json.loads(buf[self._obj_start : i + 1]))
                    self._obj_start = -1
            i += 1
        # trim consumed text
        keep_from = self._obj_start if self._obj_start >= 0 else i
        self._buf = buf[keep_from:]
        self._pos = i - keep_from
        if self._obj_start >= 0:
            self._obj_start = 0
        return out


def tshark_decode_args(tshark: str, path: str, raw: bool = True) -> list[str]:
    args = [tshark, "-r", str(path), "-T", "json", "--no-duplicate-keys"]
    if raw:
        args.append("-x")
    return args


def stream_tshark_json(
    tshark: str,
    path: str,
    popen: PopenFactory = default_popen,
    stop: threading.Event | None = None,
    chunk_size: int = 1 << 16,
) -> Iterator[dict[str, Any]]:
    """Run ``tshark -r FILE -T json -x`` and yield each packet object as it is produced."""
    proc = popen(tshark_decode_args(tshark, path))
    assert proc.stdout is not None
    parser = JsonArrayStream()
    try:
        while True:
            if stop is not None and stop.is_set():
                break
            chunk = proc.stdout.read1(chunk_size) if hasattr(proc.stdout, "read1") else proc.stdout.read(chunk_size)
            if not chunk:
                break
            yield from parser.feed(chunk.decode("utf-8", "replace"))
    finally:
        _terminate(proc)
    if proc.returncode not in (0, None) and not (stop and stop.is_set()):
        err = proc.stderr.read().decode("utf-8", "replace") if proc.stderr else ""
        raise RuntimeError(f"tshark exited with {proc.returncode}: {err.strip()}")


def _terminate(proc: PopenLike, timeout: float = 3.0) -> None:
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout)


# ----------------------------------------------------------------------------- live capture
class SubprocessTailBackend(ThreadedBackend):
    """Run a capture tool that writes a file, and tail-decode that file while it grows.

    The original capture file is kept (never modified) even when the tool fails.
    """

    name = "subprocess-tail"

    def __init__(
        self,
        args: list[str],
        capture_path: str | Path,
        source_label: str,
        popen: PopenFactory = default_popen,
        poll_interval: float = 0.1,
        startup_timeout: float = 10.0,
        queue_size: int = 20_000,
    ) -> None:
        super().__init__(queue_size=queue_size, overflow="drop")
        self.args = args
        self.capture_path = Path(capture_path)
        self.source_label = source_label
        self._popen = popen
        self._poll = poll_interval
        self._startup_timeout = startup_timeout
        self._status.capture_path = str(self.capture_path)

    def _run(self, emit: Emit, stop: threading.Event) -> None:
        from bt_analyzer.capture.fileformats import FormatError, detect_format, make_reader
        from bt_analyzer.protocol.hci import HciDecoder

        self.capture_path.parent.mkdir(parents=True, exist_ok=True)
        log.info("starting %s", self.args)
        proc = self._popen(self.args)
        decoder = HciDecoder(self.source_label)
        reader = None
        rid = 0
        t0 = time.monotonic()
        fh = None
        try:
            while True:
                exited = proc.poll() is not None
                if fh is None and self.capture_path.exists() and self.capture_path.stat().st_size >= 24:
                    fh = open(self.capture_path, "rb")  # noqa: SIM115 - closed in finally
                if fh is not None:
                    chunk = fh.read(1 << 16)
                    if chunk:
                        if reader is None:
                            try:
                                reader = make_reader(detect_format(chunk))
                            except FormatError as exc:
                                raise RuntimeError(f"capture file not recognised: {exc}") from exc
                        for frame in reader.feed(chunk):
                            rid += 1
                            if not emit(decoder.decode(frame, rid)):
                                break
                        continue
                if stop.is_set():
                    break
                if exited:
                    err = proc.stderr.read().decode("utf-8", "replace").strip() if proc.stderr else ""
                    if proc.returncode != 0:
                        raise RuntimeError(f"{self.args[0]} exited with code {proc.returncode}: {err or 'no stderr'}")
                    break
                if fh is None and time.monotonic() - t0 > self._startup_timeout:
                    self._warn(f"no capture data written to {self.capture_path} after {self._startup_timeout:.0f}s")
                    t0 = float("inf")
                time.sleep(self._poll)
        finally:
            _terminate(proc)
            if fh is not None:
                # read whatever was flushed on exit
                rest = fh.read()
                if rest and reader is not None:
                    for frame in reader.feed(rest):
                        rid += 1
                        emit(decoder.decode(frame, rid))
                fh.close()
            if reader is not None:
                for w in reader.close():
                    self._warn(w)


def tshark_live_backend(
    tshark: str, interface: str, out_path: str | Path, popen: PopenFactory = default_popen
) -> SubprocessTailBackend:
    """Live capture on an *enumerated* TShark interface, written as pcapng and tail-decoded.

    Unverified on this build unless the probe reports a Bluetooth interface and a test run succeeded.
    """
    args = [tshark, "-i", interface, "-w", str(out_path), "-F", "pcapng", "-q"]
    b = SubprocessTailBackend(args, out_path, f"tshark-live:{interface}", popen=popen)
    b.name = "tshark-live"
    return b
