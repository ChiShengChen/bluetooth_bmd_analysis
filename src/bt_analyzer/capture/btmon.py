"""Linux BlueZ monitor capture via ``btmon -w FILE`` (btsnoop datalink 2001), tail-decoded.

Requires CAP_NET_RAW/root. This module never elevates privileges itself: run the analyzer
with the required privileges or grant capabilities explicitly. UNVERIFIED unless a probe on
the target Linux host reports btmon and a test capture succeeded.
"""

from __future__ import annotations

import shutil
from pathlib import Path

from bt_analyzer.capture.tshark import PopenFactory, SubprocessTailBackend, default_popen


def find_btmon() -> str | None:
    return shutil.which("btmon")


def btmon_backend(
    out_path: str | Path, btmon: str | None = None, index: int | None = None, popen: PopenFactory = default_popen
) -> SubprocessTailBackend:
    exe = btmon or find_btmon()
    if not exe:
        raise RuntimeError("btmon not found (install BlueZ utilities; Linux only)")
    args = [exe, "-w", str(out_path)]
    if index is not None:
        args += ["-i", f"hci{index}"]
    b = SubprocessTailBackend(args, out_path, f"btmon:{Path(out_path).name}", popen=popen)
    b.name = "btmon"
    return b
