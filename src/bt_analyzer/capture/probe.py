"""Phase 0 capability probe: report what this machine can actually capture/decode.

Nothing here elevates privileges or installs tools. Every check reports its evidence; anything
not demonstrated on this host is reported as unverified.
"""

from __future__ import annotations

import os
import platform
import shutil
import subprocess
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path

from bt_analyzer.capture.bleak import bleak_available
from bt_analyzer.capture.tshark import (
    Runner,
    default_runner,
    find_tshark,
    list_interfaces,
    tshark_version,
    verify_fields,
)


@dataclass
class Check:
    name: str
    ok: bool
    detail: str
    action: str = ""  # what the user can do if not ok


@dataclass
class ProbeReport:
    os: str
    os_release: str
    machine: str
    python: str
    is_admin: bool | None
    tshark_path: str | None = None
    tshark_version: str | None = None
    tshark_interfaces: list[dict[str, str]] = field(default_factory=list)
    bluetooth_interfaces: list[str] = field(default_factory=list)
    missing_tshark_fields: list[str] = field(default_factory=list)
    checks: list[Check] = field(default_factory=list)
    capabilities: dict[str, str] = field(default_factory=dict)  # feature -> "available"/"unavailable"/"unverified"

    def to_dict(self) -> dict:
        return asdict(self)


def _is_admin() -> bool | None:
    if hasattr(os, "geteuid"):
        return os.geteuid() == 0
    try:
        import ctypes

        return bool(ctypes.windll.shell32.IsUserAnAdmin())  # type: ignore[attr-defined]
    except Exception:  # noqa: BLE001
        return None


def _module_ok(name: str) -> tuple[bool, str]:
    try:
        mod = __import__(name)
        return True, getattr(mod, "__version__", "") or "installed"
    except Exception as exc:  # noqa: BLE001
        return False, str(exc)


def run_probe(runner: Runner = default_runner, tshark: str | None = None, check_fields: bool = True) -> ProbeReport:
    system = platform.system()
    rep = ProbeReport(
        os=system,
        os_release=platform.release(),
        machine=platform.machine(),
        python=sys.version.split()[0],
        is_admin=_is_admin(),
    )
    caps = rep.capabilities
    caps["offline_import_builtin"] = "available"  # pure Python, always present

    # ---- Python modules
    for mod, feature in (("numpy", "analysis"), ("scipy", "pdm"), ("PySide6", "gui"), ("pyqtgraph", "gui_plots")):
        ok, detail = _module_ok(mod)
        rep.checks.append(Check(f"python module {mod}", ok, detail, "" if ok else f"pip install '{mod}'"))
        if feature in ("gui", "gui_plots"):
            caps[feature] = "available" if ok else "unavailable"
    bleak_ok, why = bleak_available()
    rep.checks.append(Check("python module bleak", bleak_ok, why or "installed", "" if bleak_ok else "pip install 'bt-analyzer[ble]'"))

    # ---- TShark
    ts = find_tshark(tshark)
    rep.tshark_path = ts
    if not ts:
        hint = {
            "Darwin": "Install Wireshark (https://www.wireshark.org or `brew install --cask wireshark`), or set BT_ANALYZER_TSHARK",
            "Linux": "Install tshark (e.g. `sudo apt install tshark`) and add yourself to the wireshark group",
            "Windows": "Install Wireshark including TShark, or set BT_ANALYZER_TSHARK",
        }.get(system, "Install TShark")
        rep.checks.append(Check("tshark", False, "tshark not found on PATH or standard locations", hint))
        caps["offline_import_tshark"] = "unavailable"
        caps["live_tshark"] = "unavailable"
    else:
        try:
            rep.tshark_version = tshark_version(ts, runner)
            rep.checks.append(Check("tshark", True, f"{ts}: {rep.tshark_version}"))
            caps["offline_import_tshark"] = "available"
        except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
            rep.checks.append(Check("tshark", False, f"{ts} failed to run: {exc}", "Check the Wireshark installation"))
            caps["offline_import_tshark"] = "unavailable"
            ts = None
    if ts:
        try:
            ifaces, err = list_interfaces(ts, runner)
            rep.tshark_interfaces = [{"number": i.number, "name": i.name, "description": i.description} for i in ifaces]
            rep.bluetooth_interfaces = [i.name for i in ifaces if i.looks_bluetooth]
            if not ifaces:
                rep.checks.append(
                    Check("tshark -D", False, err or "no interfaces listed", "Capture permissions may be missing (dumpcap/ChmodBPF/wireshark group)")
                )
            else:
                rep.checks.append(Check("tshark -D", True, f"{len(ifaces)} interfaces, Bluetooth-like: {rep.bluetooth_interfaces or 'none'}"))
            caps["live_tshark"] = "unverified" if rep.bluetooth_interfaces else "unavailable"
        except (OSError, subprocess.SubprocessError) as exc:
            rep.checks.append(Check("tshark -D", False, str(exc)))
            caps["live_tshark"] = "unavailable"
        if check_fields:
            try:
                rep.missing_tshark_fields = verify_fields(ts, runner)
                rep.checks.append(
                    Check(
                        "tshark dissector fields",
                        not rep.missing_tshark_fields,
                        "all required fields present" if not rep.missing_tshark_fields else f"missing: {rep.missing_tshark_fields}",
                        "" if not rep.missing_tshark_fields else "Normalization will fall back / leave these fields empty",
                    )
                )
            except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
                rep.checks.append(Check("tshark dissector fields", False, str(exc)))

    # ---- platform specific
    if system == "Linux":
        btmon = shutil.which("btmon")
        rep.checks.append(Check("btmon", bool(btmon), btmon or "not found", "" if btmon else "Install bluez (btmon)"))
        hci = sorted(p.name for p in Path("/sys/class/bluetooth").glob("hci*")) if Path("/sys/class/bluetooth").exists() else []
        rep.checks.append(Check("bluetooth controllers", bool(hci), ", ".join(hci) or "none in /sys/class/bluetooth"))
        if btmon and not rep.is_admin:
            rep.checks.append(
                Check("btmon privileges", False, "not running as root; btmon needs CAP_NET_RAW", "Run with sudo or grant capabilities yourself")
            )
        caps["live_btmon"] = "unverified" if btmon and hci else "unavailable"
        caps["offline_pklg"] = "available"
    elif system == "Darwin":
        pl = [p for p in ("/Applications/PacketLogger.app", "/Applications/Xcode.app/Contents/Applications/PacketLogger.app") if Path(p).exists()]
        rep.checks.append(
            Check(
                "PacketLogger",
                bool(pl),
                pl[0] if pl else "not found",
                "" if pl else "PacketLogger ships in Apple's 'Additional Tools for Xcode'; record a .pklg there and import it",
            )
        )
        caps["offline_pklg"] = "available"  # built-in reader; TShark readability checked per file
        caps["live_macos_hci"] = "unverified"
        rep.checks.append(
            Check(
                "macOS live HCI",
                False,
                "CoreBluetooth does not expose HCI traffic; live capture needs PacketLogger or a verified TShark interface",
                "Record with PacketLogger, then `bt_analyzer inspect file.pklg`",
            )
        )
    elif system == "Windows":
        caps["live_windows"] = "unverified"
        caps["offline_pklg"] = "available"
        rep.checks.append(
            Check(
                "Windows HCI",
                False,
                "Ordinary adapters do not expose raw HCI to applications; ETW logs may lack raw bytes",
                "Use offline import of a btsnoop/pcapng from another tool, or Bleak mode",
            )
        )
    caps["bleak_gatt"] = "unverified" if bleak_ok else "unavailable"
    return rep


def format_report(rep: ProbeReport) -> str:
    lines = [
        f"OS: {rep.os} {rep.os_release} ({rep.machine})  Python {rep.python}  admin={rep.is_admin}",
        f"TShark: {rep.tshark_path or 'not found'}  {rep.tshark_version or ''}".rstrip(),
        "",
        "Checks:",
    ]
    for c in rep.checks:
        mark = "OK " if c.ok else "-- "
        lines.append(f"  [{mark}] {c.name}: {c.detail}")
        if c.action and not c.ok:
            lines.append(f"         -> {c.action}")
    if rep.tshark_interfaces:
        lines.append("")
        lines.append("TShark interfaces (use the name, never a hardcoded number):")
        for i in rep.tshark_interfaces:
            lines.append(f"  {i['number']}. {i['name']} {i['description']}")
    lines.append("")
    lines.append("Capabilities (unverified = present but not demonstrated on this host):")
    for k, v in rep.capabilities.items():
        lines.append(f"  {k:24s} {v}")
    return "\n".join(lines)
