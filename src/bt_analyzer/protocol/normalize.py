"""Normalize decoder output (TShark JSON or the built-in decoder) into ``PacketRecord``s."""

from __future__ import annotations

import logging
import os
import re
import threading
from collections.abc import Iterator
from datetime import datetime
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any

from bt_analyzer.capture.fileformats import detect_format, iter_frames
from bt_analyzer.capture.tshark import PopenFactory, default_popen, find_tshark, stream_tshark_json
from bt_analyzer.models import DecodedField, DecodedLayer, Direction, PacketRecord
from bt_analyzer.protocol.hci import HciDecoder

log = logging.getLogger(__name__)

PROTOCOL_NAMES = {
    "btatt": "ATT",
    "btgatt": "ATT",
    "btl2cap": "L2CAP",
    "btsmp": "SMP",
    "bthci_evt": "HCI_EVT",
    "bthci_cmd": "HCI_CMD",
    "bthci_acl": "HCI_ACL",
    "bthci_sco": "HCI_SCO",
    "bthci_iso": "HCI_ISO",
    "btle_rf": "LE_RF",
    "hci_mon": "META",
    "packetlogger": "META",
}
_HELPER_DISSECTORS = frozenset({"btcommon"})
_MAC_RE = re.compile(r"^[0-9A-Fa-f]{2}(:[0-9A-Fa-f]{2}){5}$")
_PKLG_DIRECTION = {0x00: Direction.TX, 0x01: Direction.RX, 0x02: Direction.TX, 0x03: Direction.RX, 0x08: Direction.TX, 0x09: Direction.RX}
_MON_DIRECTION = {2: Direction.TX, 3: Direction.RX, 4: Direction.TX, 5: Direction.RX, 6: Direction.TX, 7: Direction.RX, 18: Direction.TX, 19: Direction.RX}


# ----------------------------------------------------------------------------- helpers
def _flatten(layers: dict[str, Any]) -> dict[str, Any]:
    """Map every dotted field name to its (first) value, searching nested trees."""
    flat: dict[str, Any] = {}

    def walk(d: dict[str, Any]) -> None:
        for k, v in d.items():
            if isinstance(v, dict):
                walk(v)
            elif isinstance(v, list) and v and isinstance(v[0], dict):
                for item in v:
                    walk(item)
            else:
                flat.setdefault(k, v)

    walk(layers)
    return flat


def _first(v: Any) -> Any:
    return v[0] if isinstance(v, list) and v and not isinstance(v[0], (int, float)) else v


def _int(v: Any) -> int | None:
    v = _first(v)
    if v is None:
        return None
    try:
        s = str(v)
        return int(s, 16) if s.lower().startswith("0x") else int(s)
    except ValueError:
        return None


def _hex_bytes(v: Any) -> bytes | None:
    v = _first(v)
    if v is None:
        return None
    s = str(v).replace(":", "").replace(" ", "")
    try:
        return bytes.fromhex(s)
    except ValueError:
        return None


def parse_epoch_ns(value: Any) -> int | None:
    """TShark prints ``frame.time_epoch`` as seconds ('1700000000.123456789') or, in newer releases, ISO 8601."""
    v = _first(value)
    if v is None:
        return None
    s = str(v).strip()
    try:
        return int(Decimal(s) * 1_000_000_000)
    except InvalidOperation:
        pass
    m = re.match(r"(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d+))?(Z|[+-]\d{2}:?\d{2})?", s)
    if not m:
        return None
    tz = m.group(3) or "Z"
    tz = "+00:00" if tz == "Z" else tz
    base = datetime.fromisoformat(m.group(1) + tz)
    frac = (m.group(2) or "0")[:9].ljust(9, "0")
    return int(base.timestamp()) * 1_000_000_000 + int(frac)


def _raw_info(layers: dict[str, Any], key: str) -> tuple[int | None, int | None]:
    raw = layers.get(key + "_raw")
    if isinstance(raw, list) and raw and isinstance(raw[0], list):
        raw = raw[0]
    if isinstance(raw, list) and len(raw) >= 3 and isinstance(raw[1], int):
        return raw[1], raw[2]
    return None, None


def _fields_from(d: dict[str, Any]) -> list[DecodedField]:
    out = []
    for k, v in d.items():
        if k.endswith("_raw"):
            continue
        off, ln = _raw_info(d, k)
        if isinstance(v, dict):
            out.append(DecodedField(k, "", off, ln, _fields_from(v)))
        elif isinstance(v, list) and v and isinstance(v[0], dict):
            out.append(DecodedField(k, f"[{len(v)}]", off, ln, [DecodedField(f"{k}[{i}]", "", None, None, _fields_from(x)) for i, x in enumerate(v)]))
        else:
            out.append(DecodedField(k, str(v), off, ln))
    return out


# ----------------------------------------------------------------------------- TShark -> record
def tshark_packet_to_record(pkt: dict[str, Any], record_id: int, source: str) -> PacketRecord:
    layers: dict[str, Any] = pkt.get("_source", {}).get("layers", pkt.get("layers", {}))
    flat = _flatten(layers)
    warnings: list[str] = []

    raw = None
    frame_raw = layers.get("frame_raw")
    if frame_raw is not None:
        raw = _hex_bytes(frame_raw[0] if isinstance(frame_raw, list) else frame_raw)
    if raw is None:
        warnings.append("TShark output has no raw frame bytes (run with -x); raw_bytes unavailable")

    direction = Direction.UNKNOWN
    hd = _int(flat.get("hci_h4.direction"))
    if hd is not None:
        direction = {0: Direction.TX, 1: Direction.RX}.get(hd, Direction.UNKNOWN)
    elif (pt := _int(flat.get("packetlogger.type"))) is not None:
        direction = _PKLG_DIRECTION.get(pt, Direction.UNKNOWN)
    elif (op := _int(flat.get("hci_mon.opcode"))) is not None:
        direction = _MON_DIRECTION.get(op, Direction.UNKNOWN)
    elif (p2p := _int(flat.get("frame.p2p_dir"))) is not None:
        direction = {0: Direction.TX, 1: Direction.RX}.get(p2p, Direction.UNKNOWN)
    if direction is Direction.UNKNOWN:
        warnings.append("no reliable direction metadata in TShark output")

    protocols = str(_first(flat.get("frame.protocols", "")))
    proto_chain = [p for p in protocols.split(":") if p]
    # helper dissectors (e.g. btcommon for advertising data) are not the packet's protocol
    meaningful = [x for x in proto_chain if x not in _HELPER_DISSECTORS]
    top = meaningful[-1] if meaningful else "unknown"
    protocol = PROTOCOL_NAMES.get(top, top.upper())

    chandle = None
    handle_keys = ("bthci_acl.chandle", "bthci_sco.chandle", "bthci_iso.chandle", "bthci_cmd.connection_handle",
                   "bthci_evt.connection_handle")
    if (_int(flat.get("bthci_evt.num_handles")) or 0) > 1:
        handle_keys = handle_keys[:-1]  # event lists several handles: no single connection
    for key in handle_keys:
        if key in flat:
            chandle = _int(flat[key])
            if chandle is not None:
                chandle &= 0x0FFF
                break

    addr = None
    if direction is Direction.RX:
        cand = [flat.get("bthci_acl.src.bd_addr"), flat.get("bluetooth.src")]
    else:
        cand = [flat.get("bthci_acl.dst.bd_addr"), flat.get("bluetooth.dst")]
    for c in cand:
        c = _first(c)
        if c and _MAC_RE.match(str(c)):
            addr = str(c).upper()
            break

    payload = None
    if "btatt.value" in flat:
        payload = _hex_bytes(flat.get("btatt.value_raw", [None])[0] if isinstance(flat.get("btatt.value_raw"), list) else None)
        if payload is None:
            payload = _hex_bytes(flat["btatt.value"])
    stream_id = None
    att_handle = _int(flat.get("btatt.handle"))
    if att_handle is not None and chandle is not None:
        stream_id = f"h0x{chandle:04x}/att0x{att_handle:04x}"

    decoded = []
    for name, val in layers.items():
        if name.endswith("_raw") or not isinstance(val, dict):
            continue
        off, ln = _raw_info(layers, name)
        decoded.append(DecodedLayer(name, "", _fields_from(val), off, ln))

    summary = _summary(flat, protocol, att_handle)

    cap = _int(flat.get("frame.cap_len"))
    return PacketRecord(
        id=record_id,
        capture_timestamp_ns=parse_epoch_ns(flat.get("frame.time_epoch")),
        source=source,
        interface=_first(flat.get("frame.interface_name")) if flat.get("frame.interface_name") else None,
        direction=direction,
        device_address=addr,
        connection_handle=chandle,
        protocol=protocol,
        captured_length=cap if cap is not None else (len(raw) if raw else 0),
        original_length=_int(flat.get("frame.len")),
        raw_bytes=raw,
        decoded_layers=decoded,
        payload_bytes=payload,
        warnings=warnings,
        summary=summary,
        stream_id=stream_id,
    )


# ----------------------------------------------------------------------------- dispatch
def resolve_decoder(decoder: str, tshark: str | None) -> str:
    if decoder == "auto":
        return "tshark" if tshark else "builtin"
    if decoder == "tshark" and not tshark:
        raise RuntimeError("TShark decoder requested but tshark was not found (install Wireshark or set BT_ANALYZER_TSHARK)")
    if decoder not in ("tshark", "builtin"):
        raise ValueError(f"unknown decoder {decoder!r}")
    return decoder


def decode_capture(
    path: str | os.PathLike[str],
    decoder: str = "auto",
    tshark: str | None = None,
    popen: PopenFactory = default_popen,
    stop: threading.Event | None = None,
    warnings: list[str] | None = None,
) -> Iterator[PacketRecord]:
    """Stream normalized records from a capture file (never loads the whole file)."""
    path = Path(path)
    tshark = tshark if tshark is not None else find_tshark()
    which = resolve_decoder(decoder, tshark)
    if which == "tshark":
        assert tshark is not None
        source = f"tshark:{path.name}"
        yielded = False
        try:
            for i, pkt in enumerate(stream_tshark_json(tshark, str(path), popen=popen, stop=stop), start=1):
                yielded = True
                yield tshark_packet_to_record(pkt, i, source)
            return
        except RuntimeError as exc:
            # "auto" only: if TShark fails before producing anything but we can read the file, use the
            # built-in decoder rather than failing. Never mix decoders within one file.
            if decoder != "auto" or yielded or not os.access(path, os.R_OK):
                raise
            msg = f"TShark could not read this file ({exc}); decoded with the built-in decoder instead"
            if "permission" in str(exc).lower():
                msg += (". On Ubuntu, TShark's AppArmor profile blocks files in home folders: "
                        "move the capture to /tmp, or choose the built-in decoder")
            log.warning(msg)
            if warnings is not None:
                warnings.append(msg)
    with open(path, "rb") as fh:
        fmt = detect_format(fh.read(4096))
        fh.seek(0)
        dec = HciDecoder(f"{fmt}:{path.name}")
        for frame in iter_frames(fh, fmt, warnings=warnings):
            if stop is not None and stop.is_set():
                return
            yield dec.decode(frame, frame.frame_number)


def _summary(flat: dict[str, Any], protocol: str, att_handle: int | None) -> str:
    """Readable one-line summary from TShark field values, using the same names as the built-in decoder."""
    from bt_analyzer.protocol.hci import ATT_OPCODES, HCI_COMMANDS, HCI_EVENTS, LE_SUBEVENTS, SMP_CODES

    def name(table: dict[int, str], key: str, fmt: str) -> str | None:
        v = _int(flat.get(key))
        return None if v is None else table.get(v, fmt.format(v))

    if (op := name(ATT_OPCODES, "btatt.opcode", "ATT opcode 0x{:02x}")) is not None:
        text = op if op.startswith("ATT") else f"ATT {op}"
        return text + (f" handle 0x{att_handle:04x}" if att_handle is not None else "")
    if (smp := name(SMP_CODES, "btsmp.opcode", "SMP code 0x{:02x}")) is not None:
        return smp if smp.startswith("SMP") else f"SMP {smp}"
    if (ev := name(HCI_EVENTS, "bthci_evt.code", "event 0x{:02x}")) is not None:
        sub = name(LE_SUBEVENTS, "bthci_evt.le_meta_subevent", "LE subevent 0x{:02x}")
        return f"Event: {sub if sub is not None else ev}"
    if (cmd := name(HCI_COMMANDS, "bthci_cmd.opcode", "opcode 0x{:04x}")) is not None:
        return f"Command: {cmd}"
    return protocol
