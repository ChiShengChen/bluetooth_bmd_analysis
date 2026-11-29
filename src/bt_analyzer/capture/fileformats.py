"""Incremental (push) readers for Bluetooth HCI capture containers.

Supported containers:
* btsnoop (RFC 1761 style) datalinks 1001 (H1), 1002 (H4) and 2001 (Linux monitor, ``btmon -w``)
* Apple PacketLogger ``.pklg`` (little- and big-endian variants)
* pcap / pcapng with LINKTYPE 187 (H4), 201 (H4 + direction pseudo-header) and 254 (Linux monitor)

The readers only split the container into frames and recover metadata that the container
actually stores (timestamp, direction, HCI packet type, drops). Protocol decoding happens in
``bt_analyzer.protocol.hci`` (built-in fallback) or TShark.

Every reader implements ``feed(chunk) -> list[RawFrame]`` so the same code is used for offline
files and for tailing a file that is still being written by ``btmon``/``tshark``. Incomplete
trailing data is buffered until more bytes arrive; ``close()`` reports a truncated tail.
"""

from __future__ import annotations

import enum
import os
import struct
from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import BinaryIO

from bt_analyzer.models import Direction


class HciType(enum.IntEnum):
    COMMAND = 0x01
    ACL = 0x02
    SCO = 0x03
    EVENT = 0x04
    ISO = 0x05


@dataclass(slots=True)
class RawFrame:
    frame_number: int  # 1-based, in container order
    timestamp_ns: int | None
    direction: Direction
    packet_type: HciType | None  # None for non-HCI records (notes, index events, ...)
    data: bytes  # bytes exactly as stored in the container record
    hci_offset: int = 0  # where the HCI packet (after any H4 type byte) starts inside ``data``
    original_length: int | None = None
    interface: str | None = None
    drops: int | None = None
    meta_kind: str | None = None  # e.g. "MONITOR_NEW_INDEX", "PKLG_NOTE"
    warnings: list[str] = field(default_factory=list)

    @property
    def hci_bytes(self) -> bytes:
        return self.data[self.hci_offset :]


class FormatError(Exception):
    pass


# ----------------------------------------------------------------------------- Linux monitor
MONITOR_OPCODES: dict[int, tuple[str, HciType | None, Direction]] = {
    0: ("MONITOR_NEW_INDEX", None, Direction.UNKNOWN),
    1: ("MONITOR_DEL_INDEX", None, Direction.UNKNOWN),
    2: ("COMMAND", HciType.COMMAND, Direction.TX),
    3: ("EVENT", HciType.EVENT, Direction.RX),
    4: ("ACL_TX", HciType.ACL, Direction.TX),
    5: ("ACL_RX", HciType.ACL, Direction.RX),
    6: ("SCO_TX", HciType.SCO, Direction.TX),
    7: ("SCO_RX", HciType.SCO, Direction.RX),
    8: ("MONITOR_OPEN_INDEX", None, Direction.UNKNOWN),
    9: ("MONITOR_CLOSE_INDEX", None, Direction.UNKNOWN),
    10: ("MONITOR_INDEX_INFO", None, Direction.UNKNOWN),
    11: ("MONITOR_VENDOR_DIAG", None, Direction.UNKNOWN),
    12: ("MONITOR_SYSTEM_NOTE", None, Direction.UNKNOWN),
    13: ("MONITOR_USER_LOGGING", None, Direction.UNKNOWN),
    14: ("MONITOR_CTRL_OPEN", None, Direction.UNKNOWN),
    15: ("MONITOR_CTRL_CLOSE", None, Direction.UNKNOWN),
    16: ("MONITOR_CTRL_COMMAND", None, Direction.UNKNOWN),
    17: ("MONITOR_CTRL_EVENT", None, Direction.UNKNOWN),
    18: ("ISO_TX", HciType.ISO, Direction.TX),
    19: ("ISO_RX", HciType.ISO, Direction.RX),
}


def _monitor_frame(
    n: int, ts: int | None, index: int, opcode: int, data: bytes, orig: int | None, drops: int | None
) -> RawFrame:
    name, ptype, direction = MONITOR_OPCODES.get(opcode, (f"MONITOR_OPCODE_{opcode}", None, Direction.UNKNOWN))
    frame = RawFrame(
        frame_number=n,
        timestamp_ns=ts,
        direction=direction,
        packet_type=ptype,
        data=data,
        hci_offset=0,
        original_length=orig,
        interface=f"hci{index}" if index != 0xFFFF else None,
        drops=drops,
        meta_kind=None if ptype is not None else name,
    )
    if opcode not in MONITOR_OPCODES:
        frame.warnings.append(f"unknown Linux monitor opcode {opcode}")
    return frame


# ----------------------------------------------------------------------------- base
class _PushReader:
    format_name = "unknown"

    def __init__(self) -> None:
        self._buf = bytearray()
        self._count = 0
        self.header_parsed = False
        self.description = ""

    def feed(self, chunk: bytes) -> list[RawFrame]:
        self._buf.extend(chunk)
        out: list[RawFrame] = []
        while True:
            frame = self._next()
            if frame is None:
                break
            out.append(frame)
        return out

    def close(self) -> list[str]:
        """Return warnings about leftover (truncated) bytes."""
        if self._buf:
            return [f"{self.format_name}: {len(self._buf)} trailing bytes ignored (truncated record)"]
        return []

    def _take(self, n: int) -> bytes:
        b = bytes(self._buf[:n])
        del self._buf[:n]
        return b

    def _number(self) -> int:
        self._count += 1
        return self._count

    def _next(self) -> RawFrame | None:  # pragma: no cover - abstract
        raise NotImplementedError


# ----------------------------------------------------------------------------- btsnoop
BTSNOOP_MAGIC = b"btsnoop\x00"
BTSNOOP_EPOCH_DELTA_US = 0x00DCDDB30F2F8000  # µs between 0000-01-01 and 1970-01-01


class BtsnoopReader(_PushReader):
    format_name = "btsnoop"
    DATALINKS = {1001: "HCI H1", 1002: "HCI UART (H4)", 1003: "HCI BCSP", 1004: "HCI Serial (H5)", 2001: "Linux monitor"}

    def __init__(self) -> None:
        super().__init__()
        self.datalink: int | None = None

    def _next(self) -> RawFrame | None:
        if not self.header_parsed:
            if len(self._buf) < 16:
                return None
            hdr = self._take(16)
            if hdr[:8] != BTSNOOP_MAGIC:
                raise FormatError("not a btsnoop file (bad magic)")
            version, datalink = struct.unpack(">II", hdr[8:16])
            if version != 1:
                raise FormatError(f"unsupported btsnoop version {version}")
            self.datalink = datalink
            self.description = f"btsnoop v1, datalink {datalink} ({self.DATALINKS.get(datalink, 'unknown')})"
            self.header_parsed = True
        if len(self._buf) < 24:
            return None
        orig_len, incl_len, flags, drops, ts = struct.unpack(">IIIIq", self._buf[:24])
        if len(self._buf) < 24 + incl_len:
            return None
        del self._buf[:24]
        data = self._take(incl_len)
        ts_ns = (ts - BTSNOOP_EPOCH_DELTA_US) * 1000
        n = self._number()
        dl = self.datalink
        if dl == 2001:
            return _monitor_frame(n, ts_ns, flags >> 16, flags & 0xFFFF, data, orig_len, drops)
        direction = Direction.RX if flags & 0x1 else Direction.TX
        frame = RawFrame(n, ts_ns, direction, None, data, 0, orig_len, None, drops)
        if dl == 1002:
            if data:
                try:
                    frame.packet_type = HciType(data[0])
                except ValueError:
                    frame.warnings.append(f"unknown H4 packet type 0x{data[0]:02x}")
                frame.hci_offset = 1
            else:
                frame.warnings.append("empty record")
        elif dl == 1001:
            if flags & 0x2:
                frame.packet_type = HciType.EVENT if flags & 0x1 else HciType.COMMAND
            else:
                frame.packet_type = HciType.ACL
                frame.warnings.append("H1 datalink cannot distinguish ACL/SCO/ISO data; assumed ACL")
        else:
            frame.warnings.append(f"btsnoop datalink {dl} not decoded by built-in reader")
        if orig_len != incl_len:
            frame.warnings.append(f"record truncated by capture: {incl_len}/{orig_len} bytes stored")
        return frame


# ----------------------------------------------------------------------------- PacketLogger
PKLG_TYPES: dict[int, tuple[str, HciType | None, Direction]] = {
    0x00: ("HCI_COMMAND", HciType.COMMAND, Direction.TX),
    0x01: ("HCI_EVENT", HciType.EVENT, Direction.RX),
    0x02: ("ACL_SENT", HciType.ACL, Direction.TX),
    0x03: ("ACL_RECV", HciType.ACL, Direction.RX),
    0x08: ("SCO_SENT", HciType.SCO, Direction.TX),
    0x09: ("SCO_RECV", HciType.SCO, Direction.RX),
    0x0A: ("PKLG_LMP_SENT", None, Direction.TX),
    0x0B: ("PKLG_LMP_RECV", None, Direction.RX),
    0xF7: ("PKLG_SYSLOG", None, Direction.UNKNOWN),
    0xF8: ("PKLG_KERNEL", None, Direction.UNKNOWN),
    0xF9: ("PKLG_KERNEL_DEBUG", None, Direction.UNKNOWN),
    0xFA: ("PKLG_ERROR", None, Direction.UNKNOWN),
    0xFB: ("PKLG_POWER", None, Direction.UNKNOWN),
    0xFC: ("PKLG_NOTE", None, Direction.UNKNOWN),
    0xFD: ("PKLG_CONFIG", None, Direction.UNKNOWN),
    0xFE: ("PKLG_NEW_CONTROLLER", None, Direction.UNKNOWN),
}
_PKLG_MAX_LEN = 0x40000


class PacketLoggerReader(_PushReader):
    """Apple PacketLogger. Record = len:u32, ts_secs:u32, ts_usecs:u32, type:u8, data (len-9)."""

    format_name = "pklg"

    def __init__(self) -> None:
        super().__init__()
        self.endian: str | None = None

    def _next(self) -> RawFrame | None:
        if len(self._buf) < 13:
            return None
        if self.endian is None:
            le = struct.unpack("<I", self._buf[:4])[0]
            be = struct.unpack(">I", self._buf[:4])[0]
            le_ok = 9 <= le <= _PKLG_MAX_LEN
            be_ok = 9 <= be <= _PKLG_MAX_LEN
            if le_ok and not be_ok:
                self.endian = "<"
            elif be_ok and not le_ok:
                self.endian = ">"
            elif le_ok and be_ok:
                self.endian = "<" if le <= be else ">"
            else:
                raise FormatError("not a PacketLogger file (implausible record length)")
            self.description = f"Apple PacketLogger ({'little' if self.endian == '<' else 'big'}-endian)"
            self.header_parsed = True
        length, secs, usecs = struct.unpack(self.endian + "III", self._buf[:12])
        if not 9 <= length <= _PKLG_MAX_LEN:
            raise FormatError(f"PacketLogger record with implausible length {length}")
        if len(self._buf) < 4 + length:
            return None
        rec = self._take(4 + length)
        ptype = rec[12]
        data = rec[13:]
        name, htype, direction = PKLG_TYPES.get(ptype, (f"PKLG_TYPE_0x{ptype:02x}", None, Direction.UNKNOWN))
        frame = RawFrame(
            frame_number=self._number(),
            timestamp_ns=secs * 1_000_000_000 + usecs * 1000,
            direction=direction,
            packet_type=htype,
            data=data,
            hci_offset=0,
            original_length=len(data),
            meta_kind=None if htype is not None else name,
        )
        if ptype not in PKLG_TYPES:
            frame.warnings.append(f"unknown PacketLogger record type 0x{ptype:02x}")
        return frame


# ----------------------------------------------------------------------------- pcap / pcapng
LINKTYPE_H4 = 187
LINKTYPE_H4_WITH_PHDR = 201
LINKTYPE_LINUX_MONITOR = 254
SUPPORTED_LINKTYPES = {
    LINKTYPE_H4: "BLUETOOTH_HCI_H4",
    LINKTYPE_H4_WITH_PHDR: "BLUETOOTH_HCI_H4_WITH_PHDR",
    LINKTYPE_LINUX_MONITOR: "BLUETOOTH_LINUX_MONITOR",
}


def _linktype_frame(n: int, ts: int | None, linktype: int, data: bytes, orig: int | None, iface: str | None) -> RawFrame:
    if linktype == LINKTYPE_LINUX_MONITOR:
        if len(data) < 4:
            f = RawFrame(n, ts, Direction.UNKNOWN, None, data, 0, orig, iface)
            f.warnings.append("monitor pseudo-header truncated")
            return f
        index, opcode = struct.unpack(">HH", data[:4])
        frame = _monitor_frame(n, ts, index, opcode, data, orig, None)
        frame.hci_offset = 4
        return frame
    if linktype in (LINKTYPE_H4, LINKTYPE_H4_WITH_PHDR):
        off = 0
        direction = Direction.UNKNOWN
        frame = RawFrame(n, ts, direction, None, data, 0, orig, iface)
        if linktype == LINKTYPE_H4_WITH_PHDR:
            if len(data) < 4:
                frame.warnings.append("direction pseudo-header truncated")
                return frame
            d = struct.unpack(">I", data[:4])[0]
            frame.direction = {0: Direction.TX, 1: Direction.RX}.get(d, Direction.UNKNOWN)
            if frame.direction is Direction.UNKNOWN:
                frame.warnings.append(f"unknown direction value {d} in pseudo-header")
            off = 4
        else:
            frame.warnings.append("LINKTYPE 187 carries no direction metadata")
        if len(data) > off:
            try:
                frame.packet_type = HciType(data[off])
            except ValueError:
                frame.warnings.append(f"unknown H4 packet type 0x{data[off]:02x}")
        frame.hci_offset = off + 1
        if orig is not None and orig != len(data):
            frame.warnings.append(f"record truncated by capture: {len(data)}/{orig} bytes stored")
        return frame
    f = RawFrame(n, ts, Direction.UNKNOWN, None, data, 0, orig, iface)
    f.warnings.append(f"linktype {linktype} is not a supported Bluetooth HCI linktype")
    return f


class PcapReader(_PushReader):
    format_name = "pcap"

    def __init__(self) -> None:
        super().__init__()
        self.endian = "<"
        self.ts_scale = 1000  # µs -> ns
        self.linktype: int | None = None

    def _next(self) -> RawFrame | None:
        if not self.header_parsed:
            if len(self._buf) < 24:
                return None
            hdr = self._take(24)
            magic = hdr[:4]
            if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
                self.endian = "<"
            elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
                self.endian = ">"
            else:
                raise FormatError("not a pcap file")
            self.ts_scale = 1 if magic in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d") else 1000
            self.linktype = struct.unpack(self.endian + "I", hdr[20:24])[0] & 0x0FFFFFFF
            self.description = f"pcap, linktype {self.linktype} ({SUPPORTED_LINKTYPES.get(self.linktype, 'unsupported')})"
            self.header_parsed = True
        if len(self._buf) < 16:
            return None
        sec, frac, incl, orig = struct.unpack(self.endian + "IIII", self._buf[:16])
        if len(self._buf) < 16 + incl:
            return None
        del self._buf[:16]
        data = self._take(incl)
        ts = sec * 1_000_000_000 + frac * self.ts_scale
        assert self.linktype is not None
        return _linktype_frame(self._number(), ts, self.linktype, data, orig, None)


class PcapngReader(_PushReader):
    format_name = "pcapng"

    def __init__(self) -> None:
        super().__init__()
        self.endian = "<"
        self.interfaces: list[tuple[int, int, str | None]] = []  # (linktype, ts_divisor_to_ns..., name)
        self.header_parsed = False

    def _next(self) -> RawFrame | None:
        while True:
            if len(self._buf) < 12:
                return None
            if not self.header_parsed and bytes(self._buf[:4]) != b"\x0a\x0d\x0d\x0a":
                raise FormatError("not a pcapng file")
            btype = bytes(self._buf[:4])
            if btype == b"\x0a\x0d\x0d\x0a":
                bom = bytes(self._buf[8:12])
                self.endian = "<" if bom == b"\x4d\x3c\x2b\x1a" else ">"
                self.interfaces = []
                self.header_parsed = True
                self.description = "pcapng"
            btype_i, blen = struct.unpack(self.endian + "II", self._buf[:8])
            if blen < 12 or blen % 4:
                raise FormatError(f"corrupt pcapng block length {blen}")
            if len(self._buf) < blen:
                return None
            block = self._take(blen)
            body = block[8:-4]
            if btype_i == 0x00000001:  # IDB
                linktype = struct.unpack(self.endian + "H", body[:2])[0]
                tsresol_ns, name = self._parse_idb_options(body[8:])
                self.interfaces.append((linktype, tsresol_ns, name))
                self.description = "pcapng, linktypes " + ",".join(
                    f"{lt} ({SUPPORTED_LINKTYPES.get(lt, 'unsupported')})" for lt, _, _ in self.interfaces
                )
            elif btype_i == 0x00000006:  # EPB
                if_id, ts_hi, ts_lo, incl, orig = struct.unpack(self.endian + "IIIII", body[:20])
                data = body[20 : 20 + incl]
                linktype, res, name = self.interfaces[if_id] if if_id < len(self.interfaces) else (0, 1000, None)
                ts_units = (ts_hi << 32) | ts_lo
                ts = _scale_ts(ts_units, res)
                return _linktype_frame(self._number(), ts, linktype, data, orig, name)
            elif btype_i == 0x00000003:  # SPB
                orig = struct.unpack(self.endian + "I", body[:4])[0]
                linktype, _, name = self.interfaces[0] if self.interfaces else (0, 1000, None)
                data = body[4 : 4 + orig]
                return _linktype_frame(self._number(), None, linktype, data, orig, name)
            # other blocks (NRB, ISB, custom, ...) are skipped

    def _parse_idb_options(self, opts: bytes) -> tuple[int, str | None]:
        # returns (ts resolution encoded as: positive -> 10^-n s, negative -> 2^-n s), name
        res = 6
        name = None
        i = 0
        while i + 4 <= len(opts):
            code, length = struct.unpack(self.endian + "HH", opts[i : i + 4])
            val = opts[i + 4 : i + 4 + length]
            if code == 0:
                break
            if code == 9 and length >= 1:
                v = val[0]
                res = -(v & 0x7F) if v & 0x80 else v
            elif code == 2:
                name = val.decode("utf-8", "replace")
            i += 4 + ((length + 3) & ~3)
        return res, name


def _scale_ts(units: int, res: int) -> int:
    if res >= 0:
        return units * 10**9 // 10**res
    return units * 10**9 >> (-res)


# ----------------------------------------------------------------------------- detection / API
def detect_format(head: bytes) -> str:
    if head.startswith(BTSNOOP_MAGIC):
        return "btsnoop"
    if head[:4] in (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d"):
        return "pcap"
    if head[:4] == b"\x0a\x0d\x0d\x0a":
        return "pcapng"
    if len(head) >= 13:
        try:
            r = PacketLoggerReader()
            r.feed(head[: min(len(head), 4096)])
            if r.endian is not None:
                return "pklg"
        except FormatError:
            pass
    raise FormatError("unrecognised capture format (expected btsnoop, pklg, pcap or pcapng)")


READERS: dict[str, type[_PushReader]] = {
    "btsnoop": BtsnoopReader,
    "pklg": PacketLoggerReader,
    "pcap": PcapReader,
    "pcapng": PcapngReader,
}


def make_reader(fmt: str) -> _PushReader:
    return READERS[fmt]()


def open_reader_for(path: str | os.PathLike[str]) -> _PushReader:
    with open(path, "rb") as fh:
        head = fh.read(4096)
    return make_reader(detect_format(head))


def iter_frames(
    fh: BinaryIO, fmt: str | None = None, chunk_size: int = 1 << 16, warnings: list[str] | None = None
) -> Iterator[RawFrame]:
    """Stream frames from a binary file object without loading it all into memory."""
    first = fh.read(chunk_size)
    reader = make_reader(fmt or detect_format(first))
    chunk = first
    while chunk:
        yield from reader.feed(chunk)
        chunk = fh.read(chunk_size)
    tail = reader.close()
    if warnings is not None:
        warnings.extend(tail)


def read_frames(path: str | os.PathLike[str]) -> tuple[list[RawFrame], list[str], str]:
    warnings: list[str] = []
    with open(path, "rb") as fh:
        head = fh.read(4096)
        fmt = detect_format(head)
        fh.seek(0)
        frames = list(iter_frames(fh, fmt, warnings=warnings))
    return frames, warnings, fmt
