"""SYNTHETIC data generators for fixtures and tests. Nothing here comes from a real device.

The demo scenario uses a made-up peripheral (address C0:FF:EE:00:00:01, name "SYNTH-PDM")
streaming notifications whose payload is: A5 5A | seq:u16 LE | 40 bytes of packed PDM bits
(MSB first, 256 kHz clock, decimation 32 -> 8 kHz, 400 Hz tone). The PDM parameters are a
test configuration only, not a claim about any real hardware.
"""

from __future__ import annotations

import json
import struct
from dataclasses import dataclass, field
from pathlib import Path

import numpy as np

from bt_analyzer.capture.fileformats import BTSNOOP_EPOCH_DELTA_US
from bt_analyzer.models import Direction

SYNTH_ADDR = bytes([0x01, 0x00, 0x00, 0xEE, 0xFF, 0xC0])  # little-endian C0:FF:EE:00:00:01
SYNTH_ADDR_STR = "C0:FF:EE:00:00:01"
CONN_HANDLE = 0x0040
NOTIFY_HANDLE = 0x0012
PDM_CLOCK = 256_000
PDM_DECIMATION = 32
PDM_TONE_HZ = 400.0
PDM_BYTES_PER_PACKET = 40
HEADER = b"\xa5\x5a"


# ----------------------------------------------------------------------------- packet builders (H4)
def hci_cmd(opcode: int, params: bytes = b"") -> bytes:
    return bytes([0x01]) + struct.pack("<HB", opcode, len(params)) + params


def hci_evt(code: int, params: bytes) -> bytes:
    return bytes([0x04, code, len(params)]) + params


def cmd_complete(opcode: int, status: int = 0) -> bytes:
    return hci_evt(0x0E, struct.pack("<BHB", 1, opcode, status))


def acl(handle: int, data: bytes, pb: int = 2) -> bytes:
    return bytes([0x02]) + struct.pack("<HH", (handle & 0x0FFF) | (pb << 12), len(data)) + data


def l2cap(cid: int, payload: bytes) -> bytes:
    return struct.pack("<HH", len(payload), cid) + payload


def att(handle: int, pdu: bytes, pb: int = 2) -> bytes:
    return acl(handle, l2cap(0x0004, pdu), pb)


def sigma_delta_modulate(x: np.ndarray) -> np.ndarray:
    """Second-order sigma-delta modulator; input in [-1, 1], output bits (uint8 0/1)."""
    out = np.empty(x.size, dtype=np.uint8)
    i1 = i2 = 0.0
    y = 0.0
    for n, v in enumerate(x.tolist()):
        i1 += v - y
        i2 += i1 - y
        b = 1 if i2 >= 0 else 0
        y = 1.0 if b else -1.0
        out[n] = b
    return out


def pdm_tone_bits(n_bits: int, clock: float = PDM_CLOCK, tone: float = PDM_TONE_HZ, amp: float = 0.5) -> np.ndarray:
    t = np.arange(n_bits) / clock
    return sigma_delta_modulate(amp * np.sin(2 * np.pi * tone * t))


@dataclass
class Scenario:
    packets: list[tuple[int, Direction, bytes]] = field(default_factory=list)  # (ts_ns, direction, H4 bytes)
    notes: dict = field(default_factory=dict)


def build_demo_scenario(n_notifications: int = 400, seed: int = 1234) -> Scenario:
    rng = np.random.default_rng(seed)
    sc = Scenario()
    t = 1_700_000_000 * 1_000_000_000
    TX, RX = Direction.TX, Direction.RX

    def add(dt_us: float, d: Direction, pkt: bytes) -> None:
        nonlocal t
        t += int(dt_us * 1000)
        sc.packets.append((t, d, pkt))

    add(0, TX, hci_cmd(0x0C03))
    add(800, RX, cmd_complete(0x0C03))
    add(200, TX, hci_cmd(0x200C, b"\x01\x00"))
    add(300, RX, cmd_complete(0x200C))
    adv = b"\x02\x01\x06" + bytes([10, 0x09]) + b"SYNTH-PDM"
    add(50_000, RX, hci_evt(0x3E, bytes([0x02, 1, 0x00, 0x00]) + SYNTH_ADDR + bytes([len(adv)]) + adv + struct.pack("<b", -60)))
    add(1000, TX, hci_cmd(0x200D, b"\x60\x00\x30\x00\x00\x00" + SYNTH_ADDR + b"\x00\x06\x00\x06\x00\x00\x00\xc8\x00\x00\x00\x00\x00"))
    add(300, RX, hci_evt(0x0F, struct.pack("<BBH", 0, 1, 0x200D)))
    conn = struct.pack("<BHBB", 0, CONN_HANDLE, 0, 0) + SYNTH_ADDR + struct.pack("<HHHB", 6, 0, 200, 0)
    add(20_000, RX, hci_evt(0x3E, bytes([0x01]) + conn))
    add(7500, TX, att(CONN_HANDLE, b"\x02" + struct.pack("<H", 247)))
    add(7500, RX, att(CONN_HANDLE, b"\x03" + struct.pack("<H", 247)))
    add(7500, TX, att(CONN_HANDLE, b"\x0a" + struct.pack("<H", 0x0003)))
    add(7500, RX, att(CONN_HANDLE, b"\x0bSYNTH-PDM"))
    add(7500, TX, acl(CONN_HANDLE, l2cap(0x0006, bytes([0x01, 0x03, 0x00, 0x01, 0x10, 0x07, 0x07]))))
    add(7500, RX, acl(CONN_HANDLE, l2cap(0x0006, bytes([0x05, 0x05]))))
    add(7500, TX, att(CONN_HANDLE, b"\x12" + struct.pack("<H", NOTIFY_HANDLE + 1) + b"\x01\x00"))
    add(7500, RX, att(CONN_HANDLE, b"\x13"))

    bits = pdm_tone_bits(n_notifications * PDM_BYTES_PER_PACKET * 8)
    packed = np.packbits(bits, bitorder="big").tobytes()
    gap = {150, 151}  # seq values never sent (synthetic loss)
    dup = 250  # seq value delivered twice
    frag = 50  # notification split across two ACL fragments
    in_event = 0
    for seq in range(n_notifications):
        if seq in gap:
            continue
        chunk = packed[seq * PDM_BYTES_PER_PACKET : (seq + 1) * PDM_BYTES_PER_PACKET]
        value = HEADER + struct.pack("<H", seq) + chunk
        pdu = b"\x1b" + struct.pack("<H", NOTIFY_HANDLE) + value
        dt = 7500 - in_event * 300 if in_event == 6 else 300  # 6 notifications per 7.5 ms connection event
        in_event = 1 if in_event == 6 else in_event + 1
        dt += float(rng.normal(0, 15))
        if seq == frag:
            full = l2cap(0x0004, pdu)
            add(dt, RX, acl(CONN_HANDLE, full[:27], pb=2))
            add(100, RX, acl(CONN_HANDLE, full[27:], pb=1))
        else:
            add(dt, RX, att(CONN_HANDLE, pdu))
        if seq == dup:
            add(100, RX, att(CONN_HANDLE, pdu))
        if seq % 50 == 49:
            add(50, RX, hci_evt(0x13, struct.pack("<BHH", 1, CONN_HANDLE, 1)))
    add(20_000, TX, hci_cmd(0x0406, struct.pack("<HB", CONN_HANDLE, 0x13)))
    add(300, RX, hci_evt(0x0F, struct.pack("<BBH", 0, 1, 0x0406)))
    add(30_000, RX, hci_evt(0x05, struct.pack("<BHB", 0, CONN_HANDLE, 0x16)))
    sc.notes = {
        "address": SYNTH_ADDR_STR,
        "connection_handle": CONN_HANDLE,
        "notify_handle": NOTIFY_HANDLE,
        "n_notifications_generated": n_notifications,
        "missing_seq": sorted(gap),
        "duplicate_seq": dup,
        "fragmented_seq": frag,
        "pdm": {"clock_hz": PDM_CLOCK, "decimation": PDM_DECIMATION, "tone_hz": PDM_TONE_HZ, "bit_order": "msb", "payload_offset": 4, "payload_length": PDM_BYTES_PER_PACKET},
        "sequence": {"offset": 2, "width": 2, "endian": "little"},
    }
    return sc


# ----------------------------------------------------------------------------- container writers
def _btsnoop_ts(ts_ns: int) -> int:
    return ts_ns // 1000 + BTSNOOP_EPOCH_DELTA_US


def write_btsnoop_h4(path: str | Path, packets: list[tuple[int, Direction, bytes]], drops: int = 0) -> None:
    with open(path, "wb") as fh:
        fh.write(b"btsnoop\x00" + struct.pack(">II", 1, 1002))
        for ts, d, pkt in packets:
            flags = (1 if d is Direction.RX else 0) | (2 if pkt[0] in (0x01, 0x04) else 0)
            fh.write(struct.pack(">IIIIq", len(pkt), len(pkt), flags, drops, _btsnoop_ts(ts)) + pkt)


_MON_OP = {(0x01, Direction.TX): 2, (0x04, Direction.RX): 3, (0x02, Direction.TX): 4, (0x02, Direction.RX): 5, (0x03, Direction.TX): 6, (0x03, Direction.RX): 7, (0x05, Direction.TX): 18, (0x05, Direction.RX): 19}


def write_btsnoop_monitor(path: str | Path, packets: list[tuple[int, Direction, bytes]], index: int = 0) -> None:
    with open(path, "wb") as fh:
        fh.write(b"btsnoop\x00" + struct.pack(">II", 1, 2001))
        note = b"SYNTHETIC capture generated by bt_analyzer.synthetic\x00"
        ts0 = packets[0][0] if packets else 0
        fh.write(struct.pack(">IIIIq", len(note), len(note), (0xFFFF << 16) | 12, 0, _btsnoop_ts(ts0)) + note)
        for ts, d, pkt in packets:
            op = _MON_OP[(pkt[0], d)]
            body = pkt[1:]
            fh.write(struct.pack(">IIIIq", len(body), len(body), (index << 16) | op, 0, _btsnoop_ts(ts)) + body)


_PKLG_TYPE = {(0x01, Direction.TX): 0x00, (0x04, Direction.RX): 0x01, (0x02, Direction.TX): 0x02, (0x02, Direction.RX): 0x03, (0x03, Direction.TX): 0x08, (0x03, Direction.RX): 0x09}


def write_pklg(path: str | Path, packets: list[tuple[int, Direction, bytes]], endian: str = "<") -> None:
    with open(path, "wb") as fh:
        note = b"SYNTHETIC capture generated by bt_analyzer.synthetic"
        ts0 = packets[0][0] if packets else 0
        fh.write(struct.pack(endian + "III", 9 + len(note), ts0 // 10**9, (ts0 % 10**9) // 1000) + bytes([0xFC]) + note)
        for ts, d, pkt in packets:
            body = pkt[1:]
            fh.write(struct.pack(endian + "III", 9 + len(body), ts // 10**9, (ts % 10**9) // 1000) + bytes([_PKLG_TYPE[(pkt[0], d)]]) + body)


def write_pcap_h4_phdr(path: str | Path, packets: list[tuple[int, Direction, bytes]]) -> None:
    with open(path, "wb") as fh:
        fh.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 201))
        for ts, d, pkt in packets:
            data = struct.pack(">I", 1 if d is Direction.RX else 0) + pkt
            fh.write(struct.pack("<IIII", ts // 10**9, (ts % 10**9) // 1000, len(data), len(data)) + data)


def write_pcapng_h4_phdr(path: str | Path, packets: list[tuple[int, Direction, bytes]]) -> None:
    def block(btype: int, body: bytes) -> bytes:
        body += b"\x00" * (-len(body) % 4)
        n = len(body) + 12
        return struct.pack("<II", btype, n) + body + struct.pack("<I", n)

    with open(path, "wb") as fh:
        fh.write(block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1)))
        name = b"synthetic-hci0"
        opts = struct.pack("<HH", 2, len(name)) + name + b"\x00" * (-len(name) % 4) + struct.pack("<HHB", 9, 1, 9) + b"\x00" * 3 + struct.pack("<HH", 0, 0)
        fh.write(block(1, struct.pack("<HHI", 201, 0, 65535) + opts))  # if_tsresol = 9 -> ns
        for ts, d, pkt in packets:
            data = struct.pack(">I", 1 if d is Direction.RX else 0) + pkt
            fh.write(block(6, struct.pack("<IIIII", 0, ts >> 32, ts & 0xFFFFFFFF, len(data), len(data)) + data))


def tshark_like_json(packets: list[tuple[int, Direction, bytes]], limit: int | None = None) -> list[dict]:
    """Hand-built objects mimicking ``tshark -T json -x --no-duplicate-keys`` for btsnoop H4 input.

    SYNTHETIC: written against Wireshark's documented JSON layout; NOT produced by TShark.
    Only a subset of fields is emitted.
    """
    out = []
    for n, (ts, d, pkt) in enumerate(packets[:limit], start=1):
        layers: dict = {
            "frame_raw": [pkt.hex(), 0, len(pkt), 0, 1],
            "frame": {
                "frame.time_epoch": f"{ts // 10**9}.{ts % 10**9:09d}",
                "frame.number": str(n),
                "frame.len": str(len(pkt)),
                "frame.cap_len": str(len(pkt)),
                "frame.protocols": "bluetooth:hci_h4",
            },
            "bluetooth": {"bluetooth.src": "controller" if d is Direction.RX else "host", "bluetooth.dst": "host" if d is Direction.RX else "controller"},
            "hci_h4_raw": [pkt[:1].hex(), 0, 1, 0, 1],
            "hci_h4": {"hci_h4.type": f"0x{pkt[0]:02x}", "hci_h4.direction": "0x01" if d is Direction.RX else "0x00"},
        }
        protos = ["bluetooth", "hci_h4"]
        if pkt[0] == 0x01:
            protos.append("bthci_cmd")
            layers["bthci_cmd"] = {"bthci_cmd.opcode": f"0x{struct.unpack_from('<H', pkt, 1)[0]:04x}"}
        elif pkt[0] == 0x04:
            protos.append("bthci_evt")
            layers["bthci_evt"] = {"bthci_evt.code": f"0x{pkt[1]:02x}"}
        elif pkt[0] == 0x02:
            hf, _ = struct.unpack_from("<HH", pkt, 1)
            protos.append("bthci_acl")
            layers["bthci_acl"] = {"bthci_acl.chandle": f"0x{hf & 0xFFF:04x}", "bthci_acl.src.bd_addr": SYNTH_ADDR_STR if d is Direction.RX else "00:00:00:00:00:00"}
            if (hf >> 12) & 3 in (0, 2) and len(pkt) >= 9:
                l2len, cid = struct.unpack_from("<HH", pkt, 5)
                protos.append("btl2cap")
                layers["btl2cap"] = {"btl2cap.length": str(l2len), "btl2cap.cid": f"0x{cid:04x}"}
                if cid == 4 and len(pkt) >= 10:
                    protos.append("btatt")
                    op = pkt[9]
                    a: dict = {"btatt.opcode": f"0x{op:02x}"}
                    if op in (0x1B, 0x1D, 0x12, 0x52) and len(pkt) >= 12:
                        a["btatt.handle"] = f"0x{struct.unpack_from('<H', pkt, 10)[0]:04x}"
                        val = pkt[12:]
                        a["btatt.value"] = ":".join(f"{b:02x}" for b in val)
                        a["btatt.value_raw"] = [val.hex(), 12, len(val), 0, 30]
                    layers["btatt"] = a
        layers["frame"]["frame.protocols"] = ":".join(protos)
        out.append({"_index": "packets-synthetic", "_type": "doc", "_score": None, "_source": {"layers": layers}})
    return out


def write_all_fixtures(out_dir: str | Path, n_notifications: int = 400) -> dict[str, str]:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    sc = build_demo_scenario(n_notifications)
    files = {
        "btsnoop_h4": out / "SYNTHETIC_demo_h4.btsnoop",
        "btsnoop_monitor": out / "SYNTHETIC_demo_monitor.btsnoop",
        "pklg": out / "SYNTHETIC_demo.pklg",
        "pcap": out / "SYNTHETIC_demo_h4_phdr.pcap",
        "pcapng": out / "SYNTHETIC_demo_h4_phdr.pcapng",
        "tshark_json": out / "SYNTHETIC_tshark_like.json",
        "notes": out / "SYNTHETIC_demo_notes.json",
    }
    write_btsnoop_h4(files["btsnoop_h4"], sc.packets)
    write_btsnoop_monitor(files["btsnoop_monitor"], sc.packets)
    write_pklg(files["pklg"], sc.packets)
    write_pcap_h4_phdr(files["pcap"], sc.packets)
    write_pcapng_h4_phdr(files["pcapng"], sc.packets)
    files["tshark_json"].write_text(json.dumps(tshark_like_json(sc.packets, limit=40), indent=1))
    notes = dict(sc.notes, total_packets=len(sc.packets), warning="SYNTHETIC fixture - not captured from any real device")
    files["notes"].write_text(json.dumps(notes, indent=2))
    return {k: str(v) for k, v in files.items()}
