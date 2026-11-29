from __future__ import annotations

import struct

from bt_analyzer.capture.fileformats import HciType, RawFrame
from bt_analyzer.models import Direction
from bt_analyzer.protocol.hci import HciDecoder
from bt_analyzer.protocol.normalize import decode_capture
from bt_analyzer.synthetic import CONN_HANDLE, SYNTH_ADDR_STR, acl, att, l2cap


def _frame(pkt: bytes, d: Direction, n: int = 1) -> RawFrame:
    return RawFrame(n, 0, d, HciType(pkt[0]), pkt, 1, len(pkt))


def test_decode_demo_capture(synth_files):
    recs = list(decode_capture(synth_files["btsnoop_h4"], decoder="builtin"))
    notif = [r for r in recs if r.stream_id == f"h0x{CONN_HANDLE:04x}/att0x0012"]
    assert len(notif) == 399  # 400 generated - 2 missing + 1 duplicate
    assert all(r.direction is Direction.RX for r in notif)
    assert all(r.device_address == SYNTH_ADDR_STR for r in notif)
    assert all(len(r.payload_bytes) == 44 and r.payload_bytes[:2] == b"\xa5\x5a" for r in notif)
    # payload is a true sub-slice of the raw bytes (except the reassembled one)
    direct = [r for r in notif if not any("reassembled" in w for w in r.warnings)]
    assert all(r.raw_bytes.endswith(r.payload_bytes) for r in direct)
    assert len(direct) == 398


def test_fragment_reassembly():
    dec = HciDecoder("t")
    pdu = b"\x1b" + struct.pack("<H", 0x12) + bytes(range(60))
    full = l2cap(4, pdu)
    r1 = dec.decode(_frame(acl(0x40, full[:20], pb=2), Direction.RX, 1), 1)
    r2 = dec.decode(_frame(acl(0x40, full[20:], pb=1), Direction.RX, 2), 2)
    assert r1.payload_bytes is None and "start fragment" in r1.summary
    assert r2.protocol == "ATT" and r2.payload_bytes == bytes(range(60))
    assert r2.raw_bytes == acl(0x40, full[20:], pb=1)  # raw bytes never padded with other frames
    assert any("reassembled from frames [1, 2]" in w for w in r2.warnings)


def test_orphan_continuation_flagged():
    r = HciDecoder("t").decode(_frame(acl(0x40, b"\x01\x02\x03", pb=1), Direction.RX), 1)
    assert any("without a start fragment" in w for w in r.warnings)
    assert r.payload_bytes is None


def test_directions_kept_separate_in_reassembly():
    dec = HciDecoder("t")
    full = l2cap(4, b"\x1b\x12\x00" + bytes(30))
    dec.decode(_frame(acl(0x40, full[:10]), Direction.RX, 1), 1)
    tx = dec.decode(_frame(acl(0x40, full[10:], pb=1), Direction.TX, 2), 2)
    assert any("without a start fragment" in w for w in tx.warnings)


def test_malformed_packet_does_not_raise():
    r = HciDecoder("t").decode(_frame(b"\x02\x40", Direction.RX), 1)
    assert any("malformed" in w for w in r.warnings)


def test_att_field_offsets_point_into_raw_bytes():
    pkt = att(0x40, b"\x1b\x12\x00\xde\xad\xbe\xef")
    r = HciDecoder("t").decode(_frame(pkt, Direction.RX), 1)
    value = next(f for f in r.decoded_layers[-1].fields if f.name == "value")
    assert r.raw_bytes[value.offset : value.offset + value.length] == b"\xde\xad\xbe\xef"


def test_smp_and_commands(synth_files):
    recs = list(decode_capture(synth_files["btsnoop_h4"], decoder="builtin"))
    protos = {r.protocol for r in recs}
    assert {"HCI_CMD", "HCI_EVT", "ATT", "SMP"} <= protos
    assert any(r.summary == "Command: Reset" and r.direction is Direction.TX for r in recs)
    assert any("Disconnection Complete" in r.summary and r.device_address == SYNTH_ADDR_STR for r in recs)
