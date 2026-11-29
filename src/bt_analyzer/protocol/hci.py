"""Built-in fallback decoder: HCI Command/Event/ACL/SCO/ISO -> L2CAP -> ATT / SMP / LE signaling.

TShark is the decoding authority (AGENT.md §6). This decoder exists so the analyzer works
offline without Wireshark installed, and so live file tailing can decode incrementally. It
deliberately covers only the subset needed for RX payload analysis and labels everything else
as undecoded rather than guessing.

The decoder is stateful (per capture): it tracks connection handle -> peer address from
connection-complete events, and reassembles L2CAP PDUs split across ACL fragments. A
reassembled PDU is attached to the record holding the *last* fragment; fragments never get
bytes they did not carry in their own ``raw_bytes``.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field

from bt_analyzer.capture.fileformats import HciType, RawFrame
from bt_analyzer.models import DecodedField, DecodedLayer, Direction, PacketRecord

# ----------------------------------------------------------------------------- name tables
HCI_COMMANDS = {
    0x0401: "Inquiry",
    0x0405: "Create Connection",
    0x0406: "Disconnect",
    0x0C01: "Set Event Mask",
    0x0C03: "Reset",
    0x1001: "Read Local Version Information",
    0x1002: "Read Local Supported Commands",
    0x1003: "Read Local Supported Features",
    0x1005: "Read Buffer Size",
    0x1009: "Read BD_ADDR",
    0x2001: "LE Set Event Mask",
    0x2002: "LE Read Buffer Size",
    0x2005: "LE Set Random Address",
    0x2006: "LE Set Advertising Parameters",
    0x2008: "LE Set Advertising Data",
    0x200A: "LE Set Advertising Enable",
    0x200B: "LE Set Scan Parameters",
    0x200C: "LE Set Scan Enable",
    0x200D: "LE Create Connection",
    0x200E: "LE Create Connection Cancel",
    0x2013: "LE Connection Update",
    0x2016: "LE Read Remote Features",
    0x2019: "LE Enable Encryption",
    0x2022: "LE Set Data Length",
    0x2032: "LE Set PHY",
    0x2041: "LE Set Extended Scan Parameters",
    0x2042: "LE Set Extended Scan Enable",
    0x2043: "LE Extended Create Connection",
}
HCI_EVENTS = {
    0x03: "Connection Complete",
    0x05: "Disconnection Complete",
    0x08: "Encryption Change",
    0x0E: "Command Complete",
    0x0F: "Command Status",
    0x10: "Hardware Error",
    0x13: "Number Of Completed Packets",
    0x1A: "Data Buffer Overflow",
    0x30: "Encryption Key Refresh Complete",
    0x3E: "LE Meta",
    0xFF: "Vendor Specific",
}
LE_SUBEVENTS = {
    0x01: "LE Connection Complete",
    0x02: "LE Advertising Report",
    0x03: "LE Connection Update Complete",
    0x04: "LE Read Remote Features Complete",
    0x05: "LE Long Term Key Request",
    0x07: "LE Data Length Change",
    0x0A: "LE Enhanced Connection Complete",
    0x0C: "LE PHY Update Complete",
    0x0D: "LE Extended Advertising Report",
    0x29: "LE Enhanced Connection Complete v2",
}
L2CAP_CIDS = {0x0001: "BR/EDR Signaling", 0x0004: "ATT", 0x0005: "LE Signaling", 0x0006: "SMP", 0x0007: "BR/EDR SMP"}
ATT_OPCODES = {
    0x01: "Error Response",
    0x02: "Exchange MTU Request",
    0x03: "Exchange MTU Response",
    0x04: "Find Information Request",
    0x05: "Find Information Response",
    0x06: "Find By Type Value Request",
    0x07: "Find By Type Value Response",
    0x08: "Read By Type Request",
    0x09: "Read By Type Response",
    0x0A: "Read Request",
    0x0B: "Read Response",
    0x0C: "Read Blob Request",
    0x0D: "Read Blob Response",
    0x0E: "Read Multiple Request",
    0x0F: "Read Multiple Response",
    0x10: "Read By Group Type Request",
    0x11: "Read By Group Type Response",
    0x12: "Write Request",
    0x13: "Write Response",
    0x16: "Prepare Write Request",
    0x17: "Prepare Write Response",
    0x18: "Execute Write Request",
    0x19: "Execute Write Response",
    0x1B: "Handle Value Notification",
    0x1D: "Handle Value Indication",
    0x1E: "Handle Value Confirmation",
    0x23: "Multiple Handle Value Notification",
    0x52: "Write Command",
    0xD2: "Signed Write Command",
}
SMP_CODES = {
    0x01: "Pairing Request",
    0x02: "Pairing Response",
    0x03: "Pairing Confirm",
    0x04: "Pairing Random",
    0x05: "Pairing Failed",
    0x06: "Encryption Information",
    0x07: "Central Identification",
    0x08: "Identity Information",
    0x09: "Identity Address Information",
    0x0A: "Signing Information",
    0x0B: "Security Request",
    0x0C: "Pairing Public Key",
    0x0D: "Pairing DHKey Check",
    0x0E: "Keypress Notification",
}
LE_SIG_CODES = {
    0x01: "Command Reject",
    0x06: "Disconnection Request",
    0x07: "Disconnection Response",
    0x12: "Connection Parameter Update Request",
    0x13: "Connection Parameter Update Response",
    0x14: "LE Credit Based Connection Request",
    0x15: "LE Credit Based Connection Response",
    0x16: "Flow Control Credit",
}
# ATT opcodes whose PDU is <handle:u16><value...>
_ATT_HANDLE_VALUE = {0x12, 0x1B, 0x1D, 0x52}


def bd_addr(b: bytes) -> str:
    return ":".join(f"{x:02X}" for x in reversed(b))


def _f(name: str, value: object, off: int | None, length: int | None) -> DecodedField:
    return DecodedField(name, str(value), off, length)


@dataclass
class _Pending:
    buf: bytearray
    expected: int | None
    first_frame: int
    frames: list[int] = field(default_factory=list)


class HciDecoder:
    def __init__(self, source: str) -> None:
        self.source = source
        self.handle_addr: dict[int, str] = {}
        self._pending: dict[tuple[int, Direction], _Pending] = {}
        self._last_read: dict[int, int] = {}  # conn handle -> ATT handle of last Read Request

    # ------------------------------------------------------------------ public
    def decode(self, frame: RawFrame, record_id: int) -> PacketRecord:
        rec = PacketRecord(
            id=record_id,
            capture_timestamp_ns=frame.timestamp_ns,
            source=self.source,
            interface=frame.interface,
            direction=frame.direction,
            device_address=None,
            connection_handle=None,
            protocol="UNKNOWN",
            captured_length=len(frame.data),
            original_length=frame.original_length,
            raw_bytes=frame.data,
            warnings=list(frame.warnings),
            capture_drops=frame.drops,
        )
        rec.decoded_layers.append(
            DecodedLayer(
                "Frame",
                f"Frame {frame.frame_number}",
                [
                    _f("frame_number", frame.frame_number, None, None),
                    _f("direction", frame.direction.value, None, None),
                    _f("captured_length", len(frame.data), None, None),
                    _f("original_length", frame.original_length, None, None),
                ]
                + ([_f("capture_drops", frame.drops, None, None)] if frame.drops is not None else []),
            )
        )
        if frame.packet_type is None:
            self._decode_meta(frame, rec)
            return rec
        base = frame.hci_offset
        body = frame.data[base:]
        try:
            if frame.packet_type is HciType.COMMAND:
                self._decode_command(body, base, rec)
            elif frame.packet_type is HciType.EVENT:
                self._decode_event(body, base, rec)
            elif frame.packet_type is HciType.ACL:
                self._decode_acl(body, base, rec, frame)
            elif frame.packet_type is HciType.SCO:
                self._decode_sco(body, base, rec)
            elif frame.packet_type is HciType.ISO:
                self._decode_iso(body, base, rec)
        except (struct.error, IndexError) as exc:
            rec.warnings.append(f"malformed {frame.packet_type.name} packet: {exc}")
        if rec.connection_handle is not None and rec.device_address is None:
            rec.device_address = self.handle_addr.get(rec.connection_handle)
        return rec

    # ------------------------------------------------------------------ meta
    def _decode_meta(self, frame: RawFrame, rec: PacketRecord) -> None:
        kind = frame.meta_kind or "NON_HCI"
        rec.protocol = "META"
        text = ""
        data = frame.data[frame.hci_offset :]
        if kind in ("MONITOR_SYSTEM_NOTE", "PKLG_NOTE", "PKLG_SYSLOG", "PKLG_KERNEL", "PKLG_ERROR"):
            text = data.rstrip(b"\x00").decode("utf-8", "replace")
        elif kind == "MONITOR_NEW_INDEX" and len(data) >= 16:
            idx_name = data[8:16].rstrip(b"\x00").decode("ascii", "replace")
            text = f"type={data[0]} bus={data[1]} addr={bd_addr(data[2:8])} name={idx_name}"
        elif kind == "MONITOR_USER_LOGGING" and len(data) >= 2:
            ident_len = data[1]
            text = data[2 + ident_len :].rstrip(b"\x00").decode("utf-8", "replace")
        rec.summary = f"{kind} {text}".strip()
        rec.decoded_layers.append(DecodedLayer("Meta", kind, [_f("kind", kind, None, None), _f("text", text, None, None)]))

    # ------------------------------------------------------------------ command
    def _decode_command(self, b: bytes, base: int, rec: PacketRecord) -> None:
        opcode, plen = struct.unpack_from("<HB", b, 0)
        name = HCI_COMMANDS.get(opcode, f"Unknown command (OGF 0x{opcode >> 10:02x}, OCF 0x{opcode & 0x3FF:03x})")
        params = b[3 : 3 + plen]
        layer = DecodedLayer(
            "HCI Command",
            name,
            [
                _f("opcode", f"0x{opcode:04x} ({name})", base, 2),
                _f("ogf", f"0x{opcode >> 10:02x}", base, 2),
                _f("ocf", f"0x{opcode & 0x3FF:03x}", base, 2),
                _f("parameter_length", plen, base + 2, 1),
                _f("parameters", params.hex(" "), base + 3, len(params)),
            ],
            base,
            len(b),
        )
        if len(params) < plen:
            rec.warnings.append("command parameters truncated")
        if opcode == 0x0406 and len(params) >= 3:
            rec.connection_handle = struct.unpack_from("<H", params)[0] & 0x0FFF
        rec.protocol = "HCI_CMD"
        rec.summary = f"Command: {name}"
        rec.decoded_layers.append(layer)

    # ------------------------------------------------------------------ event
    def _decode_event(self, b: bytes, base: int, rec: PacketRecord) -> None:
        code, plen = b[0], b[1]
        p = b[2 : 2 + plen]
        po = base + 2
        name = HCI_EVENTS.get(code, f"Unknown event 0x{code:02x}")
        fields = [_f("event_code", f"0x{code:02x} ({name})", base, 1), _f("parameter_length", plen, base + 1, 1)]
        summary = f"Event: {name}"
        if len(p) < plen:
            rec.warnings.append("event parameters truncated")
        if code in (0x0E, 0x0F):
            if code == 0x0E:
                ncmd, opcode = struct.unpack_from("<BH", p)
                status = p[3] if len(p) > 3 else None
                fields += [_f("num_hci_command_packets", ncmd, po, 1), _f("command_opcode", f"0x{opcode:04x}", po + 1, 2)]
                if status is not None:
                    fields.append(_f("status", f"0x{status:02x}", po + 3, 1))
            else:
                status, ncmd, opcode = struct.unpack_from("<BBH", p)
                fields += [_f("status", f"0x{status:02x}", po, 1), _f("command_opcode", f"0x{opcode:04x}", po + 2, 2)]
            summary += f" ({HCI_COMMANDS.get(opcode, f'0x{opcode:04x}')})"
        elif code == 0x03 and len(p) >= 9:
            status, handle = struct.unpack_from("<BH", p)
            addr = bd_addr(p[3:9])
            fields += [_f("status", f"0x{status:02x}", po, 1), _f("connection_handle", f"0x{handle:04x}", po + 1, 2), _f("bd_addr", addr, po + 3, 6)]
            if status == 0:
                self.handle_addr[handle & 0x0FFF] = addr
            rec.connection_handle, rec.device_address = handle & 0x0FFF, addr
        elif code == 0x05 and len(p) >= 4:
            status, handle, reason = struct.unpack_from("<BHB", p)
            fields += [_f("status", f"0x{status:02x}", po, 1), _f("connection_handle", f"0x{handle:04x}", po + 1, 2), _f("reason", f"0x{reason:02x}", po + 3, 1)]
            rec.connection_handle = handle & 0x0FFF
            rec.device_address = self.handle_addr.get(rec.connection_handle)
            summary += f" handle 0x{handle:04x} reason 0x{reason:02x}"
        elif code == 0x13 and p:
            n = p[0]
            for i in range(n):
                h, c = struct.unpack_from("<HH", p, 1 + 4 * i)
                fields.append(_f(f"handle[{i}]", f"0x{h:04x} completed={c}", po + 1 + 4 * i, 4))
                if n == 1:
                    rec.connection_handle = h & 0x0FFF
        elif code == 0x3E and p:
            sub = p[0]
            sname = LE_SUBEVENTS.get(sub, f"LE subevent 0x{sub:02x}")
            fields.append(_f("subevent_code", f"0x{sub:02x} ({sname})", po, 1))
            summary = f"Event: {sname}"
            if sub in (0x01, 0x0A, 0x29) and len(p) >= 11:
                status, handle, role, atype = struct.unpack_from("<BHBB", p, 1)
                addr = bd_addr(p[6:12])
                fields += [
                    _f("status", f"0x{status:02x}", po + 1, 1),
                    _f("connection_handle", f"0x{handle:04x}", po + 2, 2),
                    _f("role", "central" if role == 0 else "peripheral", po + 4, 1),
                    _f("peer_address_type", atype, po + 5, 1),
                    _f("peer_address", addr, po + 6, 6),
                ]
                if status == 0:
                    self.handle_addr[handle & 0x0FFF] = addr
                rec.connection_handle, rec.device_address = handle & 0x0FFF, addr
                summary += f" handle 0x{handle:04x} peer {addr}"
            elif sub == 0x02 and len(p) >= 2:
                nrep = p[1]
                fields.append(_f("num_reports", nrep, po + 1, 1))
                if nrep == 1 and len(p) >= 11:
                    etype, atype = p[2], p[3]
                    addr = bd_addr(p[4:10])
                    dlen = p[10]
                    adv = p[11 : 11 + dlen]
                    rssi = struct.unpack_from("<b", p, 11 + dlen)[0] if len(p) > 11 + dlen else None
                    fields += [
                        _f("event_type", etype, po + 2, 1),
                        _f("address_type", atype, po + 3, 1),
                        _f("address", addr, po + 4, 6),
                        _f("data", adv.hex(" "), po + 11, dlen),
                        _f("rssi_dbm", rssi, po + 11 + dlen, 1),
                    ]
                    rec.device_address = addr
                    rec.payload_bytes = adv
                    rec.stream_id = f"adv/{addr}"
                    summary += f" {addr} rssi {rssi}"
                elif nrep > 1:
                    rec.warnings.append("multiple advertising reports not split by built-in decoder")
            elif sub in (0x03, 0x04, 0x07, 0x0C) and len(p) >= 4:
                status, handle = struct.unpack_from("<BH", p, 1)
                rec.connection_handle = handle & 0x0FFF
                fields += [_f("status", f"0x{status:02x}", po + 1, 1), _f("connection_handle", f"0x{handle:04x}", po + 2, 2)]
        if code not in (0x0E, 0x0F, 0x03, 0x05, 0x13, 0x3E):
            fields.append(_f("parameters", p.hex(" "), po, len(p)))
        rec.protocol = "HCI_EVT"
        rec.summary = summary
        rec.decoded_layers.append(DecodedLayer("HCI Event", name, fields, base, len(b)))

    # ------------------------------------------------------------------ ACL / L2CAP
    def _decode_acl(self, b: bytes, base: int, rec: PacketRecord, frame: RawFrame) -> None:
        hf, dlen = struct.unpack_from("<HH", b)
        handle, pb, bc = hf & 0x0FFF, (hf >> 12) & 0x3, (hf >> 14) & 0x3
        data = b[4 : 4 + dlen]
        pb_name = {0: "first non-flushable", 1: "continuing fragment", 2: "first flushable", 3: "complete (obsolete)"}[pb]
        rec.connection_handle = handle
        rec.protocol = "HCI_ACL"
        rec.decoded_layers.append(
            DecodedLayer(
                "HCI ACL",
                f"handle 0x{handle:04x}, {pb_name}",
                [
                    _f("connection_handle", f"0x{handle:04x}", base, 2),
                    _f("pb_flag", f"{pb} ({pb_name})", base, 2),
                    _f("bc_flag", bc, base, 2),
                    _f("data_total_length", dlen, base + 2, 2),
                ],
                base,
                len(b),
            )
        )
        if len(data) < dlen:
            rec.warnings.append(f"ACL data truncated ({len(data)}/{dlen})")
        rec.summary = f"ACL handle 0x{handle:04x} {pb_name} len {dlen}"
        key = (handle, frame.direction)
        doff = base + 4
        if pb in (0, 2, 3):
            if key in self._pending:
                prev = self._pending.pop(key)
                rec.warnings.append(f"previous L2CAP PDU (from frame {prev.first_frame}) incomplete: new start fragment")
            if len(data) >= 4:
                l2len = struct.unpack_from("<H", data)[0]
                if len(data) >= l2len + 4:
                    self._decode_l2cap(data[: l2len + 4], doff, rec, handle, reassembled=None)
                    if len(data) > l2len + 4:
                        rec.warnings.append("extra bytes after L2CAP PDU")
                    return
                self._pending[key] = _Pending(bytearray(data), l2len + 4, frame.frame_number, [frame.frame_number])
            else:
                self._pending[key] = _Pending(bytearray(data), None, frame.frame_number, [frame.frame_number])
            rec.summary += " (L2CAP start fragment)"
            rec.decoded_layers.append(DecodedLayer("L2CAP fragment", "start of fragmented PDU", []))
            return
        # continuation
        pend = self._pending.get(key)
        if pend is None:
            rec.warnings.append("ACL continuation without a start fragment (start not captured?)")
            rec.decoded_layers.append(DecodedLayer("L2CAP fragment", "orphan continuation", []))
            return
        pend.buf.extend(data)
        pend.frames.append(frame.frame_number)
        if pend.expected is None and len(pend.buf) >= 4:
            pend.expected = struct.unpack_from("<H", pend.buf)[0] + 4
        if pend.expected is not None and len(pend.buf) >= pend.expected:
            del self._pending[key]
            pdu = bytes(pend.buf[: pend.expected])
            self._decode_l2cap(pdu, None, rec, handle, reassembled=pend.frames)
        else:
            rec.summary += " (L2CAP continuation)"
            rec.decoded_layers.append(DecodedLayer("L2CAP fragment", f"continuation of frame {pend.first_frame}", []))

    def _decode_l2cap(self, pdu: bytes, off: int | None, rec: PacketRecord, handle: int, reassembled: list[int] | None) -> None:
        def o(x: int) -> int | None:
            return None if off is None else off + x

        l2len, cid = struct.unpack_from("<HH", pdu)
        payload = pdu[4:]
        cname = L2CAP_CIDS.get(cid, "dynamic channel" if cid >= 0x0040 else f"CID 0x{cid:04x}")
        fields = [_f("length", l2len, o(0), 2), _f("cid", f"0x{cid:04x} ({cname})", o(2), 2)]
        summary = f"CID 0x{cid:04x} {cname}"
        if reassembled:
            fields.append(_f("reassembled_from_frames", ",".join(map(str, reassembled)), None, None))
            rec.warnings.append(f"L2CAP PDU reassembled from frames {reassembled}; field offsets refer to the reassembled PDU")
            summary += f" [reassembled {len(reassembled)} fragments]"
        rec.decoded_layers.append(DecodedLayer("L2CAP", summary, fields, off, len(pdu)))
        rec.protocol = "L2CAP"
        rec.summary = f"L2CAP {summary}"
        po = o(4)
        if cid == 0x0004:
            self._decode_att(payload, po, rec, handle)
        elif cid in (0x0006, 0x0007) and payload:
            code = payload[0]
            name = SMP_CODES.get(code, f"0x{code:02x}")
            rec.protocol = "SMP"
            rec.summary = f"SMP {name}"
            rec.decoded_layers.append(DecodedLayer("SMP", name, [_f("code", f"0x{code:02x} ({name})", po, 1)], po, len(payload)))
        elif cid in (0x0005, 0x0001) and payload:
            code = payload[0]
            name = LE_SIG_CODES.get(code, f"0x{code:02x}")
            rec.protocol = "L2CAP_SIG"
            rec.summary = f"L2CAP signaling {name}"
            rec.decoded_layers.append(DecodedLayer("L2CAP Signaling", name, [_f("code", f"0x{code:02x} ({name})", po, 1)], po, len(payload)))
        elif payload:
            rec.payload_bytes = payload
            rec.stream_id = f"h0x{handle:04x}/cid0x{cid:04x}"

    def _decode_att(self, p: bytes, off: int | None, rec: PacketRecord, handle: int) -> None:
        def o(x: int) -> int | None:
            return None if off is None else off + x

        if not p:
            rec.warnings.append("empty ATT PDU")
            return
        op = p[0]
        name = ATT_OPCODES.get(op, f"Unknown ATT opcode 0x{op:02x}")
        fields = [_f("opcode", f"0x{op:02x} ({name})", o(0), 1)]
        summary = name
        rec.protocol = "ATT"
        if op in _ATT_HANDLE_VALUE and len(p) >= 3:
            ah = struct.unpack_from("<H", p, 1)[0]
            value = p[3:]
            fields += [_f("handle", f"0x{ah:04x}", o(1), 2), _f("value", value.hex(" "), o(3), len(value))]
            rec.payload_bytes = value
            rec.stream_id = f"h0x{handle:04x}/att0x{ah:04x}"
            summary += f" handle 0x{ah:04x} len {len(value)}"
        elif op in (0x0A, 0x0C) and len(p) >= 3:
            ah = struct.unpack_from("<H", p, 1)[0]
            self._last_read[handle] = ah
            fields.append(_f("handle", f"0x{ah:04x}", o(1), 2))
            summary += f" handle 0x{ah:04x}"
        elif op in (0x0B, 0x0D):
            value = p[1:]
            fields.append(_f("value", value.hex(" "), o(1), len(value)))
            rec.payload_bytes = value
            ah = self._last_read.get(handle)
            rec.stream_id = f"h0x{handle:04x}/att0x{ah:04x}" if ah is not None else f"h0x{handle:04x}/att-read"
            if ah is None:
                rec.warnings.append("Read Response without a captured Read Request; attribute handle unknown")
        elif op in (0x02, 0x03) and len(p) >= 3:
            mtu = struct.unpack_from("<H", p, 1)[0]
            fields.append(_f("mtu", mtu, o(1), 2))
            summary += f" MTU {mtu}"
        elif op == 0x01 and len(p) >= 5:
            req, ah, err = struct.unpack_from("<BHB", p, 1)
            fields += [_f("request_opcode", f"0x{req:02x}", o(1), 1), _f("handle", f"0x{ah:04x}", o(2), 2), _f("error_code", f"0x{err:02x}", o(4), 1)]
            summary += f" error 0x{err:02x}"
        else:
            fields.append(_f("parameters", p[1:].hex(" "), o(1), len(p) - 1))
        rec.summary = f"ATT {summary}"
        rec.decoded_layers.append(DecodedLayer("ATT", summary, fields, off, len(p)))

    # ------------------------------------------------------------------ SCO / ISO
    def _decode_sco(self, b: bytes, base: int, rec: PacketRecord) -> None:
        hf, dlen = struct.unpack_from("<HB", b)
        handle = hf & 0x0FFF
        data = b[3 : 3 + dlen]
        rec.connection_handle = handle
        rec.protocol = "HCI_SCO"
        rec.payload_bytes = data
        rec.stream_id = f"sco/h0x{handle:04x}"
        rec.summary = f"SCO handle 0x{handle:04x} len {dlen}"
        rec.decoded_layers.append(
            DecodedLayer(
                "HCI SCO",
                rec.summary,
                [
                    _f("connection_handle", f"0x{handle:04x}", base, 2),
                    _f("packet_status", (hf >> 12) & 0x3, base, 2),
                    _f("data_length", dlen, base + 2, 1),
                    _f("data", data.hex(" "), base + 3, len(data)),
                ],
                base,
                len(b),
            )
        )

    def _decode_iso(self, b: bytes, base: int, rec: PacketRecord) -> None:
        hf, lf = struct.unpack_from("<HH", b)
        handle, pb, ts = hf & 0x0FFF, (hf >> 12) & 0x3, (hf >> 14) & 0x1
        dlen = lf & 0x3FFF
        data = b[4 : 4 + dlen]
        rec.connection_handle = handle
        rec.protocol = "HCI_ISO"
        rec.payload_bytes = data
        rec.stream_id = f"iso/h0x{handle:04x}"
        rec.summary = f"ISO handle 0x{handle:04x} pb {pb} len {dlen}"
        rec.warnings.append("ISO data load shown unparsed (may include timestamp/sequence/SDU header)")
        rec.decoded_layers.append(
            DecodedLayer(
                "HCI ISO",
                rec.summary,
                [
                    _f("connection_handle", f"0x{handle:04x}", base, 2),
                    _f("pb_flag", pb, base, 2),
                    _f("ts_flag", ts, base, 2),
                    _f("data_load_length", dlen, base + 2, 2),
                    _f("data_load", data.hex(" "), base + 4, len(data)),
                ],
                base,
                len(b),
            )
        )
