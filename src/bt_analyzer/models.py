"""Normalized packet model shared by every capture backend, analysis module and the GUI.

Rules (see AGENT.md §6):
* ``raw_bytes`` are the bytes exactly as stored by the capture source (e.g. the H4 HCI packet).
* ``payload_bytes`` are *extracted* application bytes (e.g. an ATT attribute value). They are a
  view derived from ``raw_bytes`` (or delivered by Bleak) and are never fabricated.
* ``direction`` is relative to the local host and is only set from reliable metadata.
"""

from __future__ import annotations

import enum
from dataclasses import dataclass, field
from typing import Any


class Direction(enum.StrEnum):
    RX = "RX"  # controller -> host (received by this computer)
    TX = "TX"  # host -> controller (sent by this computer)
    UNKNOWN = "UNKNOWN"


@dataclass(slots=True)
class DecodedField:
    """One decoded field. ``offset``/``length`` index into ``PacketRecord.raw_bytes`` when known."""

    name: str
    value: str
    offset: int | None = None
    length: int | None = None
    children: list[DecodedField] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {"name": self.name, "value": self.value}
        if self.offset is not None:
            d["offset"] = self.offset
            d["length"] = self.length
        if self.children:
            d["children"] = [c.to_dict() for c in self.children]
        return d

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> DecodedField:
        return cls(
            name=d["name"],
            value=d.get("value", ""),
            offset=d.get("offset"),
            length=d.get("length"),
            children=[cls.from_dict(c) for c in d.get("children", [])],
        )


@dataclass(slots=True)
class DecodedLayer:
    name: str
    summary: str = ""
    fields: list[DecodedField] = field(default_factory=list)
    offset: int | None = None
    length: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "summary": self.summary,
            "offset": self.offset,
            "length": self.length,
            "fields": [f.to_dict() for f in self.fields],
        }

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> DecodedLayer:
        return cls(
            name=d["name"],
            summary=d.get("summary", ""),
            offset=d.get("offset"),
            length=d.get("length"),
            fields=[DecodedField.from_dict(f) for f in d.get("fields", [])],
        )


@dataclass(slots=True)
class PacketRecord:
    id: int
    capture_timestamp_ns: int | None
    source: str  # e.g. "btsnoop:file.btsnoop", "tshark:file", "bleak:AA:BB:..."
    interface: str | None
    direction: Direction
    device_address: str | None
    connection_handle: int | None
    protocol: str  # highest decoded protocol, e.g. "ATT", "HCI_EVT"
    captured_length: int
    original_length: int | None
    raw_bytes: bytes | None
    decoded_layers: list[DecodedLayer] = field(default_factory=list)
    payload_bytes: bytes | None = None
    warnings: list[str] = field(default_factory=list)
    # --- extensions beyond the AGENT.md minimum (all nullable) ---
    summary: str = ""
    stream_id: str | None = None  # grouping key for payload analysis, e.g. "h0x0040/att0x0012"
    capture_drops: int | None = None  # drops reported by the capture source (not device loss)

    # ------------------------------------------------------------------ serialization
    def to_dict(self, include_bytes: bool = True) -> dict[str, Any]:
        d: dict[str, Any] = {
            "id": self.id,
            "capture_timestamp_ns": self.capture_timestamp_ns,
            "source": self.source,
            "interface": self.interface,
            "direction": self.direction.value,
            "device_address": self.device_address,
            "connection_handle": self.connection_handle,
            "protocol": self.protocol,
            "captured_length": self.captured_length,
            "original_length": self.original_length,
            "summary": self.summary,
            "stream_id": self.stream_id,
            "capture_drops": self.capture_drops,
            "warnings": list(self.warnings),
            "decoded_layers": [layer.to_dict() for layer in self.decoded_layers],
        }
        if include_bytes:
            d["raw_bytes_hex"] = self.raw_bytes.hex() if self.raw_bytes is not None else None
            d["payload_bytes_hex"] = self.payload_bytes.hex() if self.payload_bytes is not None else None
        return d

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> PacketRecord:
        raw = d.get("raw_bytes_hex")
        payload = d.get("payload_bytes_hex")
        return cls(
            id=d["id"],
            capture_timestamp_ns=d.get("capture_timestamp_ns"),
            source=d["source"],
            interface=d.get("interface"),
            direction=Direction(d.get("direction", "UNKNOWN")),
            device_address=d.get("device_address"),
            connection_handle=d.get("connection_handle"),
            protocol=d.get("protocol", ""),
            captured_length=d.get("captured_length", 0),
            original_length=d.get("original_length"),
            raw_bytes=bytes.fromhex(raw) if raw is not None else None,
            decoded_layers=[DecodedLayer.from_dict(x) for x in d.get("decoded_layers", [])],
            payload_bytes=bytes.fromhex(payload) if payload is not None else None,
            warnings=list(d.get("warnings", [])),
            summary=d.get("summary", ""),
            stream_id=d.get("stream_id"),
            capture_drops=d.get("capture_drops"),
        )

    @property
    def timestamp_s(self) -> float | None:
        return None if self.capture_timestamp_ns is None else self.capture_timestamp_ns / 1e9
