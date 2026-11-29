"""Rate, throughput, length and inter-arrival statistics per stream.

All timing comes from capture timestamps (host/HCI side). It says nothing about over-the-air
timing or RF loss.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field

import numpy as np

from bt_analyzer.models import Direction, PacketRecord

KEY_FUNCS: dict[str, Callable[[PacketRecord], str]] = {
    "stream": lambda r: r.stream_id or f"{r.protocol}/h{r.connection_handle if r.connection_handle is not None else '-'}",
    "connection": lambda r: f"handle {r.connection_handle:#06x}" if r.connection_handle is not None else "no-connection",
    "source": lambda r: r.source,
    "protocol": lambda r: r.protocol,
}


def group_records(records: Iterable[PacketRecord], by: str = "stream") -> dict[str, list[PacketRecord]]:
    key = KEY_FUNCS[by]
    groups: dict[str, list[PacketRecord]] = defaultdict(list)
    for r in records:
        groups[key(r)].append(r)
    return dict(groups)


def filter_records(
    records: Iterable[PacketRecord],
    directions: set[Direction] | None = None,
    protocols: set[str] | None = None,
    payload_only: bool = False,
) -> list[PacketRecord]:
    out = []
    for r in records:
        if directions is not None and r.direction not in directions:
            continue
        if protocols is not None and r.protocol not in protocols:
            continue
        if payload_only and r.payload_bytes is None:
            continue
        out.append(r)
    return out


@dataclass
class StreamStats:
    key: str
    count: int
    total_bytes: int
    duration_s: float | None
    packet_rate: float | None
    bytes_per_s: float | None
    length_min: int
    length_max: int
    length_mean: float
    length_hist: dict[int, int] = field(default_factory=dict)
    iat_ms: dict[str, float] = field(default_factory=dict)  # min/mean/median/p95/max
    untimed: int = 0

    def to_dict(self) -> dict:
        return {
            "key": self.key,
            "count": self.count,
            "total_bytes": self.total_bytes,
            "duration_s": self.duration_s,
            "packet_rate_hz": self.packet_rate,
            "bytes_per_s": self.bytes_per_s,
            "length": {"min": self.length_min, "max": self.length_max, "mean": self.length_mean},
            "length_hist": self.length_hist,
            "inter_arrival_ms": self.iat_ms,
            "records_without_timestamp": self.untimed,
        }


def _length(r: PacketRecord, use_payload: bool) -> int:
    if use_payload and r.payload_bytes is not None:
        return len(r.payload_bytes)
    return r.captured_length


def inter_arrival_s(records: list[PacketRecord]) -> np.ndarray:
    ts = np.array([r.capture_timestamp_ns for r in records if r.capture_timestamp_ns is not None], dtype=np.int64)
    if ts.size < 2:
        return np.empty(0)
    return np.diff(np.sort(ts)) / 1e9


def compute_stats(key: str, records: list[PacketRecord], use_payload: bool = True) -> StreamStats:
    lengths = np.array([_length(r, use_payload) for r in records], dtype=np.int64)
    ts = np.array([r.capture_timestamp_ns for r in records if r.capture_timestamp_ns is not None], dtype=np.int64)
    duration = float((ts.max() - ts.min()) / 1e9) if ts.size >= 2 else None
    rate = (len(records) - 1) / duration if duration else None
    bps = float(lengths.sum()) / duration if duration else None
    hist_vals, hist_counts = np.unique(lengths, return_counts=True) if lengths.size else ([], [])
    iat = inter_arrival_s(records) * 1e3
    iat_stats = (
        {
            "min": float(iat.min()),
            "mean": float(iat.mean()),
            "median": float(np.median(iat)),
            "p95": float(np.percentile(iat, 95)),
            "max": float(iat.max()),
        }
        if iat.size
        else {}
    )
    return StreamStats(
        key=key,
        count=len(records),
        total_bytes=int(lengths.sum()) if lengths.size else 0,
        duration_s=duration,
        packet_rate=rate,
        bytes_per_s=bps,
        length_min=int(lengths.min()) if lengths.size else 0,
        length_max=int(lengths.max()) if lengths.size else 0,
        length_mean=float(lengths.mean()) if lengths.size else 0.0,
        length_hist={int(v): int(c) for v, c in zip(hist_vals, hist_counts, strict=False)},
        iat_ms=iat_stats,
        untimed=len(records) - int(ts.size),
    )


def throughput_series(records: list[PacketRecord], bin_s: float = 0.1, use_payload: bool = True) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
    """Return (bin start times relative to first packet [s], packets/s, bytes/s)."""
    pairs = [(r.capture_timestamp_ns, _length(r, use_payload)) for r in records if r.capture_timestamp_ns is not None]
    if not pairs:
        return np.empty(0), np.empty(0), np.empty(0)
    ts = np.array([p[0] for p in pairs], dtype=np.int64)
    ln = np.array([p[1] for p in pairs], dtype=np.float64)
    bin_ns = int(round(bin_s * 1e9))
    idx = (ts - ts.min()) // bin_ns  # integer arithmetic: no float edge errors
    nbins = int(idx.max()) + 1
    pk = np.bincount(idx, minlength=nbins) / bin_s
    by = np.bincount(idx, weights=ln, minlength=nbins) / bin_s
    return np.arange(nbins) * bin_s, pk, by
