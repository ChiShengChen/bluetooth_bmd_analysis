"""Payload pattern analysis. Everything except ``analyze_sequence`` produces HYPOTHESES only.

``analyze_sequence`` reports gaps/duplicates/out-of-order only for a counter whose offset,
width, endianness and wrap the user has configured (or confirmed). It reports gaps in the
*payload counter* as seen by the host; it cannot tell whether a gap was lost over the air,
in the controller, or never sent.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field

import numpy as np


def payload_matrix(payloads: Sequence[bytes], max_len: int | None = None) -> np.ndarray:
    """Return a (n, L) int16 matrix, padded with -1 where a payload is shorter."""
    if not payloads:
        return np.empty((0, 0), dtype=np.int16)
    L = max(len(p) for p in payloads)
    if max_len is not None:
        L = min(L, max_len)
    m = np.full((len(payloads), L), -1, dtype=np.int16)
    for i, p in enumerate(payloads):
        n = min(len(p), L)
        m[i, :n] = np.frombuffer(p[:n], dtype=np.uint8)
    return m


def byte_entropy_per_offset(payloads: Sequence[bytes], max_len: int | None = 256) -> np.ndarray:
    """Shannon entropy (bits, 0..8) of the byte value at each offset (only payloads long enough count)."""
    m = payload_matrix(payloads, max_len)
    out = np.zeros(m.shape[1])
    for j in range(m.shape[1]):
        col = m[:, j]
        col = col[col >= 0]
        if col.size == 0:
            out[j] = np.nan
            continue
        counts = np.bincount(col, minlength=256)
        p = counts[counts > 0] / col.size
        out[j] = float(-(p * np.log2(p)).sum())
    return out


def adjacent_xor(payloads: Sequence[bytes]) -> list[bytes]:
    out = []
    for a, b in zip(payloads, payloads[1:], strict=False):
        n = min(len(a), len(b))
        out.append(bytes(x ^ y for x, y in zip(a[:n], b[:n], strict=True)))
    return out


def adjacent_diff(payloads: Sequence[bytes]) -> list[np.ndarray]:
    out = []
    for a, b in zip(payloads, payloads[1:], strict=False):
        n = min(len(a), len(b))
        out.append(np.frombuffer(b[:n], np.uint8).astype(np.int16) - np.frombuffer(a[:n], np.uint8).astype(np.int16))
    return out


@dataclass
class ConstantByte:
    offset: int
    value: int
    fraction: float  # share of payloads (long enough) with this value


def constant_header_candidates(payloads: Sequence[bytes], min_fraction: float = 0.99, max_offset: int = 32) -> list[ConstantByte]:
    """HYPOTHESIS: offsets whose byte value is (nearly) constant, scanning from offset 0."""
    m = payload_matrix(payloads, max_offset)
    out = []
    for j in range(m.shape[1]):
        col = m[:, j]
        col = col[col >= 0]
        if col.size < 2:
            continue
        vals, counts = np.unique(col, return_counts=True)
        k = int(np.argmax(counts))
        frac = counts[k] / col.size
        if frac >= min_fraction:
            out.append(ConstantByte(j, int(vals[k]), float(frac)))
    return out


@dataclass
class CounterHypothesis:
    offset: int
    width: int
    endian: str  # "little" | "big"
    step: int
    score: float  # fraction of adjacent pairs that advance by exactly ``step`` modulo wrap

    def to_config(self) -> CounterConfig:
        return CounterConfig(self.offset, self.width, self.endian, step=self.step)


def _read_counters(payloads: Sequence[bytes], offset: int, width: int, endian: str) -> np.ndarray:
    vals = [int.from_bytes(p[offset : offset + width], endian) for p in payloads if len(p) >= offset + width]
    return np.array(vals, dtype=np.int64)


def counter_candidates(
    payloads: Sequence[bytes], max_offset: int = 16, widths: tuple[int, ...] = (1, 2, 4), min_score: float = 0.8
) -> list[CounterHypothesis]:
    """HYPOTHESIS: (offset, width, endian) fields that mostly increment by a constant step."""
    if len(payloads) < 8:
        return []
    out = []
    for w in widths:
        for off in range(max_offset):
            for endian in ("little", "big") if w > 1 else ("little",):
                v = _read_counters(payloads, off, w, endian)
                if v.size < 8:
                    continue
                wrap = 1 << (8 * w)
                d = np.mod(np.diff(v), wrap)
                vals, counts = np.unique(d, return_counts=True)
                k = int(np.argmax(counts))
                step = int(vals[k])
                if step == 0 or step % 256 == 0:
                    # step multiple of 256 => lowest byte constant: window misaligned onto a real counter
                    continue
                score = counts[k] / d.size
                if score >= min_score:
                    out.append(CounterHypothesis(off, w, endian, step, float(score)))
    # prefer wider fields that subsume narrower ones; sort by score then width
    out.sort(key=lambda h: (-h.score, -h.width, h.offset))
    return out


@dataclass
class CounterConfig:
    offset: int
    width: int  # bytes
    endian: str = "little"
    step: int = 1
    wrap: int | None = None  # modulus; default 2**(8*width)

    @property
    def modulus(self) -> int:
        return self.wrap if self.wrap is not None else 1 << (8 * self.width)

    def read(self, payload: bytes) -> int | None:
        if len(payload) < self.offset + self.width:
            return None
        return int.from_bytes(payload[self.offset : self.offset + self.width], self.endian)


@dataclass
class SequenceEvent:
    index: int  # position in the analysed payload list
    kind: str  # "gap" | "duplicate" | "out_of_order" | "short"
    expected: int | None
    got: int | None
    missing: int = 0


@dataclass
class SequenceReport:
    config: CounterConfig
    packets: int
    in_order: int = 0
    gaps: int = 0
    missing_counts: int = 0
    duplicates: int = 0
    out_of_order: int = 0
    short_payloads: int = 0
    events: list[SequenceEvent] = field(default_factory=list)

    @property
    def inferred_loss_ratio(self) -> float:
        expected = self.in_order + self.missing_counts + self.gaps
        return self.missing_counts / expected if expected else 0.0

    def to_dict(self) -> dict:
        return {
            "config": vars(self.config) | {"modulus": self.config.modulus},
            "packets": self.packets,
            "in_order": self.in_order,
            "gaps": self.gaps,
            "missing_counter_values": self.missing_counts,
            "duplicates": self.duplicates,
            "out_of_order": self.out_of_order,
            "short_payloads": self.short_payloads,
            "inferred_loss_ratio": self.inferred_loss_ratio,
            "note": "Counter gaps seen by the host; not proof of RF loss.",
        }


def analyze_sequence(payloads: Sequence[bytes], cfg: CounterConfig, max_events: int = 10_000) -> SequenceReport:
    rep = SequenceReport(cfg, len(payloads))
    mod = cfg.modulus
    half = mod // 2
    prev: int | None = None

    def add(ev: SequenceEvent) -> None:
        if len(rep.events) < max_events:
            rep.events.append(ev)

    for i, p in enumerate(payloads):
        cur = cfg.read(p)
        if cur is None:
            rep.short_payloads += 1
            add(SequenceEvent(i, "short", None, None))
            continue
        if prev is None:
            prev = cur
            rep.in_order += 1
            continue
        expected = (prev + cfg.step) % mod
        delta = (cur - prev) % mod
        if cur == expected:
            rep.in_order += 1
            prev = cur
        elif delta == 0:
            rep.duplicates += 1
            add(SequenceEvent(i, "duplicate", expected, cur))
        elif delta < half:
            missing = delta // cfg.step - 1 if cfg.step else 0
            rep.gaps += 1
            rep.missing_counts += max(missing, 0)
            add(SequenceEvent(i, "gap", expected, cur, max(missing, 0)))
            prev = cur
        else:
            rep.out_of_order += 1
            add(SequenceEvent(i, "out_of_order", expected, cur))
    return rep
