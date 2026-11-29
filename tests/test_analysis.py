from __future__ import annotations

import struct

import numpy as np

from bt_analyzer.analysis import patterns, stats
from bt_analyzer.models import Direction, PacketRecord
from bt_analyzer.protocol.normalize import decode_capture


def _rec(i: int, ts_ms: float | None, payload: bytes, stream="s") -> PacketRecord:
    return PacketRecord(i, None if ts_ms is None else int(ts_ms * 1e6), "t", None, Direction.RX, None, 1, "ATT", len(payload), None, None, payload_bytes=payload, stream_id=stream)


def test_rates_and_inter_arrival():
    recs = [_rec(i, i * 10.0, b"x" * 20) for i in range(101)]  # 100 Hz for 1 s
    st = stats.compute_stats("s", recs)
    assert abs(st.packet_rate - 100) < 1e-9
    assert abs(st.bytes_per_s - 101 * 20) < 1e-6
    assert abs(st.iat_ms["median"] - 10) < 1e-9
    t, pk, by = stats.throughput_series(recs, bin_s=0.1)
    assert len(t) == 11 and pk[:10].tolist() == [100.0] * 10


def test_untimed_records_counted():
    st = stats.compute_stats("s", [_rec(0, None, b"a"), _rec(1, 1.0, b"b")])
    assert st.untimed == 1 and st.duration_s is None


def test_entropy_constant_and_random():
    rng = np.random.default_rng(0)
    payloads = [b"\xa5" + bytes(rng.integers(0, 256, 1, dtype=np.uint8)) for _ in range(4096)]
    e = patterns.byte_entropy_per_offset(payloads)
    assert e[0] == 0.0 and e[1] > 7.9


def test_constant_header_and_counter_hypotheses():
    payloads = [b"\xa5\x5a" + struct.pack("<H", i) + bytes([i * 7 % 256]) * 4 for i in range(300)]
    consts = patterns.constant_header_candidates(payloads)
    assert [(c.offset, c.value) for c in consts[:2]] == [(0, 0xA5), (1, 0x5A)]
    best = patterns.counter_candidates(payloads)[0]
    assert (best.offset, best.width, best.endian, best.step) in {(2, 2, "little", 1), (2, 1, "little", 1)}


def test_sequence_gap_duplicate_out_of_order_wrap():
    seq = [65533, 65534, 65535, 0, 1, 1, 4, 3, 5]
    payloads = [struct.pack("<H", s) for s in seq]
    rep = patterns.analyze_sequence(payloads, patterns.CounterConfig(0, 2, "little"))
    assert rep.duplicates == 1
    assert rep.gaps == 1 and rep.missing_counts == 2  # 2,3 missing after 1 -> 4
    assert rep.out_of_order == 1  # 3 arrived after 4
    assert rep.in_order == 6  # wrap 65535 -> 0 is in order
    kinds = [e.kind for e in rep.events]
    assert kinds == ["duplicate", "gap", "out_of_order"]


def test_sequence_custom_wrap_and_short():
    payloads = [bytes([v]) for v in (0, 1, 2, 0, 1)] + [b""]
    rep = patterns.analyze_sequence(payloads, patterns.CounterConfig(0, 1, wrap=3))
    assert rep.in_order == 5 and rep.short_payloads == 1


def test_demo_capture_sequence(synth_files):
    recs = [r for r in decode_capture(synth_files["btsnoop_h4"], "builtin") if r.stream_id == "h0x0040/att0x0012"]
    rep = patterns.analyze_sequence([r.payload_bytes for r in recs], patterns.CounterConfig(2, 2, "little"))
    assert (rep.gaps, rep.missing_counts, rep.duplicates, rep.out_of_order) == (1, 2, 1, 0)


def test_grouping_and_filtering(synth_files):
    recs = list(decode_capture(synth_files["btsnoop_h4"], "builtin"))
    rx = stats.filter_records(recs, {Direction.RX}, payload_only=True)
    groups = stats.group_records(rx, "stream")
    assert len(groups["h0x0040/att0x0012"]) == 399
