from __future__ import annotations

import struct
import wave

import numpy as np
import pytest

from bt_analyzer.analysis.patterns import CounterConfig
from bt_analyzer.models import Direction, PacketRecord
from bt_analyzer.protocol import pdm
from bt_analyzer.synthetic import sigma_delta_modulate


def test_bit_order():
    assert pdm.bytes_to_bits(b"\xf0\x01", "msb").tolist() == [1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]
    assert pdm.bytes_to_bits(b"\xf0\x01", "lsb").tolist() == [0, 0, 0, 0, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0]


def test_bipolar_cast_before_mapping():
    x = pdm.bits_to_bipolar(np.array([0, 1, 1], dtype=np.uint8))
    assert x.dtype == np.float32 and x.tolist() == [-1.0, 1.0, 1.0]


def test_density():
    assert pdm.bit_density(pdm.bytes_to_bits(b"\xff" * 8)) == 1.0
    assert pdm.bit_density(pdm.bytes_to_bits(b"\xaa" * 8)) == 0.5


def test_output_rate_and_length():
    cfg = pdm.PdmConfig(3_072_000, 64)
    assert cfg.output_rate == 48_000
    assert cfg.required_bitrate == 3_072_000
    res = pdm.decode_payloads([b"\x55" * 64] * 10, cfg)  # 10 * 512 bits
    assert res.concatenated().shape == (5120 // 64, 1)


def test_dc_levels():
    cfg = pdm.PdmConfig(1_024_000, 32)
    ones = pdm.decode_payloads([b"\xff" * 256], cfg).concatenated()[:, 0]
    zeros = pdm.decode_payloads([b"\x00" * 256], cfg).concatenated()[:, 0]
    L = len(cfg.design_fir())
    settled = L // 32 + 1
    assert np.allclose(ones[settled:], 1.0, atol=1e-6)
    assert np.allclose(zeros[settled:], -1.0, atol=1e-6)


@pytest.fixture(scope="module")
def tone_bits():
    fs, f0, dur = 3_072_000, 1000.0, 0.05
    t = np.arange(int(fs * dur)) / fs
    return sigma_delta_modulate(0.5 * np.sin(2 * np.pi * f0 * t))


def test_sigma_delta_tone_recovery(tone_bits):
    cfg = pdm.PdmConfig(3_072_000, 64)
    data = np.packbits(tone_bits).tobytes()
    res = pdm.decode_payloads([data[i : i + 240] for i in range(0, len(data), 240)], cfg)
    x = res.concatenated()[:, 0][100:]  # skip filter start-up
    f, db = pdm.spectrum(x, cfg.output_rate)
    k = int(np.argmax(db))
    assert abs(f[k] - 1000) <= cfg.output_rate / x.size * 1.5
    assert abs(db[k] - 20 * np.log10(0.5)) < 1.0  # amplitude 0.5 recovered
    far = np.abs(f - 1000) > 200
    assert db[k] - db[far & (f < 20_000)].max() > 50  # in-band noise well below tone
    assert abs(res.bit_density - 0.5) < 0.01


def test_chunked_equals_continuous(tone_bits):
    cfg = pdm.PdmConfig(3_072_000, 64)
    data = np.packbits(tone_bits[: 64 * 8 * 300]).tobytes()
    whole = pdm.decode_payloads([data], cfg).concatenated()
    rng = np.random.default_rng(1)
    cuts = np.sort(rng.choice(np.arange(1, len(data)), 40, replace=False))
    chunks = [data[a:b] for a, b in zip(np.r_[0, cuts], np.r_[cuts, len(data)], strict=True)]
    chunked = pdm.decode_payloads(chunks, cfg).concatenated()
    assert chunked.shape == whole.shape
    assert np.allclose(chunked, whole, atol=1e-12)


def _pkt(seq: int, data: bytes) -> bytes:
    return struct.pack("<H", seq) + data


def test_gap_resets_filter_and_splits_segments():
    cfg = pdm.PdmConfig(1_024_000, 32, payload_offset=2, sequence=CounterConfig(0, 2))
    pk = [_pkt(s, b"\xff" * 32) for s in (0, 1, 2, 5, 6, 6, 4, 7)]
    res = pdm.decode_payloads(pk, cfg)
    assert res.gaps == 1
    assert len(res.segments) == 2 and res.segments[1].gap_before and res.segments[1].first_packet == 3
    assert res.packets_skipped == 2  # duplicate 6 and late 4
    assert res.packets_used == 6
    assert res.segments[0].samples.shape[0] == 3 * 256 // 32


def test_no_sequence_warns_about_stitching():
    res = pdm.decode_payloads([b"\x00" * 8], pdm.PdmConfig(1_024_000, 32))
    assert any("cannot be detected" in w for w in res.warnings)


def test_stereo_interleaved():
    cfg = pdm.PdmConfig(1_024_000, 16, channels="stereo_interleaved")
    res = pdm.decode_payloads([b"\xaa" * 512], cfg)  # bits 1,0,1,0 -> L=1, R=0
    x = res.concatenated()
    assert x.shape[1] == 2
    assert np.allclose(x[40:, 0], 1.0, atol=1e-6) and np.allclose(x[40:, 1], -1.0, atol=1e-6)


def test_wav_export(tmp_path):
    x = np.array([0.0, 0.5, -0.5, 2.0, -2.0])
    info = pdm.write_wav(str(tmp_path / "a.wav"), x, 48_000)
    assert info["clipped_samples"] == 2
    with wave.open(str(tmp_path / "a.wav")) as w:
        assert (w.getframerate(), w.getnchannels(), w.getsampwidth(), w.getnframes()) == (48_000, 1, 2, 5)
        v = np.frombuffer(w.readframes(5), "<i2")
    assert v.tolist() == [0, 16384, -16384, 32767, -32767]


def test_low_throughput_warning():
    recs = [
        PacketRecord(i, i * 10_000_000, "t", None, Direction.RX, None, 1, "ATT", 10, None, None, payload_bytes=b"\x55" * 10, stream_id="s")
        for i in range(20)
    ]
    res = pdm.decode_records(recs, pdm.PdmConfig(3_072_000, 64))
    assert any("far below" in w for w in res.warnings)


def test_invalid_config():
    with pytest.raises(ValueError):
        pdm.PdmConfig(1e6, 0)
    with pytest.raises(ValueError):
        pdm.PdmConfig(1e6, 32, bit_order="middle")
