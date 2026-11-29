"""Optional PDM (Pulse Density Modulation) payload decoder.

Only use this when the device is *known* to transport packed 1-bit PDM samples. It is never
enabled automatically. PDM ≠ PDU.

Pipeline: verified framing -> payload slice -> numpy.unpackbits (configured bit order)
-> cast to float BEFORE mapping 0/1 -> -1/+1 -> FIR low-pass + decimation (streaming, filter
history and decimation phase kept across packets) -> PCM.

Gaps detected by a configured sequence counter reset the filter and start a new segment; the
decoder never stitches across missing data. Example only: 3.072 MHz / 64 = 48 kHz. Raw mono PDM
at 3.072 MHz is 3.072 Mbit/s before framing, which typical BLE links cannot sustain.
"""

from __future__ import annotations

import wave
from collections.abc import Sequence
from dataclasses import dataclass, field

import numpy as np
from numpy.lib.stride_tricks import sliding_window_view
from scipy import signal

from bt_analyzer.analysis.patterns import CounterConfig
from bt_analyzer.models import PacketRecord


@dataclass
class PdmConfig:
    pdm_clock_hz: float
    decimation: int
    payload_offset: int = 0
    payload_length: int | None = None  # None = to end of payload
    bit_order: str = "msb"  # "msb": first bit in time is the byte's MSB
    channels: str = "mono"  # "mono" | "stereo_interleaved" (L,R,L,R bit order)
    sequence: CounterConfig | None = None  # optional packet counter inside the payload
    fir_taps: int | None = None  # default 16*decimation + 1
    cutoff_hz: float | None = None  # default 0.4 * output rate

    def __post_init__(self) -> None:
        if self.bit_order not in ("msb", "lsb"):
            raise ValueError("bit_order must be 'msb' or 'lsb'")
        if self.channels not in ("mono", "stereo_interleaved"):
            raise ValueError("channels must be 'mono' or 'stereo_interleaved'")
        if self.decimation < 1:
            raise ValueError("decimation must be >= 1")
        if self.pdm_clock_hz <= 0:
            raise ValueError("pdm_clock_hz must be > 0")

    @property
    def n_channels(self) -> int:
        return 2 if self.channels == "stereo_interleaved" else 1

    @property
    def output_rate(self) -> float:
        # per-channel bit rate equals the PDM clock (stereo uses both clock edges)
        return self.pdm_clock_hz / self.decimation

    @property
    def required_bitrate(self) -> float:
        return self.pdm_clock_hz * self.n_channels

    def design_fir(self) -> np.ndarray:
        taps = self.fir_taps or 16 * self.decimation + 1
        cutoff = self.cutoff_hz or 0.4 * self.output_rate
        if not 0 < cutoff < self.pdm_clock_hz / 2:
            raise ValueError("cutoff must be between 0 and the PDM Nyquist frequency")
        return signal.firwin(taps, cutoff, fs=self.pdm_clock_hz, window="blackman")


def bytes_to_bits(data: bytes, bit_order: str = "msb") -> np.ndarray:
    return np.unpackbits(np.frombuffer(data, dtype=np.uint8), bitorder="big" if bit_order == "msb" else "little")


def bits_to_bipolar(bits: np.ndarray) -> np.ndarray:
    # cast first: uint8 arithmetic (0*2-1) would wrap to 255
    return bits.astype(np.float32) * 2.0 - 1.0


def bit_density(bits: np.ndarray) -> float:
    return float(bits.mean()) if bits.size else float("nan")


class FirDecimator:
    """Exact streaming FIR + decimation. Output n uses input samples up to global index n*M.

    Processing in chunks gives the same output as processing in one call.
    """

    def __init__(self, taps: np.ndarray, decimation: int) -> None:
        self.h_rev = np.asarray(taps, dtype=np.float64)[::-1].copy()
        self.L = len(taps)
        self.M = decimation
        self.reset()

    @property
    def group_delay_in(self) -> float:
        return (self.L - 1) / 2

    def reset(self) -> None:
        self.hist = np.zeros(self.L - 1)
        self.pos = 0  # global index of the next input sample

    def process(self, x: np.ndarray, block: int = 8192) -> np.ndarray:
        n = len(x)
        if n == 0:
            return np.empty(0)
        ext = np.concatenate([self.hist, np.asarray(x, dtype=np.float64)])
        first = -(-self.pos // self.M) * self.M  # first output-aligned global index >= pos
        start = first - self.pos
        if start < n:
            win = sliding_window_view(ext, self.L)[start :: self.M]
            parts = [win[i : i + block] @ self.h_rev for i in range(0, len(win), block)]
            y = np.concatenate(parts)
        else:
            y = np.empty(0)
        if self.L > 1:
            self.hist = ext[-(self.L - 1) :].copy()
        self.pos += n
        return y


@dataclass
class PdmSegment:
    first_packet: int  # index into the packet list given to the decoder
    samples: np.ndarray  # shape (n, channels), float, nominal full scale ±1
    gap_before: bool = False


@dataclass
class PdmResult:
    config: PdmConfig
    segments: list[PdmSegment] = field(default_factory=list)
    packets_used: int = 0
    packets_skipped: int = 0
    gaps: int = 0
    bit_density: float = float("nan")
    bits_total: int = 0
    warnings: list[str] = field(default_factory=list)
    filter_delay_out_samples: float = 0.0

    @property
    def sample_rate(self) -> float:
        return self.config.output_rate

    def concatenated(self) -> np.ndarray:
        """All segments joined (gaps are NOT filled; segment boundaries are discontinuities)."""
        if not self.segments:
            return np.empty((0, self.config.n_channels))
        return np.concatenate([s.samples for s in self.segments])

    def metrics(self) -> dict[str, float]:
        x = self.concatenated()
        if x.size == 0:
            return {}
        return {
            "output_rate_hz": self.sample_rate,
            "samples": int(x.shape[0]),
            "duration_s": x.shape[0] / self.sample_rate,
            "dc_offset": float(x.mean()),
            "rms": float(np.sqrt((x**2).mean())),
            "peak": float(np.abs(x).max()),
            "clipped_samples": int((np.abs(x) >= 1.0).sum()),
            "bit_density": self.bit_density,
            "segments": len(self.segments),
            "gaps": self.gaps,
        }


class PdmStreamDecoder:
    def __init__(self, cfg: PdmConfig) -> None:
        self.cfg = cfg
        self.taps = cfg.design_fir()
        self.decs = [FirDecimator(self.taps, cfg.decimation) for _ in range(cfg.n_channels)]
        self.result = PdmResult(cfg, filter_delay_out_samples=self.decs[0].group_delay_in / cfg.decimation)
        self._ones = 0
        self._prev_counter: int | None = None
        self._cur: list[np.ndarray] = []
        self._cur_first = 0
        self._gap_pending = False
        self._index = -1
        if cfg.sequence is None:
            self.result.warnings.append("No sequence counter configured: missing packets cannot be detected and would be stitched.")

    def _close_segment(self) -> None:
        if self._cur:
            self.result.segments.append(PdmSegment(self._cur_first, np.concatenate(self._cur), self._gap_pending))
            self._gap_pending = False
        self._cur = []

    def _reset(self) -> None:
        self._close_segment()
        for d in self.decs:
            d.reset()
        self._gap_pending = True

    def feed(self, payload: bytes) -> None:
        self._index += 1
        cfg = self.cfg
        if cfg.sequence is not None:
            c = cfg.sequence.read(payload)
            if c is None:
                self.result.packets_skipped += 1
                self.result.warnings.append(f"packet {self._index}: too short for sequence counter")
                return
            if self._prev_counter is not None:
                mod = cfg.sequence.modulus
                delta = (c - self._prev_counter) % mod
                if delta == 0 or delta >= mod // 2:
                    self.result.packets_skipped += 1  # duplicate or out of order: never reorder silently
                    return
                if delta != cfg.sequence.step:
                    self.result.gaps += 1
                    self._reset()
            self._prev_counter = c
        end = None if cfg.payload_length is None else cfg.payload_offset + cfg.payload_length
        data = payload[cfg.payload_offset : end]
        if cfg.payload_length is not None and len(data) < cfg.payload_length:
            self.result.packets_skipped += 1
            self.result.warnings.append(f"packet {self._index}: payload shorter than configured length")
            return
        bits = bytes_to_bits(data, cfg.bit_order)
        self._ones += int(bits.sum())
        self.result.bits_total += bits.size
        x = bits_to_bipolar(bits)
        if cfg.n_channels == 2:
            outs = [self.decs[0].process(x[0::2]), self.decs[1].process(x[1::2])]
            n = min(len(o) for o in outs)
            y = np.stack([o[:n] for o in outs], axis=1)
        else:
            y = self.decs[0].process(x)[:, None]
        if not self._cur:
            self._cur_first = self._index
        if len(y):
            self._cur.append(y)
        self.result.packets_used += 1

    def finish(self) -> PdmResult:
        self._close_segment()
        self.result.bit_density = self._ones / self.result.bits_total if self.result.bits_total else float("nan")
        return self.result


def decode_payloads(payloads: Sequence[bytes], cfg: PdmConfig) -> PdmResult:
    dec = PdmStreamDecoder(cfg)
    for p in payloads:
        dec.feed(p)
    return dec.finish()


def decode_records(records: Sequence[PacketRecord], cfg: PdmConfig) -> PdmResult:
    """Decode records of ONE user-selected stream, in capture order."""
    payloads = [r.payload_bytes for r in records if r.payload_bytes is not None]
    res = decode_payloads(payloads, cfg)
    ts = [r.capture_timestamp_ns for r in records if r.capture_timestamp_ns is not None and r.payload_bytes is not None]
    if len(ts) >= 2 and ts[-1] > ts[0]:
        observed = res.bits_total / ((ts[-1] - ts[0]) / 1e9)
        if observed < 0.5 * cfg.required_bitrate:
            res.warnings.append(
                f"Observed payload bit rate {observed:,.0f} bit/s is far below the configured PDM rate "
                f"{cfg.required_bitrate:,.0f} bit/s: the configuration is probably wrong or the data is not raw PDM."
            )
    return res


def spectrum(x: np.ndarray, rate: float) -> tuple[np.ndarray, np.ndarray]:
    """Single-sided magnitude spectrum in dBFS (Hann window) of a 1-D signal."""
    x = np.asarray(x, dtype=np.float64)
    if x.size < 2:
        return np.empty(0), np.empty(0)
    w = np.hanning(x.size)
    X = np.fft.rfft((x - x.mean()) * w)
    mag = np.abs(X) * 2 / w.sum()
    return np.fft.rfftfreq(x.size, 1 / rate), 20 * np.log10(np.maximum(mag, 1e-12))


def write_wav(path: str, samples: np.ndarray, rate: float, gain: float = 1.0) -> dict[str, int]:
    """Write 16-bit PCM. Scaling: int16 = round(clip(x * gain, -1, 1) * 32767). Returns clip count."""
    x = np.asarray(samples, dtype=np.float64)
    if x.ndim == 1:
        x = x[:, None]
    scaled = x * gain
    clipped = int((np.abs(scaled) > 1.0).sum())
    pcm = np.round(np.clip(scaled, -1.0, 1.0) * 32767).astype("<i2")
    if int(round(rate)) != rate:
        raise ValueError(f"WAV needs an integer sample rate, got {rate}")
    with wave.open(path, "wb") as w:
        w.setnchannels(x.shape[1])
        w.setsampwidth(2)
        w.setframerate(int(rate))
        w.writeframes(pcm.tobytes())
    return {"frames": int(x.shape[0]), "channels": int(x.shape[1]), "clipped_samples": clipped}
