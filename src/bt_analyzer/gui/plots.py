"""Charts, payload analysis and PDM panels."""

from __future__ import annotations

import numpy as np
import pyqtgraph as pg
from PySide6.QtCore import QObject, QRunnable, Qt, QThreadPool, Signal
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QDoubleSpinBox,
    QFileDialog,
    QFormLayout,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QSpinBox,
    QSplitter,
    QVBoxLayout,
    QWidget,
)

from bt_analyzer.analysis import patterns, stats
from bt_analyzer.gui import theme
from bt_analyzer.gui.i18n import t
from bt_analyzer.models import Direction, PacketRecord
from bt_analyzer.protocol import pdm

pg.setConfigOptions(antialias=True)

WAVE_INITIAL_VIEW_S = 0.020  # a whole decode shows hundreds of cycles as a solid block; start zoomed in


class _Signals(QObject):
    done = Signal(object)
    failed = Signal(str)


class _Task(QRunnable):
    def __init__(self, fn, *args) -> None:
        super().__init__()
        self.fn, self.args, self.signals = fn, args, _Signals()

    def run(self) -> None:
        try:
            self.signals.done.emit(self.fn(*self.args))
        except Exception as exc:  # noqa: BLE001
            self.signals.failed.emit(f"{type(exc).__name__}: {exc}")


def run_background(fn, *args, on_done, on_error) -> _Task:
    t_ = _Task(fn, *args)
    t_.signals.done.connect(on_done)
    t_.signals.failed.connect(on_error)
    QThreadPool.globalInstance().start(t_)
    return t_


class _Plot(pg.PlotWidget):
    """PlotWidget whose title/axis labels are translation keys, restyled on theme/language change."""

    def __init__(self, title_key: str, x_key: str, y_key: str) -> None:
        super().__init__()
        self.keys = (title_key, x_key, y_key)
        self.restyle()

    def restyle(self) -> None:
        theme.style_plot(self, *(t(k) for k in self.keys))


def _mono(widget: QPlainTextEdit) -> QPlainTextEdit:
    from PySide6.QtGui import QFontDatabase

    widget.setFont(QFontDatabase.systemFont(QFontDatabase.FixedFont))
    return widget


# ----------------------------------------------------------------------------- traffic charts
class ChartsWidget(QWidget):
    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self.thr = _Plot("ch_thr", "ax_time", "ax_bps")
        self.rate = _Plot("ch_rate", "ax_time", "ax_pps")
        self.iat = _Plot("ch_iat", "ax_ms", "ax_count")
        self.len = _Plot("ch_len", "ax_bytes", "ax_count")
        self.note = QLabel()
        self.note.setObjectName("muted")
        g = QGridLayout(self)
        g.addWidget(self.note, 0, 0, 1, 2)
        g.addWidget(self.thr, 1, 0)
        g.addWidget(self.rate, 1, 1)
        g.addWidget(self.iat, 2, 0)
        g.addWidget(self.len, 2, 1)
        self._recs: list[PacketRecord] = []
        self.retranslate()

    def retranslate(self) -> None:
        self.note.setText(t("charts_note"))
        for w in (self.thr, self.rate, self.iat, self.len):
            w.restyle()
        self.update_records(self._recs)  # series colours follow the theme

    def update_records(self, recs: list[PacketRecord]) -> None:
        self._recs = recs
        for w in (self.thr, self.rate, self.iat, self.len):
            w.clear()
        if not recs:
            return
        s = theme.current().series
        t_, pk, by = stats.throughput_series(recs, bin_s=0.1, use_payload=False)
        if t_.size:
            self.thr.plot(t_, by, pen=pg.mkPen(s[0], width=2), fillLevel=0, brush=(*pg.mkColor(s[0]).getRgb()[:3], 40))
            self.rate.plot(t_, pk, pen=pg.mkPen(s[1], width=2))
        iat = stats.inter_arrival_s(recs) * 1e3
        if iat.size:
            hi = np.percentile(iat, 99.5) if iat.size > 10 else iat.max()
            y, edges = np.histogram(iat, bins=60, range=(0, max(hi, 1e-3)))
            self.iat.plot(edges, y, stepMode="center", fillLevel=0, pen=pg.mkPen(s[0]), brush=(*pg.mkColor(s[0]).getRgb()[:3], 120))
        lengths = np.array([r.captured_length for r in recs])
        vals, counts = np.unique(lengths, return_counts=True)
        self.len.addItem(pg.BarGraphItem(x=vals, height=counts, width=0.8, brush=s[2], pen=pg.mkPen(None)))


# ----------------------------------------------------------------------------- payload analysis
class PayloadWidget(QWidget):
    """Per-stream payload analysis. Hypotheses are labelled as such; loss needs a configured counter."""

    counterChanged = Signal()

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self.stream = QComboBox()
        self.stream.setMinimumWidth(220)
        self.refresh_btn = QPushButton()
        self.use_counter = QCheckBox()
        self.c_off = QSpinBox(maximum=512)
        self.c_width = QComboBox()
        self.c_width.addItems(["1", "2", "4"])
        self.c_width.setCurrentText("2")
        self.c_endian = QComboBox()
        self.c_endian.addItems(["little", "big"])
        self.c_step = QSpinBox(minimum=1, maximum=1 << 16, value=1)
        self.entropy = _Plot("pl_entropy", "ax_offset", "ax_entropy")
        self.entropy.setYRange(0, 8)
        self.text = _mono(QPlainTextEdit(readOnly=True))
        self.stream_lbl = QLabel()
        self._form_lbls = [QLabel() for _ in range(4)]
        top = QHBoxLayout()
        top.addWidget(self.stream_lbl)
        top.addWidget(self.stream, 1)
        top.addWidget(self.refresh_btn)
        form = QHBoxLayout()
        form.addWidget(self.use_counter)
        for lbl, w in zip(self._form_lbls, (self.c_off, self.c_width, self.c_endian, self.c_step), strict=True):
            form.addWidget(lbl)
            form.addWidget(w)
        form.addStretch(1)
        split = QSplitter(Qt.Horizontal)
        split.addWidget(self.entropy)
        split.addWidget(self.text)
        split.setSizes([500, 600])
        lay = QVBoxLayout(self)
        lay.addLayout(top)
        lay.addLayout(form)
        lay.addWidget(split, 1)
        self.refresh_btn.clicked.connect(lambda *_: self.counterChanged.emit())
        self.use_counter.toggled.connect(lambda *_: self.counterChanged.emit())
        self.last_sequence: patterns.SequenceReport | None = None
        self._recs: list[PacketRecord] | None = None
        self.retranslate()

    def retranslate(self) -> None:
        self.stream_lbl.setText(t("pl_stream"))
        self.refresh_btn.setText(t("pl_analyze"))
        self.use_counter.setText(t("pl_use_counter"))
        for lbl, key in zip(self._form_lbls, ("pl_offset", "pl_width", "pl_endian", "pl_step"), strict=True):
            lbl.setText(t(key))
        self.entropy.restyle()
        if self._recs is not None:
            self.analyze(self._recs)

    def set_streams(self, streams: list[str]) -> None:
        cur = self.stream.currentText()
        if streams == [self.stream.itemText(i) for i in range(self.stream.count())]:
            return
        self.stream.blockSignals(True)
        self.stream.clear()
        self.stream.addItems(streams)
        if cur in streams:
            self.stream.setCurrentText(cur)
        self.stream.blockSignals(False)

    def counter_config(self) -> patterns.CounterConfig | None:
        if not self.use_counter.isChecked():
            return None
        return patterns.CounterConfig(self.c_off.value(), int(self.c_width.currentText()), self.c_endian.currentText(), self.c_step.value())

    def analyze(self, recs: list[PacketRecord]) -> None:
        self._recs = recs
        sid = self.stream.currentText()
        rs = [r for r in recs if r.stream_id == sid and r.payload_bytes is not None and r.direction is Direction.RX]
        self.entropy.clear()
        self.last_sequence = None
        if not rs:
            self.text.setPlainText(t("pl_none"))
            return
        payloads = [r.payload_bytes for r in rs]
        ent = patterns.byte_entropy_per_offset(payloads, 256)
        color = theme.current().series[3]
        self.entropy.addItem(pg.BarGraphItem(x=np.arange(ent.size), height=np.nan_to_num(ent), width=0.8, brush=color, pen=pg.mkPen(None)))
        st = stats.compute_stats(sid, rs)
        lines = [
            t("pl_summary", sid=sid, n=st.count, b=st.total_bytes),
            t("pl_rate", pps=st.packet_rate or 0, bps=st.bytes_per_s or 0, lo=st.length_min, hi=st.length_max),
            t("pl_iat", v=", ".join(f"{k}={v:.3f}" for k, v in st.iat_ms.items())),
            "",
            t("pl_hyp"),
        ]
        consts = patterns.constant_header_candidates(payloads)
        lines.append(t("pl_const", v=" ".join(f"@{c.offset}=0x{c.value:02x}" for c in consts[:16]) or t("none")))
        for h in patterns.counter_candidates(payloads)[:5]:
            lines.append(t("pl_counter_cand", o=h.offset, w=h.width, e=h.endian, s=h.step, sc=h.score))
        xs = patterns.adjacent_xor(payloads[:6])
        for i, x in enumerate(xs):
            lines.append(f"  xor[{i}->{i + 1}] {x[:24].hex(' ')}")
        cfg = self.counter_config()
        lines.append("")
        if cfg is None:
            lines.append(t("pl_loss_na"))
        else:
            seq = patterns.analyze_sequence(payloads, cfg)
            self.last_sequence = seq
            d = seq.to_dict()
            lines.append(
                t("pl_seq", o=cfg.offset, w=cfg.width, e=cfg.endian, io=d["in_order"], g=d["gaps"], m=d["missing_counter_values"],
                  d=d["duplicates"], ooo=d["out_of_order"], sh=d["short_payloads"], r=d["inferred_loss_ratio"])
            )
            lines.append(t("pl_seq_note"))
            for ev in seq.events[:20]:
                lines.append(f"  [{ev.index}] {ev.kind} expected={ev.expected} got={ev.got} missing={ev.missing}")
        self.text.setPlainText("\n".join(lines))


# ----------------------------------------------------------------------------- PDM
class PdmWidget(QWidget):
    def __init__(self, payload: PayloadWidget, parent=None) -> None:
        super().__init__(parent)
        self.payload = payload
        self.enable = QCheckBox()
        self.enable.setStyleSheet("font-weight: 600;")
        self.clock = QDoubleSpinBox(decimals=0, minimum=1, maximum=50e6, value=3_072_000, suffix=" Hz")
        self.dec = QSpinBox(minimum=1, maximum=4096, value=64)
        self.off = QSpinBox(maximum=4096)
        self.length = QSpinBox(maximum=4096)
        self.bit_order = QComboBox()
        self.bit_order.addItems(["msb", "lsb"])
        self.channels = QComboBox()
        self.channels.addItems(["mono", "stereo_interleaved"])
        self.use_seq = QCheckBox()
        self.rate_lbl = QLabel()
        self.decode_btn = QPushButton()
        self.decode_btn.setObjectName("primary")
        self.wav_btn = QPushButton()
        self.wav_btn.setEnabled(False)
        self.gain = QDoubleSpinBox(minimum=0.01, maximum=100, value=1.0, singleStep=0.5)
        self.form = QFormLayout()
        self.form.addRow(self.enable)
        self._rows = []
        for key, w in (("pdm_clock", self.clock), ("pdm_dec", self.dec), ("pdm_rate", self.rate_lbl), ("pdm_off", self.off),
                       ("pdm_len", self.length), ("pdm_bit_order", self.bit_order), ("pdm_channels", self.channels)):
            lbl = QLabel()
            self._rows.append((lbl, key))
            self.form.addRow(lbl, w)
        self.form.addRow(self.use_seq)
        gain_lbl = QLabel()
        self._rows.append((gain_lbl, "pdm_gain"))
        self.form.addRow(gain_lbl, self.gain)
        btns = QHBoxLayout()
        btns.addWidget(self.decode_btn)
        btns.addWidget(self.wav_btn)
        self.form.addRow(btns)
        self.wave = _Plot("pdm_wave", "ax_time", "ax_amp")
        self.spec = _Plot("pdm_spec", "ax_hz", "ax_dbfs")
        self.info = _mono(QPlainTextEdit(readOnly=True))
        left = QWidget()
        lv = QVBoxLayout(left)
        lv.addLayout(self.form)
        lv.addWidget(self.info)
        lay = QHBoxLayout(self)
        lay.addWidget(left, 1)
        right = QVBoxLayout()
        right.addWidget(self.wave)
        right.addWidget(self.spec)
        lay.addLayout(right, 2)
        self.clock.valueChanged.connect(self._rate)
        self.dec.valueChanged.connect(self._rate)
        self.wav_btn.clicked.connect(self._export_wav)
        self.result: pdm.PdmResult | None = None
        self._task = None
        self._error_msg: str | None = None
        self._rate()
        self.retranslate()

    def retranslate(self) -> None:
        self.enable.setText(t("pdm_enable"))
        for lbl, key in self._rows:
            lbl.setText(t(key))
        self.length.setSpecialValueText(t("pdm_len_rest"))
        self.use_seq.setText(t("pdm_use_seq"))
        self.decode_btn.setText(t("pdm_decode"))
        self.wav_btn.setText(t("pdm_wav"))
        self.wave.restyle()
        self.spec.restyle()
        if self.result is not None:
            self._render(self.result)
        elif self._error_msg is not None:
            self.info.setPlainText(t("pdm_failed", m=self._error_msg))
        elif self.decode_btn.isEnabled():
            self.info.setPlainText(t("pdm_intro"))

    def _rate(self) -> None:
        self.rate_lbl.setText(f"{self.clock.value() / self.dec.value():,.2f} Hz")

    def config(self) -> pdm.PdmConfig:
        return pdm.PdmConfig(
            pdm_clock_hz=self.clock.value(),
            decimation=self.dec.value(),
            payload_offset=self.off.value(),
            payload_length=self.length.value() or None,
            bit_order=self.bit_order.currentText(),
            channels=self.channels.currentText(),
            sequence=self.payload.counter_config() if self.use_seq.isChecked() else None,
        )

    def decode(self, recs: list[PacketRecord]) -> None:
        if not self.enable.isChecked():
            QMessageBox.information(self, "PDM", t("pdm_confirm"))
            return
        sid = self.payload.stream.currentText()
        rs = [r for r in recs if r.stream_id == sid and r.direction is Direction.RX and r.payload_bytes is not None]
        if not rs:
            QMessageBox.information(self, "PDM", t("pdm_no_recs", sid=sid))
            return
        try:
            cfg = self.config()
        except ValueError as exc:
            QMessageBox.warning(self, "PDM", str(exc))
            return
        if self.use_seq.isChecked() and cfg.sequence is None:
            QMessageBox.warning(self, "PDM", t("pdm_need_counter"))
            return
        self.decode_btn.setEnabled(False)
        self._error_msg = None
        self.info.setPlainText(t("pdm_decoding"))
        self._task = run_background(pdm.decode_records, rs, cfg, on_done=self._done, on_error=self._error)

    def _error(self, msg: str) -> None:
        self.decode_btn.setEnabled(True)
        self._error_msg = msg
        self.info.setPlainText(t("pdm_failed", m=msg))

    def _done(self, res: pdm.PdmResult) -> None:
        self.decode_btn.setEnabled(True)
        self.result = res
        self._render(res, reset_view=True)

    def _render(self, res: pdm.PdmResult, reset_view: bool = False) -> None:
        """Draw ``res``. ``reset_view``: new result -> show the first 20 ms; otherwise keep the user's zoom."""
        self.wave.clear()
        self.spec.clear()
        s = theme.current().series
        x = res.concatenated()
        m = res.metrics()
        lines = [f"{k}: {v:.6g}" if isinstance(v, float) else f"{k}: {v}" for k, v in m.items()]
        lines.append(t("pdm_used", u=res.packets_used, s=res.packets_skipped))
        lines.append(t("pdm_fir", d=res.filter_delay_out_samples))
        lines += [f"⚠ {w}" for w in res.warnings]
        if x.size:
            tt = np.arange(x.shape[0]) / res.sample_rate
            self.wave.plot(tt, x[:, 0], pen=pg.mkPen(s[0]))
            if reset_view:
                vb = self.wave.getViewBox()
                vb.setAutoVisible(y=True)  # y range fits the samples inside the visible window
                self.wave.setXRange(0, min(WAVE_INITIAL_VIEW_S, tt[-1]), padding=0)
                vb.enableAutoRange(axis=pg.ViewBox.YAxis)
            pos = 0
            for seg in res.segments:
                if seg.gap_before:
                    self.wave.addItem(pg.InfiniteLine(pos / res.sample_rate, pen=pg.mkPen(s[4], style=Qt.DashLine)))
                pos += seg.samples.shape[0]
            f, db = pdm.spectrum(x[:, 0], res.sample_rate)
            self.spec.plot(f, db, pen=pg.mkPen(s[4]))
            k = int(np.argmax(db[1:])) + 1
            lines.append(t("pdm_peak", f=f[k], db=db[k]))
            lines.append(t("pdm_view_hint"))
        self.wav_btn.setEnabled(bool(x.size))
        self.info.setPlainText("\n".join(lines))

    def _export_wav(self) -> None:
        if self.result is None:
            return
        path, _ = QFileDialog.getSaveFileName(self, t("wav_title"), "decoded.wav", "WAV (*.wav)")
        if not path:
            return
        try:
            info = pdm.write_wav(path, self.result.concatenated(), self.result.sample_rate, self.gain.value())
        except ValueError as exc:
            QMessageBox.warning(self, "WAV", str(exc))
            return
        QMessageBox.information(self, "WAV", t("wav_wrote", path=path, info=info, rate=self.result.sample_rate, g=self.gain.value()))
