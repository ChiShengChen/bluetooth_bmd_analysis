from __future__ import annotations

import os
import time

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
pytest.importorskip("PySide6")
pytest.importorskip("pyqtgraph")

from PySide6.QtCore import QMimeData, QPointF, QSettings, Qt, QUrl  # noqa: E402
from PySide6.QtWidgets import QApplication  # noqa: E402

from bt_analyzer.gui import i18n, theme  # noqa: E402
from bt_analyzer.gui.hex_view import byte_positions, format_hex  # noqa: E402
from bt_analyzer.gui.main import MainWindow  # noqa: E402


def make_window(tmp_path, **kw):
    """Isolated settings file, so tests never touch the user's real preferences."""
    settings = QSettings(str(tmp_path / "settings.ini"), QSettings.IniFormat)
    kw.setdefault("language", "en")
    kw.setdefault("theme_mode", "light")
    return MainWindow(session_root=tmp_path / "sessions", auto_probe=False, settings=settings, **kw)


@pytest.fixture(scope="module")
def app():
    return QApplication.instance() or QApplication([])


def _pump(app, cond, timeout=10.0):
    t = time.monotonic()
    while time.monotonic() - t < timeout:
        app.processEvents()
        if cond():
            return True
        time.sleep(0.01)
    return False


def test_hex_positions():
    text = format_hex(bytes(range(40)))
    for i in (0, 15, 16, 39):
        h, a = byte_positions(i)
        assert text[h : h + 2] == f"{i:02x}"
        assert text[a] == (chr(i) if 32 <= i < 127 else ".")


def test_import_filter_select_export(app, tmp_path, synth_files, monkeypatch):
    w = make_window(tmp_path, max_rows=300)
    w.open_file(synth_files["btsnoop_h4"])
    assert _pump(app, lambda: w.backend.status().done and w.session.count == 427)
    app.processEvents()
    assert w.model.trimmed > 0 and len(w.model.all_records()) <= 300  # bounded in memory
    assert w.session.count == 427  # full history on disk
    assert all(r.direction.value == "RX" for r in w.model.visible_records())  # default RX view
    w.f_tx.setChecked(True)
    w.f_unk.setChecked(True)
    assert w.model.rowCount() == len(w.model.all_records())
    w.f_text.setText("att0x0012")
    assert all(r.stream_id == "h0x0040/att0x0012" for r in w.model.visible_records())
    w.table.selectRow(0)
    app.processEvents()
    assert w.tree.topLevelItemCount() >= 3
    assert w.hex.label.text().startswith("raw bytes")
    assert w.payload.stream.currentText() == "h0x0040/att0x0012"
    w.payload.c_off.setValue(2)
    w.payload.use_counter.setChecked(True)
    app.processEvents()
    assert w.payload.last_sequence is not None
    assert w.kpi_loss.value.text() == "2"  # injected: 2 missing counter values
    assert "inferred device loss (configured counter)" in w.kpi_loss.toolTip()
    assert w.kpi_total.value.text() == "427"
    # export (dialogs patched)
    from PySide6.QtWidgets import QFileDialog, QMessageBox

    monkeypatch.setattr(QMessageBox, "warning", lambda *a, **k: QMessageBox.Yes)
    monkeypatch.setattr(QMessageBox, "information", lambda *a, **k: None)
    monkeypatch.setattr(QFileDialog, "getExistingDirectory", lambda *a, **k: str(tmp_path / "exp"))
    w.on_export()
    assert (tmp_path / "exp" / "packets.jsonl").exists()
    assert len((tmp_path / "exp" / "packets.jsonl").read_text().splitlines()) == 427
    w.close()


def test_pdm_panel(app, tmp_path, synth_files):
    w = make_window(tmp_path)
    w.open_file(synth_files["btsnoop_h4"])
    assert _pump(app, lambda: w.backend.status().done and len(w.model.all_records()) == 427)
    w.pdm.enable.setChecked(True)
    w.pdm.clock.setValue(256000)
    w.pdm.dec.setValue(32)
    w.pdm.off.setValue(4)
    w.pdm.length.setValue(40)
    # without a counter the duplicate packet is stitched in: decoder must warn about it
    w.pdm.decode(w.model.all_records())
    assert _pump(app, lambda: w.pdm.result is not None)
    assert any("stitched" in x for x in w.pdm.result.warnings)
    # with the verified counter, gaps/duplicates are handled and the tone is clean
    w.pdm.result = None
    w.payload.c_off.setValue(2)
    w.payload.use_counter.setChecked(True)
    w.pdm.use_seq.setChecked(True)
    w.pdm.decode(w.model.all_records())
    assert _pump(app, lambda: w.pdm.result is not None)
    m = w.pdm.result.metrics()
    assert m["output_rate_hz"] == 8000 and m["segments"] == 2 and m["gaps"] == 1
    assert "spectral peak 400.0 Hz" in w.pdm.info.toPlainText()
    (x0, x1), _ = w.pdm.wave.getViewBox().viewRange()
    assert x0 == 0 and abs(x1 - 0.020) < 1e-9  # waveform opens on the first 20 ms
    w.pdm.wave.setXRange(0.1, 0.3, padding=0)  # user zoom survives a theme / language change
    w.set_theme("dark")
    (x0, x1), _ = w.pdm.wave.getViewBox().viewRange()
    assert abs(x0 - 0.1) < 1e-9 and abs(x1 - 0.3) < 1e-9
    w.close()


def test_language_switch_and_persistence(app, tmp_path, synth_files):
    w = make_window(tmp_path)
    assert w.windowTitle() == "Bluetooth RX Packet Analyzer"
    w.open_file(synth_files["btsnoop_h4"])
    assert _pump(app, lambda: w.backend.status().done and len(w.model.all_records()) == 427)
    w.table.selectRow(0)
    app.processEvents()
    w.payload.c_off.setValue(2)
    w.payload.use_counter.setChecked(True)
    app.processEvents()
    w.set_language("zh_TW")
    assert w.windowTitle() == "藍牙 RX 封包分析器"
    assert w.tabs.tabText(0) == "封包"
    assert w.model.headerData(1, Qt.Horizontal) == "時間 (s)"
    assert w.hex.label.text().startswith("原始位元組")
    assert w.f_proto.itemText(0) == "所有協定"
    assert "已設定計數器" in w.payload.text.toPlainText()  # analysis text re-rendered
    assert w.kpi_loss.title.text() == "推測裝置遺失" and w.kpi_loss.value.text() == "2"
    assert w.source.currentData() == "import" and w.decoder.currentData() == "auto"  # data keys unchanged
    assert w.settings.value("language") == "zh_TW"
    w.close()
    w2 = MainWindow(session_root=tmp_path / "s2", auto_probe=False, settings=w.settings, theme_mode="light")
    assert i18n.language() == "zh_TW" and w2.lang_acts["zh_TW"].isChecked()  # remembered
    w2.set_language("en")
    assert w2.tabs.tabText(0) == "Packet"
    w2.close()


def test_every_string_has_both_languages():
    for key, pair in i18n.STRINGS.items():
        assert len(pair) == 2 and all(pair), key
        en, zh = pair
        fields = {f for f in __import__("string").Formatter().parse(en) if f[1]}
        assert {f[1] for f in fields} == {f[1] for f in __import__("string").Formatter().parse(zh) if f[1]}, key


def test_theme_switch(app, tmp_path):
    w = make_window(tmp_path, theme_mode="light")
    assert not theme.current().dark
    w.set_theme("dark")
    assert theme.current().dark and w.theme_acts["dark"].isChecked()
    assert app.palette().color(app.palette().ColorRole.Window).name() == theme.DARK.window
    w.theme_btn.click()
    assert not theme.current().dark and w.settings.value("theme") == "light"
    w.close()


def test_welcome_demo_and_drop(app, tmp_path, synth_files):
    w = make_window(tmp_path)
    assert w.stack.currentWidget() is w.welcome
    w.open_demo()
    assert w.stack.currentWidget() is w.table
    assert _pump(app, lambda: w.backend.status().done and len(w.model.all_records()) == 428)
    assert w.session.dir.name.endswith("SYNTHETIC_demo.pklg")

    from PySide6.QtGui import QDropEvent

    mime = QMimeData()
    mime.setUrls([QUrl.fromLocalFile(synth_files["pcapng"])])
    ev = QDropEvent(QPointF(10, 10), Qt.CopyAction, mime, Qt.LeftButton, Qt.NoModifier)
    w.dropEvent(ev)
    assert _pump(app, lambda: w.backend.status().done and len(w.model.all_records()) == 427)
    assert w.session.dir.name.endswith("SYNTHETIC_demo_h4_phdr.pcapng")
    w.close()
