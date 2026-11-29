"""Regenerate the README screenshots in docs/images/ from the SYNTHETIC demo capture.

    QT_QPA_PLATFORM=offscreen python scripts/make_screenshots.py [OUT_DIR] [--zh]

Default: English light-theme set plus two Traditional Chinese dark-theme images.
``--zh``: Traditional Chinese light-theme set (``*_zh.png``) for README.zh-TW.md.

Uses a temporary session directory and settings file, so nothing from the user's own
sessions or preferences appears in the images.
"""

from __future__ import annotations

import os
import sys
import tempfile
import time
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtCore import QSettings  # noqa: E402
from PySide6.QtWidgets import QApplication  # noqa: E402

from bt_analyzer.gui.main import MainWindow  # noqa: E402


def pump(app: QApplication, cond, timeout: float = 30.0) -> bool:
    t0 = time.monotonic()
    while time.monotonic() - t0 < timeout:
        app.processEvents()
        if cond():
            return True
        time.sleep(0.01)
    return False


def settle(app: QApplication, n: int = 20) -> None:
    for _ in range(n):
        app.processEvents()


def select_att_value(w: MainWindow) -> None:
    """Select the ATT value field in the protocol tree so its bytes are highlighted in the hex view."""
    for i in range(w.tree.topLevelItemCount()):
        it = w.tree.topLevelItem(i)
        if it.text(0) in ("ATT", "btatt"):
            for j in range(it.childCount()):
                if it.child(j).text(0) in ("value", "btatt.value"):
                    w.tree.setCurrentItem(it.child(j))
                    return


def main() -> int:
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    zh = "--zh" in sys.argv[1:]
    out = Path(args[0] if args else "docs/images")
    sfx = "_zh" if zh else ""
    out.mkdir(parents=True, exist_ok=True)
    app = QApplication([])
    tmp = Path(tempfile.mkdtemp(prefix="bt_analyzer_shots_"))
    settings = QSettings(str(tmp / "settings.ini"), QSettings.IniFormat)
    w = MainWindow(session_root=tmp / "sessions", settings=settings, language="zh_TW" if zh else "en", theme_mode="light")
    w.decoder.setCurrentIndex(w.decoder.findData("builtin"))
    w.resize(1440, 900)
    w.show()
    pump(app, lambda: w.probe is not None)
    settle(app)
    shots: list[str] = []

    def save(name: str) -> None:
        if sfx:
            name = name.replace(".png", f"{sfx}.png")
        w.statusBar().clearMessage()  # the temporary session path is noise in a screenshot
        settle(app)
        w.grab().save(str(out / name))
        shots.append(name)

    save("welcome.png")

    w.open_demo()
    pump(app, lambda: w.backend.status().done and len(w.model.all_records()) == 428)
    w.payload.c_off.setValue(2)
    w.payload.use_counter.setChecked(True)
    settle(app)
    w.table.selectRow(16)
    settle(app)
    select_att_value(w)
    save("packets.png")

    w.tabs.setCurrentWidget(w.charts)
    w.refresh_charts(force=True)
    save("charts.png")

    w.tabs.setCurrentWidget(w.payload)
    save("payload.png")

    w.tabs.setCurrentIndex(3)
    p = w.pdm
    p.enable.setChecked(True)
    p.clock.setValue(256_000)
    p.dec.setValue(32)
    p.off.setValue(4)
    p.length.setValue(40)
    p.use_seq.setChecked(True)
    p.decode(w.model.all_records())
    pump(app, lambda: p.result is not None)
    p.spec.setXRange(0, 2000, padding=0)
    w.vsplit.setSizes([250, 650])
    save("pdm.png")

    if zh:
        w.close()
        for name in shots:
            print(out / name)
        return 0

    w.vsplit.setSizes([430, 430])
    w.tabs.setCurrentIndex(0)
    w.set_language("zh_TW")
    w.set_theme("dark")
    save("packets_zh_dark.png")

    w.tabs.setCurrentWidget(w.caps)
    w.vsplit.setSizes([200, 700])
    save("capabilities_zh_dark.png")

    w.close()
    for name in shots:
        print(out / name)
    return 0


if __name__ == "__main__":
    sys.exit(main())
