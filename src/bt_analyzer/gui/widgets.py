"""Small presentational widgets: KPI cards, welcome page, capabilities view."""

from __future__ import annotations

from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import QBrush, QColor
from PySide6.QtWidgets import (
    QAbstractItemView,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QPlainTextEdit,
    QPushButton,
    QSplitter,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from bt_analyzer.capture.probe import ProbeReport, format_report
from bt_analyzer.gui import theme
from bt_analyzer.gui.i18n import has, t


class KpiCard(QFrame):
    """A titled number with a detail line."""

    def __init__(self, title_key: str, parent=None) -> None:
        super().__init__(parent)
        self.setObjectName("kpiCard")
        self.title_key = title_key
        self.title = QLabel(objectName="kpiTitle")
        self.value = QLabel("0", objectName="kpiValue")
        self.detail = QLabel(" ", objectName="kpiDetail")
        self.detail.setTextInteractionFlags(Qt.TextSelectableByMouse)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(12, 8, 12, 8)
        lay.setSpacing(2)
        lay.addWidget(self.title)
        lay.addWidget(self.value)
        lay.addWidget(self.detail)
        self.retranslate()

    def retranslate(self) -> None:
        self.title.setText(t(self.title_key))

    def set(self, value: str, detail: str = " ", color: str | None = None, tooltip: str = "") -> None:
        self.value.setText(value)
        self.detail.setText(detail or " ")
        self.value.setStyleSheet(f"color: {color};" if color else "")
        self.setToolTip(tooltip)


class WelcomePage(QWidget):
    openRequested = Signal()
    demoRequested = Signal()

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self.icon = QLabel("ᛒ")  # Bluetooth rune (Hagall + Bjarkan); plain text, no image asset
        self.icon.setAlignment(Qt.AlignCenter)
        self.icon.setStyleSheet("font-size: 54px;")
        self.title = QLabel(objectName="welcomeTitle", alignment=Qt.AlignCenter)
        self.body = QLabel(objectName="welcomeBody", alignment=Qt.AlignCenter)
        self.body.setWordWrap(True)
        self.privacy = QLabel(objectName="muted", alignment=Qt.AlignCenter)
        self.open_btn = QPushButton(objectName="primary")
        self.demo_btn = QPushButton(objectName="secondary")
        for b in (self.open_btn, self.demo_btn):
            b.setCursor(Qt.PointingHandCursor)
        btns = QHBoxLayout()
        btns.addStretch(1)
        btns.addWidget(self.open_btn)
        btns.addWidget(self.demo_btn)
        btns.addStretch(1)
        lay = QVBoxLayout(self)
        lay.addStretch(2)
        for w in (self.icon, self.title, self.body):
            lay.addWidget(w)
        lay.addSpacing(12)
        lay.addLayout(btns)
        lay.addSpacing(16)
        lay.addWidget(self.privacy)
        lay.addStretch(3)
        self.open_btn.clicked.connect(self.openRequested)
        self.demo_btn.clicked.connect(self.demoRequested)
        self.retranslate()

    def retranslate(self) -> None:
        self.title.setText(t("welcome_title"))
        self.body.setText(t("welcome_body"))
        self.privacy.setText("🔒 " + t("welcome_privacy"))
        self.open_btn.setText(t("welcome_open"))
        self.demo_btn.setText(t("welcome_demo"))


def _table(cols: int) -> QTableWidget:
    tw = QTableWidget(0, cols)
    tw.verticalHeader().setVisible(False)
    tw.setEditTriggers(QAbstractItemView.NoEditTriggers)
    tw.setSelectionBehavior(QAbstractItemView.SelectRows)
    tw.setAlternatingRowColors(True)
    tw.horizontalHeader().setStretchLastSection(True)
    tw.setWordWrap(True)
    return tw


class CapabilitiesWidget(QWidget):
    """Probe result as two colour-coded tables plus the full text report."""

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self.summary = QLabel(objectName="muted")
        self.summary.setWordWrap(True)
        self.caps = _table(2)
        self.checks = _table(3)
        self.raw_lbl = QLabel(objectName="muted")
        self.raw = QPlainTextEdit(readOnly=True)
        from PySide6.QtGui import QFontDatabase

        self.raw.setFont(QFontDatabase.systemFont(QFontDatabase.FixedFont))
        top = QSplitter(Qt.Horizontal)
        top.addWidget(self.caps)
        top.addWidget(self.checks)
        top.setSizes([380, 820])
        raw_box = QWidget()
        rl = QVBoxLayout(raw_box)
        rl.setContentsMargins(0, 0, 0, 0)
        rl.addWidget(self.raw_lbl)
        rl.addWidget(self.raw)
        split = QSplitter(Qt.Vertical)
        split.addWidget(top)
        split.addWidget(raw_box)
        split.setSizes([300, 150])
        lay = QVBoxLayout(self)
        lay.addWidget(self.summary)
        lay.addWidget(split, 1)
        self.report: ProbeReport | None = None
        self.message = ""
        self.retranslate()

    def set_message(self, text: str) -> None:
        self.message = text
        self.summary.setText(text)

    def set_report(self, rep: ProbeReport) -> None:
        self.report = rep
        self.retranslate()

    def retranslate(self) -> None:
        self.caps.setHorizontalHeaderLabels([t("caps_capability"), t("caps_status")])
        self.checks.setHorizontalHeaderLabels([t("caps_check"), t("caps_result"), t("caps_detail")])
        self.raw_lbl.setText(t("caps_raw"))
        rep = self.report
        if rep is None:
            self.summary.setText(self.message)
            return
        th = theme.current()
        colors = {"available": th.rx, "unavailable": th.series[4], "unverified": th.unknown}
        self.summary.setText(f"{rep.os} {rep.os_release} ({rep.machine}) · Python {rep.python}"
                             + (f" · {rep.tshark_version}" if rep.tshark_version else ""))
        self.caps.setRowCount(len(rep.capabilities))
        for i, (key, status) in enumerate(rep.capabilities.items()):
            name = t(f"capname_{key}") if has(f"capname_{key}") else key
            self.caps.setItem(i, 0, QTableWidgetItem(name))
            it = QTableWidgetItem(("● " + t(f"caps_{status}")) if has(f"caps_{status}") else status)
            it.setForeground(QBrush(QColor(colors.get(status, th.text))))
            self.caps.setItem(i, 1, it)
        self.checks.setRowCount(len(rep.checks))
        for i, c in enumerate(rep.checks):
            self.checks.setItem(i, 0, QTableWidgetItem(c.name))
            res = QTableWidgetItem(("✓ " + t("caps_ok")) if c.ok else ("✗ " + t("caps_missing")))
            res.setForeground(QBrush(QColor(th.rx if c.ok else th.unknown)))
            self.checks.setItem(i, 1, res)
            detail = c.detail + (f"\n→ {c.action}" if c.action and not c.ok else "")
            self.checks.setItem(i, 2, QTableWidgetItem(detail))
        for tw in (self.caps, self.checks):
            tw.resizeColumnToContents(0)
            tw.horizontalHeader().setSectionResizeMode(0, QHeaderView.Interactive)
            tw.resizeRowsToContents()
        self.raw.setPlainText(format_report(rep))
