"""Light / dark themes: Qt palette, a small stylesheet and matching chart colours."""

from __future__ import annotations

from dataclasses import dataclass

from PySide6.QtCore import Qt
from PySide6.QtGui import QColor, QPalette
from PySide6.QtWidgets import QApplication

THEMES = ("system", "light", "dark")


@dataclass(frozen=True)
class Theme:
    name: str
    dark: bool
    window: str
    base: str
    alt_base: str
    text: str
    muted: str
    button: str
    border: str
    highlight: str
    highlight_text: str
    card: str
    plot_bg: str
    plot_fg: str
    rx: str
    tx: str
    unknown: str
    warn_row: str
    hex_highlight: tuple[int, int, int, int]
    series: tuple[str, ...]


LIGHT = Theme(
    name="light", dark=False,
    window="#f4f5f7", base="#ffffff", alt_base="#f7f8fa", text="#1f2328", muted="#667085",
    button="#ffffff", border="#d0d5dd", highlight="#2f6fde", highlight_text="#ffffff", card="#ffffff",
    plot_bg="#ffffff", plot_fg="#3a3f45",
    rx="#1b7a34", tx="#1d5fbf", unknown="#c2410c", warn_row="#fff4e5",
    hex_highlight=(255, 213, 79, 170),
    series=("#2f6fde", "#16a34a", "#9333ea", "#ea580c", "#dc2626"),
)
DARK = Theme(
    name="dark", dark=True,
    window="#1c1d21", base="#141518", alt_base="#1a1b1f", text="#e6e7ea", muted="#9aa1ac",
    button="#2a2c31", border="#3a3d44", highlight="#3d7bfd", highlight_text="#ffffff", card="#23252a",
    plot_bg="#141518", plot_fg="#c9ccd1",
    rx="#5fd17a", tx="#6aa8ff", unknown="#ffa94d", warn_row="#3a2a14",
    hex_highlight=(255, 193, 7, 110),
    series=("#6aa8ff", "#5fd17a", "#c084fc", "#ffa94d", "#f87171"),
)

_current: Theme = LIGHT


def current() -> Theme:
    return _current


def system_is_dark() -> bool:
    app = QApplication.instance()
    if app is None:
        return False
    try:
        return app.styleHints().colorScheme() == Qt.ColorScheme.Dark
    except AttributeError:  # Qt < 6.5
        return app.palette().color(QPalette.Window).lightness() < 128


def resolve(mode: str) -> Theme:
    if mode == "dark":
        return DARK
    if mode == "light":
        return LIGHT
    return DARK if system_is_dark() else LIGHT


def _palette(th: Theme) -> QPalette:
    p = QPalette()
    c = QColor
    for role, col in (
        (QPalette.Window, th.window),
        (QPalette.WindowText, th.text),
        (QPalette.Base, th.base),
        (QPalette.AlternateBase, th.alt_base),
        (QPalette.Text, th.text),
        (QPalette.Button, th.button),
        (QPalette.ButtonText, th.text),
        (QPalette.Highlight, th.highlight),
        (QPalette.HighlightedText, th.highlight_text),
        (QPalette.ToolTipBase, th.card),
        (QPalette.ToolTipText, th.text),
        (QPalette.PlaceholderText, th.muted),
        (QPalette.Link, th.highlight),
        (QPalette.Mid, th.border),
    ):
        p.setColor(role, c(col))
    for role in (QPalette.WindowText, QPalette.Text, QPalette.ButtonText):
        p.setColor(QPalette.Disabled, role, c(th.muted))
    return p


def stylesheet(th: Theme) -> str:
    return f"""
    QToolBar {{ spacing: 6px; padding: 4px 6px; border: none; border-bottom: 1px solid {th.border}; }}
    QToolBar QLabel {{ color: {th.muted}; padding-left: 6px; }}
    QFrame#kpiCard {{ background: {th.card}; border: 1px solid {th.border}; border-radius: 8px; }}
    QLabel#kpiTitle {{ color: {th.muted}; font-size: 11px; }}
    QLabel#kpiValue {{ font-size: 20px; font-weight: 600; }}
    QLabel#kpiDetail {{ color: {th.muted}; font-size: 11px; }}
    QLabel#muted {{ color: {th.muted}; }}
    QLabel#welcomeTitle {{ font-size: 22px; font-weight: 600; }}
    QLabel#welcomeBody {{ color: {th.muted}; font-size: 13px; }}
    QPushButton#primary {{ background: {th.highlight}; color: {th.highlight_text}; border: none;
                          border-radius: 6px; padding: 8px 18px; font-weight: 600; }}
    QPushButton#primary:hover {{ background: {QColor(th.highlight).lighter(112).name()}; }}
    QPushButton#secondary {{ border: 1px solid {th.border}; border-radius: 6px; padding: 8px 18px; }}
    QToolButton#dirToggle {{ border: 1px solid {th.border}; border-radius: 10px; padding: 2px 10px; }}
    QToolButton#dirToggle:checked {{ background: {th.highlight}; color: {th.highlight_text}; border-color: {th.highlight}; }}
    QTableView {{ gridline-color: {th.border}; }}
    QHeaderView::section {{ padding: 4px 6px; border: none; border-right: 1px solid {th.border};
                           border-bottom: 1px solid {th.border}; background: {th.alt_base}; }}
    QTabWidget::pane {{ border: 1px solid {th.border}; border-radius: 4px; top: -1px; }}
    QTabBar::tab {{ padding: 6px 14px; }}
    QStatusBar QLabel {{ color: {th.muted}; }}
    """


def apply(mode: str) -> Theme:
    """Apply ``mode`` ("system", "light", "dark") to the running QApplication."""
    global _current
    _current = resolve(mode)
    app = QApplication.instance()
    if app is not None:
        app.setStyle("Fusion")
        app.setPalette(_palette(_current))
        app.setStyleSheet(stylesheet(_current))
    return _current


def style_plot(w, title: str, x: str, y: str) -> None:
    """Apply the current theme and (translated) labels to a pyqtgraph PlotWidget."""
    th = _current
    w.setBackground(th.plot_bg)
    w.setTitle(title, color=th.plot_fg, size="10pt")
    for axis, label in (("bottom", x), ("left", y)):
        ax = w.getAxis(axis)
        ax.setPen(th.plot_fg)
        ax.setTextPen(th.plot_fg)
        ax.enableAutoSIPrefix(False)  # show real units (e.g. ±1 FS), not "×0.001"
        if axis == "left":
            ax.setWidth(72)  # room for 5-digit tick labels plus the rotated axis label
        w.setLabel(axis, label, color=th.plot_fg)
    w.showGrid(x=True, y=True, alpha=0.25 if th.dark else 0.15)


def icon(kind: str):
    """Simple line icons drawn in the current theme's colours (Qt's stock icons ignore dark themes)."""
    from PySide6.QtCore import QPointF, QRectF
    from PySide6.QtGui import QIcon, QPainter, QPainterPath, QPen, QPixmap

    th = _current
    size = 64
    pm = QPixmap(size, size)
    pm.fill(Qt.transparent)
    p = QPainter(pm)
    p.setRenderHint(QPainter.Antialiasing)
    fg = QColor(th.text)
    pen = QPen(fg, 5, Qt.SolidLine, Qt.RoundCap, Qt.RoundJoin)
    p.setPen(pen)
    p.setBrush(Qt.NoBrush)
    if kind == "open":  # folder
        path = QPainterPath()
        path.moveTo(8, 50)
        path.lineTo(8, 14)
        path.lineTo(24, 14)
        path.lineTo(30, 20)
        path.lineTo(54, 20)
        path.lineTo(54, 50)
        path.closeSubpath()
        p.drawPath(path)
        p.drawLine(QPointF(8, 28), QPointF(54, 28))
    elif kind == "demo":  # document with a sine wave
        p.drawRoundedRect(QRectF(12, 6, 40, 52), 4, 4)
        wave = QPainterPath()
        wave.moveTo(18, 32)
        wave.cubicTo(24, 18, 28, 18, 32, 32)
        wave.cubicTo(36, 46, 40, 46, 46, 32)
        p.drawPath(wave)
    elif kind == "start":
        p.setPen(Qt.NoPen)
        p.setBrush(QColor(th.rx))
        tri = QPainterPath()
        tri.moveTo(16, 10)
        tri.lineTo(54, 32)
        tri.lineTo(16, 54)
        tri.closeSubpath()
        p.drawPath(tri)
    elif kind == "stop":
        p.setPen(Qt.NoPen)
        p.setBrush(QColor(th.series[4]))
        p.drawRoundedRect(QRectF(14, 14, 36, 36), 5, 5)
    elif kind == "export":  # arrow out of a tray
        p.drawLine(QPointF(32, 8), QPointF(32, 38))
        p.drawLine(QPointF(20, 26), QPointF(32, 38))
        p.drawLine(QPointF(44, 26), QPointF(32, 38))
        tray = QPainterPath()
        tray.moveTo(8, 36)
        tray.lineTo(8, 54)
        tray.lineTo(56, 54)
        tray.lineTo(56, 36)
        p.drawPath(tray)
    p.end()
    ic = QIcon(pm)
    if kind in ("start", "stop"):  # a visibly greyed disabled state
        dis = QPixmap(pm.size())
        dis.fill(Qt.transparent)
        q = QPainter(dis)
        q.setOpacity(0.3)
        q.drawPixmap(0, 0, pm)
        q.end()
        ic.addPixmap(dis, QIcon.Disabled)
    return ic
