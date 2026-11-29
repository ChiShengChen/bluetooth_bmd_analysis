"""Synchronized hex / ASCII view with range highlighting."""

from __future__ import annotations

from PySide6.QtGui import QColor, QFont, QFontDatabase, QTextCharFormat, QTextCursor
from PySide6.QtWidgets import QLabel, QPlainTextEdit, QTextEdit, QVBoxLayout, QWidget

from bt_analyzer.gui import theme
from bt_analyzer.gui.i18n import t

BYTES_PER_LINE = 16
_HEX_COL = 6
_ASCII_COL = _HEX_COL + BYTES_PER_LINE * 3 + 1
LINE_LEN = _ASCII_COL + BYTES_PER_LINE


def format_hex(data: bytes) -> str:
    lines = []
    for off in range(0, len(data), BYTES_PER_LINE):
        chunk = data[off : off + BYTES_PER_LINE]
        hexpart = " ".join(f"{b:02x}" for b in chunk).ljust(BYTES_PER_LINE * 3 - 1)
        asc = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk).ljust(BYTES_PER_LINE)
        lines.append(f"{off:04x}  {hexpart}  {asc}")
    return "\n".join(lines)


def byte_positions(index: int) -> tuple[int, int]:
    """Character positions (hex, ascii) of byte ``index`` in ``format_hex`` output."""
    line, col = divmod(index, BYTES_PER_LINE)
    base = line * (LINE_LEN + 1)
    return base + _HEX_COL + col * 3, base + _ASCII_COL + col


class HexView(QWidget):
    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self.label = QLabel(t("hex_none"))
        self.label.setObjectName("muted")
        self.text = QPlainTextEdit(readOnly=True)
        font = QFontDatabase.systemFont(QFontDatabase.FixedFont)
        font.setStyleHint(QFont.Monospace)
        self.text.setFont(font)
        self.text.setLineWrapMode(QPlainTextEdit.NoWrap)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.addWidget(self.label)
        lay.addWidget(self.text)
        self._data = b""

    def set_data(self, data: bytes | None, label: str) -> None:
        self._data = data or b""
        self.label.setText(label)
        self.text.setPlainText(format_hex(self._data) if data is not None else t("hex_unavailable"))
        self.text.setExtraSelections([])

    def highlight(self, offset: int | None, length: int | None) -> None:
        sels = []
        if offset is not None and length and 0 <= offset < len(self._data):
            fmt = QTextCharFormat()
            fmt.setBackground(QColor(*theme.current().hex_highlight))
            end = min(offset + length, len(self._data))
            for i in range(offset, end):
                for pos, width in zip(byte_positions(i), (2, 1), strict=True):
                    s = QTextEdit.ExtraSelection()
                    cur = self.text.textCursor()
                    cur.setPosition(pos)
                    cur.setPosition(pos + width, QTextCursor.KeepAnchor)
                    s.cursor = cur
                    s.format = fmt
                    sels.append(s)
            cur = self.text.textCursor()
            cur.setPosition(byte_positions(offset)[0])
            self.text.setTextCursor(cur)
            self.text.ensureCursorVisible()
        self.text.setExtraSelections(sels)
