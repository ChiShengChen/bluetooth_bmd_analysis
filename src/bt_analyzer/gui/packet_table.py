"""Bounded, filterable Qt table model of recent packets (full history lives in the session file)."""

from __future__ import annotations

from PySide6.QtCore import QAbstractTableModel, QModelIndex, Qt
from PySide6.QtGui import QBrush, QColor, QFont

from bt_analyzer.gui import theme
from bt_analyzer.gui.i18n import t
from bt_analyzer.models import Direction, PacketRecord

COLUMN_KEYS = ["col_no", "col_time", "col_dir", "col_proto", "col_len", "col_handle", "col_device", "col_stream", "col_summary"]


def _dir_color(d: Direction) -> QColor:
    th = theme.current()
    return QColor({Direction.RX: th.rx, Direction.TX: th.tx}.get(d, th.unknown))


class PacketTableModel(QAbstractTableModel):
    def __init__(self, max_rows: int = 100_000, parent=None) -> None:
        super().__init__(parent)
        self.max_rows = max_rows
        self._rows: list[PacketRecord] = []
        self._visible: list[int] = []
        self._t0: int | None = None
        self.trimmed = 0  # rows evicted from memory (still in the session file)
        self.directions: set[Direction] = {Direction.RX}
        self.protocol: str | None = None
        self.text = ""

    # ------------------------------------------------------------------ Qt API
    def rowCount(self, parent: QModelIndex = QModelIndex()) -> int:  # noqa: B008, N802
        return 0 if parent.isValid() else len(self._visible)

    def columnCount(self, parent: QModelIndex = QModelIndex()) -> int:  # noqa: B008, N802
        return len(COLUMN_KEYS)

    def headerData(self, section, orientation, role=Qt.DisplayRole):  # noqa: N802
        if role == Qt.DisplayRole and orientation == Qt.Horizontal:
            return t(COLUMN_KEYS[section])
        return None

    def data(self, index: QModelIndex, role=Qt.DisplayRole):
        if not index.isValid():
            return None
        r = self._rows[self._visible[index.row()]]
        c = index.column()
        if role == Qt.DisplayRole:
            if c == 0:
                return r.id
            if c == 1:
                if r.capture_timestamp_ns is None or self._t0 is None:
                    return "—"
                return f"{(r.capture_timestamp_ns - self._t0) / 1e9:.6f}"
            if c == 2:
                return r.direction.value
            if c == 3:
                return r.protocol
            if c == 4:
                return r.captured_length
            if c == 5:
                return f"0x{r.connection_handle:04x}" if r.connection_handle is not None else ""
            if c == 6:
                return r.device_address or ""
            if c == 7:
                return r.stream_id or ""
            if c == 8:
                return r.summary + (" ⚠" if r.warnings else "")
        if role == Qt.ForegroundRole and c == 2:
            return QBrush(_dir_color(r.direction))
        if role == Qt.FontRole and c == 2:
            f = QFont()
            f.setBold(True)
            return f
        if role == Qt.BackgroundRole and r.warnings:
            return QBrush(QColor(theme.current().warn_row))
        if role == Qt.TextAlignmentRole and c in (0, 1, 4):
            return int(Qt.AlignRight | Qt.AlignVCenter)
        if role == Qt.ToolTipRole and r.warnings:
            return "\n".join(r.warnings)
        return None

    def refresh_appearance(self) -> None:
        """Re-read translated headers and theme colours."""
        self.headerDataChanged.emit(Qt.Horizontal, 0, len(COLUMN_KEYS) - 1)
        if self._visible:
            self.dataChanged.emit(self.index(0, 0), self.index(len(self._visible) - 1, len(COLUMN_KEYS) - 1))

    # ------------------------------------------------------------------ data
    def clear(self) -> None:
        self.beginResetModel()
        self._rows, self._visible, self._t0, self.trimmed = [], [], None, 0
        self.endResetModel()

    def record_at(self, row: int) -> PacketRecord | None:
        return self._rows[self._visible[row]] if 0 <= row < len(self._visible) else None

    def all_records(self) -> list[PacketRecord]:
        return self._rows

    def visible_records(self) -> list[PacketRecord]:
        return [self._rows[i] for i in self._visible]

    def protocols(self) -> list[str]:
        return sorted({r.protocol for r in self._rows})

    def _passes(self, r: PacketRecord) -> bool:
        if r.direction not in self.directions:
            return False
        if self.protocol and r.protocol != self.protocol:
            return False
        if self.text:
            t = self.text.lower()
            hay = " ".join(
                [
                    r.device_address or "",
                    f"0x{r.connection_handle:04x}" if r.connection_handle is not None else "",
                    r.stream_id or "",
                    r.summary,
                ]
            ).lower()
            if t not in hay:
                return False
        return True

    def append(self, records: list[PacketRecord]) -> None:
        if not records:
            return
        if self._t0 is None:
            self._t0 = next((r.capture_timestamp_ns for r in records if r.capture_timestamp_ns is not None), None)
        if len(self._rows) + len(records) > self.max_rows:
            drop = len(self._rows) + len(records) - self.max_rows + self.max_rows // 10
            self.beginResetModel()
            self._rows = (self._rows + records)[drop:]  # also bounds a single oversized batch
            self.trimmed += drop
            self._visible = [i for i, r in enumerate(self._rows) if self._passes(r)]
            self.endResetModel()
            return
        start = len(self._rows)
        self._rows.extend(records)
        new = [start + i for i, r in enumerate(records) if self._passes(r)]
        if new:
            first = len(self._visible)
            self.beginInsertRows(QModelIndex(), first, first + len(new) - 1)
            self._visible.extend(new)
            self.endInsertRows()

    def set_filter(self, directions: set[Direction], protocol: str | None, text: str) -> None:
        self.beginResetModel()
        self.directions, self.protocol, self.text = set(directions), protocol or None, text.strip()
        self._visible = [i for i, r in enumerate(self._rows) if self._passes(r)]
        self.endResetModel()
