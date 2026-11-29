"""Decoded-layer tree; selecting a field emits its byte range for the hex view."""

from __future__ import annotations

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import QTreeWidget, QTreeWidgetItem

from bt_analyzer.gui.i18n import t
from bt_analyzer.models import DecodedField, PacketRecord

RANGE_ROLE = Qt.UserRole + 1
# container / capture-metadata layers (mostly from TShark) start collapsed; protocol layers start expanded
COLLAPSED_LAYERS = {"frame", "bluetooth", "packetlogger", "hci_h4", "hci_mon", "Frame"}


class ProtocolTree(QTreeWidget):
    rangeSelected = Signal(object, object)  # offset, length (may be None)

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self.setColumnWidth(0, 240)
        self.setAlternatingRowColors(True)
        self.currentItemChanged.connect(self._changed)
        self._rec: PacketRecord | None = None
        self.retranslate()

    def retranslate(self) -> None:
        self.setHeaderLabels([t("tree_field"), t("tree_value")])
        self.show_record(self._rec)

    def show_record(self, rec: PacketRecord | None) -> None:
        self.clear()
        self._rec = rec
        if rec is None:
            return
        meta = QTreeWidgetItem([t("tree_record"), f"#{rec.id} {rec.direction.value} {rec.protocol}"])
        for k in ("source", "interface", "device_address", "connection_handle", "stream_id", "captured_length", "original_length", "capture_timestamp_ns"):
            v = getattr(rec, k)
            if k == "connection_handle" and v is not None:
                v = f"0x{v:04x}"
            meta.addChild(QTreeWidgetItem([k, "—" if v is None else str(v)]))
        meta.addChild(QTreeWidgetItem(["raw_bytes", t("tree_present") if rec.raw_bytes is not None else t("tree_unavailable")]))
        meta.addChild(QTreeWidgetItem(["payload_bytes", t("tree_payload", n=len(rec.payload_bytes)) if rec.payload_bytes is not None else "—"]))
        self.addTopLevelItem(meta)
        if rec.warnings:
            w = QTreeWidgetItem([t("tree_warnings"), str(len(rec.warnings))])
            for x in rec.warnings:
                w.addChild(QTreeWidgetItem(["⚠", x]))
            self.addTopLevelItem(w)
            w.setExpanded(True)
        for layer in rec.decoded_layers:
            it = QTreeWidgetItem([layer.name, layer.summary])
            it.setData(0, RANGE_ROLE, (layer.offset, layer.length))
            for f in layer.fields:
                it.addChild(self._field_item(f))
            self.addTopLevelItem(it)
            it.setExpanded(layer.name not in COLLAPSED_LAYERS)

    def _field_item(self, f: DecodedField) -> QTreeWidgetItem:
        it = QTreeWidgetItem([f.name, f.value])
        it.setData(0, RANGE_ROLE, (f.offset, f.length))
        if f.offset is not None:
            it.setToolTip(0, f"bytes {f.offset}..{f.offset + (f.length or 0) - 1}")
        for c in f.children:
            it.addChild(self._field_item(c))
        return it

    def _changed(self, cur: QTreeWidgetItem | None, _prev) -> None:
        rng = cur.data(0, RANGE_ROLE) if cur is not None else None
        if rng:
            self.rangeSelected.emit(rng[0], rng[1])
        else:
            self.rangeSelected.emit(None, None)
