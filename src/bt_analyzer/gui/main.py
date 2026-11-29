"""Main window: toolbar, KPI cards, filters, packet table, detail tabs; English / 繁體中文, light / dark."""

from __future__ import annotations

import gc
import logging
import sys
import tempfile
import time
from pathlib import Path

from PySide6.QtCore import QLibraryInfo, QSettings, QSize, Qt, QTimer, QTranslator
from PySide6.QtGui import QAction, QActionGroup, QKeySequence
from PySide6.QtWidgets import (
    QApplication,
    QComboBox,
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QInputDialog,
    QLabel,
    QLineEdit,
    QMainWindow,
    QMessageBox,
    QScrollArea,
    QSizePolicy,
    QSplitter,
    QStackedWidget,
    QTableView,
    QTabWidget,
    QToolBar,
    QToolButton,
    QVBoxLayout,
    QWidget,
)

from bt_analyzer.capture.base import CaptureBackend, CaptureState
from bt_analyzer.capture.probe import ProbeReport, run_probe
from bt_analyzer.gui import i18n, theme
from bt_analyzer.gui.hex_view import HexView
from bt_analyzer.gui.i18n import t
from bt_analyzer.gui.packet_table import PacketTableModel
from bt_analyzer.gui.plots import ChartsWidget, PayloadWidget, PdmWidget, run_background
from bt_analyzer.gui.protocol_tree import ProtocolTree
from bt_analyzer.gui.widgets import CapabilitiesWidget, KpiCard, WelcomePage
from bt_analyzer.models import Direction
from bt_analyzer.storage.export import export_bundle
from bt_analyzer.storage.session import Session

log = logging.getLogger(__name__)

SOURCES = ["import", "replay", "tshark", "btmon", "bleak"]
DECODERS = ["auto", "builtin", "tshark"]
CAPTURE_SUFFIXES = "*.btsnoop *.log *.cfa *.pklg *.pcap *.pcapng"
DEFAULT_SESSION_ROOT = Path.home() / ".bt_analyzer" / "sessions"


def _spawn_safe() -> bool:
    """multiprocessing 'spawn' re-imports __main__ from its file; impossible for stdin/-c scripts."""
    main_file = getattr(sys.modules.get("__main__"), "__file__", None)
    return main_file is None or Path(main_file).exists()


def _settings() -> QSettings:
    return QSettings("bt-analyzer", "bt-analyzer")


class MainWindow(QMainWindow):
    def __init__(
        self,
        session_root: str | Path | None = None,
        auto_probe: bool = True,
        max_rows: int = 100_000,
        settings: QSettings | None = None,
        language: str | None = None,
        theme_mode: str | None = None,
    ) -> None:
        super().__init__()
        self.settings = settings if settings is not None else _settings()
        self._max_rows = max_rows
        self.resize(1440, 920)
        self.setAcceptDrops(True)
        self.session_root = Path(session_root) if session_root else DEFAULT_SESSION_ROOT
        self.backend: CaptureBackend | None = None
        self.session: Session | None = None
        self.probe: ProbeReport | None = None
        self._probe_task = None
        self._probe_error: str | None = None
        self._charts_dirty = False
        self._protocols: set[str] = set()
        self._stream_counts: dict[str, int] = {}
        self._rx_count = 0
        self._qt_translator: QTranslator | None = None
        self._error_shown = False

        i18n.set_language(language or str(self.settings.value("language", "") or "") or i18n.default_language())
        self.theme_mode = theme_mode or str(self.settings.value("theme", "system") or "system")
        if self.theme_mode not in theme.THEMES:
            self.theme_mode = "system"
        theme.apply(self.theme_mode)
        self._install_qt_translator()

        self._build_actions()
        self._build_toolbar()
        self._build_menus()
        self._build_central()
        self._connect()

        self.timer = QTimer(self)
        self.timer.setInterval(100)
        self.timer.timeout.connect(self.poll)
        self.timer.start()
        self.chart_timer = QTimer(self)
        self.chart_timer.setInterval(1000)
        self.chart_timer.timeout.connect(self.refresh_charts)
        self.chart_timer.start()
        app = QApplication.instance()
        if app is not None and hasattr(app.styleHints(), "colorSchemeChanged"):
            app.styleHints().colorSchemeChanged.connect(self._system_scheme_changed)

        self.retranslate()
        if auto_probe:
            self.caps.set_message(t("cap_probing"))
            self._probe_task = run_background(run_probe, on_done=self._probe_done, on_error=self._probe_failed)
        else:
            self._probe_error = "skipped"

    # ================================================================== construction
    def _build_actions(self) -> None:
        self.open_act = QAction("", self, shortcut=QKeySequence.Open)
        self.demo_act = QAction("", self)
        self.start_btn = QAction("", self)
        self.stop_btn = QAction("", self, shortcut=QKeySequence("Ctrl+."))
        self.stop_btn.setEnabled(False)
        self.export_btn = QAction("", self, shortcut=QKeySequence("Ctrl+E"))
        self._icon_acts = {"open": self.open_act, "demo": self.demo_act, "start": self.start_btn, "stop": self.stop_btn,
                           "export": self.export_btn}
        self.quit_act = QAction("", self, shortcut=QKeySequence.Quit)
        self.find_act = QAction("", self, shortcut=QKeySequence.Find)
        self.about_act = QAction("", self)
        self.addAction(self.find_act)

        self.lang_group = QActionGroup(self)
        self.lang_acts: dict[str, QAction] = {}
        for code, name in i18n.LANGUAGES.items():
            a = QAction(name, self, checkable=True)
            a.setData(code)
            self.lang_group.addAction(a)
            self.lang_acts[code] = a
        self.theme_group = QActionGroup(self)
        self.theme_acts: dict[str, QAction] = {}
        for mode in theme.THEMES:
            a = QAction("", self, checkable=True)
            a.setData(mode)
            self.theme_group.addAction(a)
            self.theme_acts[mode] = a

    def _build_toolbar(self) -> None:
        tb = QToolBar(movable=False, floatable=False)
        tb.setToolButtonStyle(Qt.ToolButtonTextBesideIcon)
        tb.setIconSize(QSize(18, 18))
        self.addToolBar(tb)
        self.toolbar = tb
        self.source = QComboBox()
        for key in SOURCES:
            self.source.addItem("", key)
        self.decoder = QComboBox()
        for key in DECODERS:
            self.decoder.addItem("", key)
        self.source_lbl, self.decoder_lbl = QLabel(), QLabel()
        tb.addAction(self.open_act)
        tb.addAction(self.demo_act)
        tb.addSeparator()
        tb.addWidget(self.source_lbl)
        tb.addWidget(self.source)
        tb.addWidget(self.decoder_lbl)
        tb.addWidget(self.decoder)
        tb.addAction(self.start_btn)
        tb.addAction(self.stop_btn)
        tb.addSeparator()
        tb.addAction(self.export_btn)
        spacer = QWidget()
        spacer.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Preferred)
        tb.addWidget(spacer)
        self.lang_btn = QToolButton(text="中 / EN")
        self.theme_btn = QToolButton(text="◐")
        tb.addWidget(self.lang_btn)
        tb.addWidget(self.theme_btn)

    def _build_menus(self) -> None:
        mb = self.menuBar()
        self.file_menu = mb.addMenu("")
        for a in (self.open_act, self.demo_act, self.start_btn, self.stop_btn):
            self.file_menu.addAction(a)
        self.file_menu.addSeparator()
        self.file_menu.addAction(self.export_btn)
        self.file_menu.addSeparator()
        self.file_menu.addAction(self.quit_act)
        self.view_menu = mb.addMenu("")
        self.view_menu.addAction(self.find_act)
        self.lang_menu = self.view_menu.addMenu("")
        for a in self.lang_acts.values():
            self.lang_menu.addAction(a)
        self.theme_menu = self.view_menu.addMenu("")
        for a in self.theme_acts.values():
            self.theme_menu.addAction(a)
        self.help_menu = mb.addMenu("")
        self.help_menu.addAction(self.about_act)

    def _build_central(self) -> None:
        # ---- KPI strip
        self.kpi_total = KpiCard("kpi_total")
        self.kpi_rx = KpiCard("kpi_rx")
        self.kpi_streams = KpiCard("kpi_streams")
        self.kpi_drops = KpiCard("kpi_drops")
        self.kpi_loss = KpiCard("kpi_loss")
        self.kpis = [self.kpi_total, self.kpi_rx, self.kpi_streams, self.kpi_drops, self.kpi_loss]
        kpi_row = QHBoxLayout()
        kpi_row.setSpacing(10)
        for k in self.kpis:
            kpi_row.addWidget(k, 1)

        # ---- filter row
        self.show_lbl = QLabel()
        self.f_rx = QToolButton(text="RX", checkable=True, checked=True, objectName="dirToggle")
        self.f_tx = QToolButton(text="TX", checkable=True, objectName="dirToggle")
        self.f_unk = QToolButton(text="UNKNOWN", checkable=True, objectName="dirToggle")
        self.f_proto = QComboBox()
        self.f_proto.addItem("", None)
        self.f_proto.setMinimumWidth(140)
        self.f_text = QLineEdit(clearButtonEnabled=True)
        row2 = QHBoxLayout()
        row2.addWidget(self.show_lbl)
        for w in (self.f_rx, self.f_tx, self.f_unk):
            row2.addWidget(w)
        row2.addSpacing(8)
        row2.addWidget(self.f_proto)
        row2.addWidget(self.f_text, 1)

        # ---- table (with welcome page) + detail tabs
        self.model = PacketTableModel(self._max_rows)
        self.table = QTableView()
        self.table.setModel(self.model)
        self.table.setSelectionBehavior(QTableView.SelectRows)
        self.table.setSelectionMode(QTableView.SingleSelection)
        self.table.setAlternatingRowColors(True)
        self.table.setShowGrid(False)
        self.table.verticalHeader().setVisible(False)
        self.table.verticalHeader().setDefaultSectionSize(22)
        self.table.horizontalHeader().setStretchLastSection(True)
        self.table.horizontalHeader().setDefaultAlignment(Qt.AlignLeft | Qt.AlignVCenter)
        for col, w in enumerate((60, 100, 60, 85, 50, 70, 140, 150)):
            self.table.setColumnWidth(col, w)
        self.welcome = WelcomePage()
        self.stack = QStackedWidget()
        self.stack.addWidget(self.welcome)
        self.stack.addWidget(self.table)

        self.tree = ProtocolTree()
        self.hex = HexView()
        self.charts = ChartsWidget()
        self.payload = PayloadWidget()
        self.pdm = PdmWidget(self.payload)
        self.caps = CapabilitiesWidget()
        packet_split = QSplitter(Qt.Horizontal)
        packet_split.addWidget(self.tree)
        packet_split.addWidget(self.hex)
        packet_split.setSizes([520, 700])
        self.tabs = QTabWidget(documentMode=True)
        self._tab_keys = ["tab_packet", "tab_charts", "tab_payload", "tab_pdm", "tab_caps"]
        pdm_scroll = QScrollArea(widgetResizable=True, frameShape=QFrame.NoFrame)
        pdm_scroll.setWidget(self.pdm)  # the PDM form is tall; don't let it force the table pane to shrink
        for w in (packet_split, self.charts, self.payload, pdm_scroll, self.caps):
            self.tabs.addTab(w, "")
        vsplit = QSplitter(Qt.Vertical)
        vsplit.addWidget(self.stack)
        vsplit.addWidget(self.tabs)
        vsplit.setSizes([600, 260])  # welcome page gets the room until something is opened
        self.vsplit = vsplit

        central = QWidget()
        lay = QVBoxLayout(central)
        lay.setContentsMargins(10, 10, 10, 6)
        lay.addLayout(kpi_row)
        lay.addLayout(row2)
        lay.addWidget(vsplit, 1)
        self.setCentralWidget(central)
        self.status_lbl = QLabel()
        self.cap_label = QLabel()
        self.cap_label.setTextInteractionFlags(Qt.TextSelectableByMouse)
        self.statusBar().addWidget(self.status_lbl, 1)
        self.statusBar().addPermanentWidget(self.cap_label)

    def _connect(self) -> None:
        self.open_act.triggered.connect(self.on_open)
        self.demo_act.triggered.connect(self.open_demo)
        self.start_btn.triggered.connect(self.on_start)
        self.stop_btn.triggered.connect(self.on_stop)
        self.export_btn.triggered.connect(self.on_export)
        self.quit_act.triggered.connect(self.close)
        self.find_act.triggered.connect(lambda: (self.f_text.setFocus(), self.f_text.selectAll()))
        self.about_act.triggered.connect(lambda: QMessageBox.about(self, t("about_title"), t("about_text")))
        self.lang_group.triggered.connect(lambda a: self.set_language(a.data()))
        self.theme_group.triggered.connect(lambda a: self.set_theme(a.data()))
        self.lang_btn.clicked.connect(lambda: self.set_language("en" if i18n.language() == "zh_TW" else "zh_TW"))
        self.theme_btn.clicked.connect(lambda: self.set_theme("light" if theme.current().dark else "dark"))
        self.source.currentIndexChanged.connect(lambda _i: self._update_start_text())
        self.welcome.openRequested.connect(self.on_open)
        self.welcome.demoRequested.connect(self.open_demo)
        for cb in (self.f_rx, self.f_tx, self.f_unk):
            cb.toggled.connect(self.apply_filter)
        self.f_proto.currentIndexChanged.connect(self.apply_filter)
        self.f_text.textChanged.connect(self.apply_filter)
        self.table.selectionModel().currentRowChanged.connect(self.on_row)
        self.tree.rangeSelected.connect(self.hex.highlight)
        self.payload.counterChanged.connect(self.run_payload_analysis)
        self.payload.stream.currentIndexChanged.connect(lambda _i: self.run_payload_analysis())
        self.pdm.decode_btn.clicked.connect(lambda: self.pdm.decode(self.model.all_records()))
        self.tabs.currentChanged.connect(lambda _i: self.refresh_charts(force=True))

    # ================================================================== language / theme
    def _install_qt_translator(self) -> None:
        """Translate Qt's own dialogs (Yes/No, file dialogs) as well."""
        app = QApplication.instance()
        if app is None:
            return
        if self._qt_translator is not None:
            app.removeTranslator(self._qt_translator)
            self._qt_translator = None
        if i18n.language() == "zh_TW":
            tr = QTranslator(self)
            if tr.load("qtbase_zh_TW", QLibraryInfo.path(QLibraryInfo.TranslationsPath)):
                app.installTranslator(tr)
                self._qt_translator = tr

    def set_language(self, lang: str) -> None:
        i18n.set_language(lang)
        self.settings.setValue("language", i18n.language())
        self._install_qt_translator()
        self.retranslate()

    def set_theme(self, mode: str) -> None:
        self.theme_mode = mode if mode in theme.THEMES else "system"
        self.settings.setValue("theme", self.theme_mode)
        theme.apply(self.theme_mode)
        self.retranslate()

    def _system_scheme_changed(self, *_a) -> None:
        if self.theme_mode == "system":
            self.set_theme("system")

    def _update_start_text(self) -> None:
        key = self.source.currentData()
        self.start_btn.setText(t({"import": "start_import", "replay": "start_replay"}.get(key, "start_live")))

    def retranslate(self) -> None:
        """Re-apply every translated string and theme colour (also used after a theme change)."""
        self.setWindowTitle(t("app_title"))
        self.statusBar().clearMessage()  # a temporary message may be in the previous language
        for kind, act in self._icon_acts.items():
            act.setIcon(theme.icon(kind))
        for act, key in ((self.open_act, "act_open"), (self.demo_act, "act_demo"), (self.stop_btn, "act_stop"),
                         (self.export_btn, "act_export"), (self.quit_act, "act_quit"), (self.about_act, "act_about"),
                         (self.find_act, "act_find")):
            act.setText(t(key))
        self._update_start_text()
        for mode, a in self.theme_acts.items():
            a.setText(t(f"theme_{mode}"))
            a.setChecked(mode == self.theme_mode)
        for code, a in self.lang_acts.items():
            a.setChecked(code == i18n.language())
        self.file_menu.setTitle(t("menu_file"))
        self.view_menu.setTitle(t("menu_view"))
        self.help_menu.setTitle(t("menu_help"))
        self.lang_menu.setTitle(t("menu_language"))
        self.theme_menu.setTitle(t("menu_theme"))
        self.lang_btn.setToolTip(t("toggle_lang_tip"))
        self.theme_btn.setToolTip(t("toggle_theme_tip"))
        self.source_lbl.setText(t("lbl_source"))
        self.decoder_lbl.setText(t("lbl_decoder"))
        for i, key in enumerate(SOURCES):
            self.source.setItemText(i, t(f"src_{key}"))
        for i, key in enumerate(DECODERS):
            self.decoder.setItemText(i, t(f"dec_{key}"))
        self.show_lbl.setText(t("lbl_show"))
        self.f_proto.setItemText(0, t("all_protocols"))
        self.f_text.setPlaceholderText(t("filter_placeholder"))
        for i, key in enumerate(self._tab_keys):
            self.tabs.setTabText(i, t(key))
        for k in self.kpis:
            k.retranslate()
        self.welcome.retranslate()
        self.model.refresh_appearance()
        self.tree.retranslate()
        self.on_row(self.table.currentIndex(), None)
        self.charts.retranslate()
        self.payload.retranslate()
        self.pdm.retranslate()
        self.caps.retranslate()
        self._render_probe_summary()
        self.update_status()

    # ================================================================== probe
    def _probe_done(self, rep: ProbeReport) -> None:
        self.probe = rep
        self.caps.set_report(rep)
        self._render_probe_summary()

    def _probe_failed(self, msg: str) -> None:
        self._probe_error = msg
        self._render_probe_summary()

    def _render_probe_summary(self) -> None:
        rep = self.probe
        if rep is None:
            if self._probe_error == "skipped":
                text = t("cap_skipped")
            elif self._probe_error:
                text = t("cap_failed", m=self._probe_error)
            else:
                text = t("cap_probing")
            self.cap_label.setText(text)
            self.caps.set_message(text)
            return
        caps = rep.capabilities
        ts = t("ts_ok") if rep.tshark_path else t("ts_missing")
        live = [k for k, v in caps.items() if k.startswith("live") and v != "unavailable"]
        live_txt = ", ".join(f"{t('capname_' + k) if i18n.has('capname_' + k) else k} ({t('caps_' + caps[k])})" for k in live)
        self.cap_label.setText(t("cap_summary", ts=ts, live=live_txt or t("live_none")))

    # ================================================================== capture control
    def _ask_capture_file(self) -> str:
        filters = f"{t('filter_captures')} ({CAPTURE_SUFFIXES});;{t('filter_all')} (*)"
        path, _ = QFileDialog.getOpenFileName(self, t("dlg_open"), "", filters)
        return path

    def on_open(self) -> None:
        path = self._ask_capture_file()
        if path:
            self._guarded(self.open_file, path)

    def open_demo(self) -> None:
        """Generate the SYNTHETIC demo capture into a temp dir and import it."""
        from bt_analyzer.synthetic import write_all_fixtures

        files = write_all_fixtures(tempfile.mkdtemp(prefix="bt_analyzer_demo_"))
        self._guarded(self.open_file, files["pklg"])

    def _guarded(self, fn, *args) -> None:
        try:
            fn(*args)
        except Exception as exc:  # noqa: BLE001
            QMessageBox.critical(self, t("cannot_start"), f"{type(exc).__name__}: {exc}")

    def on_start(self) -> None:
        key = self.source.currentData()
        if key in ("import", "replay"):
            path = self._ask_capture_file()
            if path:
                self._guarded(self.open_file, path, 1.0 if key == "replay" else None)
        elif key == "tshark":
            self._guarded(self._start_tshark)
        elif key == "btmon":
            self._guarded(self._start_btmon)
        elif key == "bleak":
            self._guarded(self._start_bleak)

    def open_file(self, path: str | Path, speed: float | None = None) -> None:
        from bt_analyzer.capture.replay import ProcessReplayBackend, ReplayBackend

        decoder = self.decoder.currentData() or "auto"
        session = Session.create(self.session_root, Path(path).name, original=path)
        if _spawn_safe():
            # decode in a child process: a CPU-bound decoder thread would starve the UI via the GIL
            backend = ProcessReplayBackend(path, decoder, speed, records_path=session.records_path)
        else:
            log.warning("__main__ cannot be re-imported by multiprocessing; decoding on a thread (UI may stutter)")
            backend = ReplayBackend(path, decoder, speed)
        self._begin(backend, session)

    def _start_tshark(self) -> None:
        from bt_analyzer.capture.tshark import find_tshark, list_interfaces, tshark_live_backend

        ts = find_tshark()
        if not ts:
            raise RuntimeError(t("err_no_tshark"))
        ifaces = list_interfaces(ts)[0]
        if not ifaces:
            raise RuntimeError(t("err_no_ifaces"))
        names = [f"{i.name} {i.description}".strip() for i in ifaces]
        bt = [n for n, i in zip(names, ifaces, strict=True) if i.looks_bluetooth]
        choice, ok = QInputDialog.getItem(self, t("iface_title"), t("iface_prompt"), bt + [n for n in names if n not in bt], 0, False)
        if not ok:
            return
        iface = ifaces[names.index(choice)].name
        session = Session.create(self.session_root, f"tshark-{iface}")
        self._begin(tshark_live_backend(ts, iface, session.dir / "capture.pcapng"), session)

    def _start_btmon(self) -> None:
        from bt_analyzer.capture.btmon import btmon_backend

        if sys.platform != "linux":
            raise RuntimeError(t("err_btmon_linux"))
        session = Session.create(self.session_root, "btmon")
        self._begin(btmon_backend(session.dir / "capture.btsnoop"), session)

    def _start_bleak(self) -> None:
        from bt_analyzer.capture.bleak import BleakNotifyBackend, bleak_available

        ok, why = bleak_available()
        if not ok:
            raise RuntimeError(why)
        addr, ok = QInputDialog.getText(self, "Bleak", t("bleak_addr"))
        if not ok or not addr.strip():
            return
        chars, ok = QInputDialog.getText(self, "Bleak", t("bleak_chars"))
        if not ok or not chars.strip():
            return
        QMessageBox.information(self, t("bleak_mode_title"), t("bleak_mode_msg"))
        session = Session.create(self.session_root, f"bleak-{addr.strip()}")
        self._begin(BleakNotifyBackend(addr.strip(), [c.strip() for c in chars.split(",") if c.strip()]), session)

    def _begin(self, backend: CaptureBackend, session: Session) -> None:
        self.on_stop()
        self.model.clear()
        gc.unfreeze()  # previous session's rows are gone; let the collector see everything once
        gc.collect()
        self.tree.show_record(None)
        self.hex.set_data(None, t("hex_none"))
        self.charts.update_records([])
        self.payload._recs = None  # drop the reference to the previous session's rows
        self.payload.last_sequence = None
        self.f_proto.blockSignals(True)
        self.f_proto.clear()
        self.f_proto.addItem(t("all_protocols"), None)
        self.f_proto.blockSignals(False)
        self._protocols = set()
        self._stream_counts = {}
        self._rx_count = 0
        if self.session is not None:
            self.session.close()
        session.start_writer()
        self.session = session
        self.backend = backend
        if self.stack.currentWidget() is not self.table:
            self.stack.setCurrentWidget(self.table)
            self.vsplit.setSizes([430, 430])
        backend.start()
        self.stop_btn.setEnabled(True)
        self.statusBar().showMessage(t("status_session", dir=session.dir), 10_000)

    def on_stop(self) -> None:
        if self.backend is not None:
            self.backend.stop()
            self.poll()
            out = self.backend.status().capture_path
            if self.session is not None and out and Path(out).exists() and self.session.original_capture is None:
                self.session.set_original(out)
        self.stop_btn.setEnabled(False)

    def showEvent(self, ev) -> None:  # noqa: N802
        super().showEvent(ev)
        if not getattr(self, "_shown_once", False):
            self._shown_once = True
            # QSplitter recomputes sizes on first show; give the welcome page most of the room
            if self.stack.currentWidget() is self.welcome:
                h = max(self.vsplit.height(), 600)
                self.vsplit.setSizes([int(h * 0.68), int(h * 0.32)])

    # ================================================================== drag & drop
    def dragEnterEvent(self, ev) -> None:  # noqa: N802
        if ev.mimeData().hasUrls() and any(u.isLocalFile() for u in ev.mimeData().urls()):
            ev.acceptProposedAction()

    def dropEvent(self, ev) -> None:  # noqa: N802
        files = [u.toLocalFile() for u in ev.mimeData().urls() if u.isLocalFile()]
        if files:
            ev.acceptProposedAction()
            self._guarded(self.open_file, files[0])

    # ================================================================== ingest
    def poll(self) -> None:
        if self.backend is None:
            return
        # time-budgeted drain keeps the event loop responsive during fast imports
        batch: list = []
        deadline = time.perf_counter() + 0.025
        while time.perf_counter() < deadline:
            part = self.backend.drain(500)
            if not part:
                break
            batch += part
        if batch:
            if self.session is not None:
                # file imports persist in the decoder process; live backends use the session writer thread
                self.session.append(batch, persisted_elsewhere=getattr(self.backend, "persists_records", False))
            self.model.append(batch)
            self._charts_dirty = True
            self._sync_protocols(batch)
            # Ingested records are acyclic and freed by refcounting; exclude them from cyclic-GC scans.
            # Without this, full gen-2 collections over ~10^6 record objects stalled the UI 0.5-0.7 s.
            gc.freeze()
        st = self.backend.status()
        self.timer.setInterval(30 if batch else 100)  # poll faster while records are flowing
        if st.done and not batch:
            self.stop_btn.setEnabled(False)
            if st.state is CaptureState.ERROR and not self._error_shown:
                self._error_shown = True
                QMessageBox.critical(self, t("capture_error"), t("capture_error_msg", msg=st.message, path=st.capture_path))
        else:
            self._error_shown = False
        self.update_status()

    def _sync_protocols(self, batch: list) -> None:
        """Incrementally track protocols, RX count and RX payload streams (no rescans of all rows)."""
        counts = self._stream_counts
        for r in batch:
            if r.protocol not in self._protocols:
                self._protocols.add(r.protocol)
                self.f_proto.addItem(r.protocol, r.protocol)
            if r.direction is Direction.RX:
                self._rx_count += 1
                if r.stream_id and r.payload_bytes is not None:
                    counts[r.stream_id] = counts.get(r.stream_id, 0) + 1
        self.payload.set_streams(sorted(counts, key=lambda k: (-counts[k], k)))  # busiest stream first

    def update_status(self) -> None:
        st = self.backend.status() if self.backend else None
        th = theme.current()
        mem = len(self.model.all_records())
        total = mem + self.model.trimmed
        vis = self.model.rowCount()
        self.kpi_total.set(f"{total:,}", t("kpi_total_detail", mem=f"{mem:,}", vis=f"{vis:,}"))
        pct = f"{self._rx_count / total:.0%}" if total else "—"
        self.kpi_rx.set(f"{self._rx_count:,}", t("kpi_rx_detail", pct=pct), color=th.rx)
        top = next(iter(sorted(self._stream_counts, key=lambda k: -self._stream_counts[k])), None)
        self.kpi_streams.set(str(len(self._stream_counts)), t("kpi_streams_detail", top=top) if top else " ")
        q, s = (st.queue_drops, st.source_drops) if st else (0, 0)
        self.kpi_drops.set(f"{q + s:,}", t("kpi_drops_detail", q=q, s=s), color=th.unknown if q + s else None)
        seq = self.payload.last_sequence
        if seq:
            self.kpi_loss.set(
                f"{seq.missing_counts:,}",
                t("kpi_loss_detail", dup=seq.duplicates, ooo=seq.out_of_order),
                color=th.unknown if seq.missing_counts else th.rx,
                tooltip=t("status_loss", missing=seq.missing_counts, dup=seq.duplicates, ooo=seq.out_of_order),
            )
        else:
            self.kpi_loss.set(t("kpi_loss_na"), t("kpi_loss_hint"), tooltip=t("status_loss_na"))
        state = st.state.value if st else "idle"
        parts = [t("status_state", s=t(f"state_{state}"))]
        if st and st.message not in ("running", "", state):
            parts[0] += f" ({st.message})"
        if st and st.warnings:
            parts.append(f"⚠ {st.warnings[-1]}")
        self.status_lbl.setText("   ·   ".join(parts))

    # ================================================================== view
    def apply_filter(self) -> None:
        dirs = {d for d, cb in ((Direction.RX, self.f_rx), (Direction.TX, self.f_tx), (Direction.UNKNOWN, self.f_unk)) if cb.isChecked()}
        self.model.set_filter(dirs, self.f_proto.currentData(), self.f_text.text())
        self._charts_dirty = True
        self.update_status()

    def on_row(self, cur, _prev) -> None:
        rec = self.model.record_at(cur.row()) if cur is not None and cur.isValid() else None
        self.tree.show_record(rec)
        if rec is None:
            self.hex.set_data(None, t("hex_none"))
        elif rec.raw_bytes is not None:
            self.hex.set_data(rec.raw_bytes, t("hex_raw", n=len(rec.raw_bytes)))
        else:
            self.hex.set_data(rec.payload_bytes, t("hex_payload_only"))

    def refresh_charts(self, force: bool = False) -> None:
        if not (self._charts_dirty or force):
            return
        if self.tabs.currentWidget() is self.charts:
            self.charts.update_records(self.model.visible_records())
            self._charts_dirty = False

    def run_payload_analysis(self) -> None:
        self.payload.analyze(self.model.all_records())
        self.update_status()

    # ================================================================== export
    def on_export(self) -> None:
        if self.session is None or self.session.count == 0:
            QMessageBox.information(self, t("export_title"), t("export_nothing"))
            return
        msg = t("sensitive_warning") + "\n\n" + t("continue_q")
        if QMessageBox.warning(self, t("sensitive_title"), msg, QMessageBox.Yes | QMessageBox.No) != QMessageBox.Yes:
            return
        out = QFileDialog.getExistingDirectory(self, t("export_dir"))
        if not out:
            return
        files = export_bundle(list(self.session.iter_records()), out, self.session.original_capture)
        QMessageBox.information(self, t("export_title"), "\n".join(f"{k}: {v}" for k, v in files.items()))

    def closeEvent(self, ev) -> None:  # noqa: N802
        self.on_stop()
        if self.session is not None:
            self.session.close()
        super().closeEvent(ev)


def run_gui(file: str | None = None, session_root: str | None = None, language: str | None = None, theme_mode: str | None = None) -> int:
    app = QApplication.instance() or QApplication(sys.argv)
    app.setApplicationName("bt-analyzer")
    w = MainWindow(session_root, language=language, theme_mode=theme_mode)
    w.show()
    if file:
        w.open_file(file)
    return app.exec()
