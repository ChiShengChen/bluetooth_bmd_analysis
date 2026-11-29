"""UI strings in English and Traditional Chinese, switchable at runtime.

Protocol field names, protocol labels (ATT, HCI_EVT …) and direction codes (RX/TX) stay in
English in both languages: they are the identifiers people search for in specs and Wireshark.
"""

from __future__ import annotations

import os

LANGUAGES = {"en": "English", "zh_TW": "繁體中文"}
_lang = "en"

# key -> (English, Traditional Chinese). Values may use str.format fields.
STRINGS: dict[str, tuple[str, str]] = {
    "app_title": ("Bluetooth RX Packet Analyzer", "藍牙 RX 封包分析器"),
    # menus / actions
    "menu_file": ("&File", "檔案(&F)"),
    "menu_view": ("&View", "檢視(&V)"),
    "menu_help": ("&Help", "說明(&H)"),
    "menu_language": ("Language", "語言"),
    "menu_theme": ("Theme", "主題"),
    "act_open": ("Open capture…", "開啟擷取檔…"),
    "act_demo": ("Open synthetic demo", "開啟合成示範檔"),
    "act_export": ("Export…", "匯出…"),
    "act_stop": ("Stop", "停止"),
    "act_quit": ("Quit", "結束"),
    "act_about": ("About", "關於"),
    "act_find": ("Filter packets", "篩選封包"),
    "start_import": ("Open file…", "開啟檔案…"),
    "start_replay": ("Replay file…", "重播檔案…"),
    "start_live": ("Start capture", "開始擷取"),
    "theme_system": ("System", "跟隨系統"),
    "theme_light": ("Light", "淺色"),
    "theme_dark": ("Dark", "深色"),
    "toggle_theme_tip": ("Switch light / dark theme", "切換淺色／深色主題"),
    "toggle_lang_tip": ("Switch language", "切換語言"),
    "about_title": ("About", "關於"),
    "about_text": (
        "Bluetooth RX Packet Analyzer\n\nAnalyzes host-side HCI traffic received by this computer. "
        "It is not an over-the-air sniffer. All data stays local; nothing is uploaded.",
        "藍牙 RX 封包分析器\n\n分析這台電腦主機端收到的 HCI 流量。這不是空中封包嗅探器。所有資料都留在本機，不會上傳。",
    ),
    # toolbar
    "lbl_source": ("Source", "來源"),
    "lbl_decoder": ("Decoder", "解碼器"),
    "src_import": ("Offline file import", "離線匯入檔案"),
    "src_replay": ("Replay file (real-time)", "即時重播檔案"),
    "src_tshark": ("TShark live interface", "TShark 即時介面"),
    "src_btmon": ("btmon live (Linux)", "btmon 即時擷取（Linux）"),
    "src_bleak": ("Bleak GATT notifications", "Bleak GATT 通知"),
    "dec_auto": ("Auto (TShark if installed)", "自動（有 TShark 就用）"),
    "dec_builtin": ("Built-in (fast)", "內建（快速）"),
    "dec_tshark": ("TShark", "TShark"),
    # filters
    "lbl_show": ("Show", "顯示"),
    "all_protocols": ("All protocols", "所有協定"),
    "filter_placeholder": ("Filter: device / handle (0x0040) / stream / text", "篩選：裝置／handle（0x0040）／資料流／文字"),
    # KPI cards
    "kpi_total": ("Packets", "封包總數"),
    "kpi_total_detail": ("{mem} in memory · {vis} shown", "記憶體 {mem} · 顯示 {vis}"),
    "kpi_rx": ("Received (RX)", "接收（RX）"),
    "kpi_rx_detail": ("{pct} of all packets", "占全部封包 {pct}"),
    "kpi_streams": ("RX data streams", "RX 資料流"),
    "kpi_streams_detail": ("busiest: {top}", "最多：{top}"),
    "kpi_drops": ("Capture drops", "擷取遺漏"),
    "kpi_drops_detail": ("queue {q} · source {s}", "佇列 {q} · 來源 {s}"),
    "kpi_loss": ("Inferred device loss", "推測裝置遺失"),
    "kpi_loss_na": ("—", "—"),
    "kpi_loss_hint": ("set a counter in Payload analysis", "需在 Payload 分析設定計數器"),
    "kpi_loss_detail": ("{dup} dup · {ooo} out of order", "重複 {dup} · 亂序 {ooo}"),
    # status
    "state_idle": ("idle", "閒置"),
    "state_running": ("running", "執行中"),
    "state_stopping": ("stopping", "停止中"),
    "state_finished": ("finished", "完成"),
    "state_stopped": ("stopped", "已停止"),
    "state_error": ("error", "錯誤"),
    "status_state": ("State: {s}", "狀態：{s}"),
    "status_loss": (
        "inferred device loss (configured counter): {missing} missing / {dup} dup / {ooo} ooo",
        "推測裝置遺失（已設定計數器）：缺 {missing}／重複 {dup}／亂序 {ooo}",
    ),
    "status_loss_na": ("inferred device loss: not computed (configure a counter)", "推測裝置遺失：未計算（請設定計數器）"),
    "status_session": ("session: {dir}", "工作階段：{dir}"),
    "cap_probing": ("probing capabilities…", "正在偵測系統能力…"),
    "cap_skipped": ("capability probe skipped", "已略過系統能力偵測"),
    "cap_failed": ("probe failed: {m}", "偵測失敗：{m}"),
    "cap_summary": ("{ts} · live capture: {live}", "{ts} · 即時擷取：{live}"),
    "ts_ok": ("TShark ✓", "TShark ✓"),
    "ts_missing": ("TShark ✗ (built-in decoder)", "TShark ✗（使用內建解碼器）"),
    "live_none": ("none verified", "尚無已驗證來源"),
    # welcome
    "welcome_title": ("Analyze the Bluetooth packets this computer receives", "分析這台電腦收到的藍牙封包"),
    "welcome_body": (
        "Open a btsnoop, PacketLogger (.pklg), pcap or pcapng file, or drop it onto this window.\n"
        "Live capture sources are in the toolbar.",
        "開啟 btsnoop、PacketLogger（.pklg）、pcap 或 pcapng 檔，或直接拖放到這個視窗。\n即時擷取來源在上方工具列。",
    ),
    "welcome_privacy": ("All data stays on this computer. Nothing is uploaded.", "所有資料只留在這台電腦，不會上傳。"),
    "welcome_open": ("Open capture file…", "開啟擷取檔…"),
    "welcome_demo": ("Try the synthetic demo", "試用合成示範檔"),
    # tabs
    "tab_packet": ("Packet", "封包"),
    "tab_charts": ("Charts", "圖表"),
    "tab_payload": ("Payload analysis", "Payload 分析"),
    "tab_pdm": ("PDM (optional)", "PDM（選用）"),
    "tab_caps": ("Capabilities", "系統能力"),
    # dialogs
    "dlg_open": ("Open capture", "開啟擷取檔"),
    "filter_captures": ("Bluetooth captures", "藍牙擷取檔"),
    "filter_all": ("All files", "所有檔案"),
    "cannot_start": ("Cannot start", "無法開始"),
    "err_no_tshark": ("tshark not found — see the Capabilities tab", "找不到 tshark，請看「系統能力」分頁"),
    "err_no_ifaces": ("TShark lists no interfaces (permissions?)", "TShark 沒有列出任何介面（權限不足？）"),
    "iface_title": ("TShark interface", "TShark 介面"),
    "iface_prompt": ("Interface (Bluetooth-like listed first):", "介面（疑似藍牙的排在前面）："),
    "err_btmon_linux": ("btmon is only available on Linux (BlueZ)", "btmon 只能在 Linux（BlueZ）使用"),
    "bleak_addr": ("Device address (or macOS UUID):", "裝置位址（或 macOS UUID）："),
    "bleak_chars": ("Characteristic UUID(s), comma separated:", "Characteristic UUID（多個以逗號分隔）："),
    "bleak_mode_title": ("Bleak mode", "Bleak 模式"),
    "bleak_mode_msg": (
        "Bleak receives only notifications of the subscribed characteristics.\nNo HCI framing; host receive timestamps.",
        "Bleak 只會收到本程式訂閱的 characteristic 通知。\n沒有 HCI 外框，時間戳是主機接收時間。",
    ),
    "capture_error": ("Capture error", "擷取錯誤"),
    "capture_error_msg": ("{msg}\nCapture file (if any) kept at: {path}", "{msg}\n擷取檔（若有）保留在：{path}"),
    "export_title": ("Export", "匯出"),
    "export_nothing": ("Nothing to export yet.", "目前沒有可匯出的資料。"),
    "sensitive_title": ("Sensitive data", "敏感資料"),
    "sensitive_warning": (
        "Captures can contain sensitive payloads (keys exchanged during pairing, user data) and device "
        "identifiers (Bluetooth addresses). Only export data you are authorised to share.",
        "擷取檔可能包含敏感內容（配對時交換的金鑰、使用者資料）和裝置識別碼（藍牙位址）。只匯出你有權分享的資料。",
    ),
    "continue_q": ("Continue?", "要繼續嗎？"),
    "export_dir": ("Export directory", "匯出資料夾"),
    # hex / tree / table
    "hex_none": ("No packet selected", "尚未選擇封包"),
    "hex_raw": ("raw bytes as captured ({n} B)", "原始位元組（擷取內容，{n} B）"),
    "hex_payload_only": ("payload bytes only — raw bytes unavailable from this source", "只有 payload 位元組，這個來源沒有原始位元組"),
    "hex_unavailable": ("(no bytes available — never fabricated)", "（沒有位元組資料，不會自行補造）"),
    "tree_field": ("Field", "欄位"),
    "tree_value": ("Value", "值"),
    "tree_record": ("Record", "紀錄"),
    "tree_warnings": ("Warnings", "警告"),
    "tree_present": ("present", "有"),
    "tree_unavailable": ("unavailable", "無"),
    "tree_payload": ("{n} bytes (extracted)", "{n} bytes（擷取出的 payload）"),
    "col_no": ("#", "#"),
    "col_time": ("Time (s)", "時間 (s)"),
    "col_dir": ("Dir", "方向"),
    "col_proto": ("Protocol", "協定"),
    "col_len": ("Len", "長度"),
    "col_handle": ("Handle", "Handle"),
    "col_device": ("Device", "裝置"),
    "col_stream": ("Stream", "資料流"),
    "col_summary": ("Summary", "摘要"),
    # charts
    "charts_note": ("Charts use the rows currently shown in the table (filters apply).", "圖表使用表格中目前顯示的列（套用篩選條件）。"),
    "ch_thr": ("Throughput", "吞吐量"),
    "ch_rate": ("Packet rate", "封包速率"),
    "ch_iat": ("Inter-arrival (host timestamps)", "封包間隔（主機時間戳）"),
    "ch_len": ("Length histogram", "長度分布"),
    "ax_time": ("time [s]", "時間 [s]"),
    "ax_bps": ("bytes/s", "bytes/s"),
    "ax_pps": ("packets/s", "封包/s"),
    "ax_ms": ("ms", "ms"),
    "ax_count": ("count", "數量"),
    "ax_bytes": ("bytes", "bytes"),
    # payload analysis
    "pl_stream": ("Stream (RX)", "資料流（RX）"),
    "pl_analyze": ("Analyze", "分析"),
    "pl_use_counter": ("Use configured counter for gap/duplicate analysis", "用設定的計數器分析缺漏／重複"),
    "pl_offset": ("offset", "位移"),
    "pl_width": ("width", "寬度"),
    "pl_endian": ("endian", "位元組順序"),
    "pl_step": ("step", "步進"),
    "pl_entropy": ("Per-offset byte entropy (bits)", "各位移的位元組熵（bits）"),
    "ax_offset": ("payload offset", "payload 位移"),
    "ax_entropy": ("entropy", "熵"),
    "pl_none": ("No RX payload records for this stream.", "這個資料流沒有 RX payload 紀錄。"),
    "pl_summary": ("Stream {sid}: {n} packets, {b} payload bytes", "資料流 {sid}：{n} 個封包，payload 共 {b} bytes"),
    "pl_rate": ("rate {pps:.2f} pkt/s, {bps:.1f} B/s, length {lo}..{hi}", "速率 {pps:.2f} 封包/s，{bps:.1f} B/s，長度 {lo}..{hi}"),
    "pl_iat": ("inter-arrival ms (host timestamps): {v}", "封包間隔 ms（主機時間戳）：{v}"),
    "pl_hyp": ("HYPOTHESES (not verified):", "推測（未驗證）："),
    "pl_const": ("  constant bytes: {v}", "  固定位元組：{v}"),
    "none": ("none", "無"),
    "pl_counter_cand": (
        "  counter? offset {o} width {w} {e} step {s} (score {sc:.3f})",
        "  可能是計數器？位移 {o}、寬度 {w}、{e}、步進 {s}（分數 {sc:.3f}）",
    ),
    "pl_loss_na": ("Device packet loss: NOT computed (no verified counter configured).", "裝置漏包：未計算（沒有設定已確認的計數器）。"),
    "pl_seq": (
        "Configured counter @{o} w{w} {e}: in-order {io}, gaps {g} (missing {m}), duplicates {d}, "
        "out-of-order {ooo}, short {sh}, inferred loss {r:.4%}",
        "已設定計數器 @{o} w{w} {e}：正常 {io}、缺口 {g}（缺 {m} 個）、重複 {d}、亂序 {ooo}、過短 {sh}、推測遺失率 {r:.4%}",
    ),
    "pl_seq_note": ("Note: counter gaps as seen by the host — not proof of RF loss.", "注意：這是主機看到的計數器缺口，不能證明是無線傳輸遺失。"),
    # PDM
    "pdm_enable": (
        "I know this stream carries packed PDM bits (the decoder is never enabled automatically)",
        "我確定這個資料流是打包的 PDM 位元（解碼器不會自動啟用）",
    ),
    "pdm_clock": ("PDM clock", "PDM 時脈"),
    "pdm_dec": ("Decimation", "降頻倍數"),
    "pdm_rate": ("Output rate", "輸出取樣率"),
    "pdm_off": ("PDM data offset in payload", "PDM 資料在 payload 的位移"),
    "pdm_len": ("PDM data length", "PDM 資料長度"),
    "pdm_len_rest": ("rest of payload", "payload 剩餘全部"),
    "pdm_bit_order": ("Bit order", "位元順序"),
    "pdm_channels": ("Channels", "聲道"),
    "pdm_use_seq": (
        "Use the counter configured in 'Payload analysis' for gap handling",
        "用「Payload 分析」設定的計數器處理缺口",
    ),
    "pdm_gain": ("WAV gain", "WAV 增益"),
    "pdm_decode": ("Decode selected stream", "解碼所選資料流"),
    "pdm_wav": ("Export WAV…", "匯出 WAV…"),
    "pdm_wave": ("Decoded PCM (channel 0)", "解碼後 PCM（聲道 0）"),
    "pdm_spec": ("Spectrum (channel 0)", "頻譜（聲道 0）"),
    "ax_amp": ("amplitude (FS=±1)", "振幅（FS=±1）"),
    "ax_hz": ("Hz", "Hz"),
    "ax_dbfs": ("dBFS", "dBFS"),
    "pdm_intro": (
        "Example configuration only: 3.072 MHz / 64 = 48 kHz. Raw mono PDM at 3.072 MHz needs 3.072 Mbit/s before "
        "framing — typical BLE links cannot carry that; the device may send PCM or compressed audio instead.",
        "這只是範例設定：3.072 MHz / 64 = 48 kHz。3.072 MHz 的單聲道原始 PDM 在加上封包外框前就需要 3.072 Mbit/s，"
        "一般 BLE 連線傳不了這麼多，裝置可能改送 PCM 或壓縮音訊。",
    ),
    "pdm_confirm": ("Confirm that the stream carries packed PDM bits first.", "請先勾選確認這個資料流是 PDM 位元。"),
    "pdm_no_recs": ("No RX payload records for stream '{sid}'.", "資料流「{sid}」沒有 RX payload 紀錄。"),
    "pdm_need_counter": ("Enable and configure the counter in 'Payload analysis' first.", "請先在「Payload 分析」啟用並設定計數器。"),
    "pdm_decoding": ("decoding…", "解碼中…"),
    "pdm_failed": ("PDM decode failed: {m}", "PDM 解碼失敗：{m}"),
    "pdm_used": ("packets used {u}, skipped {s}", "使用 {u} 個封包，略過 {s} 個"),
    "pdm_fir": (
        "FIR delay ≈ {d:.1f} output samples; segments are NOT stitched across gaps",
        "FIR 延遲約 {d:.1f} 個輸出樣本；缺口兩側的片段不會接起來",
    ),
    "pdm_view_hint": (
        "Waveform starts at the first 20 ms: mouse wheel zooms, drag pans, right-click → View All shows everything.",
        "波形預設顯示開頭 20 ms：滾輪縮放、拖曳平移，右鍵選「View All」看全部。",
    ),
    "pdm_peak": ("spectral peak {f:.1f} Hz at {db:.1f} dBFS", "頻譜峰值 {f:.1f} Hz，{db:.1f} dBFS"),
    "wav_title": ("Export WAV", "匯出 WAV"),
    "wav_wrote": (
        "Wrote {path}\n{info}\nrate {rate:.0f} Hz, int16 = round(clip(x*{g},-1,1)*32767)",
        "已寫入 {path}\n{info}\n取樣率 {rate:.0f} Hz，int16 = round(clip(x*{g},-1,1)*32767)",
    ),
    # capabilities tab
    "caps_capability": ("Capability", "能力"),
    "caps_status": ("Status", "狀態"),
    "caps_check": ("Check", "檢查項目"),
    "caps_result": ("Result", "結果"),
    "caps_detail": ("Detail / what to do", "說明／處理方式"),
    "caps_ok": ("OK", "正常"),
    "caps_missing": ("missing", "缺少"),
    "caps_available": ("available", "可用"),
    "caps_unavailable": ("unavailable", "不可用"),
    "caps_unverified": ("unverified", "未驗證"),
    "caps_raw": ("Full probe report", "完整偵測報告"),
    "capname_offline_import_builtin": ("Offline import (built-in decoder)", "離線匯入（內建解碼器）"),
    "capname_offline_import_tshark": ("Offline import (TShark)", "離線匯入（TShark）"),
    "capname_offline_pklg": ("PacketLogger .pklg import", "匯入 PacketLogger .pklg"),
    "capname_gui": ("Graphical interface", "圖形介面"),
    "capname_gui_plots": ("GUI charts", "GUI 圖表"),
    "capname_live_tshark": ("Live capture (TShark)", "即時擷取（TShark）"),
    "capname_live_btmon": ("Live capture (btmon, Linux)", "即時擷取（btmon，Linux）"),
    "capname_live_macos_hci": ("Live HCI capture (macOS)", "即時 HCI 擷取（macOS）"),
    "capname_live_windows": ("Live capture (Windows)", "即時擷取（Windows）"),
    "capname_bleak_gatt": ("GATT notifications (Bleak)", "GATT 通知（Bleak）"),
}


def normalize_language(lang: str | None) -> str:
    if not lang:
        return "en"
    lang = lang.replace("-", "_")
    if lang in LANGUAGES:
        return lang
    return "zh_TW" if lang.lower().startswith("zh") else "en"


def default_language() -> str:
    """BT_ANALYZER_LANG, else the system locale (any Chinese locale -> zh_TW), else English."""
    env = os.environ.get("BT_ANALYZER_LANG")
    if env:
        return normalize_language(env)
    try:
        from PySide6.QtCore import QLocale

        return normalize_language(QLocale.system().name())
    except ImportError:  # pragma: no cover
        return "en"


def set_language(lang: str) -> str:
    global _lang
    _lang = normalize_language(lang)
    return _lang


def language() -> str:
    return _lang


def t(key: str, **kw) -> str:
    """Translate ``key`` into the current language. Unknown keys are returned unchanged."""
    pair = STRINGS.get(key)
    if pair is None:
        return key
    text = pair[1] if _lang == "zh_TW" else pair[0]
    return text.format(**kw) if kw else text


def has(key: str) -> bool:
    return key in STRINGS
