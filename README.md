# bt-analyzer — Bluetooth host-side RX packet analyzer

[![tests](https://github.com/ChiShengChen/bluetooth_bmd_analysis/actions/workflows/tests.yml/badge.svg)](https://github.com/ChiShengChen/bluetooth_bmd_analysis/actions/workflows/tests.yml)

**[繁體中文使用說明（不需要程式經驗）](README.zh-TW.md)**

A Python desktop app (PySide6 + PyQtGraph) and CLI for inspecting the Bluetooth **HCI** traffic that your own computer receives. It imports btsnoop, PacketLogger, pcap and pcapng captures, can capture live where the OS allows it, and analyzes payload streams. It also has an opt-in decoder for payloads that carry packed **PDM** (pulse-density-modulated) audio bits.

It runs fully offline, with no Bluetooth hardware and no admin rights, using the included **synthetic** demo capture. The UI is available in **English and 繁體中文**, with light and dark themes.

![Packet view: summary cards, filters, packet table, protocol tree linked to the hex view](docs/images/packets.png)

> **What it is not.** HCI capture shows the traffic between the host and its own Bluetooth controller. It is **not** an over-the-air sniffer: there is no RF CRC, retransmission, channel-hopping or link-layer loss information. Bleak mode only receives notifications from characteristics *this app* subscribes to. "PDM" here means pulse density modulation, not "PDU".

## Highlights

- **Many capture formats**: btsnoop (H1, H4, Linux monitor / `btmon -w`), Apple PacketLogger `.pklg`, and pcap/pcapng (LINKTYPE 187/201/254).
- **TShark is the decoding authority** when installed. A built-in HCI → L2CAP → ATT/SMP decoder keeps working without it. `inspect --compare` cross-checks the two decoders packet by packet.
- **Defaults to RX**: the direction comes only from capture metadata. TX and UNKNOWN packets are one click away.
- **Honest loss accounting**: drops by the capture pipeline are counted separately from *inferred device loss*. Inferred loss is computed only from a payload counter whose position and format you have configured.
- **Payload analysis**: per-offset entropy, constant-byte and counter *hypotheses*, gaps, duplicates and out-of-order packets.
- **PDM decoder**: FIR filter and decimation. Splitting the input into chunks gives exactly the same output as decoding it in one pass. Each counter gap starts a new segment, and missing data is never filled in. Shows waveform and spectrum, and exports WAV.
- **Responsive with large files**: decoding runs in a child process and the table holds a bounded number of rows. The full history goes to a session file on disk.
- **Local only**: no telemetry, no uploads. Export shows a warning about sensitive data first.

## Screenshots

| | |
|---|---|
| ![Charts](docs/images/charts.png) **Charts**: throughput, packet rate, inter-arrival time and length distribution of the packets currently shown. | ![Payload analysis](docs/images/payload.png) **Payload analysis**: per-offset entropy and labelled hypotheses. Gap and duplicate counts appear only once a counter is configured. |
| ![PDM decoding](docs/images/pdm.png) **PDM decoding** (opt-in): a 400 Hz synthetic tone recovered at −6 dBFS. The waveform opens on its first 20 ms. | ![Traditional Chinese, dark theme](docs/images/packets_zh_dark.png) **繁體中文 + dark theme**: switch language and theme at runtime. |
| ![Capabilities](docs/images/capabilities_zh_dark.png) **Capabilities**: what this machine can capture or decode, colour-coded as available, unavailable or unverified. | ![Welcome page](docs/images/welcome.png) **Welcome page**: open a file, drop one on the window, or try the synthetic demo. |

## How it works

```mermaid
flowchart LR
    subgraph Sources
        F["Capture file<br/>btsnoop · pklg · pcap(ng)"]
        L["Live capture<br/>btmon · TShark interface"]
        B["Bleak GATT<br/>notifications"]
    end
    F --> D{"Decoder"}
    L -->|"tool writes file,<br/>app tails it"| D
    D -->|"TShark JSON<br/>(authority)"| N["Normalized<br/>PacketRecord"]
    D -->|"built-in<br/>HCI/L2CAP/ATT/SMP"| N
    B --> N
    N --> Q["Bounded queue<br/>(drops counted)"]
    Q --> S[("Session<br/>records.jsonl +<br/>read-only original")]
    Q --> G["GUI / CLI"]
    G --> A["Stats · charts ·<br/>payload hypotheses"]
    G --> P["Opt-in PDM decoder<br/>→ PCM · spectrum · WAV"]
```

In the GUI, file imports are decoded in a child process, and the results come back over a pipe through a receiver thread. Python's GIL is the reason: a decoder thread inside the GUI process stalled the event loop by 0.4–0.8 s on large imports. On a synthetic 200k-packet file, the slowest event-loop tick after the fix was 59 ms. See [STATUS.md](STATUS.md) for the measurements.

### PDM pipeline

```mermaid
flowchart LR
    P["RX payloads of<br/>the chosen stream"] --> C{"Counter<br/>configured?"}
    C -->|"gap"| R["Reset filter,<br/>new segment"]
    C -->|"duplicate / out of order"| X["Skip"]
    C -->|"in order"| U
    R --> U["unpackbits<br/>(msb/lsb)"]
    U --> M["Map bits to ±1.0<br/>(as float)"]
    M --> FIR["Windowed-sinc FIR<br/>16·M+1 taps, cutoff 0.4·f_out"]
    FIR --> DEC["Decimate by M<br/>(state kept across packets)"]
    DEC --> O["PCM · spectrum ·<br/>16-bit WAV"]
```

## Install

**No programming experience?** Install [Python 3.11+](https://www.python.org/downloads/), download this repository as a ZIP and double-click **`start.command`** (macOS) or **`start.bat`** (Windows). The first run installs the app's Python packages into a local `.venv`, which takes a few minutes and about 500 MB. After that the app starts in seconds. The step-by-step guide is in [README.zh-TW.md](README.zh-TW.md).

Manual install:

```bash
git clone https://github.com/ChiShengChen/bluetooth_bmd_analysis.git
cd bluetooth_bmd_analysis
python3.11 -m venv .venv            # or: uv venv --python 3.11 .venv
.venv/bin/pip install -e ".[all]"   # gui + ble + dev extras;  CLI only: pip install -e .
```

**TShark** (part of Wireshark) is optional but recommended. Install it yourself (on macOS, `brew install wireshark` gives the command-line tools), or point `BT_ANALYZER_TSHARK` at a `tshark` binary. The analyzer never installs system tools and never elevates privileges. TShark is about 50× slower than the built-in decoder, so for very large files choose **Built-in (fast)** in the GUI or pass `--decoder builtin`.

## Quick start (no hardware needed)

```bash
python -m bt_analyzer                              # GUI → "Try the synthetic demo"
python -m bt_analyzer gui --lang zh_TW --theme dark
python -m bt_analyzer probe                        # what can this machine capture / decode?
python -m bt_analyzer inspect fixtures/SYNTHETIC_demo.pklg --direction rx --limit 20
python -m bt_analyzer inspect fixtures/SYNTHETIC_demo.pklg --compare      # built-in vs TShark
python -m bt_analyzer stats fixtures/SYNTHETIC_demo_h4.btsnoop --payload-only \
       --counter-offset 2 --counter-width 2         # gap / duplicate analysis needs a VERIFIED counter
python -m bt_analyzer pdm fixtures/SYNTHETIC_demo_h4.btsnoop --stream h0x0040/att0x0012 \
       --clock 256000 --decimation 32 --offset 4 --length 40 --counter-offset 2 --wav out.wav
```

The demo capture is synthetic: a peripheral `C0:FF:EE:00:00:01` streams 400 notifications whose payload is `A5 5A`, a 16-bit counter, then 40 bytes of PDM carrying a 400 Hz tone. Counter values 150–151 are missing, 250 is duplicated, and one notification is split across two ACL fragments. The analyzer reports exactly those faults.

## GUI

- **Toolbar**: open a capture, open the synthetic demo, choose the source and decoder, start/stop, export. You can also drag a file onto the window.
- **Summary cards**: packets, RX packets, RX data streams, capture drops (queue / source) and inferred device loss.
- **Filters**: RX / TX / UNKNOWN toggles (RX by default), protocol, and device / handle / stream / text (`Ctrl+F`).
- **Tabs**:
  - Packet: protocol tree linked to the hex/ASCII view; selecting a field highlights its bytes.
  - Charts.
  - Payload analysis.
  - PDM.
  - Capabilities.
- **Language and theme**: `中 / EN` and `◐` in the toolbar, or the View menu. Both are remembered between runs. Protocol field names, protocol labels and RX/TX stay in English in both languages.
- **Shortcuts**: `Ctrl+O` open · `Ctrl+E` export · `Ctrl+.` stop · `Ctrl+F` filter.
- **Bounded memory**: the table keeps up to 100k rows in memory. The full history is in `~/.bt_analyzer/sessions/<time>_<label>/records.jsonl`, next to a read-only copy of the original capture and its SHA-256.

## CLI

| command | purpose |
|---|---|
| `probe [--json]` | Reports the OS and Python, the TShark version, its interfaces (`tshark -D`) and dissector fields (`tshark -G fields`), btmon and PacketLogger, privileges, and Bleak. Each capability is marked available, unavailable or unverified. |
| `inspect FILE [--decoder auto\|tshark\|builtin] [--direction rx] [--json] [--verbose] [--compare]` | Offline parse. `--compare` checks count, direction, timestamp, HCI bytes, protocol, connection handle and ATT payload between the built-in decoder and TShark. |
| `stats FILE [--by stream\|connection\|source\|protocol] [--counter-offset N …]` | Rates, bytes/s, inter-arrival time, length histogram, per-offset entropy, constant-byte and counter **hypotheses**. Gap, duplicate and out-of-order counts need a configured counter. |
| `export FILE --out DIR [--no-bytes] --yes` | Writes a metadata CSV, a CSV with bytes, JSONL, and a byte-identical copy of the original capture. Shows a sensitive-data warning first. |
| `replay FILE [--speed 1.0]` | Runs a file through the live pipeline with its original timing. |
| `capture btmon\|tshark --out FILE [--interface NAME] [--duration S]` | Live HCI capture (see the OS notes below). |
| `bleak-scan`, `bleak-notify ADDR --char UUID` | Optional active GATT-notification mode. |
| `pdm FILE --stream ID --clock HZ --decimation M --offset N …` | PDM decoding with explicit settings, to PCM, spectrum and WAV. |
| `gen-fixtures DIR` | Regenerates the synthetic fixtures. |
| `gui [FILE] [--lang en\|zh_TW] [--theme system\|light\|dark]` | Starts the GUI. This is also what runs with no subcommand. |

## Capturing on each OS

**Linux (preferred).** `btmon -w capture.btsnoop` records the BlueZ monitor channel. It needs root or `CAP_NET_RAW`, and the app never elevates privileges itself. Run `sudo python -m bt_analyzer capture btmon --out cap.btsnoop`, or grant the capability yourself. Alternatively, use the TShark interface that `probe` lists (usually `bluetooth-monitor`). The capture file is kept even if the tool fails.

**macOS.** CoreBluetooth does not expose HCI traffic. Record with Apple **PacketLogger** (from "Additional Tools for Xcode"), save a `.pklg`, then import it. Live HCI capture on macOS is **unverified**.

**Windows.** Ordinary adapters do not expose raw HCI, and ETW logs may lack raw bytes. Import btsnoop or pcapng files from another tool (for example an Android `btsnoop_hci.log`), or use Bleak mode with its limitations.

## Data model and semantics

Each packet becomes a `PacketRecord` ([models.py](src/bt_analyzer/models.py)). It holds the timestamp, source, interface, direction, device address, connection handle, protocol, captured and original length, `raw_bytes`, decoded layers with byte offsets, `payload_bytes`, warnings, `stream_id` and `capture_drops`.

- `raw_bytes` are exactly the stored record bytes. `payload_bytes` are *extracted* ATT values and are never fabricated. A PDU reassembled from several ACL fragments is attached to the last fragment and carries a warning.
- **Direction** is relative to this host (RX = controller → host). It is taken only from container metadata, and UNKNOWN stays visible.
- **Capture drops** are counted separately:
  - queue drops: records the app dropped because the consumer fell behind;
  - source drops: drops reported by the capture source.

  **Inferred device loss** comes only from a payload counter whose offset, width, byte order and wrap-around you configure. It means "counter values the host never saw", not proven RF loss.

## Verification status

Verification so far uses synthetic captures. As of 2026-11-29:

- ✅ 88 tests pass, and `ruff` reports no issues.
- ✅ All 5 container formats decode to identical HCI bytes.
- ✅ `inspect --compare` against TShark 4.6.10 reports 0 differences on every synthetic container.
- ✅ The PDM decoder recovers a sigma-delta-modulated test tone within 1 dB.
- ⚠️ **Not yet verified:**
  - a capture from a real device;
  - live capture with real `btmon` or TShark (only tested with a stand-in process);
  - Bleak against a real device;
  - the GUI on a physical display (it has only run offscreen).

[STATUS.md](STATUS.md) has the details, the benchmarks and the remaining blockers.

## Privacy and security

Only capture traffic you are authorised to inspect. Data stays local: no telemetry, no uploads. Exports show a warning first, because captures can contain pairing keys, user data and device addresses. The app never bypasses pairing or encryption. Committed fixtures are synthetic, and `.gitignore` excludes capture files except `fixtures/*SYNTHETIC*`.

## Development

```bash
.venv/bin/python -m pytest                       # GUI tests run offscreen; real-TShark tests skip without tshark
.venv/bin/ruff check src tests scripts
.venv/bin/python scripts/benchmark.py 200000     # bounded memory / UI responsiveness (synthetic)
QT_QPA_PLATFORM=offscreen .venv/bin/python scripts/make_screenshots.py   # regenerate docs/images
```

```text
src/bt_analyzer/
  capture/    file readers (btsnoop, pklg, pcap/pcapng), probe, TShark, btmon, Bleak, replay backends
  protocol/   built-in HCI decoder, TShark normalizer, PDM decoder
  analysis/   stream statistics and payload pattern / counter analysis
  storage/    sessions (JSONL + archived original) and export
  gui/        main window, table, protocol tree, hex view, charts, i18n (en / zh_TW), themes
tests/        pytest suite (synthetic data, fake subprocesses, offscreen Qt)
fixtures/     SYNTHETIC_* demo captures (generated by `gen-fixtures`)
agent.md      original design brief
```

## License

[MIT](LICENSE) © 2026 ChiShengChen
