# AGENT.md — Bluetooth RX Packet Analyzer

## 1. Mission
Build a runnable Python desktop application that captures and analyzes Bluetooth packets received by the local computer. Prioritize host-side HCI RX capture and offline packet inspection. Support raw PDM (Pulse Density Modulation) decoding only when the device actually transports packed PDM bits. Do not confuse PDM with PDU (Protocol Data Unit). The user's exact device, OS, and payload specification are not yet confirmed; expose configuration and validate assumptions rather than inventing a protocol.

## 2. Deliverables
- Python 3.11+ application, PySide6 GUI, PyQtGraph charts.
- CLI for capture diagnostics, offline parsing and replay.
- README with installation, OS-specific permissions, capture instructions and limitations.
- pyproject.toml, tests, synthetic fixtures explicitly labeled as such, and implementation status report.
- Runnable offline mode even without Bluetooth hardware or administrator privileges.

## 3. Architecture
```text
Bluetooth controller / OS
  -> HCI capture backend (passive host observation)
  -> capture file + TShark decoder
  -> normalized PacketRecord + bounded event queue
  -> session storage / protocol analysis / GUI
BLE GATT device -> Bleak notification backend (optional active connection)
Capture file -> offline/replay backend -> same analysis pipeline
Payload -> optional configurable PDM decoder -> PCM / spectrum / WAV
```
HCI is not over-the-air Link Layer capture. Never claim access to RF CRC, retransmissions, channel hopping or link-layer packet loss unless an actual supported RF capture source supplies those fields. Bleak only receives application data from subscribed characteristics; it does not sniff other applications' traffic.

## 4. Phase 0 — capability probe (implement first)
- Detect OS, Python, TShark version and interfaces (`tshark -D`), and relevant capture tools. Display precise errors for unavailable tools, permission problems or unsupported capture sources.
- Linux: prefer native BlueZ monitor capture, using `btmon -w capture.btsnoop` with required privileges; validate actual file using `tshark -r capture.btsnoop -T json`. For live capture use an enumerated compatible TShark interface if available. Never hardcode interface numbers.
- macOS: support importing Apple PacketLogger `.pklg` files after confirming installed TShark can read them. Live HCI capture is optional and must be independently verified on the target OS; do not assume CoreBluetooth exposes HCI traffic.
- Windows: probe installed Wireshark/ETW capture capabilities; do not assume ordinary adapters expose HCI or that ETW provides raw packet bytes. If unsupported, offer offline import or Bleak mode with explicit limitations.
- Use `tshark -G fields` to discover available dissector field names. Use subprocess argument arrays, not shell interpolation. Do not automatically elevate privileges.
- If real hardware is unavailable, continue offline development and mark live capture as unverified.

## 5. Repository layout
```text
pyproject.toml
README.md
AGENT.md
src/bt_analyzer/
  __main__.py
  cli.py
  models.py
  capture/{base,probe,tshark,btmon,bleak,replay}.py
  protocol/{normalize,pdm}.py
  analysis/{stats,patterns}.py
  storage/{session,export}.py
  gui/{main,packet_table,hex_view,protocol_tree,plots}.py
tests/
fixtures/
```
Use a src layout, type hints, logging, and dependency injection for subprocess and capture sources. Keep platform-specific modules isolated.

## 6. Capture and normalized model
Define CaptureBackend with start(), stop(), status(), and a stream of records. Use background workers, bounded queues and batched GUI updates. Stop subprocesses cleanly; preserve capture files on errors. Archive original captures without modifying them.
PacketRecord fields: id, capture_timestamp_ns (nullable if unavailable), source, interface, direction (RX/TX/UNKNOWN), device_address (nullable), connection_handle (nullable), protocol, captured_length, original_length (nullable), raw_bytes (nullable), decoded_layers, payload_bytes (nullable), warnings. Direction is relative to local host; derive only from reliable metadata. Distinguish raw HCI bytes from extracted ATT value bytes and never fabricate missing bytes.
Use TShark as protocol decoding authority. Support HCI Event/Command/ACL, SCO/ISO when available, L2CAP, ATT/GATT and SMP. Rely on dissector reassembly where supported; do not assume one ACL fragment equals one complete ATT message. For offline capture, stream JSON/EK or use incremental parsing rather than loading entire large captures. Check raw-byte extraction against known fixtures (e.g. TShark JSON with raw output where supported).

## 7. GUI MVP
Main window: source selector, capability status, start/stop/import buttons, RX/TX/unknown filters, protocol and device/handle filters, packet table (timestamp/direction/protocol/length/summary), protocol tree, synchronized hex/ASCII view, throughput and inter-arrival plots. Default view RX; retain TX context for decoding. Unknown direction must remain identifiable. Show capture drops separately from inferred device packet loss. Use a Qt table model with bounded recent rows and disk-backed session history. UI must not freeze during capture. Export original capture plus normalized CSV/JSONL; distinguish metadata from raw bytes.

## 8. Payload analysis
Group by source, connection and characteristic/stream identifier where available. Compute packet rate, bytes/s, length histogram, inter-arrival distribution, per-offset byte entropy and adjacent payload XOR/diff. Show candidate constant headers and counters only as hypotheses. Calculate sequence gaps only with a verified/configured counter width, endian, offset and wrap behavior; distinguish gaps, duplicates and out-of-order packets. No inference of actual RF losses from host timestamps.

## 9. Optional PDM-specific decoder
Do not enable automatically merely because payload bytes appear random. Require user-selected stream and configured payload offset/length, bit order (MSB/LSB), PDM clock, channel layout, decimation factor and optional sequence header. If format is unknown, offer raw inspection instead.
- Extract payload after verified framing; concatenate in order, track gaps and resets.
- Convert packed bytes with numpy.unpackbits; cast before mapping 0/1 to -1/+1.
- Implement offline low-pass filtering + decimation (SciPy resample_poly or explicitly designed FIR). For streaming, preserve filter history and decimation phase across chunks; reset/mark gaps rather than silently stitching missing data.
- Display bit density, waveform, FFT/spectrogram, output sample rate, clipping and DC offset. Export PCM WAV with correct sample rate and explicit scaling.
- Example configuration only: 3.072 MHz / 64 = 48 kHz; not a claim about target hardware. Raw mono PDM at this clock is 3.072 Mbit/s before framing, so do not assume BLE transport can sustain it. Device may instead transmit PCM or compressed audio.
- Unit tests: known bit patterns, bit order, density, output length/rate, synthetic sigma-delta tone recovery, chunked vs continuous output (account for filter latency), gap handling.

## 10. Execution order and acceptance gates
1. Probe and CLI: `python -m bt_analyzer probe`; report real capabilities and actionable errors.
2. Offline parser: `python -m bt_analyzer inspect FILE`; parse fixture/capture, preserve bytes and direction metadata, compare packet count and fields to TShark.
3. GUI: `python -m bt_analyzer`; import and inspect packets, filters, charts and export work on synthetic fixtures with no hardware.
4. Live capture: implement verified platform backend; test start/stop, reconnect, missing permissions and subprocess cleanup. If unavailable, report blocker, not simulated success.
5. Optional Bleak and PDM modules; independently test with fixture and then actual device when available.
6. Run `pytest` and lint; document exact commands/results and untested features. Benchmark bounded memory and responsiveness with replay; label performance targets as targets, not results.

## 11. Security and operational constraints
Capture only local devices/traffic the user is authorized to inspect. Keep data local by default; no telemetry or upload. Captures may include sensitive payloads and device IDs; warn before export. Never bypass pairing or encryption. Do not automatically install system tools or modify OS security settings. Use synthetic data for committed fixtures; exclude personal captures from git.

## 12. Instructions to Codex
Start by inspecting the repository and environment. Preserve existing user work. Implement phases 1–3 (probe, offline parser, GUI) before spending time on platform-specific live capture or PDM. Make real code changes, not just a proposal. Prefer the simplest verified path. Add tests as you implement. Do not block on missing device specs: use configurable fields and clearly labeled fixtures. At completion, provide changed files, run commands, actual test results, current capture capability, remaining blockers, and what real device capture is needed next. Do not mark untested hardware features as working.
