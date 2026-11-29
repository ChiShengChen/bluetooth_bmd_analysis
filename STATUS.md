# Implementation status report

Date: 2026-11-29 · Host: macOS 15 (Darwin 24.6.0, arm64) · Python 3.11.15 (`.venv`) · TShark 4.6.10 (Homebrew `wireshark` formula, CLI only, installed 2026-11-29 at the user's request) · no live Bluetooth capture tools present.

Legend: ✅ verified on this host · 🟡 implemented and tested with fakes or synthetic data only · ⛔ blocked or not possible here

## Phases (AGENT.md §10)

| # | Gate | Status | Evidence |
|---|---|---|---|
| 1 | `python -m bt_analyzer probe` | ✅ | Real TShark: version, `-D` (36 interfaces, none Bluetooth-like on macOS) and `-G fields` (all required fields present). Also reports PacketLogger missing, "macOS live HCI unverified", Bleak installed/unverified. |
| 2 | `python -m bt_analyzer inspect FILE` | ✅ built-in · ✅ TShark (synthetic files) | `inspect --compare` against real TShark 4.6.10: **0 differences** on all 5 synthetic containers (count, direction, timestamp to the ns, HCI bytes, protocol, connection handle, ATT value). Not yet run on a real device capture. |
| 3 | GUI `python -m bt_analyzer` | ✅ (offscreen) | Import, RX/TX/UNKNOWN, protocol and text filters, tree→hex highlighting, charts, payload analysis, PDM tab and export all exercised by `tests/test_gui.py` and the real `gui FILE` entry point (offscreen Qt). Not yet clicked through on a physical display. |
| 4 | Live capture | ⛔ / 🟡 | `btmon` (Linux only) and TShark-live backends are implemented on a shared "run tool → tail capture file" backend. Start/stop, child-process cleanup, a permission-denied exit (error shown, file kept) and queue drops are tested with a **stand-in child process** writing btsnoop. No real `btmon`/TShark capture has been run: this host is macOS and has neither tool. |
| 5 | Bleak / PDM | 🟡 Bleak · ✅ PDM (synthetic) | Bleak scan/notify backend written, **never run against a device**. PDM: bit order, density, ±1 cast, output rate/length, sigma-delta 1 kHz tone recovery at 3.072 MHz/64 (amplitude within 1 dB, in-band noise > 50 dB down), chunked == continuous (atol 1e-12), gap reset/segmenting, stereo, WAV scaling. |
| 6 | pytest + lint + benchmark | ✅ | See below. |

## Commands run and results

```text
$ .venv/bin/ruff check src tests scripts
All checks passed!

$ .venv/bin/python -m pytest
88 passed                # includes 5 tests against the real TShark (skipped when it is absent)

$ .venv/bin/python -m bt_analyzer stats fixtures/SYNTHETIC_demo_h4.btsnoop --payload-only --counter-offset 2 --counter-width 2
== h0x0040/att0x0012  (399 packets)            # 400 generated − 2 missing + 1 duplicate
   sequence (configured): in_order 397 gaps 1 missing 2 duplicates 1 out_of_order 0 short 0   # matches injected faults

$ .venv/bin/python -m bt_analyzer pdm fixtures/SYNTHETIC_demo_h4.btsnoop --stream h0x0040/att0x0012 \
      --clock 256000 --decimation 32 --offset 4 --length 40 --counter-offset 2 --counter-width 2 --wav demo.wav
output 8000 Hz, 3980 samples, 2 segments / 1 gap, peak 0.501, 0 clipped
spectral peak: 400.0 Hz (-6.1 dBFS)            # generated: 400 Hz, amplitude 0.5 (= -6.0 dBFS)

$ .venv/bin/python scripts/benchmark.py 200000  # synthetic 200k-notification btsnoop, 16 MB
streaming decode: 200000 records, ~15k rec/s, Python peak allocation 0.4 MB
GUI import: 200000 records in 11.7 s; in-memory rows ≤ 50000 (bound); event-loop tick median 20.9 ms, p99 50.7 ms, max 59.1 ms
process max RSS: 484 MB

$ .venv/bin/python -m bt_analyzer inspect FILE --compare     # each of the 5 SYNTHETIC_demo* containers
compare: 0 differences over 427 builtin / 427 tshark records   (428/428 for .pklg and monitor btsnoop)
  note: 427 records: same HCI bytes, different container framing   (.pklg, .pcap, .pcapng only)

$ decode speed, synthetic 50k-notification btsnoop
builtin  50000 records in 0.4 s  (~139k rec/s)
tshark   50000 records in 17.9 s (~2.8k rec/s)
```

These benchmark figures are measurements on this machine with synthetic data. They are **not** performance guarantees.

### First real-TShark comparison: what it found

The first `--compare` run found differences. All were metadata or framing; HCI bytes, direction, timestamps and ATT values already agreed.

* **LINKTYPE 201 framing (pcap/pcapng).** TShark moves the 4-byte direction header out of the frame bytes; the built-in reader keeps the stored record bytes. `--compare` now checks that both sides end with the same complete HCI packet and reports framing differences as a note.
* **Advertising report protocol.** The TShark normalizer labelled it `BTCOMMON`, the last entry in `frame.protocols`. `btcommon` is a helper dissector and is now skipped, giving `HCI_EVT`.
* **Disconnect command handle.** The normalizer did not read `bthci_cmd.connection_handle`; now it does.
* **Number Of Completed Packets handle.** The built-in decoder did not set it. Both decoders now set it when the event lists exactly one handle, and leave it empty when there are several.
* `--compare` now also checks timestamps, protocol and connection handle (previously: count, direction, raw bytes, ATT value).

### Responsiveness fixes made during benchmarking

The first GUI build stalled the event loop for 0.4–0.8 s during fast imports (tick median 156 ms, p99 612 ms). Measured causes and fixes:

1. GIL contention between the decoder thread and Qt's Python callbacks → the GUI now decodes files in a child process (`ProcessReplayBackend`). The child also writes the session JSONL. The CLI keeps the thread backend.
2. `multiprocessing.Queue` reads blocked on half-written batches → replaced with a raw `Pipe`, written synchronously in the child and read by a receiver thread in the parent.
3. Full gen-2 garbage collections over ~10⁶ record objects (25 passes, up to 676 ms each) → `gc.freeze()` after each ingested batch (records have no reference cycles); `unfreeze` + `collect` when a new session starts.

### GUI redesign (2026-11-29)

* English / 繁體中文 UI switchable at runtime (`gui/i18n.py`; every key has both languages, enforced by a test). Qt dialogs use `qtbase_zh_TW`.
* Light / dark / system themes (`gui/theme.py`): Fusion palette, stylesheet, chart colours and self-drawn icons. Qt's stock icons were invisible on dark backgrounds.
* Toolbar and menus, summary cards, a welcome page with a synthetic-demo button, drag-and-drop, shortcuts, and a colour-coded capabilities table (`gui/widgets.py`).
* TShark-decoded packets now get readable summaries ("ATT Handle Value Notification handle 0x0012" instead of "ATT opcode 0x1b"), using the built-in decoder's name tables. TShark container layers (`frame`, `packetlogger` …) start collapsed in the protocol tree.
* The PDM tab scrolls, so its tall form no longer forces the packet table to shrink.
* Verified offscreen: tests cover language switching and persistence, theme switching, demo import and file drop. Screenshots were reviewed in both languages and both themes. Not yet checked by a person on a physical display.

## Decisions and deviations

* **Built-in decoder added.** TShark remains the authority (`--decoder auto` prefers it). AGENT.md forbids auto-installing it (it was installed later, at the user's explicit request), so a built-in HCI/L2CAP/ATT/SMP decoder keeps offline mode working. Its output is labelled. The layout gained `capture/fileformats.py`, `protocol/hci.py` and `synthetic.py`.
* **pcap/pcapng reader added**, so the TShark-live backend can tail the file `tshark -w` produces through the same pipeline.
* **Extra `PacketRecord` fields** (nullable): `summary`, `stream_id`, `capture_drops`.
* **Counter hypotheses** whose step is a multiple of 256 are discarded: they are a real counter seen through a misaligned window.
* A file named `agent.md` (lower case) already existed and was left unchanged.

## Not verified / remaining blockers

1. **TShark agreement is shown on synthetic files only.** TShark 4.6.10 reads all 5 containers including `.pklg`, and prints `frame.time_epoch` as ISO 8601. Real captures will contain events the fixtures lack (vendor events, extended/multi-report advertising, ISO, encrypted links), so run `inspect <capture> --compare` on the first real file. TShark is ~50× slower than the built-in decoder (~2.8k vs ~139k records/s here); `--decoder auto` prefers TShark, so a 200k-packet import takes about 70 s with it (`--decoder builtin` is faster). Live TShark capture on macOS is unavailable: no Bluetooth interface is listed, and the `wireshark-chmodbpf` helper was deliberately not installed.
2. **No real capture yet.** No real btsnoop, PacketLogger or pcapng file from your device has been parsed. Real files may contain record types the synthetic fixtures don't have (vendor events, multi-report advertising events, ISO).
3. **Live capture** is untested on real tools: Linux `btmon` (needs root/CAP_NET_RAW) and the TShark `bluetooth-monitor` interface. Reconnect behaviour (a controller resetting mid-capture) is untested.
4. **Bleak** has never connected to a device.
5. **Device payload format is unknown.** PDM offset/length, bit order, clock, channel layout and the sequence counter must come from your device's specification or be confirmed against a real capture. The decoder is not enabled automatically.
6. The GUI has only been driven offscreen (Qt `offscreen` platform). It has not been visually checked on a physical display, or on Linux or Windows.

## What is needed next from a real device

* A short **PacketLogger `.pklg`** (macOS) or **`btmon -w` btsnoop** (Linux) of the target device streaming, ideally 10–30 s and including connection setup.
* The device's **payload specification**: header bytes, counter offset/width/endianness/wrap, PDM clock, bit order, channel layout and decimation. If no spec exists, use `stats` hypotheses (entropy, constant bytes, counter candidates) as a starting point, then confirm them.
* Run `inspect <real capture> --compare` on that file; any difference it reports is a decoder discrepancy to fix before trusting either decoder.
