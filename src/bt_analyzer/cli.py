"""Command line interface: ``python -m bt_analyzer <command>`` (no command -> GUI)."""

from __future__ import annotations

import argparse
import json
import logging
import sys
import time
from collections import Counter
from pathlib import Path

from bt_analyzer.models import Direction, PacketRecord

log = logging.getLogger("bt_analyzer")


def _directions(spec: str | None) -> set[Direction] | None:
    if not spec or spec == "all":
        return None
    return {Direction(s.strip().upper()) for s in spec.split(",")}


def _load(path: str, decoder: str, tshark: str | None = None) -> tuple[list[PacketRecord], list[str]]:
    from bt_analyzer.protocol.normalize import decode_capture

    warnings: list[str] = []
    return list(decode_capture(path, decoder, tshark, warnings=warnings)), warnings


# ----------------------------------------------------------------------------- commands
def cmd_probe(a: argparse.Namespace) -> int:
    from bt_analyzer.capture.probe import format_report, run_probe

    rep = run_probe(tshark=a.tshark, check_fields=not a.no_fields)
    print(json.dumps(rep.to_dict(), indent=2) if a.json else format_report(rep))
    return 0


def cmd_inspect(a: argparse.Namespace) -> int:
    from bt_analyzer.capture.tshark import find_tshark
    from bt_analyzer.protocol.normalize import resolve_decoder

    tshark = find_tshark(a.tshark)
    which = resolve_decoder(a.decoder, tshark)
    if which == "builtin" and a.decoder == "auto":
        print("note: TShark not found -> using built-in fallback decoder (TShark is the decoding authority)", file=sys.stderr)
    recs, warnings = _load(a.file, "auto" if a.decoder == "auto" else which, tshark)
    if which == "tshark" and recs and not recs[0].source.startswith("tshark:"):
        which = "builtin"  # auto mode fell back (see warnings)
    dirs = _directions(a.direction)
    shown = [r for r in recs if dirs is None or r.direction in dirs]
    if a.json:
        for r in shown[: a.limit]:
            print(json.dumps(r.to_dict(include_bytes=not a.no_bytes)))
    else:
        print(f"{'#':>6} {'time(s)':>14} {'dir':7} {'proto':9} {'len':>5} {'handle':>7}  summary")
        t0 = next((r.capture_timestamp_ns for r in recs if r.capture_timestamp_ns is not None), None)
        for r in shown[: a.limit]:
            ts = f"{(r.capture_timestamp_ns - t0) / 1e9:14.6f}" if r.capture_timestamp_ns is not None and t0 is not None else f"{'-':>14}"
            h = f"{r.connection_handle:#06x}" if r.connection_handle is not None else "-"
            print(f"{r.id:>6} {ts} {r.direction.value:7} {r.protocol:9} {r.captured_length:>5} {h:>7}  {r.summary}")
            if a.verbose:
                if r.raw_bytes is not None:
                    print(f"{'':8}raw     {r.raw_bytes.hex(' ')}")
                if r.payload_bytes is not None:
                    print(f"{'':8}payload {r.payload_bytes.hex(' ')}")
                for w in r.warnings:
                    print(f"{'':8}warning {w}")
        print()
    print(f"decoder={which} total={len(recs)} shown={min(len(shown), a.limit)} "
          f"directions={dict(Counter(r.direction.value for r in recs))} protocols={dict(Counter(r.protocol for r in recs))}",
          file=sys.stderr)
    with_raw = sum(r.raw_bytes is not None for r in recs)
    drops = max((r.capture_drops or 0 for r in recs), default=0)
    print(f"records with raw bytes: {with_raw}/{len(recs)}; capture-reported drops: {drops}", file=sys.stderr)
    for w in warnings:
        print(f"warning: {w}", file=sys.stderr)
    if a.compare:
        return _compare(a.file, recs if which == "builtin" else None, tshark)
    return 0


def _hci_start(rec: PacketRecord) -> int | None:
    """Offset of the HCI packet (after any H4 type byte) inside a built-in record's raw bytes."""
    for layer in rec.decoded_layers:
        if layer.name.startswith("HCI ") and layer.offset is not None:
            return layer.offset
    return None


def _raw_agree(rb: PacketRecord, rt: PacketRecord) -> tuple[bool, bool]:
    """(HCI bytes agree, container pseudo-header differs).

    Containers keep different framing in the frame bytes: TShark puts the PacketLogger type
    byte in the frame, but moves the LINKTYPE 201 direction header into the pseudo-header. The
    built-in decoder keeps the stored record bytes. Both must end with the same HCI packet, and
    the shorter one must contain that whole packet.
    """
    a, t = rb.raw_bytes, rt.raw_bytes
    if a is None or t is None or a == t:
        return True, False
    if not (a.endswith(t) or t.endswith(a)):
        return False, False
    start = _hci_start(rb)
    hci_len = len(a) - start if start is not None else 0
    return min(len(a), len(t)) >= hci_len, True


def compare_records(b: list[PacketRecord], t: list[PacketRecord]) -> tuple[list[str], list[str]]:
    """Return (differences, informational notes) between built-in and TShark records."""
    problems: list[str] = []
    notes: list[str] = []
    if len(b) != len(t):
        problems.append(f"packet count builtin={len(b)} tshark={len(t)}")
    framing = 0
    for rb, rt in zip(b, t, strict=False):
        if rb.direction != rt.direction:
            problems.append(f"#{rb.id} direction builtin={rb.direction.value} tshark={rt.direction.value}")
        if rb.capture_timestamp_ns != rt.capture_timestamp_ns:
            problems.append(f"#{rb.id} timestamp builtin={rb.capture_timestamp_ns} tshark={rt.capture_timestamp_ns}")
        same, framed = _raw_agree(rb, rt)
        framing += framed
        if not same:
            problems.append(f"#{rb.id} HCI bytes differ (builtin {len(rb.raw_bytes or b'')}B, tshark {len(rt.raw_bytes or b'')}B)")
        if rb.protocol != rt.protocol:
            problems.append(f"#{rb.id} protocol builtin={rb.protocol} tshark={rt.protocol}")
        if rb.connection_handle != rt.connection_handle:
            problems.append(f"#{rb.id} connection handle builtin={rb.connection_handle} tshark={rt.connection_handle}")
        if rb.payload_bytes is not None and rt.payload_bytes is not None and rb.payload_bytes != rt.payload_bytes:
            problems.append(f"#{rb.id} ATT payload differs")
    if framing:
        notes.append(f"{framing} records: same HCI bytes, different container framing (pseudo-header kept by one side)")
    return problems, notes


def _compare(path: str, builtin: list[PacketRecord] | None, tshark: str | None) -> int:
    """Compare built-in decoder against TShark: count, direction, timestamp, HCI bytes, protocol, handle, ATT value."""
    if not tshark:
        print("compare: TShark not available -> comparison NOT performed (unverified)", file=sys.stderr)
        return 2
    b = builtin if builtin is not None else _load(path, "builtin")[0]
    t = _load(path, "tshark", tshark)[0]
    problems, notes = compare_records(b, t)
    print(f"compare: {len(problems)} differences over {len(b)} builtin / {len(t)} tshark records", file=sys.stderr)
    for n in notes:
        print(f"  note: {n}", file=sys.stderr)
    for p in problems[:50]:
        print(f"  {p}", file=sys.stderr)
    return 1 if problems else 0


def _counter_cfg(a: argparse.Namespace):
    from bt_analyzer.analysis.patterns import CounterConfig

    if a.counter_offset is None:
        return None
    return CounterConfig(a.counter_offset, a.counter_width, a.counter_endian, step=a.counter_step, wrap=a.counter_wrap)


def cmd_stats(a: argparse.Namespace) -> int:
    from bt_analyzer.analysis import patterns, stats

    recs, _ = _load(a.file, a.decoder, a.tshark)
    recs = stats.filter_records(recs, _directions(a.direction), payload_only=a.payload_only)
    groups = stats.group_records(recs, a.by)
    if a.stream:
        groups = {k: v for k, v in groups.items() if k == a.stream}
        if not groups:
            print(f"stream {a.stream!r} not found", file=sys.stderr)
            return 1
    cfg = _counter_cfg(a)
    out = []
    for key, rs in sorted(groups.items(), key=lambda kv: -len(kv[1])):
        st = stats.compute_stats(key, rs)
        d = st.to_dict()
        payloads = [r.payload_bytes for r in rs if r.payload_bytes is not None]
        if payloads:
            ent = patterns.byte_entropy_per_offset(payloads, 64)
            d["entropy_bits_per_offset_first64"] = [round(float(x), 2) for x in ent]
            d["HYPOTHESIS_constant_bytes"] = [vars(c) for c in patterns.constant_header_candidates(payloads)]
            d["HYPOTHESIS_counters"] = [vars(c) for c in patterns.counter_candidates(payloads)[:5]]
            if cfg is not None:
                d["sequence"] = patterns.analyze_sequence(payloads, cfg).to_dict()
        out.append(d)
    if a.json:
        print(json.dumps(out, indent=2))
        return 0
    for d in out:
        print(f"== {d['key']}  ({d['count']} packets)")
        def fmt(v: float | None, nd: int) -> str:
            return "n/a" if v is None else f"{v:.{nd}f}"

        print(f"   duration {fmt(d['duration_s'], 4)} s  rate {fmt(d['packet_rate_hz'], 2)} pkt/s  "
              f"{fmt(d['bytes_per_s'], 1)} B/s  len min/mean/max {d['length']['min']}/{d['length']['mean']:.1f}/{d['length']['max']}")
        if d["inter_arrival_ms"]:
            print("   inter-arrival ms (host timestamps): " + ", ".join(f"{k}={v:.3f}" for k, v in d["inter_arrival_ms"].items()))
        if "HYPOTHESIS_constant_bytes" in d:
            consts = " ".join(f"@{c['offset']}=0x{c['value']:02x}" for c in d["HYPOTHESIS_constant_bytes"][:16])
            print(f"   hypothesis constant bytes: {consts or 'none'}")
            for c in d["HYPOTHESIS_counters"][:3]:
                print(f"   hypothesis counter: offset {c['offset']} width {c['width']} {c['endian']} step {c['step']} score {c['score']:.3f}")
        if "sequence" in d:
            s = d["sequence"]
            print(f"   sequence (configured): in_order {s['in_order']} gaps {s['gaps']} missing {s['missing_counter_values']} "
                  f"duplicates {s['duplicates']} out_of_order {s['out_of_order']} short {s['short_payloads']}")
    if cfg is None:
        print("\n(no --counter-offset given: packet loss is NOT computed; counters above are hypotheses only)")
    return 0


def _confirm_export(a: argparse.Namespace) -> bool:
    from bt_analyzer.storage.export import SENSITIVE_WARNING

    print(f"WARNING: {SENSITIVE_WARNING}", file=sys.stderr)
    if a.yes:
        return True
    if not sys.stdin.isatty():
        print("refusing to export without --yes in non-interactive mode", file=sys.stderr)
        return False
    return input("Continue? [y/N] ").strip().lower() in ("y", "yes")


def cmd_export(a: argparse.Namespace) -> int:
    from bt_analyzer.storage.export import export_bundle

    if not _confirm_export(a):
        return 1
    recs, _ = _load(a.file, a.decoder, a.tshark)
    files = export_bundle(recs, a.out, a.file, include_bytes=not a.no_bytes)
    for k, v in files.items():
        print(f"{k}: {v}")
    return 0


def _run_backend(backend, limit: int | None, duration: float | None, session=None) -> int:
    n = 0
    t_end = time.monotonic() + duration if duration else None
    backend.start()
    try:
        while True:
            batch = backend.drain(500, timeout=0.2)
            if session is not None and batch:
                session.append(batch)
            for r in batch:
                n += 1
                print(f"{r.id:>6} {r.direction.value:7} {r.protocol:9} {r.captured_length:>5}  {r.summary}")
                if limit and n >= limit:
                    return 0
            st = backend.status()
            if not batch and st.done:
                break
            if t_end and time.monotonic() > t_end:
                break
    except KeyboardInterrupt:
        print("interrupted", file=sys.stderr)
    finally:
        backend.stop()
        st = backend.status()
        print(f"state={st.state.value} message={st.message!r} emitted={st.records_emitted} "
              f"queue_drops={st.queue_drops} source_drops={st.source_drops} file={st.capture_path}", file=sys.stderr)
        for w in st.warnings:
            print(f"warning: {w}", file=sys.stderr)
        if session is not None:
            session.close()
    return 1 if backend.status().state.value == "error" else 0


def cmd_replay(a: argparse.Namespace) -> int:
    from bt_analyzer.capture.replay import ReplayBackend

    return _run_backend(ReplayBackend(a.file, a.decoder, a.speed, a.tshark), a.limit, None)


def cmd_capture(a: argparse.Namespace) -> int:
    from bt_analyzer.storage.session import Session

    out = Path(a.out)
    if a.backend == "btmon":
        from bt_analyzer.capture.btmon import btmon_backend

        backend = btmon_backend(out, index=a.index)
    else:
        from bt_analyzer.capture.tshark import find_tshark, list_interfaces, tshark_live_backend

        ts = find_tshark(a.tshark)
        if not ts:
            print("tshark not found; run `python -m bt_analyzer probe`", file=sys.stderr)
            return 2
        names = [i.name for i in list_interfaces(ts)[0]]
        if not a.interface or a.interface not in names:
            print(f"--interface must be one of the enumerated TShark interfaces: {names}", file=sys.stderr)
            return 2
        backend = tshark_live_backend(ts, a.interface, out)
    session = Session.create(a.session_dir, f"live-{a.backend}") if a.session_dir else None
    print("LIVE CAPTURE is unverified on this platform unless documented otherwise. Ctrl-C to stop.", file=sys.stderr)
    rc = _run_backend(backend, None, a.duration, session)
    if session is not None and out.exists():
        session.set_original(out)
    return rc


def cmd_bleak_scan(a: argparse.Namespace) -> int:
    from bt_analyzer.capture.bleak import bleak_available, scan

    ok, why = bleak_available()
    if not ok:
        print(why, file=sys.stderr)
        return 2
    for r in sorted(scan(a.timeout), key=lambda r: -(r.rssi or -999)):
        print(f"{r.address}  rssi={r.rssi}  name={r.name}")
    return 0


def cmd_bleak_notify(a: argparse.Namespace) -> int:
    from bt_analyzer.capture.bleak import BleakNotifyBackend

    print("Bleak mode: receives only notifications of the subscribed characteristics (no HCI framing).", file=sys.stderr)
    return _run_backend(BleakNotifyBackend(a.address, a.char), a.limit, a.duration)


def cmd_pdm(a: argparse.Namespace) -> int:
    import numpy as np

    from bt_analyzer.analysis.stats import filter_records
    from bt_analyzer.protocol.pdm import PdmConfig, decode_records, spectrum, write_wav

    recs, _ = _load(a.file, a.decoder, a.tshark)
    recs = [r for r in filter_records(recs, {Direction.RX}, payload_only=True) if r.stream_id == a.stream]
    if not recs:
        print(f"no RX payload records for stream {a.stream!r}; list streams with `stats --payload-only`", file=sys.stderr)
        return 1
    cfg = PdmConfig(
        pdm_clock_hz=a.clock,
        decimation=a.decimation,
        payload_offset=a.offset,
        payload_length=a.length,
        bit_order=a.bit_order,
        channels=a.channels,
        sequence=_counter_cfg(a),
    )
    res = decode_records(recs, cfg)
    m = res.metrics()
    print(json.dumps({k: (round(v, 6) if isinstance(v, float) else v) for k, v in m.items()}, indent=2))
    print(f"packets used {res.packets_used}, skipped {res.packets_skipped}, filter delay {res.filter_delay_out_samples:.1f} output samples")
    x = res.concatenated()
    if x.size:
        f, db = spectrum(x[:, 0], res.sample_rate)
        k = int(np.argmax(db[1:])) + 1
        print(f"spectral peak: {f[k]:.1f} Hz ({db[k]:.1f} dBFS)")
    for w in res.warnings:
        print(f"warning: {w}", file=sys.stderr)
    if a.wav:
        info = write_wav(a.wav, x, res.sample_rate, a.gain)
        print(f"wrote {a.wav}: {info}, rate {res.sample_rate:.0f} Hz, scaling int16 = round(clip(x*{a.gain},-1,1)*32767)")
    return 0


def cmd_gen_fixtures(a: argparse.Namespace) -> int:
    from bt_analyzer.synthetic import write_all_fixtures

    for k, v in write_all_fixtures(a.out, a.notifications).items():
        print(f"{k}: {v}")
    return 0


def cmd_gui(a: argparse.Namespace) -> int:
    try:
        from bt_analyzer.gui.main import run_gui
    except ImportError as exc:
        print(f"GUI dependencies missing ({exc}); install with: pip install 'bt-analyzer[gui]'", file=sys.stderr)
        return 2
    return run_gui(
        getattr(a, "file", None),
        session_root=getattr(a, "session_dir", None),
        language=getattr(a, "lang", None),
        theme_mode=getattr(a, "theme", None),
    )


# ----------------------------------------------------------------------------- parser
def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="bt_analyzer", description="Bluetooth host-side HCI RX packet analyzer")
    p.add_argument("-v", "--verbose-log", action="store_true", help="debug logging")
    sub = p.add_subparsers(dest="cmd")

    def dec(sp: argparse.ArgumentParser) -> None:
        sp.add_argument("--decoder", choices=["auto", "tshark", "builtin"], default="auto")
        sp.add_argument("--tshark", help="path to tshark (default: PATH / standard locations / $BT_ANALYZER_TSHARK)")

    def counter(sp: argparse.ArgumentParser) -> None:
        sp.add_argument("--counter-offset", type=int, help="payload offset of a VERIFIED sequence counter")
        sp.add_argument("--counter-width", type=int, default=2, choices=[1, 2, 4])
        sp.add_argument("--counter-endian", choices=["little", "big"], default="little")
        sp.add_argument("--counter-step", type=int, default=1)
        sp.add_argument("--counter-wrap", type=int, help="modulus (default 2**(8*width))")

    sp = sub.add_parser("probe", help="report capture/decoding capabilities of this machine")
    sp.add_argument("--json", action="store_true")
    sp.add_argument("--tshark")
    sp.add_argument("--no-fields", action="store_true", help="skip `tshark -G fields` verification")
    sp.set_defaults(func=cmd_probe)

    sp = sub.add_parser("inspect", help="parse a capture file offline")
    sp.add_argument("file")
    dec(sp)
    sp.add_argument("--direction", default="all", help="e.g. rx or rx,unknown (default all)")
    sp.add_argument("--limit", type=int, default=50)
    sp.add_argument("--json", action="store_true", help="JSONL records")
    sp.add_argument("--no-bytes", action="store_true")
    sp.add_argument("--verbose", action="store_true", help="print raw/payload bytes and warnings")
    sp.add_argument("--compare", action="store_true", help="compare built-in decoder against TShark")
    sp.set_defaults(func=cmd_inspect)

    sp = sub.add_parser("stats", help="per-stream rates, inter-arrival, entropy, hypotheses, sequence gaps")
    sp.add_argument("file")
    dec(sp)
    sp.add_argument("--direction", default="rx")
    sp.add_argument("--by", choices=["stream", "connection", "source", "protocol"], default="stream")
    sp.add_argument("--stream", help="only this stream id")
    sp.add_argument("--payload-only", action="store_true")
    sp.add_argument("--json", action="store_true")
    counter(sp)
    sp.set_defaults(func=cmd_stats)

    sp = sub.add_parser("export", help="export normalized CSV/JSONL plus the original capture")
    sp.add_argument("file")
    sp.add_argument("--out", required=True)
    sp.add_argument("--no-bytes", action="store_true", help="metadata only")
    sp.add_argument("--yes", action="store_true", help="acknowledge the sensitive-data warning")
    dec(sp)
    sp.set_defaults(func=cmd_export)

    sp = sub.add_parser("replay", help="replay a capture through the live pipeline")
    sp.add_argument("file")
    sp.add_argument("--speed", type=float, help="1.0 = real time (default: as fast as possible)")
    sp.add_argument("--limit", type=int)
    dec(sp)
    sp.set_defaults(func=cmd_replay)

    sp = sub.add_parser("capture", help="live HCI capture (btmon on Linux, or an enumerated TShark interface)")
    sp.add_argument("backend", choices=["btmon", "tshark"])
    sp.add_argument("--out", required=True, help="capture file to write (kept on error)")
    sp.add_argument("--interface", help="TShark interface NAME from `probe`")
    sp.add_argument("--index", type=int, help="btmon controller index (hciN)")
    sp.add_argument("--duration", type=float)
    sp.add_argument("--session-dir", help="also store normalized records in a session under this directory")
    sp.add_argument("--tshark")
    sp.set_defaults(func=cmd_capture)

    sp = sub.add_parser("bleak-scan", help="scan for BLE advertisers (Bleak)")
    sp.add_argument("--timeout", type=float, default=5.0)
    sp.set_defaults(func=cmd_bleak_scan)

    sp = sub.add_parser("bleak-notify", help="subscribe to GATT notifications of one device (Bleak)")
    sp.add_argument("address")
    sp.add_argument("--char", action="append", required=True, help="characteristic UUID (repeatable)")
    sp.add_argument("--duration", type=float)
    sp.add_argument("--limit", type=int)
    sp.set_defaults(func=cmd_bleak_notify)

    sp = sub.add_parser("pdm", help="decode a user-selected stream as packed PDM (explicit configuration required)")
    sp.add_argument("file")
    dec(sp)
    sp.add_argument("--stream", required=True, help="stream id, e.g. h0x0040/att0x0012")
    sp.add_argument("--clock", type=float, required=True, help="PDM clock in Hz")
    sp.add_argument("--decimation", type=int, required=True)
    sp.add_argument("--offset", type=int, required=True, help="PDM data offset inside the payload")
    sp.add_argument("--length", type=int, help="PDM data length (default: rest of payload)")
    sp.add_argument("--bit-order", choices=["msb", "lsb"], default="msb")
    sp.add_argument("--channels", choices=["mono", "stereo_interleaved"], default="mono")
    sp.add_argument("--wav", help="write 16-bit PCM WAV")
    sp.add_argument("--gain", type=float, default=1.0)
    counter(sp)
    sp.set_defaults(func=cmd_pdm)

    sp = sub.add_parser("gen-fixtures", help="write SYNTHETIC test captures")
    sp.add_argument("out")
    sp.add_argument("--notifications", type=int, default=400)
    sp.set_defaults(func=cmd_gen_fixtures)

    sp = sub.add_parser("gui", help="start the GUI (default)")
    sp.add_argument("file", nargs="?")
    sp.add_argument("--session-dir")
    sp.add_argument("--lang", choices=["en", "zh_TW"], help="UI language (default: last used, else system locale)")
    sp.add_argument("--theme", choices=["system", "light", "dark"], help="UI theme (default: last used, else system)")
    sp.set_defaults(func=cmd_gui)
    return p


def main(argv: list[str] | None = None) -> int:
    p = build_parser()
    a = p.parse_args(argv)
    logging.basicConfig(level=logging.DEBUG if a.verbose_log else logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    if not a.cmd:
        a.file = None
        a.session_dir = None
        return cmd_gui(a)
    try:
        return a.func(a)
    except (OSError, RuntimeError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
