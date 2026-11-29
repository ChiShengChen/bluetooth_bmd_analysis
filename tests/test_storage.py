from __future__ import annotations

import csv
import json
import os
from pathlib import Path

from bt_analyzer.protocol.normalize import decode_capture
from bt_analyzer.storage.export import export_bundle
from bt_analyzer.storage.session import Session, sha256_file


def test_session_archives_original_and_roundtrips(tmp_path, synth_files):
    src = synth_files["btsnoop_h4"]
    s = Session.create(tmp_path, "demo", original=src)
    recs = list(decode_capture(src, "builtin"))
    s.append(recs[:100])
    s.append(recs[100:])
    back = list(s.iter_records())
    s.close()
    assert [r.to_dict() for r in back] == [r.to_dict() for r in recs]
    meta = s.meta["original_capture"]
    assert meta["sha256"] == sha256_file(src)
    assert not os.access(s.original_capture, os.W_OK)  # archive is read-only


def test_export_bundle_separates_metadata_and_bytes(tmp_path, synth_files):
    recs = list(decode_capture(synth_files["btsnoop_h4"], "builtin"))
    files = export_bundle(recs, tmp_path / "out", synth_files["btsnoop_h4"])
    with open(files["metadata_csv"]) as fh:
        meta_cols = next(csv.reader(fh))
    with open(files["bytes_csv"]) as fh:
        rows = list(csv.DictReader(fh))
    assert "raw_bytes_hex" not in meta_cols
    assert len(rows) == len(recs) and bytes.fromhex(rows[0]["raw_bytes_hex"]) == recs[0].raw_bytes
    assert sha256_file(files["original_capture"]) == sha256_file(synth_files["btsnoop_h4"])
    first = json.loads(Path(files["jsonl"]).read_text().splitlines()[0])
    assert first["direction"] == "TX" and "decoded_layers" in first


def test_export_without_bytes(tmp_path, synth_files):
    recs = list(decode_capture(synth_files["btsnoop_h4"], "builtin"))[:5]
    files = export_bundle(recs, tmp_path / "o", include_bytes=False)
    assert "bytes_csv" not in files
    assert "raw_bytes_hex" not in json.loads(Path(files["jsonl"]).read_text().splitlines()[0])
