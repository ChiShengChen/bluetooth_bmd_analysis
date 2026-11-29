"""Export normalized records (CSV / JSONL) plus the untouched original capture."""

from __future__ import annotations

import csv
import json
import os
import shutil
from collections.abc import Iterable
from pathlib import Path

from bt_analyzer.models import PacketRecord

SENSITIVE_WARNING = (
    "Captures can contain sensitive payloads (keys exchanged during pairing, user data) and device "
    "identifiers (Bluetooth addresses). Only export data you are authorised to share."
)

METADATA_COLUMNS = [
    "id",
    "capture_timestamp_ns",
    "source",
    "interface",
    "direction",
    "device_address",
    "connection_handle",
    "protocol",
    "captured_length",
    "original_length",
    "stream_id",
    "capture_drops",
    "summary",
    "warnings",
]
BYTE_COLUMNS = ["raw_bytes_hex", "payload_bytes_hex"]


def export_jsonl(records: Iterable[PacketRecord], path: str | os.PathLike[str], include_bytes: bool = True) -> int:
    n = 0
    with open(path, "w", encoding="utf-8") as fh:
        for r in records:
            fh.write(json.dumps(r.to_dict(include_bytes=include_bytes), separators=(",", ":")) + "\n")
            n += 1
    return n


def export_csv(records: Iterable[PacketRecord], path: str | os.PathLike[str], include_bytes: bool = True) -> int:
    """Metadata columns first; raw/extracted byte columns (hex) last and only if requested."""
    cols = METADATA_COLUMNS + (BYTE_COLUMNS if include_bytes else [])
    n = 0
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=cols)
        w.writeheader()
        for r in records:
            d = r.to_dict(include_bytes=include_bytes)
            row = {c: d.get(c) for c in cols}
            row["warnings"] = "; ".join(r.warnings)
            w.writerow(row)
            n += 1
    return n


def export_bundle(
    records: list[PacketRecord],
    out_dir: str | os.PathLike[str],
    original_capture: str | os.PathLike[str] | None = None,
    include_bytes: bool = True,
) -> dict[str, str]:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    files = {}
    export_csv(records, out / "packets_metadata.csv", include_bytes=False)
    files["metadata_csv"] = str(out / "packets_metadata.csv")
    if include_bytes:
        export_csv(records, out / "packets_with_bytes.csv", include_bytes=True)
        files["bytes_csv"] = str(out / "packets_with_bytes.csv")
    export_jsonl(records, out / "packets.jsonl", include_bytes=include_bytes)
    files["jsonl"] = str(out / "packets.jsonl")
    if original_capture is not None and Path(original_capture).exists():
        dest = out / ("original_" + Path(original_capture).name)
        shutil.copy2(original_capture, dest)
        files["original_capture"] = str(dest)
    (out / "README.txt").write_text(
        "packets_metadata.csv : normalized metadata only (no packet bytes)\n"
        "packets_with_bytes.csv: metadata + raw_bytes_hex (as captured) + payload_bytes_hex (extracted)\n"
        "packets.jsonl         : full normalized records incl. decoded layers\n"
        "original_*            : byte-identical copy of the source capture\n\n" + SENSITIVE_WARNING + "\n"
    )
    return files
