from __future__ import annotations

import json

from bt_analyzer.cli import main


def test_probe_json(capsys):
    assert main(["probe", "--json", "--no-fields"]) == 0
    rep = json.loads(capsys.readouterr().out)
    assert rep["capabilities"]["offline_import_builtin"] == "available"


def test_inspect_rx_jsonl(capsys, synth_files):
    assert main(["inspect", synth_files["pklg"], "--decoder", "builtin", "--direction", "rx", "--json", "--limit", "1000"]) == 0
    lines = [json.loads(x) for x in capsys.readouterr().out.splitlines()]
    assert len(lines) == 419 and {x["direction"] for x in lines} == {"RX"}


def test_stats_with_counter(capsys, synth_files):
    assert main(["stats", synth_files["btsnoop_h4"], "--decoder", "builtin", "--payload-only", "--stream", "h0x0040/att0x0012",
                 "--counter-offset", "2", "--json"]) == 0
    d = json.loads(capsys.readouterr().out)[0]
    assert d["sequence"]["missing_counter_values"] == 2 and d["sequence"]["duplicates"] == 1


def test_export_requires_ack(tmp_path, synth_files):
    assert main(["export", synth_files["btsnoop_h4"], "--out", str(tmp_path / "e"), "--decoder", "builtin"]) == 1
    assert main(["export", synth_files["btsnoop_h4"], "--out", str(tmp_path / "e"), "--decoder", "builtin", "--yes"]) == 0
    assert (tmp_path / "e" / "packets_metadata.csv").exists()


def test_pdm_cli(tmp_path, capsys, synth_files):
    wav = tmp_path / "o.wav"
    rc = main(["pdm", synth_files["btsnoop_h4"], "--decoder", "builtin", "--stream", "h0x0040/att0x0012", "--clock", "256000",
               "--decimation", "32", "--offset", "4", "--length", "40", "--counter-offset", "2", "--wav", str(wav)])
    assert rc == 0 and wav.exists()
    assert "spectral peak: 400.0 Hz" in capsys.readouterr().out


def test_tshark_decoder_without_tshark(monkeypatch, synth_files, capsys):
    monkeypatch.setattr("bt_analyzer.capture.tshark.find_tshark", lambda explicit=None: None)
    monkeypatch.setattr("bt_analyzer.cli.__name__", "bt_analyzer.cli")
    assert main(["inspect", synth_files["pklg"], "--decoder", "tshark", "--tshark", "/nonexistent/tshark"]) == 1
    assert "tshark was not found" in capsys.readouterr().err


def test_committed_fixtures_match_generator(committed_fixtures, synth_files):
    from pathlib import Path

    for path in synth_files.values():
        committed = committed_fixtures / Path(path).name
        assert committed.exists(), f"missing committed fixture {committed.name}"
        assert committed.read_bytes() == Path(path).read_bytes(), f"{committed.name} differs from generator"
