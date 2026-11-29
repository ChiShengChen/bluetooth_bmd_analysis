from __future__ import annotations

from pathlib import Path

import pytest

from bt_analyzer.synthetic import build_demo_scenario, write_all_fixtures

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures"


@pytest.fixture(scope="session")
def scenario():
    return build_demo_scenario()


@pytest.fixture(scope="session")
def synth_files(tmp_path_factory, scenario):
    """Freshly generated SYNTHETIC captures (same generator as the committed fixtures)."""
    return write_all_fixtures(tmp_path_factory.mktemp("synthetic"))


@pytest.fixture(scope="session")
def committed_fixtures():
    return FIXTURES
