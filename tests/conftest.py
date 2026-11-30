import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from blastradius import cli  # noqa: E402
from blastradius.store import Store  # noqa: E402


@pytest.fixture(scope="session")
def demo_db(tmp_path_factory):
    db = tmp_path_factory.mktemp("graph") / "demo-graph"
    ids = cli.build_demo(str(db))
    assert ids == ["2026-11-20T09:00:00Z", "2026-11-30T09:00:00Z"]
    return str(db)


@pytest.fixture
def store(demo_db):
    st = Store(demo_db, read_only=True)
    yield st
    st.close()
