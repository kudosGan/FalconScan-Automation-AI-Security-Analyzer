import os
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

# Existing tests exercise the scanner endpoints directly, so they run in single-user mode.
# Tests of login and roles switch FALCON_AUTH on for themselves. The background scheduler never runs under test.
os.environ["FALCON_AUTH"] = "off"
os.environ["FALCON_SCHEDULER"] = "off"
# The library health lookups (deps.dev, EPSS) are off unless a test turns them on with its own made-up answers.
os.environ["FALCON_HEALTH_LOOKUP"] = "off"
os.environ["FALCON_EPSS_LOOKUP"] = "off"

import pytest


@pytest.fixture(autouse=True)
def isolated_db(tmp_path, monkeypatch):
    """Every test gets its own empty database file and the real clock."""
    import licensing                                    # a key file on the developer's computer must not affect tests
    monkeypatch.setattr(licensing, "PUBLIC_KEY_FILE", tmp_path / "no-license-key.txt")
    monkeypatch.setattr(licensing, "ACCESS_KEYS_FILE", tmp_path / "no-access-keys.txt")
    import accounts
    import db
    monkeypatch.setenv("FALCON_DB", str(tmp_path / "falcon-test.db"))
    monkeypatch.setattr(accounts, "_now", __import__("time").time)
    db.close_all()
    yield
    db.close_all()
