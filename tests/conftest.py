"""
Suite-wide test settings.

Tests never touch the network: the ATT&CK index is pinned to the snapshot
bundled in the repo, so starting the app inside a test cannot start a download.
A test that exercises the sync passes its own fake fetch function.
"""
import os

import pytest

os.environ["SIEGETOWER_ATTACK_OFFLINE"] = "1"


@pytest.fixture(autouse=True)
def _attack_offline(monkeypatch):
    monkeypatch.setenv("SIEGETOWER_ATTACK_OFFLINE", "1")
    yield
    # Leave no disk-cache pointer or stale in-memory index for the next test.
    from siege_tower import attack_index
    attack_index.configure(None)
