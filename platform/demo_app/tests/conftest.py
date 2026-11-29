"""Isolate local demo settings from the developer's shell environment."""

import pytest


@pytest.fixture(autouse=True)
def _isolate_demo_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    for variable in (
        "VETOSWITCH_DEMO_ENV",
        "VETOSWITCH_DEMO_MODE",
        "VETOSWITCH_ALLOW_VULNERABLE_ROUTES",
        "VETOSWITCH_DEMO_DATABASE",
        "VETOSWITCH_FLAG_SEARCH_V1",
        "VETOSWITCH_FLAG_SEARCH_V2",
        "VETOSWITCH_FLAG_FILES_V1",
        "VETOSWITCH_FLAG_FILES_V2",
    ):
        monkeypatch.delenv(variable, raising=False)
