"""Package-wide fixtures shared across the test suite."""

import pytest


@pytest.fixture(autouse=True)
def _no_update_check(monkeypatch):
    """Keep the CLI's PyPI update check inert for every test (no network, no
    real cache-dir writes). test_update_checker's enabled_env fixture deletes
    the variable again for the tests that exercise the checker itself."""
    monkeypatch.setenv("NO_UPDATE_CHECK", "1")
