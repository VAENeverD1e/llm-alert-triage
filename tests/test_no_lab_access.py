"""tests/conftest.py keeps the whole suite away from the lab cluster."""
import os
import socket

import pytest


def test_importing_modules_that_load_dotenv_sets_no_elastic_url():
    import api.config  # noqa: F401  (loads .env on import in production)
    import evaluation.replay_harness  # noqa: F401
    assert os.environ.get("ELASTIC_URL") is None
    assert os.environ.get("ELASTIC_API_KEY") is None


def test_non_loopback_connections_are_refused():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        with pytest.raises(ConnectionRefusedError, match="tests may not connect"):
            s.connect(("192.0.2.1", 9200))
    finally:
        s.close()
