"""
Tests never reach the lab.

Some modules load .env when imported (api/config.py for the server), which
would point ELASTIC_URL at the live cluster. Before any test module is
imported, .env loading is disabled, the Elastic settings are removed, and
every network connection except loopback is refused.
"""
import ipaddress
import os
import socket

try:
    import dotenv

    dotenv.load_dotenv = lambda *args, **kwargs: False
except ImportError:
    pass

for _var in ("ELASTIC_URL", "ELASTIC_API_KEY", "ELASTIC_POLL_ENABLED"):
    os.environ.pop(_var, None)

_real_connect = socket.socket.connect


def _loopback_only_connect(self, address):
    host = address[0] if isinstance(address, tuple) else address
    try:
        allowed = ipaddress.ip_address(host).is_loopback
    except ValueError:
        allowed = host == "localhost"
    if not allowed:
        raise ConnectionRefusedError(f"tests may not connect to {host} (tests/conftest.py)")
    return _real_connect(self, address)


socket.socket.connect = _loopback_only_connect
