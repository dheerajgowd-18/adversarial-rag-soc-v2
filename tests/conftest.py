"""
Shared test setup. Tests are offline: they never use a real API key and cannot reach the network.
"""

import os
import socket
import sys
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

# Set before config is imported. load_dotenv() does not override variables that already exist, so the
# keys in .env are never loaded into the test process.
FAKE_KEY = "offline-test-key"
os.environ["GROQ_API_KEY"] = FAKE_KEY
for _i in range(1, 5):
    os.environ[f"GROQ_API_KEY_{_i}"] = ""
os.environ["TRIAGE_MODEL"] = ""
os.environ["LIVE_DEMO_BACKEND"] = "groq"
os.environ["HF_HUB_OFFLINE"] = "1"
os.environ["TRANSFORMERS_OFFLINE"] = "1"
os.environ["ALLOW_OVERWRITE_LEGACY"] = ""
os.environ["ALLOW_LEGACY_RESUME"] = ""


class NetworkBlockedError(RuntimeError):
    pass


BLOCKED_HOSTS = []  # every refused host; the pipeline catches exceptions, so tests check this list too
_LOOPBACK = {"localhost", "127.0.0.1", "::1", "", None}
_real_getaddrinfo = socket.getaddrinfo
_real_connect = socket.socket.connect
_real_connect_ex = socket.socket.connect_ex


def _refuse_if_remote(host):
    if isinstance(host, bytes):
        host = host.decode("ascii", "replace")
    if host not in _LOOPBACK:
        BLOCKED_HOSTS.append(host)
        raise NetworkBlockedError(f"Network access to {host!r} is blocked in tests")


def _getaddrinfo(host, *args, **kwargs):
    _refuse_if_remote(host)
    return _real_getaddrinfo(host, *args, **kwargs)


def _connect(self, address):
    if isinstance(address, tuple):
        _refuse_if_remote(address[0])
    return _real_connect(self, address)


def _connect_ex(self, address):
    if isinstance(address, tuple):
        _refuse_if_remote(address[0])
    return _real_connect_ex(self, address)


# Installed at import time, so that code running during test collection is blocked as well.
socket.getaddrinfo = _getaddrinfo
socket.socket.connect = _connect
socket.socket.connect_ex = _connect_ex


@pytest.fixture(autouse=True)
def no_groq_attempts():
    """Fails a test that tried to reach Groq, even if the code under test swallowed the error."""
    BLOCKED_HOSTS.clear()
    yield
    attempts = [h for h in BLOCKED_HOSTS if "groq" in str(h)]
    assert not attempts, f"Test tried to call the Groq API: {attempts}"


@pytest.fixture
def blocked_hosts():
    """The list of refused hosts, for tests of the block itself (clear it before the test ends)."""
    return BLOCKED_HOSTS
