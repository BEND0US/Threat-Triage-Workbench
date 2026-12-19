import socket
from pathlib import Path

import pytest

EXAMPLES = Path(__file__).parent.parent / "examples" / "emails"


@pytest.fixture(autouse=True)
def no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    """Any connection or DNS lookup made in the test process fails the test."""

    def blocked(*args: object, **kwargs: object) -> None:
        raise AssertionError("network access attempted")

    monkeypatch.setattr(socket.socket, "connect", blocked)
    monkeypatch.setattr(socket, "getaddrinfo", blocked)
    monkeypatch.setattr(socket, "gethostbyname", blocked)


@pytest.fixture
def suspicious() -> Path:
    return EXAMPLES / "suspicious_invoice.eml"


@pytest.fixture
def ordinary() -> Path:
    return EXAMPLES / "ordinary_message.eml"
