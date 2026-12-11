"""Alert router authentication: it must send the ADTE key, and never in clear text.

``/api/queue`` and ``/api/triage`` require the analyst role, so a router that
sends no ``X-ADTE-Key`` gets 401 from any server with keys configured, which
is every real deployment.  These tests pin that the key from
``ADTE_ROUTER_KEY`` reaches both calls, and that the router refuses to start
when the key would cross the network over plain HTTP.
"""

from __future__ import annotations

import logging
from typing import Any

import pytest

from scripts import alert_router


class _Resp:
    """Minimal stand-in for ``requests.Response``."""

    def __init__(self, status: int, body: dict[str, Any]) -> None:
        """Store the status and JSON body.

        Args:
            status: HTTP status code.
            body: Parsed JSON body.
        """
        self.status_code = status
        self._body = body

    def json(self) -> dict[str, Any]:
        """Return the JSON body.

        Returns:
            The stored body.
        """
        return self._body


@pytest.fixture
def captured(monkeypatch: pytest.MonkeyPatch) -> list[dict[str, Any]]:
    """Replace requests.get/post in the router and record each call's kwargs.

    Returns:
        The list that collects one kwargs dict per call.
    """
    calls: list[dict[str, Any]] = []

    def fake(url: str, **kwargs: Any) -> _Resp:
        calls.append({"url": url, **kwargs})
        return _Resp(200, {"rows": [], "verdict": "high_risk"})

    monkeypatch.setattr(alert_router.requests, "get", fake)
    monkeypatch.setattr(alert_router.requests, "post", fake)
    return calls


def test_queue_poll_sends_router_key(
    monkeypatch: pytest.MonkeyPatch, captured: list[dict[str, Any]]
) -> None:
    """fetch_queue sends ADTE_ROUTER_KEY as X-ADTE-Key."""
    monkeypatch.setenv("ADTE_ROUTER_KEY", "router-test-key")
    alert_router.fetch_queue("http://localhost:5000")
    assert captured[0]["headers"] == {"X-ADTE-Key": "router-test-key"}


def test_triage_enrichment_sends_router_key(
    monkeypatch: pytest.MonkeyPatch, captured: list[dict[str, Any]]
) -> None:
    """fetch_triage sends ADTE_ROUTER_KEY as X-ADTE-Key."""
    monkeypatch.setenv("ADTE_ROUTER_KEY", "router-test-key")
    alert_router.fetch_triage("http://localhost:5000", {"incident_id": "INC-R1"})
    assert captured[0]["headers"] == {"X-ADTE-Key": "router-test-key"}


def test_no_key_sends_no_header(
    monkeypatch: pytest.MonkeyPatch, captured: list[dict[str, Any]]
) -> None:
    """Unset or blank ADTE_ROUTER_KEY sends no auth header (demo-mode servers)."""
    monkeypatch.setenv("ADTE_ROUTER_KEY", "   ")
    alert_router.fetch_queue("http://localhost:5000")
    assert captured[0]["headers"] == {}


@pytest.mark.parametrize(
    "url",
    [
        "https://autonomousdetection.up.railway.app",
        "http://localhost:5000",
        "http://127.0.0.1:5000",
        "http://[::1]:5000",
    ],
)
def test_key_transport_allowed(monkeypatch: pytest.MonkeyPatch, url: str) -> None:
    """HTTPS anywhere, or plain HTTP to loopback, may carry the key."""
    monkeypatch.setenv("ADTE_ROUTER_KEY", "router-test-key")
    assert alert_router.check_key_transport(url) is None


@pytest.mark.parametrize(
    "url",
    ["http://autonomousdetection.up.railway.app", "http://10.0.0.5:5000", "ftp://localhost"],
)
def test_key_transport_refused(monkeypatch: pytest.MonkeyPatch, url: str) -> None:
    """Plain HTTP to a remote host (or a non-HTTP scheme) is refused when a key is set."""
    monkeypatch.setenv("ADTE_ROUTER_KEY", "router-test-key")
    error = alert_router.check_key_transport(url)
    assert error is not None
    assert "router-test-key" not in error


def test_key_transport_no_key_is_fine(monkeypatch: pytest.MonkeyPatch) -> None:
    """With no key there is nothing to leak, so any URL passes the check."""
    monkeypatch.delenv("ADTE_ROUTER_KEY", raising=False)
    assert alert_router.check_key_transport("http://10.0.0.5:5000") is None


def test_auth_refusal_logs_key_hint(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """A 401 from ADTE logs a hint naming ADTE_ROUTER_KEY, and the poll yields no rows."""
    monkeypatch.setattr(alert_router.requests, "get", lambda url, **kw: _Resp(401, {}))
    with caplog.at_level(logging.WARNING, logger=alert_router.__name__):
        rows = alert_router.fetch_queue("http://localhost:5000")
    assert rows == []
    assert "ADTE_ROUTER_KEY" in caplog.text
