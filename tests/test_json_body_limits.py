"""Over-deep and over-wide JSON bodies get a JSON 422, never a 500.

Regression guard for finding C-1 (2026-12-19): a body of about 50,000 nested
brackets (~100 KB, under the 1 MB cap) made the stdlib JSON parser raise
RecursionError.  Werkzeug's ``get_json(silent=True)`` catches only
ValueError, so every JSON route answered a generic 500.  The fix refuses
bodies nested past ``JSON_MAX_DEPTH`` or holding a container with more than
``JSON_MAX_CONTAINER_ITEMS`` entries, on every route, with one JSON 422.

RBAC is enforced (TESTING=False) so the responses are the ones production
sends: in TESTING mode Flask re-raises route exceptions instead of answering
500, which would hide the bug's real status code.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

import adte.server as _srv
from adte.store.audit_log import init_db

_KEY_ENVS = (
    "ADTE_API_KEY_ADMIN",
    "ADTE_API_KEY_SENIOR",
    "ADTE_API_KEY_ANALYST",
    "ADTE_API_KEY_READONLY",
    "ADTE_API_KEY_RECRUITER",
)
_ANALYST_KEY = "analyst-test-key"
_ANALYST = {"X-ADTE-Key": _ANALYST_KEY}
_ADMIN_KEY = "admin-test-key"
_ADMIN = {"X-ADTE-Key": _ADMIN_KEY}

# Body-taking methods whose routes must all refuse a bad shape.
_BODY_METHODS = ("POST", "PUT", "PATCH")

# Routes that accept a body-taking method but never read the body, so the
# shape guard never runs for them.  Each needs a reason.
_NO_BODY_ROUTES: dict[str, str] = {
    "/api/auth/logout": "reads only the session cookie, never the body",
}


def _body_route_cases() -> list[tuple[str, str]]:
    """Every (method, URL) pair in the app's url_map that takes a body.

    URL variables are filled with ``"1"``, which the string, int, float and
    path converters accept, so a new route with a path parameter is still
    exercised.  A converter that rejects it (``uuid``) makes the route answer
    404, so the test fails loudly instead of passing it by.
    """
    adapter = _srv.app.url_map.bind("localhost")
    cases: list[tuple[str, str]] = []
    for rule in _srv.app.url_map.iter_rules():
        for method in sorted(set(_BODY_METHODS) & (rule.methods or set())):
            url = adapter.build(rule.endpoint, dict.fromkeys(rule.arguments, "1"), method=method)
            cases.append((method, url))
    return cases


_BODY_ROUTE_CASES = _body_route_cases()
_BODY_ROUTE_PARAMS = [
    pytest.param(
        method,
        url,
        id=f"{method} {url}",
        marks=(
            [pytest.mark.skip(reason=f"{url} {_NO_BODY_ROUTES[url]}")]
            if url in _NO_BODY_ROUTES
            else []
        ),
    )
    for method, url in _BODY_ROUTE_CASES
]

# Every route that reads a JSON body.  /api/auth/login needs no key.
_JSON_ROUTES = (
    "/api/triage",
    "/api/triage/batch",
    "/api/drill/run",
    "/api/drill/report",
    "/api/feedback",
    "/api/auth/login",
)

# Deep enough to break the parser on Python 3.11 and 3.14 alike, still far
# under the 1 MB body cap (2 bytes a level).
_PARSER_BREAKING_DEPTH = 100_000


def _nested(depth: int) -> Any:
    """Build a list nested ``depth`` levels deep, without recursion."""
    value: Any = []
    for _ in range(depth - 1):
        value = [value]
    return value


@pytest.fixture()
def secured_client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """Flask client with RBAC enforced, analyst and admin keys, isolated DB and registry."""
    import adte.server as srv

    db = tmp_path / "json_limits.db"
    monkeypatch.setattr(srv, "DB_PATH", db)
    monkeypatch.setattr(srv, "REGISTRY_PATH", tmp_path / "fp_registry.yaml")
    init_db(db)
    for env in _KEY_ENVS:
        monkeypatch.delenv(env, raising=False)
    monkeypatch.setenv("ADTE_API_KEY_ANALYST", _ANALYST_KEY)
    monkeypatch.setenv("ADTE_API_KEY_ADMIN", _ADMIN_KEY)
    monkeypatch.setitem(srv.app.config, "TESTING", False)
    with srv.app.test_client() as client:
        yield client


def _post_raw(client: Any, route: str, body: str) -> Any:
    """POST a raw JSON string to ``route`` as the analyst."""
    return client.post(route, data=body, content_type="application/json", headers=_ANALYST)


class TestRoutesRefuseBadShapes:
    """Every JSON route answers a bad shape with the same JSON 422."""

    @pytest.mark.parametrize("route", _JSON_ROUTES)
    def test_parser_breaking_depth_is_json_422(self, secured_client, route: str) -> None:
        """A body deep enough to raise RecursionError in the parser is a 422, not a 500."""
        import adte.server as srv

        body = "[" * _PARSER_BREAKING_DEPTH + "]" * _PARSER_BREAKING_DEPTH
        resp = _post_raw(secured_client, route, body)
        assert resp.status_code == 422
        assert resp.is_json
        assert resp.get_json()["error"] == (
            f"Request body JSON nests deeper than {srv.JSON_MAX_DEPTH} levels"
        )

    @pytest.mark.parametrize("route", _JSON_ROUTES)
    def test_parsable_but_too_deep_is_json_422(self, secured_client, route: str) -> None:
        """One level past the limit parses fine, and is still refused."""
        import adte.server as srv

        body = json.dumps({"api_key": _ANALYST_KEY, "pad": _nested(srv.JSON_MAX_DEPTH)})
        resp = _post_raw(secured_client, route, body)
        assert resp.status_code == 422
        assert resp.get_json()["error"] == (
            f"Request body JSON nests deeper than {srv.JSON_MAX_DEPTH} levels"
        )

    @pytest.mark.parametrize("route", _JSON_ROUTES)
    def test_too_wide_is_json_422(self, secured_client, route: str) -> None:
        """A list one item over the limit is refused."""
        import adte.server as srv

        body = json.dumps(
            {"api_key": _ANALYST_KEY, "pad": [0] * (srv.JSON_MAX_CONTAINER_ITEMS + 1)}
        )
        resp = _post_raw(secured_client, route, body)
        assert resp.status_code == 422
        assert resp.get_json()["error"] == (
            "Request body JSON has an object or array with more than "
            f"{srv.JSON_MAX_CONTAINER_ITEMS} items"
        )

    def test_error_never_echoes_the_body(self, secured_client) -> None:
        """The 422 names the limit only, not any part of the input."""
        import adte.server as srv

        marker = "secret-marker-value"
        body = json.dumps({marker: _nested(srv.JSON_MAX_DEPTH + 5)})
        resp = _post_raw(secured_client, "/api/triage", body)
        assert resp.status_code == 422
        assert marker not in resp.get_data(as_text=True)


class TestEveryBodyRouteIsGuarded:
    """Walk the live url_map, so a new body-taking route is tested without a list edit.

    A route that parses its body some other way than ``get_json`` (for
    example ``json.loads(request.get_data())``) skips the shape guard and
    answers this deep body with a 500, so it fails here.
    """

    @pytest.mark.parametrize(("method", "url"), _BODY_ROUTE_PARAMS)
    def test_deep_body_is_json_422(self, secured_client, method: str, url: str) -> None:
        """Every POST, PUT and PATCH route answers a parser-breaking body with the JSON 422."""
        body = "[" * _PARSER_BREAKING_DEPTH + "]" * _PARSER_BREAKING_DEPTH
        resp = secured_client.open(
            url, method=method, data=body, content_type="application/json", headers=_ADMIN
        )
        assert resp.status_code == 422, f"{method} {url} answered {resp.status_code}"
        assert resp.is_json
        assert resp.get_json()["error"] == (
            f"Request body JSON nests deeper than {_srv.JSON_MAX_DEPTH} levels"
        )

    def test_walk_finds_the_known_json_routes(self) -> None:
        """The url_map walk sees every hand-listed JSON route, so it is not silently empty."""
        found = {url for _, url in _BODY_ROUTE_CASES}
        assert set(_JSON_ROUTES) <= found

    def test_no_body_skips_name_live_routes(self) -> None:
        """Every skipped route still exists, so a stale skip cannot hide a new route."""
        found = {url for _, url in _BODY_ROUTE_CASES}
        assert set(_NO_BODY_ROUTES) <= found


class TestLimitsLeaveRealBodiesAlone:
    """Bodies at the limits behave exactly as before."""

    def test_depth_at_limit_still_logs_in(self, secured_client) -> None:
        """An object whose deepest container sits exactly at the limit is accepted."""
        import adte.server as srv

        # The outer object is level 1, so the pad may nest JSON_MAX_DEPTH - 1 levels.
        body = json.dumps({"api_key": _ANALYST_KEY, "pad": _nested(srv.JSON_MAX_DEPTH - 1)})
        resp = _post_raw(secured_client, "/api/auth/login", body)
        assert resp.status_code == 200
        assert resp.get_json()["role"] == "analyst"

    def test_width_at_limit_still_logs_in(self, secured_client) -> None:
        """A list holding exactly the limit is accepted."""
        import adte.server as srv

        body = json.dumps({"api_key": _ANALYST_KEY, "pad": [0] * srv.JSON_MAX_CONTAINER_ITEMS})
        resp = _post_raw(secured_client, "/api/auth/login", body)
        assert resp.status_code == 200

    def test_unparseable_body_keeps_its_400(self, secured_client) -> None:
        """Broken JSON is still the existing 400, not the new 422."""
        resp = _post_raw(secured_client, "/api/triage", "{not json")
        assert resp.status_code == 400
        assert resp.get_json()["error"] == "Request body must be valid JSON"

    def test_example_incident_still_triages(self, secured_client) -> None:
        """A shipped example incident passes the guard and is triaged."""
        example = json.loads(
            (
                Path(__file__).resolve().parents[1]
                / "examples"
                / "incident_account_takeover_tor_exfil.json"
            ).read_text(encoding="utf-8")
        )
        resp = secured_client.post("/api/triage", json=example, headers=_ANALYST)
        assert resp.status_code == 200
        assert resp.get_json()["verdict"]


class TestCheckJsonShape:
    """The walker on its own: boundaries, both container types, no recursion."""

    def test_scalars_and_shallow_values_pass(self) -> None:
        """Scalars and small containers raise nothing."""
        from adte.server import check_json_shape

        for value in (None, 1, "x", True, [], {}, {"a": [1, {"b": 2}]}):
            check_json_shape(value)

    def test_depth_boundary(self) -> None:
        """Depth equal to the limit passes; one more raises."""
        from adte.server import JSONBodyShapeError, check_json_shape

        check_json_shape(_nested(5), max_depth=5)
        with pytest.raises(JSONBodyShapeError):
            check_json_shape(_nested(6), max_depth=5)

    def test_object_nesting_counts_too(self) -> None:
        """Nested objects count toward depth like nested lists."""
        from adte.server import JSONBodyShapeError, check_json_shape

        value: Any = {}
        for _ in range(5):
            value = {"k": value}
        check_json_shape(value, max_depth=6)
        with pytest.raises(JSONBodyShapeError):
            check_json_shape(value, max_depth=5)

    def test_wide_object_raises(self) -> None:
        """An object with more keys than the limit raises."""
        from adte.server import JSONBodyShapeError, check_json_shape

        check_json_shape({str(i): i for i in range(3)}, max_items=3)
        with pytest.raises(JSONBodyShapeError):
            check_json_shape({str(i): i for i in range(4)}, max_items=3)

    def test_wide_container_deep_inside_raises(self) -> None:
        """Width is checked at every level, not only the top."""
        from adte.server import JSONBodyShapeError, check_json_shape

        with pytest.raises(JSONBodyShapeError):
            check_json_shape({"a": {"b": [0, 0, 0, 0]}}, max_items=3)

    def test_walker_does_not_recurse(self) -> None:
        """A value far deeper than the recursion limit is walked without RecursionError."""
        import sys

        from adte.server import check_json_shape

        check_json_shape(_nested(sys.getrecursionlimit() * 3), max_depth=10**9)
