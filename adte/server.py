"""HTTP server entry point for the ADTE web interface.

Serves the static frontend and exposes triage endpoints.  The
frontend directory is resolved relative to this file so the path
is correct regardless of where the process is launched from.

NIST 800-61 Phase: Detection & Analysis — provides an operator
interface for submitting incidents and reviewing triage results.

Usage::

    python -m adte.server
    # Starts on http://localhost:5000
"""

from __future__ import annotations

import concurrent.futures
import csv
import functools
import hashlib
import hmac
import io
import json
import logging
import secrets
import tempfile
import threading
import time
from datetime import datetime, timezone

from pathlib import Path
from urllib.parse import urlsplit

from dotenv import load_dotenv

load_dotenv(
    Path(__file__).resolve().parent.parent / ".env", override=True
)  # always finds repo-root .env; override=True forces .env to win over existing shell vars
import os
from collections.abc import Iterable
from typing import Any

from flask import Flask, Request, Response, jsonify, request, send_from_directory
from flask_cors import CORS
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from pydantic import ValidationError
from werkzeug.middleware.proxy_fix import ProxyFix

from adte.case_policy import KILL_CHAIN_ORDER
from adte.engine import TriageEngine
from adte.intel.aggregator import env_key
from adte.intel.mitre_mapper import (
    get_nist_phase,
    get_technique_details,
    get_technique_map,
    get_techniques,
)
from adte.intel.nist_csf import csf_subcategory_table
from adte.intel.sigma_fp_registry import FPRegistry, add_fp_entry
import adte.intel.threat_intel as _ti
from adte.intel.threat_intel import lookup_budget, prefetch_threat_intel
from adte.models import NormalizedIncident, SentinelIncident
from adte.simulation.debrief import build_debrief, build_report, report_markdown
from adte.simulation.generator import NOISE_COUNTS, generate
from adte.simulation.scenarios import SCENARIOS
from adte.simulation.schema import (
    MAX_DRILL_ALERTS,
    MAX_SEED,
    DrillRun,
    DrillReportRequest,
    DrillRunRequest,
)
from adte.store import session_store
from adte.store.audit_log import (
    DRILL_ID_PREFIX,
    clear_feedback,
    clear_verdicts,
    init_db,
    log_feedback,
    log_verdict,
    query_feedback,
    query_verdicts,
    stats_feedback,
    stats_mitre,
    stats_verdicts,
)
from adte.store.case_store import (
    clear_cases,
    get_case,
    get_cases_by_ids,
    ingest_alert,
    list_cases,
    peek_correlation_context,
)
from adte.store.user_history import get_user_profile
from adte.version import get_version


# ---------------------------------------------------------------------------
# RBAC — API key authentication with role hierarchy
# ---------------------------------------------------------------------------

# Role hierarchy — higher rank inherits all permissions of lower ranks.
#
#   readonly      (0) — read-only access: GET /api/verdicts, /api/feedback,
#                        /api/intel, /api/queue, /api/auth-check
#   analyst       (1) — adds: POST /api/triage, GET /api/cases, POST
#                        /api/feedback (TP/FP labels without IP promotion),
#                        DELETE not permitted
#   senior_analyst(2) — adds: FP registry IP promotion, GET /api/config
#   admin         (3) — adds: DELETE /api/verdicts, DELETE /api/feedback,
#                        DELETE /api/cases, POST /api/auth/login,
#                        POST /api/auth/logout
#
# Set ADTE_API_KEY_<ROLE> env vars to enable each tier (see .env.example).
ROLES: dict[str, int] = {
    "readonly": 0,
    "analyst": 1,
    "senior_analyst": 2,
    "admin": 3,
}

_ROLE_ENV_MAP: dict[str, str] = {
    "admin": "ADTE_API_KEY_ADMIN",
    "senior_analyst": "ADTE_API_KEY_SENIOR",
    "analyst": "ADTE_API_KEY_ANALYST",
    "readonly": "ADTE_API_KEY_READONLY",
}

# Alias credentials that grant an EXISTING role under their own env var. The
# public recruiter demo key grants analyst privileges (enough to run triage and
# read the queue/cases/intel/audit) but lives in ADTE_API_KEY_RECRUITER so it can
# be rotated or revoked without disturbing the real analyst key. Not a new
# privilege tier — the value maps straight onto an entry in ROLES.
_ALIAS_ENV_MAP: dict[str, str] = {
    "ADTE_API_KEY_RECRUITER": "analyst",
}

# Template values from .env.example (``changeme-admin-key``) are public in the
# repo, so a deploy that still carries one must not accept it as a credential
# (postmortem F11, 2026-10-21 Railway env-var exposure).  Prefix match only:
# a substring test could reject a real random key that happens to contain one.
_PLACEHOLDER_KEY_PREFIXES: tuple[str, ...] = (
    "changeme",
    "your-",
    "your_",
    "replace-me",
    "placeholder",
)


def _is_placeholder_key(value: str) -> bool:
    """Return True if *value* is an unfilled template key, not a real one.

    Args:
        value: A raw ``ADTE_API_KEY_*`` value.

    Returns:
        True if the stripped, lowercased value starts with a known template prefix.
    """
    return value.strip().lower().startswith(_PLACEHOLDER_KEY_PREFIXES)


def _usable_key(env_var: str) -> str:
    """Return the key in *env_var*, or ``""`` if it is unset or a placeholder.

    Args:
        env_var: Name of an ``ADTE_API_KEY_*`` environment variable.

    Returns:
        The key value, or an empty string when it must not authenticate.
    """
    value = os.environ.get(env_var, "")
    return "" if _is_placeholder_key(value) else value


def _placeholder_key_envs() -> list[str]:
    """Return the names of RBAC key env vars that hold a template placeholder.

    Returns:
        Sorted env var names (never values), role keys and aliases alike.
    """
    env_vars = [*_ROLE_ENV_MAP.values(), *_ALIAS_ENV_MAP]
    return sorted(v for v in env_vars if _is_placeholder_key(os.environ.get(v, "")))


def _any_keys_configured() -> bool:
    """Return True if at least one RBAC API key is set in the environment.

    Used to distinguish open/demo mode (no keys set) from secured mode
    (at least one key configured).  When False, all RBAC checks are
    bypassed so the web UI works without configuration.  Alias keys
    (e.g. the recruiter demo key) count too: setting only the recruiter
    key still puts the app in secured mode.  Raw values are read on purpose:
    a placeholder key cannot authenticate (``_usable_key``) but still counts
    here, so a deploy left on template keys stays locked instead of opening
    demo mode's anonymous GETs.

    Returns:
        True if any ADTE_API_KEY_* env var (role or alias) is non-empty.
    """
    return any(os.environ.get(v, "") for v in _ROLE_ENV_MAP.values()) or any(
        os.environ.get(v, "") for v in _ALIAS_ENV_MAP
    )


def _resolve_role(api_key: str) -> str | None:
    """Match an API key to its role by checking environment variables.

    Real per-tier role keys are checked first, then alias keys (which map
    onto an existing role).  All comparisons are constant-time.  A key still
    set to a template placeholder never matches.

    Args:
        api_key: The key value from the X-ADTE-Key header.

    Returns:
        The role name if matched, or None if no match found.
    """
    for role, env_var in _ROLE_ENV_MAP.items():
        expected = _usable_key(env_var)
        if expected and hmac.compare_digest(api_key, expected):
            return role
    for env_var, role in _ALIAS_ENV_MAP.items():
        expected = _usable_key(env_var)
        if expected and hmac.compare_digest(api_key, expected):
            return role
    return None


# ---------------------------------------------------------------------------
# Session store — browser clients exchange their API key for a short-lived
# session token returned as an HttpOnly cookie.  The token never touches JS.
#
# Sessions are persisted in SQLite (adte/store/session_store.py) so that all
# gunicorn worker processes share one store.  The previous in-process dict
# broke with --workers 2: a login handled by one worker was invisible to the
# other, so ~half of authenticated requests randomly failed with
# "Session expired" while /api/auth-check (hitting the right worker) still
# reported the operator as logged in.
# ---------------------------------------------------------------------------

_SESSION_TTL_HOURS: int = 8
_SESSION_COOKIE: str = "adte_session"


# Sessions are bound to the key that minted them (2026-10-23, after the
# Railway env-var exposure): rotating ADTE_API_KEY_* must end the sessions the
# old key opened, not leave them alive for up to _SESSION_TTL_HOURS on a
# persistent volume.  The store keeps a slow, salted fingerprint of the key,
# never the key, so a copy of the database is not a cheap offline oracle for
# a short operator-chosen key.
_KEY_FP_SALT: bytes = b"adte-session-key-fp-v1"
_KEY_FP_ITERATIONS: int = 100_000


@functools.lru_cache(maxsize=16)
def _key_fingerprint(api_key: str) -> str:
    """Return the stored fingerprint of an API key.

    Cached per process: the inputs are the configured keys, which already sit
    in ``os.environ``, so the cache holds nothing new and the PBKDF2 cost is
    paid once per key instead of on every request.

    Args:
        api_key: The raw API key.

    Returns:
        Hex PBKDF2-HMAC-SHA256 digest of the key.
    """
    return hashlib.pbkdf2_hmac(
        "sha256", api_key.encode("utf-8"), _KEY_FP_SALT, _KEY_FP_ITERATIONS
    ).hex()


def _configured_keys_for_role(role: str) -> list[str]:
    """Return every currently configured key that grants exactly *role*.

    Args:
        role: An RBAC role name.

    Returns:
        Non-empty key values: the role's own ``ADTE_API_KEY_*`` plus any
        alias keys that map onto the role.  Placeholder keys are left out,
        so a session minted under one is refused.
    """
    env_vars = [v for r, v in _ROLE_ENV_MAP.items() if r == role]
    env_vars += [v for v, r in _ALIAS_ENV_MAP.items() if r == role]
    return [k for k in (_usable_key(v) for v in env_vars) if k]


def _create_session(role: str, api_key: str) -> str:
    """Create a cryptographically random session token in the shared store.

    Args:
        role: The RBAC role to associate with this session.
        api_key: The key that authenticated the login; only its fingerprint
            is stored.

    Returns:
        A 64-character hex session token.
    """
    return session_store.create_session(
        role, DB_PATH, _SESSION_TTL_HOURS, key_fp=_key_fingerprint(api_key)
    )


def _resolve_session(token: str) -> str | None:
    """Return the role for a session token, or None if it no longer holds.

    Expired entries are removed on lookup so the store self-prunes.  A live
    row is still refused when the key that minted it is no longer configured
    for its role (rotated or removed), or when the row predates key binding.

    Args:
        token: Session token from the ``adte_session`` cookie.

    Returns:
        Role string, or None if the token is invalid, expired, or its key
        has been rotated.
    """
    found = session_store.resolve_session_binding(token, DB_PATH)
    if found is None:
        return None
    role, key_fp = found
    if not key_fp:
        return None
    for key in _configured_keys_for_role(role):
        if hmac.compare_digest(key_fp, _key_fingerprint(key)):
            return role
    return None


# HTTP methods that are safe to serve in unauthenticated demo mode.
# Destructive methods (DELETE, POST, PUT, PATCH) are always blocked without a key.
_DEMO_SAFE_METHODS: frozenset[str] = frozenset({"GET", "HEAD", "OPTIONS"})


def require_role(minimum_role: str):
    """Decorator that enforces a minimum RBAC role on a Flask route.

    Behaviour depends on configuration:

    - ``app.config["TESTING"] = True`` — bypasses auth entirely (test suite).
    - No ``ADTE_API_KEY_*`` env vars set — open/demo mode: GET/HEAD/OPTIONS
      pass through; DELETE/POST/PUT/PATCH return 403 regardless.
    - At least one key configured — enforces ``X-ADTE-Key`` header check.

    Args:
        minimum_role: Lowest role permitted (e.g. ``"analyst"``).
    """

    def decorator(fn):
        @functools.wraps(fn)
        def wrapper(*args, **kwargs):
            if app.config.get("TESTING"):
                return fn(*args, **kwargs)

            if not _any_keys_configured():
                if request.method in _DEMO_SAFE_METHODS:
                    return fn(*args, **kwargs)
                return jsonify(
                    {
                        "error": "Demo mode active — set ADTE_API_KEY_ADMIN to enable write operations."
                    }
                ), 403

            # Cookie path: browser clients exchange their key for a session
            # token via /api/auth/login; the token is HttpOnly and never
            # readable by JS.
            session_token = request.cookies.get(_SESSION_COOKIE, "")
            if session_token:
                caller_role = _resolve_session(session_token)
                if caller_role is None:
                    return jsonify({"error": "Session expired — please log in again"}), 401
            else:
                # Header path: CLI / programmatic clients send X-ADTE-Key directly.
                api_key = request.headers.get("X-ADTE-Key", "")
                if not api_key:
                    return jsonify({"error": "Authentication required"}), 401
                caller_role = _resolve_role(api_key)
                if caller_role is None:
                    return jsonify({"error": "Invalid API key"}), 401

            # -1 sentinel: unknown caller role is always denied.
            # 99 sentinel: unknown minimum_role would pass — prevents a
            # misconfigured decorator from accidentally locking everyone out.
            if ROLES.get(caller_role, -1) < ROLES.get(minimum_role, 99):
                return jsonify({"error": "Insufficient permissions"}), 403

            return fn(*args, **kwargs)

        return wrapper

    return decorator


def _caller_role() -> str | None:
    """Return the authenticated role for the current request, or None.

    Used for in-body privilege checks that go beyond the minimum role set
    by the ``require_role`` decorator.  Mirrors the same cookie-first,
    header-fallback resolution order.

    In TESTING mode returns ``"admin"`` so existing unit tests are not
    affected by inline privilege checks.

    Returns:
        Role string (e.g. ``"senior_analyst"``), or None if unauthenticated.
    """
    if app.config.get("TESTING"):
        return "admin"
    if not _any_keys_configured():
        return None
    session_token = request.cookies.get(_SESSION_COOKIE, "")
    if session_token:
        return _resolve_session(session_token)
    api_key = request.headers.get("X-ADTE-Key", "")
    return _resolve_role(api_key) if api_key else None


# Resolved at import time: <repo_root>/frontend/
FRONTEND_DIR: Path = Path(__file__).parent.parent / "frontend"
EXAMPLES_DIR: Path = Path(__file__).parent.parent / "examples"

DB_PATH: Path = Path(os.getenv("ADTE_AUDIT_DB", "adte_audit.db"))
REGISTRY_PATH: Path = Path(os.getenv("ADTE_FP_REGISTRY", str(EXAMPLES_DIR / "fp_registry.yaml")))

_EXAMPLE_FILES: dict[str, str] = {
    "critical": "incident_account_takeover_tor_exfil.json",
    "high_risk": "incident_impossible_travel_mfa_fatigue.json",
    "low_risk": "incident_benign_vpn_travel.json",
    "medium_risk": "incident_needs_human_ambiguous.json",
}

# Raw Wazuh alerts (NOT Sentinel-format) seeded into the demo queue so the
# malware-response pipeline is visible without a reachable Wazuh instance:
# file added -> VirusTotal conviction -> active-response deletion, plus the
# same hash on a second host (a campaign the case layer correlates).  These
# are deliberately kept OUT of _EXAMPLE_FILES: that dict feeds /api/examples,
# whose four incidents are golden-pinned (GOLDEN_SOLO) and must not move.
_DEMO_WAZUH_FILES: tuple[str, ...] = (
    "wazuh_malware_01_file_added.json",
    "wazuh_malware_02_virustotal_conviction.json",
    "wazuh_malware_03_active_response_deleted.json",
    "wazuh_malware_04_second_host_campaign.json",
)

_log = logging.getLogger(__name__)

logging.basicConfig(level=logging.INFO)

# HTTP client libraries emit full request headers (including auth tokens)
# at DEBUG level.  Pin them to WARNING unconditionally so a LOG_LEVEL=DEBUG
# deployment does not accidentally write API keys to the log stream.
logging.getLogger("urllib3").setLevel(logging.WARNING)
logging.getLogger("requests").setLevel(logging.WARNING)

if os.environ.get("LOG_LEVEL", "").upper() == "DEBUG":
    _log.warning(
        "LOG_LEVEL=DEBUG is active — debug output may include PII such as "
        "IP addresses and usernames. Do not enable in production."
    )

# Log only a count of configured intel sources, not which ones.
# Per-key presence/absence is available to operators via GET /api/config
# (masked) and must not appear in application logs where it would reveal
# intel coverage gaps to anyone with log access.
# Counted with the aggregator's own rule (blank or whitespace = not set), so
# the log can never say "configured" while the aggregator runs on the mock.
_intel_key_count = sum(
    1 for k in ("ADTE_ABUSEIPDB_KEY", "ADTE_VT_API_KEY", "ADTE_OTX_KEY") if env_key(k)
)
_log.info("ADTE startup — %d/3 threat intel sources configured", _intel_key_count)

if not _any_keys_configured():
    _log.warning("ADTE running in DEMO MODE — write endpoints are disabled.")

# Count only, like the intel line above; GET /api/config names them.
_placeholder_key_count = len(_placeholder_key_envs())
if _placeholder_key_count:
    _log.error(
        "ADTE startup — %d login key(s) hold a template placeholder and are refused; "
        "GET /api/config lists which",
        _placeholder_key_count,
    )

# --- JSON body shape limits ---
# The 1 MB body cap bounds size, not shape.  A ~50 KB body of nested brackets
# makes the stdlib parser raise RecursionError, which Werkzeug's
# get_json(silent=True) does not catch (it catches only ValueError), so every
# JSON route answered 500.  Bodies that parse but nest past any real alert, or
# hold a giant list or object, are refused too: no route needs them, and the
# code after parsing (pydantic, the batch unwrap) should never see them.
# Real payloads stay far below both limits: the shipped examples and test
# fixtures nest 3 to 8 levels with at most 12 entries in one container
# (measured 2026-12-19), and a batch holds at most 25 alerts.
JSON_MAX_DEPTH: int = 64
JSON_MAX_CONTAINER_ITEMS: int = 10_000


class JSONBodyShapeError(Exception):
    """A JSON request body nests too deeply or holds too many items in one container."""


def check_json_shape(
    value: Any,
    max_depth: int = JSON_MAX_DEPTH,
    max_items: int = JSON_MAX_CONTAINER_ITEMS,
) -> None:
    """Refuse a parsed JSON value that is too deep or too wide.

    Walks the value with an explicit stack, so the check itself never recurses.
    The top-level object or array is depth 1; scalars add no depth.

    Args:
        value: The parsed JSON value.
        max_depth: Deepest allowed nesting of objects and arrays.
        max_items: Most entries allowed in any one object or array.

    Raises:
        JSONBodyShapeError: When either limit is exceeded.  The message names
            the limit and never echoes the input.
    """
    stack: list[tuple[Any, int]] = [(value, 1)]
    while stack:
        node, depth = stack.pop()
        children: Iterable[Any]
        if isinstance(node, dict):
            children = node.values()
        elif isinstance(node, list):
            children = node
        else:
            continue
        if depth > max_depth:
            raise JSONBodyShapeError(f"Request body JSON nests deeper than {max_depth} levels")
        if len(node) > max_items:
            raise JSONBodyShapeError(
                f"Request body JSON has an object or array with more than {max_items} items"
            )
        stack.extend((child, depth + 1) for child in children if isinstance(child, (dict, list)))


class _ShapeCheckedRequest(Request):
    """Flask request whose ``get_json`` refuses over-deep or over-wide bodies.

    The override covers every route that reads its body through ``get_json``
    (or ``request.json``, which calls it), including routes added later.  A
    route that parses the body another way, such as
    ``json.loads(request.get_data())``, is not covered;
    ``tests/test_json_body_limits.py`` sends a deep body to every POST, PUT
    and PATCH rule in ``app.url_map`` and fails on any route that does not
    answer it with the JSON 422.
    """

    def get_json(self, force: bool = False, silent: bool = False, cache: bool = True) -> Any | None:
        """Parse the body as JSON, then enforce the shape limits.

        Args:
            force: Parse even when the mimetype is not JSON.
            silent: Return ``None`` on a bad mimetype or unparseable body.
            cache: Reuse the parsed value on later calls.

        Returns:
            The parsed value, or ``None`` as Werkzeug returns it.

        Raises:
            JSONBodyShapeError: On a body nested past the parser's own
                recursion limit, or past either shape limit.  ``silent`` does
                not suppress it: the app turns it into a JSON 422.
        """
        try:
            rv = super().get_json(force=force, silent=silent, cache=cache)
        except RecursionError:
            raise JSONBodyShapeError(
                f"Request body JSON nests deeper than {JSON_MAX_DEPTH} levels"
            ) from None
        if rv is not None:
            check_json_shape(rv)
        return rv


app = Flask(__name__)
app.request_class = _ShapeCheckedRequest

# --- Trust the single TLS-terminating reverse proxy (Render / Railway) ---
# These PaaS terminate HTTPS at their edge and forward plain HTTP to gunicorn,
# so without this the WSGI environ reports scheme=http and request.host_url is
# "http://<host>/".  The browser, however, sends Origin: "https://<host>".  The
# exact-string compare in _csrf_origin_check would then see a scheme mismatch
# and reject every same-origin POST (e.g. /api/triage from the Quick Load
# tiles) with 403 "Cross-origin request rejected".  ProxyFix rewrites scheme,
# host, and client IP from the X-Forwarded-* headers set by that one proxy, so
# request.host_url becomes "https://<host>/" (== Origin) and the same-origin
# check passes — no ADTE_CORS_ORIGINS entry required.  It also restores the
# real client IP for rate limiting and the access log.  Locally (no proxy) the
# X-Forwarded-* headers are absent, so this is a no-op.
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)

# Reject request bodies larger than 1 MB before they are parsed.
# Flask enforces this at the WSGI stream level, so get_json(force=True)
# cannot read past the limit even when Content-Type is absent.
app.config["MAX_CONTENT_LENGTH"] = 1 * 1024 * 1024  # 1 MB

# --- CORS: deny all cross-origin requests unless ADTE_CORS_ORIGINS is set ---
# Default is intentionally empty (deny-all).  The self-hosted frontend is served
# from the same origin as the API (localhost:5000), so CORS is not needed for
# normal use.  Set ADTE_CORS_ORIGINS to a comma-separated list of allowed origins
# only when the frontend is hosted on a different origin.

# Tokens that mark an origin as an unfilled template placeholder rather than a
# real host.  A forgotten placeholder — e.g. the Railway / .env.example default
# ``https://YOUR-APP.up.railway.app`` — must never become a trusted cross-origin:
# because it names a host the operator does not own, anyone who claims that
# hostname would pass the CSRF/CORS trust check.  We drop such values fail-safe.
_CORS_PLACEHOLDER_TOKENS: tuple[str, ...] = (
    "your-app",
    "your_app",
    "yourapp",
    "example.com",
    "example.org",
    "changeme",
    "placeholder",
    "<",
    ">",
)


def _is_trusted_cors_origin(origin: str) -> bool:
    """Return True if ``origin`` is a concrete http(s) origin safe to trust.

    Rejects malformed values, anything carrying a path/query/fragment (an origin
    is ``scheme://host[:port]`` only), and unfilled template placeholders, so a
    misconfigured ``ADTE_CORS_ORIGINS`` can never widen the trust boundary to a
    host the operator does not actually control.

    Args:
        origin: A single candidate origin string (already whitespace-trimmed).

    Returns:
        True if the origin is well-formed and not a placeholder, else False.
    """
    if any(token in origin.lower() for token in _CORS_PLACEHOLDER_TOKENS):
        return False
    try:
        parsed = urlsplit(origin)
    except ValueError:
        return False
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return False
    if parsed.path or parsed.query or parsed.fragment:
        return False
    return True


_raw_cors: str = os.environ.get("ADTE_CORS_ORIGINS", "").strip()
_candidate_cors: list[str] = [o.strip() for o in _raw_cors.split(",") if o.strip()]
_CORS_ORIGINS: list[str] = [o for o in _candidate_cors if _is_trusted_cors_origin(o)]
_rejected_cors: list[str] = [o for o in _candidate_cors if o not in _CORS_ORIGINS]
if _rejected_cors:
    _log.warning(
        "Ignoring %d ADTE_CORS_ORIGINS value(s) that are unfilled placeholders or "
        "malformed origins and will NOT be trusted: %s",
        len(_rejected_cors),
        ", ".join(_rejected_cors),
    )
if not _CORS_ORIGINS:
    _log.info(
        "No usable ADTE_CORS_ORIGINS configured — all cross-origin requests are "
        "denied. Set ADTE_CORS_ORIGINS=<origin> to permit specific external origins."
    )
CORS(app, origins=_CORS_ORIGINS)

# --- Rate limiting ---
# Decorator order matters: on every route @limiter.limit goes directly under
# @app.route, OUTSIDE @require_role. flask-limiter counts a decorated limit only
# when its own wrapper runs, so a limit inside require_role never sees a request
# that failed authentication, and keys could be guessed without bound.
# tests/test_rate_limits.py pins the order on every route.
limiter = Limiter(
    get_remote_address,
    app=app,
    default_limits=[],
    storage_uri="memory://",
)

init_db(DB_PATH)


@app.after_request
def add_security_headers(response: Any) -> Any:
    """Inject defensive HTTP headers on every response.

    The frontend is an esbuild-compiled bundle served from 'self', so the
    script-src CSP needs no 'unsafe-inline'/'unsafe-eval'. Scripts are limited
    to 'self' plus the cdnjs allowlist (Chart.js); styles/fonts to 'self' and
    the Google Fonts hosts. All other sources default to 'self'.

    base-uri, form-action and frame-ancestors do not fall back to default-src,
    so they are set explicitly; object-src 'none' is tighter than the 'self'
    default. X-XSS-Protection is "0" because the legacy XSS auditor it
    controlled is gone from current browsers and could be abused in old ones;
    the CSP is the XSS control. COOP and CORP keep other origins from holding
    a window reference to ADTE or loading its responses as subresources.
    """
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-XSS-Protection"] = "0"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "script-src 'self' https://cdnjs.cloudflare.com; "
        "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
        "font-src 'self' https://fonts.gstatic.com; "
        "connect-src 'self'; "
        "object-src 'none'; "
        "base-uri 'none'; "
        "form-action 'self'; "
        "frame-ancestors 'none';"
    )
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
    response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
    # Send HSTS unconditionally so it reaches browsers even when Flask sits
    # behind a TLS-terminating reverse proxy (where request.is_secure is False).
    response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    return response


@app.after_request
def _log_api_access(response: Any) -> Any:
    """Emit one INFO line per API request for the access audit trail.

    NIST 800-61 non-repudiation: records who/what/when for every API call.
    Only /api/ paths are logged; static asset requests are excluded.
    Request bodies are never logged.

    Args:
        response: The outgoing Flask response object (passed through unchanged).

    Returns:
        The unmodified response.
    """
    if request.path.startswith("/api/"):
        role = _caller_role() or "anonymous"
        _log.info(
            "API ip=%s role=%s %s %s → %d",
            request.remote_addr,
            role,
            request.method,
            request.path,
            response.status_code,
        )
    return response


# Methods that cannot mutate server state — exempt from the CSRF Origin check.
_CSRF_SAFE_METHODS: frozenset[str] = frozenset({"GET", "HEAD", "OPTIONS"})


@app.before_request
def _csrf_origin_check() -> Any:
    """Reject cross-origin state-mutating API requests (CSRF defence-in-depth).

    SameSite=Strict on the session cookie is the primary CSRF mitigation; this
    Origin-header check covers clients or browsers that do not enforce SameSite.
    Requests with no Origin header (CLI clients, Postman, server-to-server calls)
    are passed through — require_role enforces auth on them regardless.

    Returns:
        A 403 JSON response for cross-origin mutating requests, or None to
        allow the request to continue to the route handler.
    """
    if request.method in _CSRF_SAFE_METHODS or not request.path.startswith("/api/"):
        return None
    origin: str | None = request.headers.get("Origin")
    if origin is None:
        return None  # No Origin → not a browser cross-site request.
    # Allow same-origin requests and any explicitly configured CORS origin.
    own_origin = request.host_url.rstrip("/")
    if origin != own_origin and origin not in _CORS_ORIGINS:
        _log.warning("CSRF: rejected cross-origin request from %r to %s", origin, request.path)
        return jsonify({"error": "Cross-origin request rejected"}), 403
    return None


# ---------------------------------------------------------------------------
# Queue triage cache — keyed by incident_id, TTL 300 s.
# Eliminates redundant enrich/score/decide calls for alerts already seen in
# the current session.  FPRegistry.load() reparses the registry whenever the
# file changes, so the TTL bounds how long a cached queue row can predate an
# FP registry update: 5 min at most.
# ---------------------------------------------------------------------------
_QUEUE_CACHE_TTL: float = 300.0
_queue_cache: dict[str, dict[str, Any]] = {}  # incident_id → {"row": ..., "ts": float}
_queue_cache_lock = threading.Lock()


@app.errorhandler(413)
def _request_too_large(e: Any) -> Any:
    """Return a JSON 413 response when the request body exceeds MAX_CONTENT_LENGTH."""
    return jsonify({"error": "Request body too large — maximum 1 MB"}), 413


@app.errorhandler(JSONBodyShapeError)
def _json_body_shape(e: JSONBodyShapeError) -> Any:
    """Return a JSON 422 when a request body is too deeply nested or too wide."""
    return jsonify({"error": str(e)}), 422


@app.errorhandler(429)
def _rate_limit_exceeded(e: Any) -> Any:
    """Return a JSON 429 response when rate limit is exceeded."""
    return jsonify({"error": "Rate limit exceeded", "retry_after": e.description}), 429


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------


@app.route("/")
def index() -> Any:
    """Serve the frontend SPA.

    Returns:
        The ``index.html`` file from the frontend directory.
    """
    return send_from_directory(str(FRONTEND_DIR), "index.html")


@app.route("/<path:filename>")
def frontend_static(filename: str) -> Any:
    """Serve static frontend assets (JS, CSS, images) from the frontend directory.

    Args:
        filename: Relative path of the requested file within the frontend directory.

    Returns:
        The requested file, or 404 if it does not exist.
    """
    return send_from_directory(str(FRONTEND_DIR), filename)


@app.route("/health")
def health() -> Any:
    """Simple liveness probe.

    Returns:
        JSON ``{"status": "ok"}``.
    """
    return jsonify({"status": "ok"})


@app.route("/version")
def version() -> Any:
    """Which commit is running, for the deploy-truth check.

    Public like ``/health``: it carries only a commit SHA. Railway sets
    ``RAILWAY_GIT_COMMIT_SHA`` on deploy; see ``adte/version.py``.

    Returns:
        JSON ``{"commit": ..., "source": "railway" | "git" | "unknown"}``.
    """
    return jsonify(get_version())


@app.route("/api/examples")
def examples() -> Any:
    """Return all four example incidents as NormalizedIncident JSON.

    The source files are in ``SentinelIncident`` format (they have
    ``alerts``, ``title``, ``raw_payload`` etc.).  This endpoint
    converts each one via ``NormalizedIncident.from_sentinel()`` so
    the frontend can load them directly into the triage POST body
    without any client-side transformation.

    Returns:
        JSON object keyed by ``critical``, ``high_risk``, ``low_risk``,
        ``medium_risk`` — each value is a ``NormalizedIncident`` dict.
    """
    result: dict[str, Any] = {}
    for key, filename in _EXAMPLE_FILES.items():
        raw = json.loads((EXAMPLES_DIR / filename).read_text(encoding="utf-8"))
        sentinel = SentinelIncident(**raw)
        normalized = NormalizedIncident.from_sentinel(sentinel)
        result[key] = normalized.model_dump(mode="json")
    return jsonify(result)


@app.route("/api/mitre/map")
def mitre_map() -> Any:
    """Return ADTE's ATT&CK technique table and the kill-chain tactic order.

    Public on purpose, with no ``require_role`` — the same rationale as
    ``/api/examples``: this is static reference data built from the committed
    ``mitre_technique_map.yaml`` (nothing incident-, user-, or tenant-specific),
    and the SPA needs it before any login to label technique cards.  Serving
    it replaces a hand-maintained client-side copy that drifted, so a
    technique outside that copy (e.g. ``T1090.003``) rendered blank.  Entries
    come from ``get_technique_map``, which reads the same first-wins table as
    the ``mitre_details`` attached to every triage response.

    Serialized with ``json.dumps`` rather than ``jsonify`` because the default
    Flask JSON provider sorts keys, which would discard the YAML first-seen
    order of ``techniques``.

    ``csf_subcategories`` carries the official text of every NIST CSF 2.0
    subcategory ADTE cites (``adte/intel/nist_csf.py``), so the SPA labels
    both a technique's ``nist_csf`` and the report's ``nist_phases`` without
    a client-side copy of the framework text.

    Returns:
        JSON ``{"techniques": {id: {"id", "name", "tactic", "nist_csf",
        "nist_csf_name"}}, "kill_chain_order": [14 tactic names],
        "csf_subcategories": {subcategory_id: text}}``.  ``techniques`` is
        empty if the mapping YAML is missing.
    """
    payload = {
        "techniques": get_technique_map(),
        "kill_chain_order": list(KILL_CHAIN_ORDER),
        "csf_subcategories": csf_subcategory_table(),
    }
    return Response(json.dumps(payload), mimetype="application/json")


class _BatchPayloadError(ValueError):
    """Raised when a posted document wraps multiple alerts.

    ``/api/triage`` scores one incident per request — a batch document
    (``{"alerts": [...]}``, an OpenSearch search response, or a bare JSON
    array with more than one element) cannot be triaged in a single call.
    Carries the alert count so the route can say exactly what it saw.
    """

    def __init__(self, count: int) -> None:
        super().__init__(f"batch payload with {count} alerts")
        self.count = count


def _coerce_to_incident(payload: Any) -> NormalizedIncident:
    """Coerce a posted alert into a ``NormalizedIncident``, source-format aware.

    ADTE's canonical triage input is the ``NormalizedIncident`` schema (what
    ``/api/examples`` emits and Quick Load posts).  Analysts, however, routinely
    paste raw Wazuh / OpenSearch alert JSON — the most common SIEM alert-export
    shape.  This helper accepts any documented ADTE source format, so the
    triage box is not limited to the internal schema:

    1. **Batch wrappers** — ``{"alerts": [...]}`` test-suite documents, a full
       OpenSearch ``_search`` response (``{"hits": {"hits": [...]}}``), or a
       bare JSON array.  A wrapper holding exactly ONE alert is unwrapped and
       coerced (iteratively, bounded to 4 levels — deeper nesting is rejected);
       more than one raises ``_BatchPayloadError`` (the route turns it into a
       422 explaining that triage is one alert per request).
       A dict with ``alerts`` plus ``incident_id``/``title`` is NOT a batch —
       that is the raw Sentinel incident shape (see 4).
    2. **OpenSearch hit envelope** — a document with a ``_source`` object
       (typically wrapped with ``_index``/``_id``/``_score``), exactly as a
       ``wazuh-alerts-4.x-*`` search hit looks.  The ``_source`` body is
       unwrapped, the ``_id`` is carried in as the incident id, and the Wazuh
       adapter normalises it.
    3. **Bare Wazuh ``_source`` document** — a top-level ``rule`` object with no
       ADTE ``events`` array (the ``_source`` body on its own).  Normalised via
       the Wazuh adapter.
    4. **Raw Sentinel incident** — the ``SentinelIncident`` shape the bundled
       ``examples/*.json`` files use (``title`` plus ``alerts``/``raw_payload``,
       and NO top-level ``user`` — canonical payloads always carry ``user``);
       converted via ``NormalizedIncident.from_sentinel``.  Any ``severity`` in
       the raw source JSON is ignored, per the documented Sentinel contract.
    5. **NormalizedIncident** — anything else is validated against the canonical
       schema unchanged (this also preserves the top-level ``severity``
       rejection).

    The Wazuh path reuses ``WazuhAdapter.normalize_alert`` — a pure, network-free
    static transform — so no live Indexer connection is made.

    Args:
        payload: The parsed JSON request body (a dict or a list).

    Returns:
        A ``NormalizedIncident`` ready for the triage pipeline.

    Raises:
        _BatchPayloadError: If the payload wraps more than one alert.
        pydantic.ValidationError: If the payload matches none of the accepted
            shapes (surfaces as HTTP 422 at the route).
        ValueError, KeyError, TypeError: If a source-shaped payload is malformed
            (e.g. a non-ISO timestamp) — the route maps these to HTTP 422 too.
    """
    # Deferred import — mirrors /api/queue; keeps server startup light.
    from adte.adapters.wazuh import WazuhAdapter

    def _wrapper_items(p: Any) -> list[Any] | None:
        """Return the wrapped alert list when ``p`` is a batch wrapper, else None."""
        if isinstance(p, list):
            return p
        if isinstance(p, dict):
            wrapped = p.get("alerts")
            if isinstance(wrapped, list) and not ("incident_id" in p and "title" in p):
                return wrapped
            hits = p.get("hits")
            if isinstance(hits, dict) and isinstance(hits.get("hits"), list):
                return hits["hits"]
        return None

    # (1) Batch wrappers: {"alerts": [...]}, a full _search response, or a
    # bare array. A single wrapped alert is unwrapped; multiple are rejected.
    # Unwrapping is iterative with a small depth bound — a maliciously deep
    # {"alerts":[{"alerts":[...]}]} nest must 422, not blow the stack.
    for _ in range(4):
        items = _wrapper_items(payload)
        if items is None:
            break
        if len(items) != 1:
            raise _BatchPayloadError(len(items))
        if not isinstance(items[0], (dict, list)):
            raise ValueError("wrapped alert element is not a JSON object")
        payload = items[0]
    else:
        raise ValueError("alert wrapper nesting too deep")

    if not isinstance(payload, dict):
        raise ValueError("payload is not a JSON object")

    # (2) OpenSearch hit envelope: {"_source": {...}, "_id": "..."}.
    source = payload.get("_source")
    if isinstance(source, dict):
        doc = dict(source)
        doc.setdefault("id", payload.get("_id", ""))
        return WazuhAdapter.normalize_alert(doc)

    # (3) Bare Wazuh _source document: a "rule" object, not ADTE "events".
    if isinstance(payload.get("rule"), dict) and "events" not in payload:
        return WazuhAdapter.normalize_alert(payload)

    # (4) Raw Sentinel incident (the examples/*.json shape): convert via
    # from_sentinel, exactly like /api/examples does. Detection is deliberately
    # strict — a canonical NormalizedIncident always carries a required `user`
    # (which SentinelIncident lacks), so anything with `user` stays canonical.
    if (
        "title" in payload
        and "user" not in payload
        and "events" not in payload
        and ("alerts" in payload or "raw_payload" in payload)
    ):
        return NormalizedIncident.from_sentinel(SentinelIncident.model_validate(payload))

    # (5) Canonical NormalizedIncident schema (what /api/examples emits).
    return NormalizedIncident.model_validate(payload)


def _finalize_output(output: dict[str, Any], incident: NormalizedIncident) -> dict[str, Any]:
    """Attach the MITRE technique union, technique details, and NIST phase.

    Shared by the single-alert and batch triage routes so both produce an
    identical output contract.  Union order is preserved: signal-derived IDs
    first, then native event ``technique_ids`` (e.g. Wazuh ``rule.mitre.id``),
    then IDs surfaced by the advisory rule-text enrichment.

    Args:
        output: The engine's ``to_output()`` dict; mutated in place.
        incident: The triaged incident (source of native technique IDs).

    Returns:
        The same ``output`` dict with ``mitre_techniques``, ``mitre_details``,
        and ``nist_phase`` populated.
    """
    fired = [r["signal"] for r in output.get("rationale", []) if r.get("score", 0) > 0]
    techniques = get_techniques(fired)
    sources: dict[str, str] = {tid: "signal" for tid in techniques}
    # Union in native ATT&CK IDs carried on the events (e.g. Wazuh
    # rule.mitre.id) — signal-derived IDs keep their existing order first.
    for event in incident.events:
        for tid in event.technique_ids:
            if tid and tid not in sources:
                sources[tid] = "native"
                techniques.append(tid)
    # Then any technique the advisory rule-text enrichment surfaced.
    enrichment = output.get("llm_enrichment")
    if isinstance(enrichment, dict) and enrichment.get("source") == "deterministic_mapping":
        for tid in enrichment.get("technique_ids", []):
            if tid and tid not in sources:
                sources[tid] = "rule_text"
                techniques.append(tid)
    output["mitre_techniques"] = techniques
    output["mitre_details"] = get_technique_details(techniques, sources)
    output["nist_phase"] = get_nist_phase(output["verdict"])
    skipped: dict[str, list[str]] = {"lookup-cap": [], "lookup-deadline": []}
    for ip, intel in ((output.get("evidence") or {}).get("threat_intel") or {}).items():
        if isinstance(intel, dict) and intel.get("source") in skipped:
            skipped[intel["source"]].append(ip)
    if skipped["lookup-cap"] or skipped["lookup-deadline"]:
        # Present only when the per-alert lookup cap or deadline skipped IPs,
        # so every other alert's output is unchanged.
        reasons = []
        if skipped["lookup-cap"]:
            reasons.append(f"Per-alert live lookup cap ({_ti.MAX_LIVE_LOOKUPS_PER_ALERT}) reached")
        if skipped["lookup-deadline"]:
            reasons.append("Time limit for live lookups reached")
        output["threat_intel_coverage"] = {
            "complete": False,
            "not_looked_up": sorted(skipped["lookup-cap"] + skipped["lookup-deadline"]),
            "reason": (
                "; ".join(reasons) + ": these IPs were not checked and count as not malicious."
            ),
        }
    return output


def _unsupported_ip_error(incident: NormalizedIncident) -> str | None:
    """Return a 422 message if an event's ``ip_address`` cannot be looked up.

    Threat-intel enrichment accepts IPv4 only (``threat_intel.is_lookup_ip``)
    and raises on anything else from inside the engine, which surfaced as a
    500.  Checking here, at the route boundary, makes it a clear client error
    before any scoring, audit write or case ingest.  An empty ``ip_address``
    passes: the engine skips it.

    Args:
        incident: The coerced incident.

    Returns:
        The error message, or None when every event IP is usable.
    """
    for i, event in enumerate(incident.events):
        if event.ip_address and not _ti.is_lookup_ip(event.ip_address):
            return (
                f"Unsupported ip_address in events[{i}]: threat-intel enrichment "
                "accepts IPv4 addresses only (IPv6 and hostnames are not supported)."
            )
    return None


# /api/triage time limits.  The timeout is the response bound: the 504 goes out
# when it expires, whether or not the pipeline thread has finished.  Live
# threat-intel lookups stop starting at the earlier lookup deadline, which
# leaves the rest of the chain (scoring, and the optional Claude narrative)
# room inside the timeout.  Module-level so tests can shorten them.
_TRIAGE_TIMEOUT_SECS: float = 30
_TRIAGE_TI_DEADLINE_SECS: float = 20


def _run_with_timeout(fn: Any, timeout: float) -> Any:
    """Run *fn* in a worker thread and wait at most *timeout* seconds.

    ``with ThreadPoolExecutor(...)`` would wait for the worker on exit, so a
    timed-out call still held the request until the work finished (a "30 s"
    triage answered 504 after 37 s).  Here the pool is shut down without
    waiting: the request returns on time, and a timed-out worker finishes in
    the background.  It is bounded, because live lookups stop at their
    deadline and every outbound call carries its own timeout.

    Args:
        fn: Zero-argument callable to run.
        timeout: Seconds to wait for its result.

    Returns:
        Whatever *fn* returns.

    Raises:
        concurrent.futures.TimeoutError: *fn* did not finish in time.
        Exception: Whatever *fn* raised.
    """
    pool = concurrent.futures.ThreadPoolExecutor(max_workers=1)
    try:
        return pool.submit(fn).result(timeout=timeout)
    finally:
        pool.shutdown(wait=False)


@app.route("/api/triage", methods=["POST"])
@limiter.limit("10/minute")
@require_role("analyst")
def triage() -> Any:
    """Run the ADTE triage pipeline on a posted incident.

    Accepts ADTE's canonical ``NormalizedIncident`` schema, a raw Wazuh /
    OpenSearch alert (auto-normalised via ``WazuhAdapter``), or a raw Sentinel
    incident; the body shape is auto-detected by ``_coerce_to_incident``.
    Batch wrappers holding exactly one alert are unwrapped; multi-alert
    batches are rejected with an explanatory 422 (one alert per request).

    NIST 800-61 Phase: Detection & Analysis — enrichment, scoring,
    and decision are all performed inside ``TriageEngine``.

    Query Parameters:
        use_llm: When ``"true"`` and ``ANTHROPIC_API_KEY`` is set, Claude
            generates the narrative summary.  Defaults to ``"false"``
            (deterministic template).  LLM output is advisory only —
            it cannot affect verdict, risk_score, or recommended_action.

    Returns:
        The full ``TriageEngine.to_output()`` dict on success (200).
        ``{"error": "<message>"}`` on bad JSON (400), schema failure
        (422), or unexpected error (500).
    """
    use_llm: bool = request.args.get("use_llm", "false").lower() == "true"

    # --- Parse request body ---
    if not request.is_json:
        return jsonify({"error": "Content-Type must be application/json"}), 415
    payload = request.get_json(silent=True)
    if payload is None:
        return jsonify({"error": "Request body must be valid JSON"}), 400

    # --- Validate / normalise the body ---
    # Accept ADTE's canonical NormalizedIncident schema, a raw Wazuh /
    # OpenSearch alert, or a raw Sentinel incident (auto-normalised).
    # See _coerce_to_incident for the shape-detection rules.
    if not isinstance(payload, (dict, list)):
        return jsonify({"error": "Request body must be a JSON object"}), 422
    try:
        incident = _coerce_to_incident(payload)
    except _BatchPayloadError as exc:
        return jsonify(
            {
                "error": (
                    f"Batch payload detected ({exc.count} alerts) — /api/triage "
                    "triages one alert at a time. POST the batch to "
                    f"/api/triage/batch (max {_BATCH_MAX_ALERTS} alerts), or a "
                    "single alert object here."
                )
            }
        ), 422
    except ValidationError:
        return jsonify(
            {
                "error": (
                    "Invalid incident schema — check required fields. Accepted formats: "
                    "a NormalizedIncident object, a raw Wazuh/OpenSearch alert "
                    "(a `rule` object, or an OpenSearch `_source` envelope), or a "
                    "raw Sentinel incident."
                )
            }
        ), 422
    except (ValueError, KeyError, TypeError, AttributeError) as exc:
        # AttributeError included: adapter/from_sentinel field access on
        # wrong-typed sub-documents (e.g. a string where a dict is expected)
        # must surface as a clean 422, never a 500.
        return jsonify(
            {
                "error": (
                    "Alert could not be normalised — malformed source alert "
                    f"payload ({type(exc).__name__})."
                )
            }
        ), 422
    ip_error = _unsupported_ip_error(incident)
    if ip_error:
        return jsonify({"error": ip_error}), 422
    if _is_reserved_drill_id(incident.incident_id):
        return jsonify({"error": _DRILL_ID_RESERVED_ERROR}), 422

    # --- Run triage pipeline (hard timeout, see _TRIAGE_TIMEOUT_SECS) ---
    ti_deadline = time.monotonic() + _TRIAGE_TI_DEADLINE_SECS
    try:
        user_profile = get_user_profile(incident.user)
        fp_registry = FPRegistry.load()

        def _run() -> dict[str, Any]:
            # Read-only peek at correlated-case context BEFORE scoring (the
            # engine's additive cluster_context signal, Phase 31).  Fail-open:
            # a broken case store yields None → signal not applicable.  Runs
            # inside the executor so the 30 s timeout covers the DB read.
            cluster_ctx = peek_correlation_context(incident, DB_PATH)
            engine = TriageEngine(incident, user_profile, fp_registry, cluster_context=cluster_ctx)
            # llm_enrich() populates the advisory llm_enrichment field only —
            # it runs after decide(), so it cannot influence the verdict.
            # Bound live threat-intel calls per alert, in count and in time.
            with lookup_budget(deadline=ti_deadline):
                _prewarm_threat_intel(engine, incident)  # files, then newest IPs, in parallel
                engine.enrich()
            return engine.score().decide().llm_enrich().to_output(use_llm=use_llm)

        try:
            output = _run_with_timeout(_run, _TRIAGE_TIMEOUT_SECS)
        except concurrent.futures.TimeoutError:
            return jsonify({"error": f"Triage timed out after {_TRIAGE_TIMEOUT_SECS:g} s"}), 504
    except Exception as exc:
        _log.error(
            "Triage pipeline failed for incident %s (%s)", incident.incident_id, type(exc).__name__
        )
        return jsonify({"error": "Triage pipeline error — check server logs"}), 500

    output = _finalize_output(output, incident)
    log_verdict(output, DB_PATH)
    # Case correlation runs after the audit write and is fail-open: a broken
    # case store yields "case": null, never a failed triage.
    output["case"] = ingest_alert(output, incident, DB_PATH)
    return jsonify(output), 200


# Incident Drill rows are hidden from audit reads by their ID prefix
# (audit_log.DRILL_ID_PREFIX).  Callers may not use that prefix, or any
# analyst (including the public recruiter passkey) could hide a real verdict
# from the default Audit Log, MITRE / NIST and stats views by naming it so.
# Case-insensitive here, stricter than the case-sensitive read filter.
_DRILL_ID_RESERVED_ERROR: str = (
    f"Incident IDs starting with '{DRILL_ID_PREFIX}' are reserved for Incident Drill runs."
)


def _is_reserved_drill_id(incident_id: Any) -> bool:
    """Return True if a caller-supplied incident ID uses the drill prefix.

    Args:
        incident_id: The incident ID from a request (any JSON type).

    Returns:
        ``True`` for a string starting with ``DRILL_ID_PREFIX`` in any case.
    """
    return (
        isinstance(incident_id, str)
        and incident_id[: len(DRILL_ID_PREFIX)].upper() == DRILL_ID_PREFIX
    )


# ---------------------------------------------------------------------------
# Batch triage — accept a whole OpenSearch export (array / wrapper of alerts)
# ---------------------------------------------------------------------------

# Cap chosen to keep a batch inside a minute.  Under the threaded gunicorn
# worker, --timeout no longer ends a slow request, so this deadline is the
# batch's only bound: the TI TTL cache makes repeated/private IPs near-free,
# but each cold public IP costs live HTTP.
_BATCH_MAX_ALERTS: int = 25
_BATCH_DEADLINE_SECS: int = 45


def _triage_incident(
    incident: NormalizedIncident,
    fp_registry: FPRegistry,
    *,
    case_db: str | Path,
    log: bool = True,
    ti_deadline: float | None = None,
) -> dict[str, Any]:
    """Score one normalised incident the way a batch element is scored.

    Shared by ``/api/triage/batch`` and the Incident Drill routes.  Peeks the
    case store for correlated context, runs the engine chain (no LLM
    narrative), MITRE-finalises, writes the audit row, then ingests the alert
    into the case store.  Order matters: element N of a run sees elements
    1..N-1 through the peek.

    The audit row always goes to the module-level ``DB_PATH`` (read at call
    time, so tests can monkeypatch it).  Case correlation reads and writes
    ``case_db``, which a drill points at a per-request temporary file so
    drills never touch ``/api/cases``.

    Args:
        incident: The normalised incident to triage.
        fp_registry: The loaded false-positive registry.
        case_db: SQLite path for case peek and ingest.  Required, never
            defaulted: a default would bind ``DB_PATH`` at import time.
        log: When ``False`` the audit write is skipped (drill re-scoring).
            Peek and ingest still run, so a re-score reproduces the run.
        ti_deadline: ``time.monotonic()`` value after which no new live
            threat-intel lookup starts (the run's deadline), or None.

    Returns:
        The finalised triage output dict, with ``case`` set to the case blob
        or ``None``.

    Raises:
        Exception: Anything the engine or finaliser raises; callers isolate
            per-alert failures.  Nothing raises after the audit write
            (``ingest_alert`` is fail-open), so a failed element never has a
            logged row.
    """
    user_profile = get_user_profile(incident.user)
    cluster_ctx = peek_correlation_context(incident, case_db)
    engine = TriageEngine(incident, user_profile, fp_registry, cluster_context=cluster_ctx)
    # Bound live threat-intel calls per alert, in count and in time.
    with lookup_budget(deadline=ti_deadline):
        _prewarm_threat_intel(engine, incident)  # files, then newest IPs, in parallel
        engine.enrich()
    output = engine.score().decide().llm_enrich().to_output(use_llm=False)
    output = _finalize_output(output, incident)
    if log:
        log_verdict(output, DB_PATH)
    output["case"] = ingest_alert(output, incident, case_db)
    return output


def _case_summaries(results: list[dict[str, Any]], case_db: str | Path) -> list[dict[str, Any]]:
    """Summarise the cases a run's successful elements landed in.

    Per-element ``case`` blobs show a case as of that element's ingest; this
    re-reads each case once every element has landed, so counts are final.

    Args:
        results: Run results, each with ``index``, ``ok`` and (on success)
            the triage output including ``case``.
        case_db: The case store the run ingested into.

    Returns:
        One case summary per distinct case, each with ``member_indices``
        (the result indices that joined it, in run order).
    """
    case_indices: dict[str, list[int]] = {}
    for r in results:
        if r.get("ok") and r.get("case"):
            case_indices.setdefault(r["case"]["case_id"], []).append(r["index"])
    summaries = get_cases_by_ids(list(case_indices), case_db)
    for summary in summaries:
        summary["member_indices"] = case_indices[summary["case_id"]]
    return summaries


def _prewarm_threat_intel(engine: TriageEngine, incident: NormalizedIncident) -> None:
    """Look up an alert's files, then spend its IP budget on the newest events first.

    File hashes go first: VirusTotal allows one call per 15 s for IPs and
    hashes together, and files have no other source (``engine.enrich_files``).

    ``engine.enrich()`` looks IPs up in stored event order, and Sentinel
    incidents are stored oldest first, so under the per-alert cap
    (``threat_intel.lookup_budget``) an incident with many IPs would always
    leave its latest, usually decisive, IPs unchecked.  Looking them up here,
    newest first and inside the same budget, puts their results in the
    aggregator cache, where ``enrich()`` reads them back at no cost.

    The lookups run in parallel (``threat_intel.prefetch_threat_intel``), so
    a cold alert waits about one provider round trip per five IPs, not one per
    IP.  The budget is still charged newest first, so the same IPs are looked
    up and the same ones capped as when they ran one at a time.

    Args:
        engine: The engine about to enrich the alert.
        incident: The alert about to be enriched.
    """
    engine.enrich_files()
    prefetch_threat_intel(e.ip_address for e in reversed(incident.events) if e.ip_address)


def _extract_batch_items(payload: Any) -> list[Any]:
    """Return the alert elements of a batch payload (one wrapper level).

    Accepts a bare JSON array, ``{"alerts": [...]}`` (unless the dict also
    carries ``incident_id`` + ``title`` — that is a raw Sentinel incident,
    returned whole), or a full OpenSearch ``_search`` response
    (``{"hits": {"hits": [...]}}``).  Anything else is treated as a single
    alert and returned as a one-element list.  Each element is subsequently
    normalised by ``_coerce_to_incident``, which handles every single-alert
    shape — so this helper only peels the outermost wrapper.

    Args:
        payload: The parsed JSON request body (dict or list).

    Returns:
        List of alert elements to triage, in input order.
    """
    if isinstance(payload, list):
        return payload
    if isinstance(payload, dict):
        wrapped = payload.get("alerts")
        if isinstance(wrapped, list) and not ("incident_id" in payload and "title" in payload):
            return wrapped
        hits = payload.get("hits")
        if isinstance(hits, dict) and isinstance(hits.get("hits"), list):
            return hits["hits"]
    return [payload]


@app.route("/api/triage/batch", methods=["POST"])
@limiter.limit("5/minute")
@require_role("analyst")
def triage_batch() -> Any:
    """Triage every alert in a posted batch with per-alert error isolation.

    Accepts the shapes an analyst naturally pastes from an OpenSearch /
    Wazuh indexer export: a bare JSON array of hits, ``{"alerts": [...]}``,
    or a full ``_search`` response.  Each element goes through the same
    shape auto-detection as ``/api/triage`` (``_coerce_to_incident``), is
    scored by the engine, MITRE-finalised, and audit-logged.

    A malformed element yields an ``{"index", "ok": false, "error"}`` entry
    while the remaining alerts still triage; the response is HTTP 200 with
    per-item ``ok`` carrying the truth.  Alerts run sequentially under a
    ``_BATCH_DEADLINE_SECS`` budget — elements not started before the
    deadline are skipped with an explanatory error entry rather than
    holding the request thread open without bound.

    The LLM narrative is deliberately skipped for batches (the ``use_llm``
    query parameter is ignored): N sequential Claude calls would blow the
    deadline.  ``llm_enrich()`` still runs — it is the network-free
    rule-text MITRE mapping, keeping batch entries at full MITRE parity
    with single-alert triage.

    NIST 800-61 Phase: Detection & Analysis — bulk enrichment, scoring,
    and decision over an exported alert set.

    Returns:
        ``{"count", "succeeded", "failed", "results": [...]}`` (200) with
        ``results`` in input order (``results[k]["index"] == k``; success
        entries are the full single-triage output dict).  ``{"error"}`` on
        non-JSON (415), bad JSON (400), empty/oversize batch (422), or a
        blown overall deadline (504).
    """
    # --- Parse request body (mirrors /api/triage) ---
    if not request.is_json:
        return jsonify({"error": "Content-Type must be application/json"}), 415
    payload = request.get_json(silent=True)
    if payload is None:
        return jsonify({"error": "Request body must be valid JSON"}), 400
    if not isinstance(payload, (dict, list)):
        return jsonify({"error": "Request body must be a JSON object or array"}), 422

    items = _extract_batch_items(payload)
    if not items:
        return jsonify({"error": "Batch contains no alerts."}), 422
    if len(items) > _BATCH_MAX_ALERTS:
        return jsonify(
            {
                "error": (
                    f"Batch too large ({len(items)} alerts, max {_BATCH_MAX_ALERTS}) — "
                    "split the export or narrow the OpenSearch query."
                )
            }
        ), 422

    def _run_batch() -> list[dict[str, Any]]:
        """Sequentially triage every element, isolating per-alert failures."""
        results: list[dict[str, Any]] = []
        deadline = time.monotonic() + _BATCH_DEADLINE_SECS
        fp_registry = FPRegistry.load()
        for i, item in enumerate(items):
            if time.monotonic() > deadline:
                results.append(
                    {
                        "index": i,
                        "ok": False,
                        "error": "Skipped — batch deadline reached",
                    }
                )
                continue
            try:
                incident = _coerce_to_incident(item)
            except _BatchPayloadError as exc:
                results.append(
                    {
                        "index": i,
                        "ok": False,
                        "error": f"Element is itself a batch of {exc.count} alerts",
                    }
                )
                continue
            except ValidationError:
                results.append(
                    {
                        "index": i,
                        "ok": False,
                        "error": "Invalid incident schema — check required fields.",
                    }
                )
                continue
            except (ValueError, KeyError, TypeError, AttributeError) as exc:
                results.append(
                    {
                        "index": i,
                        "ok": False,
                        "error": (
                            "Alert could not be normalised — malformed source "
                            f"alert payload ({type(exc).__name__})."
                        ),
                    }
                )
                continue
            ip_error = _unsupported_ip_error(incident)
            if ip_error:
                results.append({"index": i, "ok": False, "error": ip_error})
                continue
            if _is_reserved_drill_id(incident.incident_id):
                results.append(
                    {
                        "index": i,
                        "ok": False,
                        "error": _DRILL_ID_RESERVED_ERROR,
                    }
                )
                continue
            try:
                # Element N sees elements 1..N-1's ingested members, so later
                # alerts in one batch are boosted by earlier ones (intra-batch
                # correlation — batch order matters).
                output = _triage_incident(
                    incident, fp_registry, case_db=DB_PATH, ti_deadline=deadline
                )
            except Exception as exc:
                _log.error("Batch triage failed for element %d (%s)", i, type(exc).__name__)
                results.append(
                    {
                        "index": i,
                        "ok": False,
                        "error": "Triage pipeline error",
                    }
                )
                continue
            results.append({"index": i, "ok": True, **output})
        return results

    try:
        results = _run_with_timeout(_run_batch, _BATCH_DEADLINE_SECS + 10)
    except concurrent.futures.TimeoutError:
        return jsonify({"error": f"Batch triage timed out after {_BATCH_DEADLINE_SECS:g} s"}), 504

    succeeded = sum(1 for r in results if r.get("ok"))
    return jsonify(
        {
            "count": len(items),
            "succeeded": succeeded,
            "failed": len(results) - succeeded,
            "results": results,
            "cases": _case_summaries(results, DB_PATH),
        }
    ), 200


# ---------------------------------------------------------------------------
# Incident Drill — synthetic attack scenarios scored by the real pipeline
# ---------------------------------------------------------------------------


def _run_drill(run: DrillRun, *, log: bool) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Triage a drill's incidents in queue order into a throwaway case store.

    Each request gets its own temporary case database, deleted on return, so
    drills never appear in ``/api/cases``, never boost each other or real
    alerts, and a seed replays identically.  Audit rows (when ``log``) go to
    the real audit log under the ``DRILL-`` prefix, hidden by default.

    Args:
        run: The generated run.
        log: Write audit rows (``/run``) or not (``/report`` re-score).

    Returns:
        ``(results, cases)`` shaped like the batch route's ``results`` and
        ``cases``.  Case IDs refer to the deleted temporary store: they are
        meaningful only within this response.
    """
    results: list[dict[str, Any]] = []
    deadline = time.monotonic() + _BATCH_DEADLINE_SECS
    # ignore_cleanup_errors: on Windows a lingering SQLite handle can block the
    # delete; a leftover temp file must never turn a drill into a 500.
    with tempfile.TemporaryDirectory(prefix="adte-drill-", ignore_cleanup_errors=True) as tmp:
        case_db = Path(tmp) / "drill_cases.db"
        fp_registry = FPRegistry.load()
        for i, incident in enumerate(run.incidents):
            if time.monotonic() > deadline:
                results.append(
                    {
                        "index": i,
                        "ok": False,
                        "error": "Skipped — drill deadline reached",
                    }
                )
                continue
            try:
                output = _triage_incident(
                    incident, fp_registry, case_db=case_db, log=log, ti_deadline=deadline
                )
            except Exception as exc:
                _log.error("Drill triage failed for element %d (%s)", i, type(exc).__name__)
                results.append({"index": i, "ok": False, "error": "Triage pipeline error"})
                continue
            results.append({"index": i, "ok": True, **output})
        cases = _case_summaries(results, case_db)
    return results, cases


def _parse_drill_body(model: type[DrillRunRequest] | type[DrillReportRequest]) -> tuple[Any, Any]:
    """Parse and validate a drill route's JSON body.

    Args:
        model: The pydantic request model (unknown fields are rejected).

    Returns:
        ``(parsed, None)`` on success; ``(None, <error response>)`` on a
        non-JSON (415), unparseable (400) or invalid (422) body.  Validation
        details name the field and the rule, never echo the input.
    """
    if not request.is_json:
        return None, (jsonify({"error": "Content-Type must be application/json"}), 415)
    payload = request.get_json(silent=True)
    if payload is None:
        return None, (jsonify({"error": "Request body must be valid JSON"}), 400)
    if not isinstance(payload, dict):
        return None, (jsonify({"error": "Request body must be a JSON object"}), 422)
    try:
        return model.model_validate(payload), None
    except ValidationError as exc:
        details = [
            {"field": ".".join(str(p) for p in err["loc"]), "error": err["msg"]}
            for err in exc.errors()[:10]
        ]
        return None, (jsonify({"error": "Invalid drill request", "details": details}), 422)


@app.route("/api/drill/scenarios")
@limiter.limit("60/minute")
def drill_scenarios() -> Any:
    """Return the public Incident Drill catalogue (no ground truth).

    Public on purpose, like ``/api/mitre/map``: it describes the exercises a
    visitor can run after logging in, and reveals nothing about which alerts
    in a run are malicious.

    NIST 800-61 Phase: Preparation — training exercise catalogue.

    Returns:
        ``{"scenarios": [...], "noise_levels": {level: benign_alerts},
        "max_alerts": N}`` (200).
    """
    return jsonify(
        {
            "scenarios": [
                s.model_dump(include={"id", "name", "summary", "difficulty", "chain", "techniques"})
                for s in SCENARIOS.values()
            ],
            "noise_levels": dict(NOISE_COUNTS),
            "max_alerts": MAX_DRILL_ALERTS,
        }
    ), 200


@app.route("/api/drill/run", methods=["POST"])
@limiter.limit("3/minute;30/hour")
@require_role("analyst")
def drill_run() -> Any:
    """Generate a drill and triage every alert through the batch pipeline.

    Body: ``{"scenario": id, "seed": int | null, "noise": "low"|"medium"|"high"}``.
    A missing seed is drawn at random and returned, so the run can be
    replayed.  Audit rows are written with ``DRILL-`` incident IDs (hidden
    from audit reads unless ``include_drills=true``); case correlation runs
    in a per-request temporary store.  The response carries the alerts and
    ADTE's verdicts but no ground truth.

    NIST 800-61 Phase: Detection & Analysis — on synthetic data.

    Returns:
        ``{"drill": true, "scenario", "seed", "noise", "count", "succeeded",
        "failed", "alerts": [...], "results": [...], "cases": [...],
        "cases_are_run_local": true}`` (200); ``{"error"}`` on a bad body
        (400/415/422) or a pipeline failure (500).
    """
    body, error = _parse_drill_body(DrillRunRequest)
    if error is not None:
        return error
    if body.scenario not in SCENARIOS:
        return jsonify({"error": f"Unknown scenario. Valid: {', '.join(SCENARIOS)}"}), 422
    seed = body.seed if body.seed is not None else secrets.randbelow(MAX_SEED + 1)
    try:
        run = generate(body.scenario, seed, body.noise)
        results, cases = _run_drill(run, log=True)
    except Exception as exc:
        _log.error("Drill run failed (%s)", type(exc).__name__)
        return jsonify({"error": "Drill pipeline error — check server logs"}), 500
    succeeded = sum(1 for r in results if r.get("ok"))
    return jsonify(
        {
            "drill": True,
            "scenario": run.scenario,
            "seed": seed,
            "noise": run.noise,
            "count": len(run.incidents),
            "succeeded": succeeded,
            "failed": len(results) - succeeded,
            "alerts": [incident.model_dump(mode="json") for incident in run.incidents],
            "results": results,
            "cases": cases,
            "cases_are_run_local": True,
        }
    ), 200


@app.route("/api/drill/report", methods=["POST"])
@limiter.limit("5/minute;60/hour")
@require_role("analyst")
def drill_report() -> Any:
    """Grade a drill: regenerate, re-score server-side, report and debrief.

    Body: ``{"scenario", "seed", "noise", "dispositions": [{"index", "call",
    "escalate", "rationale"}] (max 25, one per alert), "notes"}``.  The run is
    regenerated from the seed and re-scored here with the audit write off, so
    no client-supplied verdict is trusted and nothing is logged twice.
    Dispositions never reach ``/api/feedback`` (an FP call with an IP would
    promote a drill IP into the production FP registry).

    NIST 800-61 Phase: Post-Incident Activity — lessons learned.

    Returns:
        ``{"report", "report_markdown", "debrief"}`` (200); ``{"error"}`` on a
        bad body (400/415/422) or a pipeline failure (500).
    """
    body, error = _parse_drill_body(DrillReportRequest)
    if error is not None:
        return error
    if body.scenario not in SCENARIOS:
        return jsonify({"error": f"Unknown scenario. Valid: {', '.join(SCENARIOS)}"}), 422
    try:
        run = generate(body.scenario, body.seed, body.noise)
    except Exception as exc:
        _log.error("Drill regenerate failed (%s)", type(exc).__name__)
        return jsonify({"error": "Drill pipeline error — check server logs"}), 500
    indices = [d.index for d in body.dispositions]
    if len(set(indices)) != len(indices):
        return jsonify({"error": "Each alert can have only one disposition."}), 422
    if any(i >= len(run.incidents) for i in indices):
        return jsonify(
            {"error": f"Disposition index out of range (this run has {len(run.incidents)} alerts)."}
        ), 422
    try:
        results, cases = _run_drill(run, log=False)
        report = build_report(run, results, cases, body.dispositions, body.notes)
        debrief = build_debrief(run, results, cases, body.dispositions)
    except Exception as exc:
        _log.error("Drill report failed (%s)", type(exc).__name__)
        return jsonify({"error": "Drill pipeline error — check server logs"}), 500
    return jsonify(
        {
            "report": report,
            "report_markdown": report_markdown(report),
            "debrief": debrief,
        }
    ), 200


# NOTE: /api/queue re-triages the same incidents on every poll (5-min cache),
# so it deliberately NEVER INGESTS into case correlation — ingesting here would
# multiply case membership on every queue refresh.  Only /api/triage and
# /api/triage/batch ingest into the case store.  It DOES peek (read-only,
# Phase 31) so a queue row's score matches what the analyst sees on
# click-through triage; the 5-min cache means context may lag by up to the
# TTL — same staleness class as the threat-intel cache.
def _demo_incidents() -> list[NormalizedIncident]:
    """Build the curated alert set served when no live Wazuh host is reachable.

    Two families, deliberately normalised through the same code paths a live
    deployment uses:

    1. The four Sentinel-format identity incidents (``_EXAMPLE_FILES``) —
       impossible travel, MFA fatigue, benign VPN, ambiguous.
    2. Four RAW Wazuh alerts (``_DEMO_WAZUH_FILES``) telling the malware story
       end-to-end: file added (554) → VirusTotal conviction (87105) →
       active-response deletion (553), plus the same hash convicted on a second
       host — which the case layer correlates into one campaign once the alerts
       are triaged.  These run through ``WazuhAdapter.normalize_alert``, the
       real ingestion path, so the demo exercises the adapter rather than
       faking its output.

    Returns:
        Normalised incidents for the queue.  Never raises: a malformed or
        missing demo file is skipped and logged, since an empty-ish queue is
        preferable to a 500 on the landing view.
    """
    from adte.adapters.wazuh import WazuhAdapter  # deferred, mirrors the caller

    incidents: list[NormalizedIncident] = []
    for filename in _EXAMPLE_FILES.values():
        try:
            raw = json.loads((EXAMPLES_DIR / filename).read_text(encoding="utf-8"))
            incidents.append(NormalizedIncident.from_sentinel(SentinelIncident(**raw)))
        except Exception as exc:
            _log.error("demo example %s failed to load (%s)", filename, type(exc).__name__)
    for filename in _DEMO_WAZUH_FILES:
        try:
            raw = json.loads((EXAMPLES_DIR / filename).read_text(encoding="utf-8"))
            incidents.append(WazuhAdapter.normalize_alert(raw))
        except Exception as exc:
            _log.error("demo alert %s failed to load (%s)", filename, type(exc).__name__)
    return incidents


@app.route("/api/queue")
@limiter.limit("20/minute")
@require_role("analyst")
def queue() -> Any:
    """Return a triage-scored summary of recent alerts for the queue view.

    Accepts optional query parameters to control the fetch window.
    Attempts each live adapter in ladder order (Wazuh first — the
    flagship — then Sentinel) and falls back silently to the bundled
    demo incidents when no adapter is configured or reachable.

    Each row includes the full ``incident_json`` field so the frontend
    can pre-populate the triage input on row click without a second
    round-trip.

    NIST 800-61 Phase: Detection & Analysis — surfaces a ranked alert
    queue for analyst review.

    Query Parameters:
        hours: Look-back window in hours (default 24, range 1–168).
        limit: Maximum alerts to retrieve (default 50, range 1–500).
        min_level: Minimum Wazuh rule.level to include (default 1, range 1–15).

    Returns:
        JSON object with ``source`` (``"wazuh"``, ``"sentinel"``, or
        ``"demo"``), ``params`` (the resolved fetch parameters), and
        ``rows`` — each row containing ``incident_id``, ``timestamp``,
        ``user``, ``source_ip``, ``verdict``, ``risk_score``,
        ``top_signal``, ``mitre_tactic``, ``status``, and
        ``incident_json``.
    """

    # Inner helper — not hoisted to module level because it's only needed here.
    def _clamp(val: str | None, default: int, lo: int, hi: int) -> int:
        try:
            return max(lo, min(hi, int(val)))  # type: ignore[arg-type]
        except (TypeError, ValueError):
            return default

    hours = _clamp(request.args.get("hours"), 24, 1, 168)
    limit = _clamp(request.args.get("limit"), 50, 1, 500)
    min_level = _clamp(request.args.get("min_level"), 1, 1, 15)

    # Live-source ladder: each entry is (source_name, zero-arg loader).
    # Tried in order; the first adapter that is configured AND reachable
    # wins.  Wazuh stays first (the flagship live SIEM); adding a future
    # adapter (Splunk, Elastic, ...) is a one-line append here.
    def _load_wazuh() -> list[NormalizedIncident]:
        # Deferred import: keeps server startup clean when the adapter's
        # env vars (ADTE_WAZUH_HOST etc.) are absent.
        from adte.adapters.wazuh import WazuhAdapter

        return WazuhAdapter.from_env().fetch_incidents(
            hours=hours, limit=limit, min_level=min_level
        )

    def _load_sentinel() -> list[NormalizedIncident]:
        from adte.adapters.sentinel import SentinelAdapter

        return SentinelAdapter.from_env().fetch_incidents(hours=hours, limit=limit)

    _SOURCE_LADDER: list[tuple[str, Any]] = [
        ("wazuh", _load_wazuh),
        ("sentinel", _load_sentinel),
    ]

    incidents: list[NormalizedIncident] = []
    data_source = "demo"
    for source_name, loader in _SOURCE_LADDER:
        try:
            incidents = loader()
            data_source = source_name
            break
        except Exception:
            continue  # Unconfigured/unreachable — try the next rung.
    else:
        # No live source available — serve the curated demo set.  This is
        # the EXPECTED state for the hosted deployment (the Indexer lives on
        # a private VM and no Sentinel credentials are deployed), not a
        # failure, and the UI labels it as such.
        incidents = _demo_incidents()

    now = time.monotonic()
    rows: list[dict[str, Any]] = []
    for incident in incidents:
        iid = incident.incident_id

        # Cache hit: return stored row if still within TTL.
        with _queue_cache_lock:
            cached = _queue_cache.get(iid)
            if cached and (now - cached["ts"]) < _QUEUE_CACHE_TTL:
                rows.append(cached["row"])
                continue

        # Cache miss: run the full triage pipeline (peek-only — see NOTE above).
        try:
            user_profile = get_user_profile(incident.user)
            fp_registry = FPRegistry.load()
            cluster_ctx = peek_correlation_context(incident, DB_PATH)
            engine = TriageEngine(incident, user_profile, fp_registry, cluster_context=cluster_ctx)
            with lookup_budget():  # bound live threat-intel calls per alert
                _prewarm_threat_intel(engine, incident)  # files, then newest IPs
                engine.enrich()
            output = engine.score().decide().to_output()
        except Exception as exc:
            _log.error("Queue triage failed for incident %s (%s)", iid, type(exc).__name__)
            continue

        source_ip = incident.events[0].ip_address or "" if incident.events else ""
        rationale = output.get("rationale", [])
        top_signal = (
            max(rationale, key=lambda r: r.get("score", 0), default={}).get("signal", "")
            if rationale
            else ""
        )
        # mitre_tactics may be absent or empty; `or [""]` ensures [0] is safe.
        mitre_tactic = (output.get("report", {}).get("mitre_tactics") or [""])[0]

        row: dict[str, Any] = {
            "incident_id": iid,
            "timestamp": incident.created_time.isoformat() if incident.created_time else "",
            "user": incident.user,
            "source_ip": source_ip,
            "verdict": output["verdict"],
            "risk_score": output["risk_score"],
            "top_signal": top_signal,
            "mitre_tactic": mitre_tactic,
            "mitre_techniques": get_techniques(
                [r["signal"] for r in rationale if r.get("score", 0) > 0]
            ),
            "nist_phase": get_nist_phase(output["verdict"]),
            "status": "open",
            "incident_json": incident.model_dump(mode="json"),
        }

        with _queue_cache_lock:
            _queue_cache[iid] = {"row": row, "ts": now}

        rows.append(row)

    return jsonify(
        {
            "source": data_source,
            "params": {"hours": hours, "limit": limit, "min_level": min_level},
            "rows": rows,
        }
    ), 200


@app.route("/api/verdicts")
@limiter.limit("60/minute")
@require_role("analyst")
def verdicts() -> Any:
    """Return audit log entries for past triage verdicts, newest first.

    NIST 800-61 Phase: Detection & Analysis — audit trail access for
    post-incident review and trending.

    Query Parameters:
        verdict: Optional filter string (e.g. ``"high_risk"``).
        limit:   Maximum rows to return (default 100, capped at 500).
        include_drills: ``"true"`` to include Incident Drill (``DRILL-``)
            rows; they are excluded by default.

    Returns:
        JSON object with ``verdicts`` (list of row dicts) and ``count`` (int).
    """
    verdict_filter: str | None = request.args.get("verdict") or None
    since: str | None = request.args.get("since") or None
    if since is not None:
        try:
            datetime.fromisoformat(since)
        except ValueError:
            return jsonify(
                {"error": "since must be a valid ISO 8601 timestamp (e.g. 2025-01-01T00:00:00Z)"}
            ), 400
    include_drills, error = _parse_include_drills_param()
    if error is not None:
        return error
    try:
        limit = max(1, min(500, int(request.args.get("limit", 100))))
    except (TypeError, ValueError):
        limit = 100
    rows = query_verdicts(
        DB_PATH,
        verdict_filter=verdict_filter,
        limit=limit,
        since=since,
        include_drills=include_drills,
    )
    return jsonify({"verdicts": rows, "count": len(rows)}), 200


# Column order for the CSV export — explicit so the file layout is stable
# regardless of SQLite's column ordering or the presence of soft-delete fields.
_EXPORT_COLUMNS: list[str] = [
    "id",
    "incident_id",
    "verdict",
    "risk_score",
    "confidence",
    "recommended_action",
    "mitre_techniques",
    "nist_phase",
    "source",
    "timestamp",
    "logged_at",
]


@app.route("/api/verdicts/export")
@limiter.limit("10/minute")
@require_role("analyst")
def export_verdicts() -> Any:
    """Export audit-log verdict rows as a downloadable CSV or JSON file.

    Mirrors the filters of ``GET /api/verdicts`` but streams the result
    as an attachment so analysts can pull the audit trail into a
    spreadsheet or downstream tooling.

    NIST 800-61 Phase: Post-Incident Activity — supports retrospective
    review and reporting by exporting the persistent decision trail.

    Query Parameters:
        format:  ``"csv"`` (default) or ``"json"``.
        verdict: Optional exact-match filter (e.g. ``"high_risk"``).
        since:   Optional ISO 8601 lower bound on ``logged_at``.
        limit:   Maximum rows (default 1000, capped at 10000).
        include_drills: ``"true"`` to include Incident Drill rows
            (excluded by default).

    Returns:
        A ``text/csv`` or ``application/json`` attachment (200), or
        ``{"error": "..."}`` on an invalid ``format``, ``since`` or
        ``include_drills`` (400).
    """
    fmt: str = (request.args.get("format") or "csv").lower()
    if fmt not in ("csv", "json"):
        return jsonify({"error": "format must be 'csv' or 'json'"}), 400

    verdict_filter: str | None = request.args.get("verdict") or None
    since: str | None = request.args.get("since") or None
    if since is not None:
        try:
            datetime.fromisoformat(since)
        except ValueError:
            return jsonify(
                {"error": "since must be a valid ISO 8601 timestamp (e.g. 2025-01-01T00:00:00Z)"}
            ), 400
    include_drills, error = _parse_include_drills_param()
    if error is not None:
        return error
    try:
        limit = max(1, min(10000, int(request.args.get("limit", 1000))))
    except (TypeError, ValueError):
        limit = 1000

    rows = query_verdicts(
        DB_PATH,
        verdict_filter=verdict_filter,
        limit=limit,
        since=since,
        include_drills=include_drills,
    )
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")

    if fmt == "json":
        body = json.dumps({"verdicts": rows, "count": len(rows)}, indent=2)
        return Response(
            body,
            mimetype="application/json",
            headers={"Content-Disposition": f'attachment; filename="adte_verdicts_{stamp}.json"'},
        )

    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=_EXPORT_COLUMNS, extrasaction="ignore")
    writer.writeheader()
    for row in rows:
        writer.writerow({col: row.get(col, "") for col in _EXPORT_COLUMNS})
    return Response(
        buf.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": f'attachment; filename="adte_verdicts_{stamp}.csv"'},
    )


def _parse_since_param() -> tuple[str | None, Any | None]:
    """Validate the optional ``since`` query parameter.

    Returns:
        ``(since, None)`` when absent or valid ISO-8601;
        ``(None, <error response>)`` when malformed.
    """
    since: str | None = request.args.get("since") or None
    if since is not None:
        try:
            datetime.fromisoformat(since)
        except ValueError:
            return None, (
                jsonify(
                    {
                        "error": "since must be a valid ISO 8601 timestamp (e.g. 2025-01-01T00:00:00Z)"
                    }
                ),
                400,
            )
    return since, None


def _parse_include_drills_param() -> tuple[bool, Any | None]:
    """Validate the optional ``include_drills`` query parameter.

    Incident Drill rows are hidden from audit reads unless the caller asks
    for them.  Strict on purpose: an unrecognised value is a 400 rather
    than a silent ``False``.

    Returns:
        ``(flag, None)`` when absent (``False``) or one of
        ``true/false/1/0`` (case-insensitive); ``(False, <error response>)``
        otherwise.
    """
    raw: str | None = request.args.get("include_drills")
    if raw is None or raw == "":
        return False, None
    value = raw.strip().lower()
    if value in ("true", "1"):
        return True, None
    if value in ("false", "0"):
        return False, None
    return False, (
        jsonify({"error": "include_drills must be 'true' or 'false'"}),
        400,
    )


@app.route("/api/stats/verdicts")
@limiter.limit("10/minute")
@require_role("analyst")
def stats_verdicts_route() -> Any:
    """Return the verdict distribution over the audit log (P13 aggregation).

    NIST 800-61 Phase: Post-Incident Activity — trend metrics for SOC review.

    Query Parameters:
        since: Optional ISO-8601 timestamp lower bound on ``logged_at``.
        include_drills: ``"true"`` to count Incident Drill rows (excluded
            by default).

    Returns:
        JSON ``{"counts": {<verdict>: n}, "total": N, "since": <str|null>}``.
    """
    since, error = _parse_since_param()
    if error is not None:
        return error
    include_drills, error = _parse_include_drills_param()
    if error is not None:
        return error
    result = stats_verdicts(DB_PATH, since=since, include_drills=include_drills)
    result["since"] = since
    return jsonify(result), 200


@app.route("/api/stats/mitre")
@limiter.limit("10/minute")
@require_role("analyst")
def stats_mitre_route() -> Any:
    """Return MITRE ATT&CK technique frequency across logged verdicts.

    NIST 800-61 Phase: Post-Incident Activity — technique-level coverage
    and recurrence metrics for detection-engineering review.

    Query Parameters:
        since: Optional ISO-8601 timestamp lower bound on ``logged_at``.
        include_drills: ``"true"`` to count Incident Drill rows (excluded
            by default).

    Returns:
        JSON ``{"techniques": [{"technique_id", "count"}], "total_rows": N,
        "since": <str|null>}`` sorted by count descending.
    """
    since, error = _parse_since_param()
    if error is not None:
        return error
    include_drills, error = _parse_include_drills_param()
    if error is not None:
        return error
    result = stats_mitre(DB_PATH, since=since, include_drills=include_drills)
    result["since"] = since
    return jsonify(result), 200


@app.route("/api/stats/feedback")
@limiter.limit("10/minute")
@require_role("analyst")
def stats_feedback_route() -> Any:
    """Return the analyst feedback FP/TP split and ratio.

    NIST 800-61 Phase: Post-Incident Activity — detection quality metrics.

    Query Parameters:
        since: Optional ISO-8601 timestamp lower bound on ``submitted_at``.

    Returns:
        JSON ``{"fp": n, "tp": n, "total": N, "fp_ratio": r,
        "since": <str|null>}``.
    """
    since, error = _parse_since_param()
    if error is not None:
        return error
    result = stats_feedback(DB_PATH, since=since)
    result["since"] = since
    return jsonify(result), 200


@app.route("/api/feedback", methods=["GET"])
@limiter.limit("60/minute")
@require_role("analyst")
def get_feedback() -> Any:
    """Return analyst feedback rows, newest first.

    NIST 800-61 Phase: Post-Incident Activity — surfaces the analyst
    feedback trail for review and tuning audits.

    Query Parameters:
        label: Optional filter — ``"fp"`` or ``"tp"``.  Omit for all rows.

    Returns:
        JSON object with ``feedback`` (list of row dicts) and ``count`` (int).
    """
    label: str | None = request.args.get("label") or None
    try:
        rows = query_feedback(DB_PATH, label=label)
        return jsonify({"feedback": rows, "count": len(rows)}), 200
    except Exception as exc:
        _log.error("GET /api/feedback failed (%s)", type(exc).__name__)
        return jsonify({"error": "Failed to retrieve feedback"}), 500


@app.route("/api/feedback", methods=["POST"])
@limiter.limit("30/minute")
@require_role("analyst")
def feedback() -> Any:
    """Record analyst FP/TP feedback and optionally promote FP IPs to the registry.

    Accepts a JSON body with ``incident_id``, ``label`` (``"fp"`` or ``"tp"``),
    and an optional ``ip``.  When ``label`` is ``"fp"`` and ``ip`` is present
    the IP is appended to the FP registry YAML so future triage runs suppress it.
    Promoting an IP to the registry requires the ``senior_analyst`` role; a plain
    analyst can still submit TP labels or FP labels without an IP.

    NIST 800-61 Phase: Post-Incident Activity — analyst feedback closes the
    detection tuning loop by promoting confirmed false positives into the
    known-benign registry.

    Request body:
        ``{"incident_id": "...", "label": "fp"|"tp", "ip": "..."}``
        (``ip`` is optional).

    Returns:
        ``{"status": "ok", "label": label, "incident_id": incident_id,
        "registry_updated": bool}`` on success (200).
        ``{"error": "..."}`` on a non-object body, bad label or non-string
        field (400), or unexpected error (500).
    """
    if not request.is_json:
        return jsonify({"error": "Content-Type must be application/json"}), 415
    payload = request.get_json(silent=True)
    if payload is None:
        return jsonify({"error": "Request body must be valid JSON"}), 400
    if not isinstance(payload, dict):
        return jsonify({"error": "Request body must be a JSON object"}), 400

    incident_id: str = payload.get("incident_id") or ""
    label: str = payload.get("label") or ""
    ip: str | None = payload.get("ip") or None

    if label not in ("fp", "tp"):
        return jsonify({"error": "label must be 'fp' or 'tp'"}), 400
    if not isinstance(incident_id, str) or not isinstance(ip, (str, type(None))):
        return jsonify({"error": "incident_id and ip must be strings"}), 400
    # Drill dispositions go through /api/drill/report, never here: an FP label
    # with an IP would promote a drill IP into the production FP registry.
    # Checked before log_feedback so a rejected call writes nothing.
    if _is_reserved_drill_id(incident_id):
        return jsonify({"error": _DRILL_ID_RESERVED_ERROR}), 422

    # The promotion privilege check runs BEFORE log_feedback, like the drill
    # check above: a request answered 403 must leave no feedback row behind,
    # or the audit trail records a label the caller was told was refused.
    if label == "fp" and ip:
        caller = _caller_role()
        if ROLES.get(caller, -1) < ROLES["senior_analyst"]:
            return jsonify(
                {"error": "Promoting IPs to the FP registry requires senior_analyst role"}
            ), 403

    try:
        log_feedback(incident_id, label, ip, DB_PATH)

        registry_updated = False
        if label == "fp" and ip:
            registry_updated = add_fp_entry(ip, "Auto-added by ADTE feedback loop", REGISTRY_PATH)

        return jsonify(
            {
                "status": "ok",
                "label": label,
                "incident_id": incident_id,
                "registry_updated": registry_updated,
            }
        ), 200
    except Exception as exc:
        _log.error("Feedback endpoint failed for incident %s (%s)", incident_id, type(exc).__name__)
        return jsonify({"error": "Failed to record feedback"}), 500


@app.route("/api/verdicts", methods=["DELETE"])
@limiter.limit("5/minute")
@require_role("admin")
def delete_verdicts() -> Any:
    """Soft-delete all active verdict rows from the audit table.

    Rows are stamped with ``deleted_at`` and hidden from normal queries;
    they are never physically removed, preserving the forensic audit trail
    required by NIST 800-61 non-repudiation requirements.

    NIST 800-61 Phase: Post-Incident Activity.

    Returns:
        ``{"status": "ok"}`` on success (200), or ``{"error": "..."}`` on failure (500).
    """
    ok = clear_verdicts(DB_PATH)
    if ok:
        return jsonify({"status": "ok"}), 200
    return jsonify({"error": "Failed to clear verdicts"}), 500


@app.route("/api/feedback", methods=["DELETE"])
@limiter.limit("5/minute")
@require_role("admin")
def delete_feedback() -> Any:
    """Soft-delete all active feedback rows from the audit table.

    Rows are stamped with ``deleted_at`` and hidden from normal queries;
    they are never physically removed, preserving the forensic audit trail.

    NIST 800-61 Phase: Post-Incident Activity.

    Returns:
        ``{"status": "ok"}`` on success (200), or ``{"error": "..."}`` on failure (500).
    """
    ok = clear_feedback(DB_PATH)
    if ok:
        return jsonify({"status": "ok"}), 200
    return jsonify({"error": "Failed to clear feedback"}), 500


# ---------------------------------------------------------------------------
# Case correlation — grouped alerts with kill-chain escalation
# ---------------------------------------------------------------------------


@app.route("/api/cases")
@limiter.limit("60/minute")
@require_role("analyst")
def cases() -> Any:
    """Return correlation case summaries, newest activity first.

    A case groups triaged alerts that share a source IP or user within the
    rolling correlation window (see ``adte/case_policy.py``).  Case status is
    computed on read: ``open`` while the last activity is inside the window,
    ``closed`` afterwards.

    NIST 800-61 Phase: Detection & Analysis — correlation of related events.

    Query Parameters:
        status: Optional filter — ``open``, ``closed``, or ``all`` (default).
        limit:  Maximum rows to return (default 50, capped at 200).

    Returns:
        JSON object with ``cases`` (list of summary dicts) and ``count``.
    """
    status = request.args.get("status", "all")
    if status not in ("open", "closed", "all"):
        return jsonify({"error": "status must be one of: open, closed, all"}), 400
    try:
        limit = max(1, min(200, int(request.args.get("limit", 50))))
    except (TypeError, ValueError):
        limit = 50
    rows = list_cases(DB_PATH, status=status, limit=limit)
    return jsonify({"cases": rows, "count": len(rows)}), 200


@app.route("/api/cases/<case_id>")
@limiter.limit("60/minute")
@require_role("analyst")
def case_detail(case_id: str) -> Any:
    """Return one case with its escalation rationale and member alerts.

    NIST 800-61 Phase: Detection & Analysis — drill-down into a correlated
    alert cluster for investigation.

    Args:
        case_id: Case identifier (``CASE-YYYYMMDD-xxxxxx``).

    Returns:
        Case detail JSON (summary + ``escalation_rationale`` + ``members``),
        or a 404 when the case is unknown or has been cleared.
    """
    detail = get_case(case_id, DB_PATH)
    if detail is None:
        return jsonify({"error": "Case not found"}), 404
    return jsonify(detail), 200


@app.route("/api/cases", methods=["DELETE"])
@limiter.limit("5/minute")
@require_role("admin")
def delete_cases() -> Any:
    """Soft-delete all active correlation cases.

    Cases are derived data — the verdict audit trail is untouched.  Rows are
    stamped ``deleted_at`` and hidden from queries, mirroring
    ``DELETE /api/verdicts``.

    NIST 800-61 Phase: Post-Incident Activity.

    Returns:
        ``{"status": "ok"}`` on success (200), or ``{"error": "..."}`` on
        failure (500).
    """
    ok = clear_cases(DB_PATH)
    if ok:
        return jsonify({"status": "ok"}), 200
    return jsonify({"error": "Failed to clear cases"}), 500


@app.route("/api/intel")
@limiter.limit("30/minute")
@require_role("analyst")
def intel() -> Any:
    """Enrich a single IP address against configured threat intelligence sources.

    Delegates to ``check_threat_intel`` which queries live API sources
    when keys are configured (``ADTE_ABUSEIPDB_KEY``, ``ADTE_VT_API_KEY``,
    ``ADTE_OTX_KEY``) and falls back to a deterministic mock otherwise.

    NIST 800-61 Phase: Detection & Analysis — observable enrichment.

    Query Parameters:
        ip: IPv4 address to look up.

    Returns:
        JSON object with ``ip``, ``is_malicious``, ``confidence``,
        ``source``, ``tags``, ``queried_at``, ``providers`` (one row per
        provider) and ``resolution`` on success (200).
        ``{"error": "..."}`` on bad input (400) or failure (500).
    """
    ip = request.args.get("ip", "").strip()
    if not ip:
        return jsonify({"error": "ip parameter required"}), 400
    try:
        from adte.intel.threat_intel import check_threat_intel

        r = check_threat_intel(ip)
        return jsonify(
            {
                "ip": r.ip,
                "is_malicious": r.is_malicious,
                "confidence": r.confidence,
                "source": r.source,
                "tags": r.tags,
                "queried_at": r.queried_at.isoformat() if r.queried_at else None,
                "providers": [p.model_dump() for p in r.providers],
                "resolution": r.resolution,
            }
        ), 200
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    except Exception as exc:
        _log.error("Intel lookup failed for IP %s (%s)", ip, type(exc).__name__)
        return jsonify({"error": "Intel lookup failed"}), 500


@app.route("/api/intel/hash")
@limiter.limit("4/minute")
@require_role("analyst")
def intel_hash() -> Any:
    """Look up a file hash (MD5, SHA-1 or SHA-256) on VirusTotal.

    Limited to 4 per minute per client address. That caps one caller only:
    the limits that bound VirusTotal use overall are the VirusTotal client's
    15-second call spacing and the shared daily quota.

    NIST 800-61 Phase: Detection & Analysis — observable enrichment.

    Query Parameters:
        hash: Hex digest, case-insensitive; surrounding spaces are ignored.

    Returns:
        JSON object with ``hash``, ``hash_type``, ``is_malicious``,
        ``confidence``, ``positives``, ``total``, ``source``, ``tags``,
        ``permalink``, ``queried_at``, ``providers`` and ``resolution`` (200).
        ``is_malicious``, ``confidence`` and ``resolution`` are null when
        VirusTotal did not check the hash; ``providers[0].detail`` says why.
        ``{"error": "..."}`` with a fixed message on bad input (400, the
        input is never echoed) or ``"Intel lookup failed"`` (500).
    """
    file_hash = request.args.get("hash", "").strip()
    try:
        from adte.intel.threat_intel import check_file_hash

        r = check_file_hash(file_hash)
    except ValueError:
        return jsonify({"error": "hash must be 32, 40 or 64 hex characters"}), 400
    except Exception as exc:
        _log.error("Intel hash lookup failed (%s)", type(exc).__name__)
        return jsonify({"error": "Intel lookup failed"}), 500
    checked = r.source != "virustotal-error"
    return jsonify(
        {
            "hash": r.file_hash,
            "hash_type": r.hash_type,
            "is_malicious": r.is_malicious if checked else None,
            "confidence": r.confidence if checked else None,
            "positives": r.positives,
            "total": r.total,
            "source": r.source,
            "tags": r.tags,
            "permalink": r.permalink,
            "queried_at": r.queried_at.isoformat() if r.queried_at else None,
            "providers": [p.model_dump() for p in r.providers],
            "resolution": r.resolution,
        }
    ), 200


@app.route("/api/auth-check")
@limiter.limit("30/minute")
@require_role("readonly")
def auth_check() -> Any:
    """Verify the caller's API key and return their resolved role.

    Requires at minimum the ``readonly`` role.  In open/demo mode
    (no ``ADTE_API_KEY_*`` vars set) always returns ``{"authenticated":
    true, "role": "open"}``.

    NIST 800-61 Phase: Detection & Analysis — lets the frontend
    confirm a stored key is valid before the first triage call.

    Returns:
        ``{"authenticated": true, "role": "<role>"}`` on success (200).
    """
    session_token = request.cookies.get(_SESSION_COOKIE, "")
    if session_token:
        role = _resolve_session(session_token) or "open"
    else:
        api_key = request.headers.get("X-ADTE-Key", "")
        role = _resolve_role(api_key) if api_key else "open"
    return jsonify({"authenticated": True, "role": role}), 200


@app.route("/api/auth/login", methods=["POST"])
@limiter.limit("10/minute")
def auth_login() -> Any:
    """Exchange an API key for an HttpOnly session cookie.

    Accepts a JSON body ``{"api_key": "<key>"}`` and, if the key is valid,
    sets an ``adte_session`` cookie that is HttpOnly (not readable by JS)
    and SameSite=Strict.  The raw API key is never stored in the browser.
    Every attempt counts toward the per-IP limit, successful ones included,
    which also bounds how fast the public recruiter key can mint sessions.

    NIST 800-61 Phase: Detection & Analysis — credential exchange for
    browser-based operator sessions.

    Returns:
        ``{"authenticated": true, "role": "<role>"}`` on success (200),
        or an error dict on failure (400 bad body, 401 bad key, 429 over
        the rate limit).
    """
    body = request.get_json(silent=True)
    if body is None:
        body = {}
    if not isinstance(body, dict):
        return jsonify({"error": "Request body must be a JSON object"}), 400
    api_key = str(body.get("api_key", "")).strip()
    if not api_key:
        return jsonify({"error": "api_key is required"}), 400

    role = _resolve_role(api_key)
    if role is None:
        return jsonify({"error": "Invalid API key"}), 401

    token = _create_session(role, api_key)
    resp = jsonify({"authenticated": True, "role": role})
    resp.set_cookie(
        _SESSION_COOKIE,
        token,
        httponly=True,
        secure=request.is_secure,  # Secure flag only over HTTPS (safe on localhost HTTP)
        samesite="Strict",
        path="/",
        max_age=_SESSION_TTL_HOURS * 3600,
    )
    return resp, 200


@app.route("/api/auth/logout", methods=["POST"])
def auth_logout() -> Any:
    """Invalidate the current browser session.

    Removes the session token from the server-side store and instructs
    the browser to delete the ``adte_session`` cookie.

    NIST 800-61 Phase: Detection & Analysis — explicit session termination.

    Returns:
        ``{"status": "logged_out"}`` (200) always.
    """
    token = request.cookies.get(_SESSION_COOKIE, "")
    if token:
        session_store.delete_session(token, DB_PATH)
    resp = jsonify({"status": "logged_out"})
    resp.delete_cookie(_SESSION_COOKIE, path="/")
    return resp, 200


@app.route("/api/config")
@limiter.limit("10/minute")
@require_role("senior_analyst")
def config() -> Any:
    """Return sanitised safety-gate configuration from environment variables.

    Reads the six ADTE safety gate env vars and returns their current
    values without exposing any secret or credential material.  Boolean
    vars are coerced to Python bools; allowlist vars are returned as
    lists of strings.  Keys are reported as present or absent only: no
    character of any key leaves the server (postmortem F10 — the old
    first-4/last-4 mask let a senior analyst read 8 characters of the
    admin key).

    NIST 800-61 Phase: Detection & Analysis — surfaces the reserved
    safety-gate env vars (read-only; reserved for a future execution layer,
    they gate nothing today) for analyst visibility.

    Returns:
        JSON object with ``kill_switch``, ``dry_run``,
        ``execution_enabled``, ``tenant_allowlist``,
        ``user_allowlist``, ``action_allowlist``, ``api_keys`` and
        ``intel_keys`` (name -> bool, True when a usable key is set),
        ``placeholder_keys`` (env var names refused as template values)
        and ``llm_available``.
    """

    # _b and _l are defined locally and read the safety-config env vars
    # directly. These vars are surfaced read-only here for analyst
    # visibility; they are reserved for a future execution layer and do not
    # gate anything today (ADTE performs no automated actions).
    def _b(key: str, default: str = "false") -> bool:
        return os.environ.get(key, default).lower() == "true"

    def _l(key: str, default: str = "") -> list[str]:
        val = os.environ.get(key, default)
        return [x.strip() for x in val.split(",") if x.strip()]

    return jsonify(
        {
            "kill_switch": _b("ADTE_KILL_SWITCH"),
            "dry_run": _b("ADTE_DRY_RUN", "true"),
            "execution_enabled": _b("ADTE_EXECUTION_ENABLED"),
            "tenant_allowlist": _l("ADTE_TENANT_ALLOWLIST"),
            "user_allowlist": _l("ADTE_USER_ALLOWLIST"),
            "action_allowlist": _l("ADTE_ACTION_ALLOWLIST", "CLOSE_INCIDENT,POST_COMMENT"),
            "api_keys": {
                role: bool(_usable_key(env_var)) for role, env_var in _ROLE_ENV_MAP.items()
            },
            "intel_keys": {
                # Read like the aggregator reads them: a blank key shows as unset.
                "abuseipdb": bool(env_key("ADTE_ABUSEIPDB_KEY")),
                "virustotal": bool(env_key("ADTE_VT_API_KEY")),
                "otx": bool(env_key("ADTE_OTX_KEY")),
            },
            "placeholder_keys": _placeholder_key_envs(),
            "llm_available": bool(os.environ.get("ANTHROPIC_API_KEY", "").strip()),
        }
    ), 200


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    app.run(host="0.0.0.0", port=5000, debug=False)
