"""Classify why a provider HTTP call failed."""

from __future__ import annotations

from typing import Literal

import requests


def failure_kind(exc: requests.RequestException) -> Literal["rate_limited", "error"]:
    """Say whether a failed request was an HTTP 429 or any other failure.

    Args:
        exc: The exception a provider call raised.

    Returns:
        ``"rate_limited"`` for an HTTP 429 response, otherwise ``"error"``.
    """
    status = getattr(exc.response, "status_code", None)
    return "rate_limited" if status == 429 else "error"
