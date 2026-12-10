"""Security controls for the remediated mode of the Task Manager app."""

from __future__ import annotations

import time
from collections import defaultdict, deque
from typing import Deque

from flask import Response, current_app


class SlidingWindowRateLimiter:
    """In-memory sliding-window rate limiter keyed by client/account."""

    def __init__(self, max_attempts: int = 5, window_seconds: int = 60) -> None:
        self.max_attempts = max_attempts
        self.window_seconds = window_seconds
        self._attempts: dict[str, Deque[float]] = defaultdict(deque)

    def _prune(self, key: str, now: float) -> Deque[float]:
        q = self._attempts[key]
        cutoff = now - self.window_seconds
        while q and q[0] <= cutoff:
            q.popleft()
        return q

    def is_limited(self, key: str) -> tuple[bool, int]:
        """Check whether key has exceeded the allowed attempts."""
        now = time.monotonic()
        q = self._prune(key, now)
        if len(q) >= self.max_attempts:
            retry_after = max(1, int(self.window_seconds - (now - q[0])))
            return True, retry_after
        return False, 0

    def record_failure(self, key: str) -> None:
        """Record a failed attempt for key."""
        now = time.monotonic()
        q = self._prune(key, now)
        q.append(now)

    def reset(self, key: str) -> None:
        """Clear recorded failures after a successful login."""
        self._attempts.pop(key, None)


def apply_security_headers(response: Response) -> Response:
    """Attach defensive HTTP security headers in remediated mode."""
    if current_app.config.get("VAPT_MODE") != "remediated":
        return response

    response.headers.setdefault(
        "Content-Security-Policy",
        "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
        "object-src 'none'; base-uri 'self'; frame-ancestors 'none'",
    )
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    response.headers.setdefault("Permissions-Policy", "geolocation=(), microphone=(), camera=()")
    return response
