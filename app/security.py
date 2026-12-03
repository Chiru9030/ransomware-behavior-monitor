from __future__ import annotations

import hashlib
import hmac
import secrets
import threading
import time
from collections import defaultdict, deque
from typing import Optional

from fastapi import Header, HTTPException, Request, status

from app.config import Settings

SESSION_COOKIE_NAME = "edr_session"
SESSION_TTL_SECONDS = 86400


class SlidingWindowRateLimiter:
    """In-memory per-IP sliding-window rate limiter for API protection."""

    def __init__(self, max_requests: int = 180, window_seconds: float = 60.0) -> None:
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def allow(self, client_ip: str) -> bool:
        now = time.monotonic()
        cutoff = now - self.window_seconds
        with self._lock:
            q = self._hits[client_ip]
            while q and q[0] < cutoff:
                q.popleft()
            if len(q) >= self.max_requests:
                return False
            q.append(now)
            return True


def _sign_token(issued_at: int, secret: str) -> str:
    msg = f"edr:{issued_at}".encode("utf-8")
    sig = hmac.new(secret.encode("utf-8"), msg, hashlib.sha256).hexdigest()
    return f"{issued_at}.{sig}"


def issue_session_cookie(settings: Settings) -> str:
    signing_key = settings.session_secret or settings.api_key
    if not signing_key:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Session signing secret is not configured.",
        )
    return _sign_token(int(time.time()), signing_key)


def verify_session_cookie(cookie_value: Optional[str], settings: Settings) -> bool:
    if not cookie_value or "." not in cookie_value:
        return False
    signing_key = settings.session_secret or settings.api_key
    if not signing_key:
        return False
    parts = cookie_value.split(".", 1)
    if len(parts) != 2 or not parts[0].isdigit():
        return False
    issued_at = int(parts[0])
    now = int(time.time())
    if issued_at > now + 30 or (now - issued_at) > SESSION_TTL_SECONDS:
        return False
    expected = _sign_token(issued_at, signing_key)
    return secrets.compare_digest(cookie_value, expected)


def require_edr_auth(
    request: Request,
    settings: Settings,
    x_api_key: Optional[str] = Header(default=None, alias="X-API-Key"),
) -> None:
    if not settings.api_key:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="EDR_API_KEY must be configured on the server.",
        )
    if x_api_key and secrets.compare_digest(x_api_key.strip(), settings.api_key):
        return
    cookie_val = request.cookies.get(SESSION_COOKIE_NAME)
    if verify_session_cookie(cookie_val, settings):
        return
    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Valid X-API-Key header or authenticated session cookie required.",
    )
