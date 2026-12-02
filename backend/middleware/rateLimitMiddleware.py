from collections import deque
from dataclasses import dataclass
import math
import os
import threading
import time
from typing import Callable

from fastapi import Request, status
from fastapi.responses import JSONResponse
from jose import JWTError, jwt
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import Response

from controllers.authController import ALGORITHM, SECRET_KEY


def _positiveIntEnv(name: str, defaultValue: int) -> int:
    rawValue = os.getenv(name)
    if rawValue is None or not rawValue.strip():
        return defaultValue
    parsed = int(rawValue)
    if parsed <= 0:
        raise ValueError(f"{name} must be positive")
    return parsed


def _boolEnv(name: str, defaultValue: bool) -> bool:
    rawValue = os.getenv(name)
    if rawValue is None:
        return defaultValue
    return rawValue.strip().lower() in {"1", "true", "yes", "on"}


@dataclass(frozen=True)
class RateLimitRule:
    name: str
    limit: int
    windowSeconds: int


@dataclass(frozen=True)
class RateLimitDecision:
    allowed: bool
    limit: int
    remaining: int
    retryAfterSeconds: int
    resetEpochSeconds: int


@dataclass(frozen=True)
class RateLimitConfig:
    enabled: bool = True
    trustProxyHeaders: bool = False
    authRule: RateLimitRule = RateLimitRule("auth", 10, 60)
    heavyWriteRule: RateLimitRule = RateLimitRule("write", 30, 60)
    defaultRule: RateLimitRule = RateLimitRule("default", 180, 60)

    @classmethod
    def fromEnvironment(cls) -> "RateLimitConfig":
        return cls(
            enabled=_boolEnv("RATE_LIMIT_ENABLED", True),
            trustProxyHeaders=_boolEnv("RATE_LIMIT_TRUST_PROXY", False),
            authRule=RateLimitRule(
                "auth",
                _positiveIntEnv("RATE_LIMIT_AUTH_REQUESTS", 10),
                _positiveIntEnv("RATE_LIMIT_AUTH_WINDOW", 60),
            ),
            heavyWriteRule=RateLimitRule(
                "write",
                _positiveIntEnv("RATE_LIMIT_WRITE_REQUESTS", 30),
                _positiveIntEnv("RATE_LIMIT_WRITE_WINDOW", 60),
            ),
            defaultRule=RateLimitRule(
                "default",
                _positiveIntEnv("RATE_LIMIT_DEFAULT_REQUESTS", 180),
                _positiveIntEnv("RATE_LIMIT_DEFAULT_WINDOW", 60),
            ),
        )


class SlidingWindowRateLimiter:
    """Thread-safe in-memory sliding window rate limiter."""

    def __init__(self, clock: Callable[[], float] | None = None):
        self._clock = clock or time.monotonic
        self._lock = threading.Lock()
        self._buckets: dict[str, tuple[deque[float], int]] = {}
        self._checkCount = 0

    def check(self, key: str, rule: RateLimitRule) -> RateLimitDecision:
        now = self._clock()
        cutoff = now - rule.windowSeconds
        with self._lock:
            bucketEntry = self._buckets.get(key)
            if bucketEntry is None:
                timestamps: deque[float] = deque()
                self._buckets[key] = (timestamps, rule.windowSeconds)
            else:
                timestamps, _ = bucketEntry
                self._buckets[key] = (timestamps, rule.windowSeconds)

            while timestamps and timestamps[0] <= cutoff:
                timestamps.popleft()

            if len(timestamps) >= rule.limit:
                oldest = timestamps[0]
                retryAfter = max(1, math.ceil((oldest + rule.windowSeconds) - now))
                resetEpoch = int(time.time() + retryAfter)
                self._maybePrune(now)
                return RateLimitDecision(
                    allowed=False,
                    limit=rule.limit,
                    remaining=0,
                    retryAfterSeconds=retryAfter,
                    resetEpochSeconds=resetEpoch,
                )

            timestamps.append(now)
            remaining = max(0, rule.limit - len(timestamps))
            resetAfter = max(1, math.ceil((timestamps[0] + rule.windowSeconds) - now))
            resetEpoch = int(time.time() + resetAfter)
            self._maybePrune(now)
            return RateLimitDecision(
                allowed=True,
                limit=rule.limit,
                remaining=remaining,
                retryAfterSeconds=0,
                resetEpochSeconds=resetEpoch,
            )

    def reset(self) -> None:
        with self._lock:
            self._buckets.clear()
            self._checkCount = 0

    def _maybePrune(self, now: float) -> None:
        self._checkCount += 1
        if self._checkCount % 250 != 0 and len(self._buckets) < 2048:
            return
        staleKeys = [
            bucketKey
            for bucketKey, (timestamps, windowSeconds) in self._buckets.items()
            if not timestamps or timestamps[-1] <= now - windowSeconds
        ]
        for bucketKey in staleKeys:
            self._buckets.pop(bucketKey, None)


_EXEMPT_PATHS = frozenset({"/health", "/health/db", "/openapi.json", "/docs", "/redoc"})
_AUTH_PATHS = frozenset({"/auth/login", "/auth/signup"})


def _selectRule(method: str, path: str, config: RateLimitConfig) -> RateLimitRule | None:
    if method == "OPTIONS" or path in _EXEMPT_PATHS:
        return None
    if method == "POST" and path in _AUTH_PATHS:
        return config.authRule
    if method == "POST" and (
        path == "/documents/"
        or path == "/documents"
        or path.endswith("/scan")
        or path.endswith("/redactions")
        or path.endswith("/retry")
    ):
        return config.heavyWriteRule
    return config.defaultRule


def _clientIp(request: Request, trustProxyHeaders: bool) -> str:
    if trustProxyHeaders:
        forwardedFor = request.headers.get("x-forwarded-for", "")
        if forwardedFor:
            firstHop = forwardedFor.split(",", 1)[0].strip()
            if firstHop:
                return firstHop
        realIp = request.headers.get("x-real-ip", "").strip()
        if realIp:
            return realIp
    return request.client.host if request.client else "unknown"


def _authenticatedSubject(request: Request) -> str | None:
    authorization = request.headers.get("authorization", "")
    scheme, _, token = authorization.partition(" ")
    if scheme.lower() != "bearer" or not token or not SECRET_KEY:
        return None
    try:
        subject = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM]).get("sub")
        return str(subject) if subject else None
    except (JWTError, TypeError, ValueError):
        return None


class RateLimitMiddleware(BaseHTTPMiddleware):
    def __init__(
        self,
        app,
        limiter: SlidingWindowRateLimiter | None = None,
        config: RateLimitConfig | None = None,
    ):
        super().__init__(app)
        self.limiter = limiter or SlidingWindowRateLimiter()
        self.config = config or RateLimitConfig.fromEnvironment()

    async def dispatch(self, request: Request, callNext) -> Response:
        if not self.config.enabled:
            return await callNext(request)

        rule = _selectRule(request.method.upper(), request.url.path, self.config)
        if rule is None:
            return await callNext(request)

        subject = None if rule.name == "auth" else _authenticatedSubject(request)
        identity = (
            f"user:{subject}"
            if subject
            else f"ip:{_clientIp(request, self.config.trustProxyHeaders)}"
        )
        bucketKey = f"{rule.name}:{identity}"
        decision = self.limiter.check(bucketKey, rule)

        headers = {
            "X-RateLimit-Limit": str(decision.limit),
            "X-RateLimit-Remaining": str(decision.remaining),
            "X-RateLimit-Reset": str(decision.resetEpochSeconds),
        }
        if not decision.allowed:
            headers["Retry-After"] = str(decision.retryAfterSeconds)
            return JSONResponse(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                content={"detail": "Too many requests. Please try again later."},
                headers=headers,
            )

        response = await callNext(request)
        for headerName, headerValue in headers.items():
            response.headers[headerName] = headerValue
        return response
