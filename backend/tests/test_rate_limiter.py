import base64
from datetime import timedelta
import os
import sys
from pathlib import Path

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.testclient import TestClient

os.environ["SCAN_WORKER_PROCESS"] = "1"
os.environ["DATABASE_URL"] = "sqlite:///:memory:"
os.environ["SUPABASE_URL"] = "https://example.supabase.co"
os.environ["SUPABASE_KEY"] = "test-key-not-a-secret"
os.environ["ENCRYPTION_KEY"] = base64.b64encode(b"k" * 32).decode()
os.environ["SECRET_KEY"] = "test-secret-key-for-jwt-signing-1234567890"
os.environ["ALGORITHM"] = "HS256"
os.environ["TOKEN_EXPIRATION_TIME_MINUTS"] = "60"

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from controllers.authController import createAccessToken
from middleware.rateLimitMiddleware import (
    RateLimitConfig,
    RateLimitMiddleware,
    RateLimitRule,
    SlidingWindowRateLimiter,
)


def _build_test_app(
    config: RateLimitConfig,
    limiter: SlidingWindowRateLimiter | None = None,
) -> TestClient:
    test_app = FastAPI()
    test_app.add_middleware(
        RateLimitMiddleware,
        limiter=limiter or SlidingWindowRateLimiter(),
        config=config,
    )
    test_app.add_middleware(
        CORSMiddleware,
        allow_origins=["http://localhost:8081"],
        allow_methods=["GET", "POST", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type"],
        expose_headers=["X-RateLimit-Limit", "X-RateLimit-Remaining", "Retry-After"],
    )

    @test_app.get("/health")
    def health():
        return {"status": "ok"}

    @test_app.post("/auth/login")
    def login():
        return {"ok": True}

    @test_app.post("/documents/")
    def upload():
        return {"ok": True}

    @test_app.get("/documents/")
    def list_docs():
        return []

    return TestClient(test_app)


def test_sliding_window_resets_after_window():
    now = 100.0
    limiter = SlidingWindowRateLimiter(clock=lambda: now)
    rule = RateLimitRule("auth", limit=2, windowSeconds=10)

    d1 = limiter.check("auth:ip:1.2.3.4", rule)
    assert d1.allowed and d1.remaining == 1

    now = 105.0
    d2 = limiter.check("auth:ip:1.2.3.4", rule)
    assert d2.allowed and d2.remaining == 0

    now = 106.0
    d3 = limiter.check("auth:ip:1.2.3.4", rule)
    assert not d3.allowed
    assert d3.remaining == 0
    assert d3.retryAfterSeconds == 4  # oldest at 100.0 expires at 110.0

    now = 110.1
    d4 = limiter.check("auth:ip:1.2.3.4", rule)
    assert d4.allowed and d4.remaining == 0  # 105.0 is still in window alongside 110.1

    now = 120.2
    d5 = limiter.check("auth:ip:1.2.3.4", rule)
    assert d5.allowed and d5.remaining == 1


def test_auth_tier_blocks_excess_requests_and_keeps_cors_headers():
    client = _build_test_app(
        RateLimitConfig(
            authRule=RateLimitRule("auth", 2, 60),
            heavyWriteRule=RateLimitRule("write", 5, 60),
            defaultRule=RateLimitRule("default", 10, 60),
        )
    )
    headers = {"Origin": "http://localhost:8081"}

    r1 = client.post("/auth/login", headers=headers)
    assert r1.status_code == 200
    assert r1.headers["X-RateLimit-Limit"] == "2"
    assert r1.headers["X-RateLimit-Remaining"] == "1"

    r2 = client.post("/auth/login", headers=headers)
    assert r2.status_code == 200
    assert r2.headers["X-RateLimit-Remaining"] == "0"

    r3 = client.post("/auth/login", headers=headers)
    assert r3.status_code == 429
    assert r3.json() == {"detail": "Too many requests. Please try again later."}
    assert r3.headers["X-RateLimit-Remaining"] == "0"
    assert int(r3.headers["Retry-After"]) >= 1
    assert r3.headers["Access-Control-Allow-Origin"] == "http://localhost:8081"


def test_user_buckets_are_isolated_by_jwt_subject():
    client = _build_test_app(
        RateLimitConfig(
            authRule=RateLimitRule("auth", 5, 60),
            heavyWriteRule=RateLimitRule("write", 1, 60),
            defaultRule=RateLimitRule("default", 10, 60),
        )
    )
    token_a = createAccessToken({"sub": "user-a"}, timedelta(minutes=10))
    token_b = createAccessToken({"sub": "user-b"}, timedelta(minutes=10))

    assert client.post("/documents/", headers={"Authorization": f"Bearer {token_a}"}).status_code == 200
    assert client.post("/documents/", headers={"Authorization": f"Bearer {token_a}"}).status_code == 429
    # Different authenticated user still has full quota
    assert client.post("/documents/", headers={"Authorization": f"Bearer {token_b}"}).status_code == 200
    # Default read tier is tracked separately from heavy write tier
    assert client.get("/documents/", headers={"Authorization": f"Bearer {token_a}"}).status_code == 200


def test_health_and_options_are_exempt_and_proxy_headers_respect_config():
    untrusted_client = _build_test_app(
        RateLimitConfig(
            trustProxyHeaders=False,
            authRule=RateLimitRule("auth", 1, 60),
        )
    )
    for _ in range(5):
        assert untrusted_client.get("/health").status_code == 200
        assert untrusted_client.options("/auth/login").status_code in (200, 405)

    # Spoofed X-Forwarded-For does not bypass limit when trustProxyHeaders=False
    assert untrusted_client.post("/auth/login", headers={"X-Forwarded-For": "10.0.0.1"}).status_code == 200
    assert untrusted_client.post("/auth/login", headers={"X-Forwarded-For": "10.0.0.2"}).status_code == 429

    trusted_client = _build_test_app(
        RateLimitConfig(
            trustProxyHeaders=True,
            authRule=RateLimitRule("auth", 1, 60),
        )
    )
    assert trusted_client.post("/auth/login", headers={"X-Forwarded-For": "10.0.0.1"}).status_code == 200
    assert trusted_client.post("/auth/login", headers={"X-Forwarded-For": "10.0.0.2"}).status_code == 200
    assert trusted_client.post("/auth/login", headers={"X-Forwarded-For": "10.0.0.1"}).status_code == 429


def test_disabled_rate_limiter_allows_all_requests():
    client = _build_test_app(
        RateLimitConfig(
            enabled=False,
            authRule=RateLimitRule("auth", 1, 60),
        )
    )
    for _ in range(4):
        resp = client.post("/auth/login")
        assert resp.status_code == 200
        assert "X-RateLimit-Limit" not in resp.headers


def test_main_app_rate_limits_auth_requests():
    import main as app_main

    app_main.rateLimiter.reset()
    client = TestClient(app_main.app)
    try:
        for idx in range(10):
            resp = client.post("/auth/login", json={})
            assert resp.status_code == 422
            assert resp.headers["X-RateLimit-Limit"] == "10"
            assert resp.headers["X-RateLimit-Remaining"] == str(9 - idx)

        blocked = client.post("/auth/login", json={})
        assert blocked.status_code == 429
        assert blocked.json() == {"detail": "Too many requests. Please try again later."}
        assert int(blocked.headers["Retry-After"]) >= 1
    finally:
        app_main.rateLimiter.reset()
