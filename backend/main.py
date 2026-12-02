import os

from dotenv import load_dotenv
from fastapi import FastAPI, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import RedirectResponse
from middleware.auditMiddleware import AuditMiddleware
from middleware.rateLimitMiddleware import (
    RateLimitConfig,
    RateLimitMiddleware,
    SlidingWindowRateLimiter,
)
from routes.authRouter import authRouter
from routes.documentRouter import documentRouter
from routes.originalDocumentRouter import originalDocumentRouter
from routes.scanJobRouter import scanJobRouter
from routes.detectionRouter import detectionRouter
from routes.redactionRouter import redactionRouter
from routes.policyRouter import policyRouter
from routes.piiTypeRouter import piiTypeRouter
from routes.notificationRouter import notificationRouter
from routes.dashboardRouter import dashboardRouter
from routes.auditRouter import auditRouter
from routes.healthRouter import healthRouter
from uvicorn import run

app = FastAPI(openapi_url="/openapi.json" if os.environ.get("DEBUG") == "True" else "")
rateLimiter = SlidingWindowRateLimiter()
app.add_middleware(AuditMiddleware)
app.add_middleware(
    RateLimitMiddleware,
    limiter=rateLimiter,
    config=RateLimitConfig.fromEnvironment(),
)
corsOrigins = [
    origin.strip().rstrip("/")
    for origin in os.environ.get(
        "CORS_ORIGINS",
        "http://localhost:8081,http://127.0.0.1:8081",
    ).split(",")
    if origin.strip()
]
app.add_middleware(
    CORSMiddleware,
    allow_origins=corsOrigins,
    allow_origin_regex=r"https://doc-scaner-(?:git-main|[a-z0-9]+)-apish-ranas-projects\.vercel\.app",
    allow_credentials=False,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type"],
    expose_headers=[
        "X-RateLimit-Limit",
        "X-RateLimit-Remaining",
        "X-RateLimit-Reset",
        "Retry-After",
    ],
)
app.include_router(authRouter)
app.include_router(documentRouter)
app.include_router(originalDocumentRouter)
app.include_router(scanJobRouter)
app.include_router(detectionRouter)
app.include_router(redactionRouter)
app.include_router(policyRouter)
app.include_router(piiTypeRouter)
app.include_router(notificationRouter)
app.include_router(dashboardRouter)
app.include_router(auditRouter)
app.include_router(healthRouter)


@app.get("/")
def root():
    return RedirectResponse(url="/docs", status_code=status.HTTP_307_TEMPORARY_REDIRECT)


if __name__ == "__main__":
    load_dotenv()
    run(
        "main:app",
        host=os.environ.get("BACKEND_HOST"),
        port=int(os.environ.get("BACKEND_PORT")),
        reload=True,
    )
