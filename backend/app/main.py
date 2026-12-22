"""
CyberShield AI - FastAPI Application Entrypoint.
Configures CORS, rate limiting, security headers, WebSocket monitoring,
database initialization, seeding, and knowledge-base indexing.
"""

from __future__ import annotations

from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded
from slowapi.util import get_remote_address

from app.api import analytics_reports, auth, events, incidents, ml, rag_agents
from app.core.config import get_settings
from app.core.logging_config import configure_logging
from app.database.seed import seed_database
from app.database.session import Base, SessionLocal, engine
from app.rag.rag_service import rag_service
from app.services.ml_service import ml_service
from app.services.ws_manager import ws_manager

settings = get_settings()
logger = configure_logging()
limiter = Limiter(key_func=get_remote_address, default_limits=[f"{settings.RATE_LIMIT_PER_MINUTE}/minute"])


def bootstrap_app() -> None:
    Base.metadata.create_all(bind=engine)
    db = SessionLocal()
    try:
        seed_database(db)
        ingested = rag_service.bootstrap_knowledge_base(db)
        logger.info(f"CyberShield AI bootstrapped. New KB docs indexed: {ingested}")
    finally:
        db.close()

    try:
        ml_service.ensure_loaded()
        logger.info("ML/DL models loaded into memory.")
    except Exception as exc:
        logger.warning(f"ML models not loaded at startup: {exc}")


@asynccontextmanager
async def lifespan(app: FastAPI):
    bootstrap_app()
    yield


app = FastAPI(
    title="CyberShield AI – Intelligent Cybersecurity and Threat Detection Platform",
    description="AI-powered SOC Platform featuring ML/DL detection, Hybrid RAG, LangGraph Multi-Agent Investigation, and Incident Management.",
    version="1.0.0",
    docs_url="/api/docs",
    redoc_url="/api/redoc",
    openapi_url="/api/openapi.json",
    lifespan=lifespan,
)

app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type"],
)


@app.middleware("http")
async def security_headers_middleware(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    return response


@app.exception_handler(Exception)
async def global_exception_handler(request: Request, exc: Exception):
    logger.error(f"Unhandled error on {request.url.path}: {type(exc).__name__}")
    return JSONResponse(status_code=500, content={"detail": "Internal server error"})


app.include_router(auth.router, prefix="/api")
app.include_router(ml.router, prefix="/api")
app.include_router(events.router, prefix="/api")
app.include_router(incidents.router, prefix="/api")
app.include_router(rag_agents.router, prefix="/api")
app.include_router(analytics_reports.router, prefix="/api")


@app.get("/api/health", tags=["Health"])
def health_check():
    return {
        "status": "healthy",
        "service": settings.APP_NAME,
        "ml_loaded": ml_service._loaded,
    }


@app.websocket("/api/ws/monitoring")
async def monitoring_websocket(websocket: WebSocket):
    await ws_manager.connect(websocket)
    try:
        await websocket.send_json({"type": "connected", "message": "Connected to CyberShield AI live SOC stream"})
        while True:
            _ = await websocket.receive_text()
    except WebSocketDisconnect:
        ws_manager.disconnect(websocket)
    except Exception:
        ws_manager.disconnect(websocket)
