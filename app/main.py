from __future__ import annotations

from contextlib import asynccontextmanager
from pathlib import Path
import threading
import time

from fastapi import FastAPI, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from starlette.responses import FileResponse

from app.api import build_router
from app.config import Settings, load_settings
from app.entropy_monitor import VelocityTracker, scan_directory_safe
from app.logger import get_logger
from app.security import SlidingWindowRateLimiter
from app.storage import EdrStorage

STATIC_DIR = Path(__file__).resolve().parent.parent / "static"


def create_app(custom_settings: Settings | None = None) -> FastAPI:
    settings = custom_settings or load_settings()
    logger = get_logger("edr_monitor", settings.log_level)
    storage = EdrStorage(settings.db_path)
    tracker = VelocityTracker(window_seconds=settings.burst_window_seconds)
    rate_limiter = SlidingWindowRateLimiter(max_requests=240, window_seconds=60.0)
    stop_event = threading.Event()

    def watcher_loop() -> None:
        while not stop_event.wait(5.0):
            try:
                watch_root = Path(settings.watch_dir)
                if watch_root.exists():
                    report = scan_directory_safe(watch_root, entropy_threshold=settings.entropy_threshold, max_files=50)
                    if report["flagged_files"] > 0:
                        logger.warning(
                            "Background watcher flagged files",
                            extra={"extra_fields": {"flagged": report["flagged_files"]}},
                        )
            except OSError as exc:
                logger.error("Watcher poll failed", extra={"extra_fields": {"err": str(exc)}})

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        worker: threading.Thread | None = None
        if settings.enable_background_watcher:
            worker = threading.Thread(target=watcher_loop, daemon=True, name="edr-watcher")
            worker.start()
        logger.info("EDR monitor ready", extra={"extra_fields": {"watch_dir": settings.watch_dir}})
        try:
            yield
        finally:
            stop_event.set()
            if worker is not None:
                worker.join(timeout=1.5)

    app = FastAPI(title="Ransomware Behavior Monitor v1.0", version="1.0.0", lifespan=lifespan)

    app.add_middleware(
        CORSMiddleware,
        allow_origins=list(settings.cors_origins),
        allow_credentials=True,
        allow_methods=["GET", "POST", "PATCH"],
        allow_headers=["Content-Type", "X-API-Key"],
    )

    @app.middleware("http")
    async def security_headers_middleware(request: Request, call_next) -> Response:
        client_ip = request.client.host if request.client else "unknown"
        if request.url.path.startswith("/api/") and not rate_limiter.allow(client_ip):
            return JSONResponse(status_code=429, content={"detail": "Rate limit exceeded."})
        response = await call_next(request)
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self'; style-src 'self'; "
            "img-src 'self' data:; object-src 'none'; frame-ancestors 'none'"
        )
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        return response

    app.include_router(build_router(settings, storage, tracker))
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    @app.get("/", include_in_schema=False)
    def root() -> FileResponse:
        return FileResponse(STATIC_DIR / "index.html")

    return app


app = create_app()
