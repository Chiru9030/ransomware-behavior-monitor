from __future__ import annotations

import os
from dataclasses import dataclass
from functools import lru_cache


@dataclass(frozen=True)
class Settings:
    app_name: str
    app_env: str
    host: str
    port: int
    log_level: str
    db_path: str
    watch_dir: str
    enable_background_watcher: bool
    entropy_threshold: float
    burst_window_seconds: float
    burst_event_threshold: int
    max_scan_bytes: int
    api_key: str
    session_secret: str
    cors_origins: tuple[str, ...]


def _parse_bool(raw: str | None, default: bool = False) -> bool:
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


@lru_cache(maxsize=4)
def load_settings() -> Settings:
    origins_raw = os.getenv("CORS_ORIGINS", "http://localhost:8000,http://127.0.0.1:8000")
    origins = tuple(item.strip() for item in origins_raw.split(",") if item.strip())
    return Settings(
        app_name=os.getenv("APP_NAME", "ransomware-behavior-monitor"),
        app_env=os.getenv("APP_ENV", "development"),
        host=os.getenv("HOST", "0.0.0.0"),
        port=max(1, min(65535, int(os.getenv("PORT", "8000")))),
        log_level=os.getenv("LOG_LEVEL", "INFO").upper(),
        db_path=os.getenv("DB_PATH", "./data/edr_monitor.db"),
        watch_dir=os.getenv("WATCH_DIR", "./data/watch_target"),
        enable_background_watcher=_parse_bool(os.getenv("ENABLE_BACKGROUND_WATCHER"), False),
        entropy_threshold=max(1.0, min(8.0, float(os.getenv("ENTROPY_THRESHOLD", "7.35")))),
        burst_window_seconds=max(0.5, min(60.0, float(os.getenv("BURST_WINDOW_SECONDS", "5.0")))),
        burst_event_threshold=max(2, min(500, int(os.getenv("BURST_EVENT_THRESHOLD", "10")))),
        max_scan_bytes=max(1024, min(10_485_760, int(os.getenv("MAX_SCAN_BYTES", "2097152")))),
        api_key=os.getenv("EDR_API_KEY", "").strip(),
        session_secret=os.getenv("SESSION_SECRET", "").strip(),
        cors_origins=origins,
    )
