from __future__ import annotations

import base64
import binascii
import secrets
from typing import Literal, Optional

from fastapi import APIRouter, Depends, HTTPException, Header, Request, Response, status
from pydantic import BaseModel, Field

from app.config import Settings
from app.entropy_monitor import (
    VelocityTracker,
    analyze_file_buffer,
    resolve_safe_subpath,
    scan_directory_safe,
)
from app.logger import get_logger
from app.security import SESSION_COOKIE_NAME, issue_session_cookie, require_edr_auth
from app.storage import EdrStorage

logger = get_logger("edr_monitor.api")


class SessionLoginRequest(BaseModel):
    api_key: str = Field(min_length=8, max_length=256)


class ByteScanRequest(BaseModel):
    filename: str = Field(min_length=1, max_length=180)
    content_base64: str = Field(min_length=4, max_length=3_000_000)
    observed_velocity_eps: Optional[float] = Field(default=None, ge=0.0, le=500.0)


class BatchScanRequest(BaseModel):
    artifacts: list[ByteScanRequest] = Field(min_length=1, max_length=25)


class DirectoryScanRequest(BaseModel):
    relative_path: str = Field(default="", max_length=160)


class AlertStatusPatch(BaseModel):
    status: Literal["OPEN", "QUARANTINED", "DISMISSED"]


def build_router(settings: Settings, storage: EdrStorage, tracker: VelocityTracker) -> APIRouter:
    router = APIRouter()

    def auth_guard(
        request: Request,
        x_api_key: Optional[str] = Header(default=None, alias="X-API-Key"),
    ) -> None:
        require_edr_auth(request, settings, x_api_key)

    @router.get("/healthz")
    def healthz() -> dict[str, str]:
        return {"status": "ok", "service": settings.app_name, "version": "v1.0.0"}

    @router.get("/readyz")
    def readyz() -> dict[str, object]:
        summary = storage.get_summary()
        return {"status": "ready", "db_alerts": summary["total_alerts"]}

    @router.post("/api/session")
    def create_session(payload: SessionLoginRequest, response: Response) -> dict[str, str]:
        if not settings.api_key:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="EDR_API_KEY not configured.",
            )
        if not secrets.compare_digest(payload.api_key.strip(), settings.api_key):
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid API key.")
        token = issue_session_cookie(settings)
        response.set_cookie(
            key=SESSION_COOKIE_NAME,
            value=token,
            httponly=True,
            samesite="strict",
            secure=(settings.app_env == "production"),
            max_age=86400,
        )
        return {"authenticated": "true"}

    def _scan_one(item: ByteScanRequest, source_mode: str) -> dict[str, object]:
        try:
            raw = base64.b64decode(item.content_base64, validate=True)
        except (binascii.Error, ValueError) as exc:
            raise HTTPException(status_code=400, detail="Invalid base64 payload.") from exc
        if len(raw) == 0:
            raise HTTPException(status_code=400, detail="Payload cannot be empty.")
        if len(raw) > settings.max_scan_bytes:
            raise HTTPException(
                status_code=413,
                detail=f"Payload exceeds limit of {settings.max_scan_bytes} bytes.",
            )

        observed_eps = tracker.record(1)
        effective_eps = max(observed_eps, float(item.observed_velocity_eps or 0.0))
        burst_rate_threshold = settings.burst_event_threshold / settings.burst_window_seconds
        finding = analyze_file_buffer(
            filename=item.filename,
            data=raw,
            entropy_threshold=settings.entropy_threshold,
            velocity_eps=effective_eps,
            burst_threshold=burst_rate_threshold,
        )
        return storage.record_alert(finding, source_mode=source_mode)

    @router.post("/api/scan/bytes", dependencies=[Depends(auth_guard)])
    def scan_bytes(payload: ByteScanRequest) -> dict[str, object]:
        saved = _scan_one(payload, source_mode="byte-inspector")
        logger.info(
            "Scanned payload bytes",
            extra={"extra_fields": {"filename": saved["filename"], "severity": saved["severity"], "risk": saved["risk_score"]}},
        )
        return saved

    @router.post("/api/scan/batch", dependencies=[Depends(auth_guard)])
    def scan_batch(payload: BatchScanRequest) -> dict[str, object]:
        saved_items = [_scan_one(item, source_mode="batch-edr") for item in payload.artifacts]
        high_or_crit = sum(1 for item in saved_items if item["severity"] in {"HIGH", "CRITICAL"})
        return {
            "scanned_count": len(saved_items),
            "peak_velocity_eps": tracker.current_rate(),
            "flagged_high_or_critical": high_or_crit,
            "sample_finding": saved_items[-1],
        }

    @router.post("/api/scan/directory", dependencies=[Depends(auth_guard)])
    def scan_directory(payload: DirectoryScanRequest) -> dict[str, object]:
        try:
            target = resolve_safe_subpath(settings.watch_dir, payload.relative_path)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        report = scan_directory_safe(target, entropy_threshold=settings.entropy_threshold)
        for item in report["findings"][:5]:
            if item["risk_score"] >= 50:
                storage.record_alert({**item, "histogram_16": []}, source_mode="dir-scan")
        return report

    @router.get("/api/alerts", dependencies=[Depends(auth_guard)])
    def list_alerts(limit: int = 40) -> dict[str, object]:
        return {
            "alerts": storage.list_alerts(limit=limit),
            "summary": storage.get_summary(),
            "current_velocity_eps": tracker.current_rate(),
            "watch_dir": settings.watch_dir,
        }

    @router.patch("/api/alerts/{alert_id}", dependencies=[Depends(auth_guard)])
    def patch_alert_status(alert_id: str, payload: AlertStatusPatch) -> dict[str, object]:
        updated = storage.update_alert_status(alert_id, payload.status)
        if updated is None:
            raise HTTPException(status_code=404, detail="Alert not found.")
        return updated

    return router
