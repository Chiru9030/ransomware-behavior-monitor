from __future__ import annotations

import base64
import os
from pathlib import Path

from fastapi.testclient import TestClient

from app.config import Settings
from app.entropy_monitor import resolve_safe_subpath, shannon_entropy
from app.main import create_app


def _test_settings(tmp_path: Path) -> Settings:
    watch = tmp_path / "watch_root"
    watch.mkdir(parents=True, exist_ok=True)
    return Settings(
        app_name="ransomware-behavior-monitor",
        app_env="test",
        host="127.0.0.1",
        port=8000,
        log_level="INFO",
        db_path=str(tmp_path / "edr_test.db"),
        watch_dir=str(watch),
        enable_background_watcher=False,
        entropy_threshold=7.35,
        burst_window_seconds=5.0,
        burst_event_threshold=10,
        max_scan_bytes=1048576,
        api_key="test-edr-key-valid-2026",
        session_secret="test-edr-hmac-secret-2026",
        cors_origins=("http://localhost:8000",),
    )


def test_entropy_magic_mismatch_and_path_traversal_guard(tmp_path: Path) -> None:
    low = shannon_entropy(b"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" * 16)
    high = shannon_entropy(os.urandom(2048))
    assert low == 0.0
    assert high >= 7.5

    safe_dir = resolve_safe_subpath(str(tmp_path / "root"), "")
    assert safe_dir == (tmp_path / "root").resolve()
    try:
        resolve_safe_subpath(str(tmp_path / "root"), "../../etc")
        raise AssertionError("Expected ValueError on directory escape")
    except ValueError:
        pass


def test_api_auth_byte_scan_burst_drill_and_sqlite_quarantine(tmp_path: Path) -> None:
    app = create_app(_test_settings(tmp_path))
    headers = {"X-API-Key": "test-edr-key-valid-2026"}

    with TestClient(app) as client:
        assert client.get("/healthz").status_code == 200
        assert client.get("/readyz").status_code == 200
        assert client.get("/api/alerts").status_code == 401

        encrypted_b64 = base64.b64encode(os.urandom(2048)).decode("ascii")
        scan_res = client.post(
            "/api/scan/bytes",
            headers=headers,
            json={
                "filename": "payroll_export.pdf.locked",
                "content_base64": encrypted_b64,
                "observed_velocity_eps": 6.0,
            },
        )
        assert scan_res.status_code == 200
        body = scan_res.json()
        assert body["severity"] == "CRITICAL"
        assert "EDR-HIGH-ENTROPY" in body["triggered_rules"]
        assert "EDR-RANSOM-EXT" in body["triggered_rules"]
        alert_id = body["alert_id"]

        clean_b64 = base64.b64encode(b'{"status":"ok","msg":"clean configuration"}\n' * 12).decode("ascii")
        clean_res = client.post(
            "/api/scan/bytes",
            headers=headers,
            json={"filename": "settings.json", "content_base64": clean_b64},
        )
        assert clean_res.status_code == 200
        assert clean_res.json()["severity"] == "LOW"

        batch_artifacts = [
            {
                "filename": f"ledger_{idx:02d}.pdf.locked",
                "content_base64": base64.b64encode(os.urandom(1024)).decode("ascii"),
            }
            for idx in range(12)
        ]
        batch_res = client.post(
            "/api/scan/batch",
            headers=headers,
            json={"artifacts": batch_artifacts},
        )
        assert batch_res.status_code == 200
        assert batch_res.json()["scanned_count"] == 12
        assert batch_res.json()["peak_velocity_eps"] >= 2.0

        dir_escape = client.post(
            "/api/scan/directory",
            headers=headers,
            json={"relative_path": "../../etc"},
        )
        assert dir_escape.status_code == 400

        patch_res = client.patch(
            f"/api/alerts/{alert_id}",
            headers=headers,
            json={"status": "QUARANTINED"},
        )
        assert patch_res.status_code == 200
        assert patch_res.json()["status"] == "QUARANTINED"

        list_res = client.get("/api/alerts", headers=headers)
        assert list_res.status_code == 200
        assert list_res.json()["summary"]["quarantined_alerts"] == 1
