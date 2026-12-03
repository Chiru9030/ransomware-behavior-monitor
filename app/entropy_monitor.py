from __future__ import annotations

import hashlib
import math
import os
import threading
import time
from collections import Counter, deque
from pathlib import Path
from typing import Any

RANSOMWARE_EXTENSIONS = {
    ".locked",
    ".enc",
    ".crypt",
    ".crypto",
    ".wnry",
    ".wcry",
    ".ryuk",
    ".lockbit",
    ".blackcat",
    ".akira",
    ".conti",
}

EXPECTED_MAGIC: dict[str, tuple[bytes, ...]] = {
    ".png": (b"\x89PNG\r\n\x1a\n",),
    ".jpg": (b"\xff\xd8\xff",),
    ".jpeg": (b"\xff\xd8\xff",),
    ".pdf": (b"%PDF-",),
    ".zip": (b"PK\x03\x04", b"PK\x05\x06"),
    ".docx": (b"PK\x03\x04",),
    ".xlsx": (b"PK\x03\x04",),
    ".gif": (b"GIF87a", b"GIF89a"),
}

TEXT_EXTENSIONS = {".txt", ".json", ".csv", ".md", ".log", ".yaml", ".yml", ".py", ".js", ".xml"}
CANARY_MARKERS = ("canary", "honeypot", "_decoy_tripwire")


class VelocityTracker:
    """Thread-safe sliding window tracker for file modification burst rate (events/sec)."""

    def __init__(self, window_seconds: float = 5.0) -> None:
        self.window_seconds = max(0.5, float(window_seconds))
        self._events: deque[float] = deque(maxlen=2000)
        self._lock = threading.Lock()

    def record(self, count: int = 1, now: float | None = None) -> float:
        ts = now if now is not None else time.monotonic()
        with self._lock:
            for _ in range(max(1, count)):
                self._events.append(ts)
            return self._compute_rate_locked(ts)

    def current_rate(self, now: float | None = None) -> float:
        ts = now if now is not None else time.monotonic()
        with self._lock:
            return self._compute_rate_locked(ts)

    def _compute_rate_locked(self, now: float) -> float:
        cutoff = now - self.window_seconds
        while self._events and self._events[0] < cutoff:
            self._events.popleft()
        return round(len(self._events) / self.window_seconds, 2)

    def window_count(self, now: float | None = None) -> int:
        ts = now if now is not None else time.monotonic()
        with self._lock:
            self._compute_rate_locked(ts)
            return len(self._events)


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    total = float(len(data))
    entropy = 0.0
    for count in counts.values():
        prob = count / total
        entropy -= prob * math.log2(prob)
    return round(entropy, 4)


def chi_square_uniformity(data: bytes) -> float:
    """Pearson chi-square against uniform byte distribution; lower indicates ciphertext/PRNG."""
    n = len(data)
    if n < 256:
        return 999.0
    counts = [0] * 256
    for byte_val in data:
        counts[byte_val] += 1
    expected = n / 256.0
    chi2 = sum(((obs - expected) ** 2) / expected for obs in counts)
    return round(chi2, 2)


def byte_histogram_16(data: bytes) -> list[dict[str, Any]]:
    buckets = [0] * 16
    for byte_val in data:
        buckets[byte_val >> 4] += 1
    total = max(1, len(data))
    return [
        {
            "bucket": f"0x{i:X}0-0x{i:X}F",
            "count": buckets[i],
            "pct": round((buckets[i] / total) * 100.0, 2),
        }
        for i in range(16)
    ]


def ascii_printable_ratio(data: bytes) -> float:
    if not data:
        return 0.0
    printable = sum(1 for b in data if b in (9, 10, 13) or 32 <= b <= 126)
    return round(printable / len(data), 4)


def detect_magic_mismatch(filename: str, data: bytes, entropy: float) -> tuple[bool, str]:
    lower_name = filename.lower()
    suffix = Path(lower_name).suffix
    if suffix in EXPECTED_MAGIC:
        signatures = EXPECTED_MAGIC[suffix]
        if len(data) >= 8 and not any(data.startswith(sig) for sig in signatures):
            return True, f"Expected {suffix} magic header not present (possible encrypted overwrite)"
    if suffix in TEXT_EXTENSIONS and len(data) >= 64:
        ratio = ascii_printable_ratio(data[:2048])
        if ratio < 0.72 and entropy >= 6.8:
            return True, f"Text extension {suffix} has binary/ciphertext ratio={ratio}"
    return False, ""


def analyze_file_buffer(
    filename: str,
    data: bytes,
    entropy_threshold: float = 7.35,
    velocity_eps: float = 0.0,
    burst_threshold: float = 2.0,
) -> dict[str, Any]:
    sample = data[:65536]
    entropy = shannon_entropy(sample)
    chi2 = chi_square_uniformity(sample)
    ascii_ratio = ascii_printable_ratio(sample[:4096])
    histogram = byte_histogram_16(sample)
    sha_prefix = hashlib.sha256(data).hexdigest()[:16]

    rules: list[str] = []
    risk = 0
    lower_name = filename.lower()
    suffixes = Path(lower_name).suffixes

    if any(ext in RANSOMWARE_EXTENSIONS for ext in suffixes):
        rules.append("EDR-RANSOM-EXT")
        risk += 38

    if any(marker in lower_name for marker in CANARY_MARKERS):
        rules.append("EDR-CANARY-TRIPWIRE")
        risk += 40

    if entropy >= entropy_threshold:
        rules.append("EDR-HIGH-ENTROPY")
        risk += 34 if entropy >= 7.65 else 26

    if len(sample) >= 512 and chi2 <= 320.0 and entropy >= 7.2:
        rules.append("EDR-UNIFORM-CIPHERTEXT")
        risk += 18

    mismatch, mismatch_reason = detect_magic_mismatch(filename, sample, entropy)
    if mismatch:
        rules.append("EDR-MAGIC-MISMATCH")
        risk += 24

    if velocity_eps >= burst_threshold:
        rules.append("EDR-MASS-ENCRYPT-BURST")
        risk += 25

    risk = min(100, risk)
    if risk >= 75:
        severity = "CRITICAL"
    elif risk >= 50:
        severity = "HIGH"
    elif risk >= 25:
        severity = "MEDIUM"
    else:
        severity = "LOW"

    return {
        "filename": Path(filename).name[:180],
        "sha256_prefix": sha_prefix,
        "size_bytes": len(data),
        "entropy": entropy,
        "chi_square": chi2,
        "ascii_ratio": ascii_ratio,
        "velocity_eps": round(velocity_eps, 2),
        "risk_score": risk,
        "severity": severity,
        "triggered_rules": rules,
        "magic_mismatch": mismatch_reason or None,
        "histogram_16": histogram,
    }


def resolve_safe_subpath(root_dir: str, requested_dir: str | None = None) -> Path:
    base = Path(root_dir).resolve()
    base.mkdir(parents=True, exist_ok=True)
    if not requested_dir or not requested_dir.strip():
        return base
    raw = requested_dir.strip()
    candidate = Path(raw)
    resolved = candidate.resolve() if candidate.is_absolute() else (base / candidate).resolve()
    if resolved != base and base not in resolved.parents:
        raise ValueError("Target directory escapes configured WATCH_DIR boundary.")
    return resolved


def scan_directory_safe(
    target_dir: Path,
    entropy_threshold: float = 7.35,
    max_files: int = 200,
    max_bytes_per_file: int = 262144,
) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    scanned = 0
    flagged = 0
    if not target_dir.exists() or not target_dir.is_dir():
        return {"directory": str(target_dir), "scanned_files": 0, "flagged_files": 0, "findings": []}

    tracker = VelocityTracker(window_seconds=5.0)
    stack = [target_dir]
    while stack and scanned < max_files:
        cur = stack.pop()
        try:
            with os.scandir(cur) as entries:
                for entry in entries:
                    if scanned >= max_files:
                        break
                    if entry.is_symlink():
                        continue
                    if entry.is_dir(follow_symlinks=False):
                        stack.append(Path(entry.path))
                        continue
                    if not entry.is_file(follow_symlinks=False):
                        continue
                    with open(entry.path, "rb") as fh:
                        buf = fh.read(max_bytes_per_file)
                    eps = tracker.record(1)
                    rep = analyze_file_buffer(
                        filename=entry.name,
                        data=buf,
                        entropy_threshold=entropy_threshold,
                        velocity_eps=eps,
                        burst_threshold=20.0,
                    )
                    scanned += 1
                    if rep["risk_score"] >= 25:
                        flagged += 1
                    findings.append({k: v for k, v in rep.items() if k != "histogram_16"})
        except OSError:
            continue

    findings.sort(key=lambda item: item["risk_score"], reverse=True)
    return {
        "directory": str(target_dir),
        "scanned_files": scanned,
        "flagged_files": flagged,
        "findings": findings,
    }
