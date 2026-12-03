from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import uvicorn

from app.config import load_settings
from app.entropy_monitor import scan_directory_safe


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Ransomware Behavior Monitor v1.0")
    sub = parser.add_subparsers(dest="cmd")

    scan_p = sub.add_parser("scan", help="Scan a directory inside configured root for high-entropy artifacts")
    scan_p.add_argument("--dir", required=True, help="Directory to scan")
    scan_p.add_argument("--threshold", type=float, default=7.35, help="Shannon entropy alert threshold")

    sub.add_parser("serve", help="Run FastAPI EDR Workbench")
    args = parser.parse_args(argv)

    if args.cmd == "scan":
        target = Path(args.dir).resolve()
        rep = scan_directory_safe(target, entropy_threshold=args.threshold)
        sys.stdout.write(json.dumps(rep, indent=2) + "\n")
        return 0

    cfg = load_settings()
    uvicorn.run("app.main:app", host=cfg.host, port=cfg.port, log_level=cfg.log_level.lower())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
