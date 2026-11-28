"""
scripts/manage_staging_processes.py
Native multi-process staging supervisor for SOC-AIsoar-HybridRAG.
Manages:
- 1 API Server process (soc_ui.py)
- N Dedicated Worker processes (soar.worker)
Supports graceful shutdown, health monitoring, and log routing.
Usage:
  python scripts/manage_staging_processes.py --workers 4
"""

from __future__ import annotations

import argparse
import logging
import os
import signal
import subprocess
import sys
import time
from pathlib import Path
from typing import List

ROOT = Path(__file__).resolve().parent.parent

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] [supervisor] %(message)s",
    datefmt="%H:%M:%S",
)
logger = logging.getLogger("staging.supervisor")


def main():
    parser = argparse.ArgumentParser(description="Native Staging Multi-Process Supervisor")
    parser.add_argument("--workers", type=int, default=2, help="Number of dedicated worker processes (default: 2)")
    parser.add_argument("--api-port", type=int, default=8000, help="Port for the API server (default: 8000)")
    parser.add_argument("--poll-interval", type=float, default=0.05, help="Worker queue polling interval")
    parser.add_argument("--lease-seconds", type=int, default=30, help="Worker lease timeout")
    args = parser.parse_args()

    log_dir = ROOT / "reports" / "logs"
    log_dir.mkdir(parents=True, exist_ok=True)

    processes: List[subprocess.Popen] = []
    file_handles = []

    def shutdown(signum=None, frame=None):
        logger.info("Termination signal received. Gracefully shutting down all processes...")
        for p in processes:
            try:
                p.send_signal(signal.SIGTERM)
            except Exception:
                pass
        for p in processes:
            try:
                p.wait(timeout=5.0)
            except subprocess.TimeoutExpired:
                p.kill()
        for f in file_handles:
            try:
                f.close()
            except Exception:
                pass
        logger.info("All staging processes stopped.")
        sys.exit(0)

    signal.signal(signal.SIGINT, shutdown)
    signal.signal(signal.SIGTERM, shutdown)

    # 1. Start API Server (ASGI Starlette/FastAPI Server)
    logger.info(f"Starting SOC ASGI API Server on port {args.api_port}...")
    api_log = open(log_dir / "api_server.log", "w", encoding="utf-8")
    file_handles.append(api_log)
    api_cmd = [
        sys.executable,
        "-m",
        "uvicorn",
        "soc_dashboard.server:app",
        "--host",
        "127.0.0.1",
        "--port",
        str(args.api_port),
        "--log-level",
        "info",
    ]
    api_proc = subprocess.Popen(
        api_cmd,
        cwd=str(ROOT),
        stdout=api_log,
        stderr=subprocess.STDOUT,
        text=True,
    )
    processes.append(api_proc)
    logger.info(f"API Server started (PID: {api_proc.pid}) -> logging to reports/logs/api_server.log")

    # 2. Start N Dedicated Workers
    for i in range(args.workers):
        worker_id = f"worker-proc-{i+1}"
        worker_log = open(log_dir / f"{worker_id}.log", "w", encoding="utf-8")
        file_handles.append(worker_log)
        worker_cmd = [
            sys.executable,
            "-m",
            "soar.worker",
            "--worker-id",
            worker_id,
            "--poll-interval",
            str(args.poll_interval),
            "--lease-seconds",
            str(args.lease_seconds),
            "--require-db",
        ]
        proc = subprocess.Popen(
            worker_cmd,
            cwd=str(ROOT),
            stdout=worker_log,
            stderr=subprocess.STDOUT,
            text=True,
        )
        processes.append(proc)
        logger.info(f"Worker {worker_id} started (PID: {proc.pid}) -> logging to reports/logs/{worker_id}.log")

    logger.info("All services active. Press Ctrl+C to terminate.")

    # 3. Supervision Loop
    try:
        while True:
            for p in list(processes):
                if p.poll() is not None:
                    logger.warning(f"Process PID {p.pid} terminated unexpectedly with code {p.returncode}")
            time.sleep(1.0)
    except KeyboardInterrupt:
        shutdown()


if __name__ == "__main__":
    main()
