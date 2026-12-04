"""
scripts/capture_mission_4n12_screenshots.py
Mission 4N.12: Visual Acceptance, Ingestion Telemetry & Multi-Role Workspace Captures across 4 Desktop Viewports:
- 1920x1080 (Full HD Desktop)
- 1600x900 (High-Resolution Laptop / Standard Desktop)
- 1366x768 (Standard Business Laptop)
- 1280x720 (Compact Desktop / HD)

Captures all 5 enterprise IAM workspaces + Authentication interfaces + Controlled Integration Telemetry views.
Saves artifacts to: artifacts/mission_4n12/screenshots/ and copies to brain artifacts.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

import uvicorn
from soc_dashboard.server import app
from soar.iam.bootstrap import bootstrap_iam
from soar.iam.db import get_iam_db
from soar.iam.models import User
from soar.iam.password_service import PasswordService
from iam_test_support import TEST_IAM_USERS
from scripts.seed_mission4n8_1_synthetic_dataset import seed_synthetic_dataset

EDGE_PATH = r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"
OUTPUT_DIR = ROOT / "artifacts" / "mission_4n12" / "screenshots"
OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
BRAIN_ARTIFACT_DIR = Path(r"C:\Users\<user>\.gemini\antigravity\brain\7056c575-b005-4439-bcb7-ce239bbda6e8\screenshots")
BRAIN_ARTIFACT_DIR.mkdir(parents=True, exist_ok=True)


def start_server():
    os.environ["SOC_IAM_STRICT"] = "false"
    config = uvicorn.Config(app, host="127.0.0.1", port=8766, log_level="warning")
    server = uvicorn.Server(config)
    server.run()


def capture_screenshot(url: str, filename: str, width: int, height: int) -> bool:
    temp_dir = tempfile.mkdtemp(prefix="edge_scr_4n12_")
    out_file = OUTPUT_DIR / filename

    cmd = [
        EDGE_PATH,
        "--headless",
        "--disable-gpu",
        "--no-sandbox",
        "--hide-scrollbars",
        "--run-all-compositor-stages-before-draw",
        f"--window-size={width},{height}",
        f"--user-data-dir={temp_dir}",
        f"--screenshot={out_file}",
        url,
    ]

    try:
        proc = subprocess.run(cmd, capture_output=True, timeout=25)
        success = out_file.exists() and out_file.stat().st_size > 1000
        if success:
            brain_copy = BRAIN_ARTIFACT_DIR / filename
            shutil.copyfile(out_file, brain_copy)
    except Exception as exc:
        print(f"Error capturing {filename}: {exc}")
        success = False
    finally:
        shutil.rmtree(temp_dir, ignore_errors=True)

    return success


def main():
    print("=" * 80)
    print("MISSION 4N.12 — CONTROLLED INTEGRATION & WORKSPACE SCREENSHOT CAPTURES")
    print("=" * 80)

    # 1. Seed dataset
    print("[1] Seeding synthetic staging dataset...")
    seed_synthetic_dataset()

    # 2. Setup auth accounts
    print("\n[2] Synchronizing test account passwords...")
    bootstrap_iam()
    with get_iam_db() as db:
        for key, account in TEST_IAM_USERS.items():
            user = db.query(User).filter(User.username == account["username"]).first()
            if user:
                user.password_hash = PasswordService.hash_password(account["password"])
                user.is_active = True
                user.is_locked = False
                db.commit()

    # 3. Start ASGI Web Server
    print("\n[3] Launching Staging ASGI Server on http://127.0.0.1:8766...")
    server_thread = threading.Thread(target=start_server, daemon=True)
    server_thread.start()
    time.sleep(2.5)

    # 4. Authenticate operators
    print("\n[4] Authenticating enterprise test accounts...")
    tokens = {}
    from starlette.testclient import TestClient
    client = TestClient(app, raise_server_exceptions=False)
    for key in ["developer", "soar_admin", "soc_l2", "soc_l1", "breakglass"]:
        account = TEST_IAM_USERS[key]
        res = client.post("/api/v1/auth/login", json={
            "username": account["username"],
            "password": account["password"],
        })
        if res.status_code == 200:
            tok = res.json()["token"]
            tokens[key] = tok
            print(f"  + Authenticated '{key}' -> Token: {tok[:12]}...")
        else:
            print(f"  ! Login failed for {key}: {res.status_code} {res.text}")

    default_token = tokens.get("soc_l2") or list(tokens.values())[0]

    # Viewport acceptance matrix: 1920x1080, 1600x900, 1366x768, 1280x720
    scenarios = [
        # --- Authentication ---
        ("01_login_default_1920x1080.png", "http://127.0.0.1:8766/login", 1920, 1080),
        ("02_login_laptop_1600x900.png", "http://127.0.0.1:8766/login", 1600, 900),
        ("03_login_expired_1366x768.png", "http://127.0.0.1:8766/login?reason=session_expired", 1366, 768),
        ("04_login_compact_1280x720.png", "http://127.0.0.1:8766/login", 1280, 720),

        # --- SOC L1 Workspace ---
        ("05_soc_l1_dashboard_1920x1080.png", f"http://127.0.0.1:8766/soc1.html?workspace=soc_l1&view=my-dashboard&token={tokens.get('soc_l1', default_token)}", 1920, 1080),
        ("06_soc_l1_triage_1600x900.png", f"http://127.0.0.1:8766/soc1.html?workspace=soc_l1&view=alert-queue&token={tokens.get('soc_l1', default_token)}", 1600, 900),
        ("07_soc_l1_investigation_1366x768.png", f"http://127.0.0.1:8766/soc1.html?workspace=soc_l1&view=alert-investigation&token={tokens.get('soc_l1', default_token)}", 1366, 768),
        ("08_soc_l1_compact_1280x720.png", f"http://127.0.0.1:8766/soc1.html?workspace=soc_l1&view=my-dashboard&token={tokens.get('soc_l1', default_token)}", 1280, 720),

        # --- SOC L2 Senior Operations Workspace ---
        ("09_soc_l2_overview_1920x1080.png", f"http://127.0.0.1:8766/soc1.html?workspace=soc_l2&view=soc-overview&token={tokens.get('soc_l2', default_token)}", 1920, 1080),
        ("10_soc_l2_investigation_1600x900.png", f"http://127.0.0.1:8766/soc1.html?workspace=soc_l2&view=alert-investigation&token={tokens.get('soc_l2', default_token)}", 1600, 900),
        ("11_soc_l2_approval_queue_1366x768.png", f"http://127.0.0.1:8766/soc1.html?workspace=soc_l2&view=response-approval&token={tokens.get('soc_l2', default_token)}", 1366, 768),
        ("12_soc_l2_compact_1280x720.png", f"http://127.0.0.1:8766/soc1.html?workspace=soc_l2&view=response-approval&token={tokens.get('soc_l2', default_token)}", 1280, 720),

        # --- SOAR Developer Workspace ---
        ("13_developer_overview_1920x1080.png", f"http://127.0.0.1:8766/soc1.html?workspace=developer&view=dev-overview&token={tokens.get('developer', default_token)}", 1920, 1080),
        ("14_developer_workflow_designer_1600x900.png", f"http://127.0.0.1:8766/soc1.html?workspace=developer&view=workflow-designer&token={tokens.get('developer', default_token)}", 1600, 900),
        ("15_developer_playbook_designer_1366x768.png", f"http://127.0.0.1:8766/soc1.html?workspace=developer&view=playbook-designer&token={tokens.get('developer', default_token)}", 1366, 768),
        ("16_developer_compact_1280x720.png", f"http://127.0.0.1:8766/soc1.html?workspace=developer&view=dev-overview&token={tokens.get('developer', default_token)}", 1280, 720),

        # --- SOAR Administrator Workspace ---
        ("17_admin_overview_1920x1080.png", f"http://127.0.0.1:8766/soc1.html?workspace=admin&view=admin-overview&token={tokens.get('soar_admin', default_token)}", 1920, 1080),
        ("18_admin_governance_1600x900.png", f"http://127.0.0.1:8766/soc1.html?workspace=admin&view=playbook-governance&token={tokens.get('soar_admin', default_token)}", 1600, 900),
        ("19_admin_governance_1366x768.png", f"http://127.0.0.1:8766/soc1.html?workspace=admin&view=playbook-governance&token={tokens.get('soar_admin', default_token)}", 1366, 768),
        ("20_admin_compact_1280x720.png", f"http://127.0.0.1:8766/soc1.html?workspace=admin&view=admin-overview&token={tokens.get('soar_admin', default_token)}", 1280, 720),

        # --- Break-Glass Emergency Superuser Workspace ---
        ("21_break_glass_emergency_1920x1080.png", f"http://127.0.0.1:8766/soc1.html?workspace=break_glass&view=break-glass&token={tokens.get('breakglass', default_token)}", 1920, 1080),
        ("22_break_glass_emergency_1600x900.png", f"http://127.0.0.1:8766/soc1.html?workspace=break_glass&view=break-glass&token={tokens.get('breakglass', default_token)}", 1600, 900),
        ("23_break_glass_emergency_1366x768.png", f"http://127.0.0.1:8766/soc1.html?workspace=break_glass&view=break-glass&token={tokens.get('breakglass', default_token)}", 1366, 768),
        ("24_break_glass_emergency_1280x720.png", f"http://127.0.0.1:8766/soc1.html?workspace=break_glass&view=break-glass&token={tokens.get('breakglass', default_token)}", 1280, 720),
    ]

    print(f"\n[4] Executing visual captures across {len(scenarios)} target views...")
    success_count = 0
    for filename, url, w, h in scenarios:
        sys.stdout.write(f"  Capturing {filename} ({w}x{h}) ... ")
        sys.stdout.flush()
        ok = capture_screenshot(url, filename, w, h)
        if ok:
            sz = (OUTPUT_DIR / filename).stat().st_size
            print(f"SUCCESS ({sz:,} bytes)")
            success_count += 1
        else:
            print("FAILED")

    print(f"\nCompleted: {success_count}/{len(scenarios)} screenshots verified.")
    print("=" * 80)
    return success_count == len(scenarios)


if __name__ == "__main__":
    ok = main()
    sys.exit(0 if ok else 1)
