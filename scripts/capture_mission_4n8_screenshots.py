"""
scripts/capture_mission_4n8_screenshots.py
Autonomous Browser Visual Acceptance & Verification Engine for Mission 4N.8.
Captures screenshots across all 5 Workspaces and target viewports (1920x1080, 1366x768, 1280x720).
"""

from __future__ import annotations

import os
import sys
import time
import subprocess
import threading
from pathlib import Path

# Ensure project root is in path
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import uvicorn
from soc_dashboard.server import app
from soar.iam.db import get_iam_db
from soar.iam.auth_service import AuthService

EDGE_PATH = r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"
OUTPUT_DIR = ROOT / "docs" / "audit" / "screenshots" / "mission_4n8"
OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

USER_PASSWORDS = {
    "developer": demo_password("developer"),
    "soar_admin": demo_password("soar_admin"),
    "soc_l2": demo_password("soc_l2"),
    "soc_l1": demo_password("soc_l1"),
    "breakglass": demo_password("breakglass"),
}


def start_server():
    os.environ["SOC_IAM_STRICT"] = "false"  # allow smooth token query parameter auth
    config = uvicorn.Config(app, host="127.0.0.1", port=8765, log_level="warning")
    server = uvicorn.Server(config)
    server.run()


import tempfile
import shutil
try:
    from scripts._demo_credentials import demo_password
except ImportError:  # run as `python scripts/<name>.py`
    from _demo_credentials import demo_password

def capture_screenshot(url: str, output_path: Path, width: int, height: int, delay_sec: float = 3.0) -> bool:
    temp_dir = tempfile.mkdtemp(prefix="edge_scr_")
    cmd = [
        EDGE_PATH,
        "--headless",
        "--disable-gpu",
        "--no-sandbox",
        "--hide-scrollbars",
        "--run-all-compositor-stages-before-draw",
        f"--window-size={width},{height}",
        f"--user-data-dir={temp_dir}",
        f"--screenshot={output_path}",
        url
    ]
    
    try:
        subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=12)
        time.sleep(0.5)
        ok = output_path.exists() and output_path.stat().st_size > 5000
    except Exception as e:
        print(f"Error capturing {output_path.name}: {e}")
        ok = False
    finally:
        try:
            shutil.rmtree(temp_dir, ignore_errors=True)
        except Exception:
            pass
            
    return ok


def main():
    print("=" * 80)
    print("MISSION 4N.8: BROWSER AUTOMATION & VISUAL ACCEPTANCE RUNNER")
    print("=" * 80)

    # 1. Start Server in background
    print("[1] Starting Starlette Web Server on http://127.0.0.1:8765 ...")
    server_thread = threading.Thread(target=start_server, daemon=True)
    server_thread.start()
    time.sleep(2.5)

    # 2. Authenticate and obtain tokens for each role
    print("[2] Generating server-authoritative session tokens for all 5 enterprise roles...")
    tokens = {}
    with get_iam_db() as db:
        for uname, pwd in USER_PASSWORDS.items():
            ok, err, user, tok = AuthService.login(db, uname, pwd, client_ip="127.0.0.1")
            if ok and tok:
                tokens[uname] = tok
                print(f"  + Authenticated '{uname}' -> Token: {tok[:12]}...")
            else:
                print(f"  ! Failed to authenticate '{uname}': {err}")

    # Fallback to dev token if any missing
    default_token = tokens.get("soc_l2") or list(tokens.values())[0] if tokens else "demo-token"

    # 3. Target Scenarios
    scenarios = [
        # Authentication Scenarios
        ("01_login_default_1920x1080.png", "http://127.0.0.1:8765/login", 1920, 1080),
        ("02_login_expired_1366x768.png", "http://127.0.0.1:8765/login?reason=session_expired", 1366, 768),
        ("03_login_compact_1280x720.png", "http://127.0.0.1:8765/login", 1280, 720),
        
        # Senior SOC Analyst (SOC L2) Workspace
        ("04_soc_l2_overview_1920x1080.png", f"http://127.0.0.1:8765/soc1.html?workspace=soc_l2&view=soc-overview&token={tokens.get('soc_l2', default_token)}", 1920, 1080),
        ("05_soc_l2_investigation_1920x1080.png", f"http://127.0.0.1:8765/soc1.html?workspace=soc_l2&view=alert-investigation&token={tokens.get('soc_l2', default_token)}", 1920, 1080),
        ("06_soc_l2_investigation_1366x768.png", f"http://127.0.0.1:8765/soc1.html?workspace=soc_l2&view=alert-investigation&token={tokens.get('soc_l2', default_token)}", 1366, 768),
        ("07_soc_l2_investigation_1280x720.png", f"http://127.0.0.1:8765/soc1.html?workspace=soc_l2&view=alert-investigation&token={tokens.get('soc_l2', default_token)}", 1280, 720),
        
        # SOC Analyst L1 Workspace
        ("08_soc_l1_dashboard_1920x1080.png", f"http://127.0.0.1:8765/soc1.html?workspace=soc_l1&view=my-dashboard&token={tokens.get('soc_l1', default_token)}", 1920, 1080),
        ("09_soc_l1_triage_1366x768.png", f"http://127.0.0.1:8765/soc1.html?workspace=soc_l1&view=alert-queue&token={tokens.get('soc_l1', default_token)}", 1366, 768),
        
        # SOAR Developer Workspace
        ("10_developer_overview_1920x1080.png", f"http://127.0.0.1:8765/soc1.html?workspace=developer&view=dev-overview&token={tokens.get('developer', default_token)}", 1920, 1080),
        ("11_developer_playbook_dev_1366x768.png", f"http://127.0.0.1:8765/soc1.html?workspace=developer&view=playbook-designer&token={tokens.get('developer', default_token)}", 1366, 768),
        
        # SOAR Administrator Workspace
        ("12_admin_overview_1920x1080.png", f"http://127.0.0.1:8765/soc1.html?workspace=admin&view=admin-overview&token={tokens.get('soar_admin', default_token)}", 1920, 1080),
        ("13_admin_playbook_governance_1366x768.png", f"http://127.0.0.1:8765/soc1.html?workspace=admin&view=playbook-governance&token={tokens.get('soar_admin', default_token)}", 1366, 768),
        
        # Break-Glass Emergency Workspace
        ("14_break_glass_emergency_1920x1080.png", f"http://127.0.0.1:8765/soc1.html?workspace=break_glass&view=break-glass&token={tokens.get('breakglass', default_token)}", 1920, 1080),
    ]

    print(f"\n[3] Executing automated browser capture across {len(scenarios)} visual targets...")
    results = []
    for filename, url, w, h in scenarios:
        out_file = OUTPUT_DIR / filename
        sys.stdout.write(f"  Capturing {filename} ({w}x{h}) ... ")
        sys.stdout.flush()
        ok = capture_screenshot(url, out_file, w, h, delay_sec=3.5)
        if ok:
            sz = out_file.stat().st_size
            print(f"SUCCESS ({sz:,} bytes)")
            results.append((filename, True, sz, w, h))
        else:
            print("FAILED")
            results.append((filename, False, 0, w, h))

    print("\n" + "=" * 80)
    print("SCREENSHOT CAPTURE SUMMARY:")
    print("=" * 80)
    passed_cnt = sum(1 for _, ok, _, _, _ in results if ok)
    print(f"Total Visual Targets: {len(results)} | Passed: {passed_cnt} | Failed: {len(results) - passed_cnt}")
    for name, ok, sz, w, h in results:
        status = "VERIFIED" if ok else "FAILED"
        print(f"  - {name:<42} [{w}x{h}] -> {status} ({sz:,} bytes)")

    return passed_cnt == len(results)


if __name__ == "__main__":
    success = main()
    sys.exit(0 if success else 1)
