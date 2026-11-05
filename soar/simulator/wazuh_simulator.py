"""
soar/simulator/wazuh_simulator.py
Wazuh Alert Simulator: Mô phỏng phát sinh cảnh báo Web/WAF chuẩn Wazuh JSON
và gửi HTTP POST tới endpoint tiếp nhận của SOAR Agent.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from typing import Any, Dict, Optional


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


# Danh mục các kịch bản Web/WAF định dạng chuẩn Wazuh JSON
SCENARIOS: Dict[str, Dict[str, Any]] = {
    "sqli": {
        "name": "SQL Injection in Login Endpoint",
        "rule_id": "31103",
        "level": 12,
        "description": "SQL Injection attempt detected via login parameter",
        "groups": ["web", "waf", "attack", "sqli"],
        "src_ip": "198.51.100.88",
        "method": "POST",
        "url": "/api/v1/auth/login?user=admin' UNION SELECT 1,username,password FROM users--",
        "process": "nginx",
        "status": "200",
    },
    "lfi": {
        "name": "Path Traversal / Local File Inclusion",
        "rule_id": "31101",
        "level": 11,
        "description": "Web Path Traversal / LFI Attempt against system file",
        "groups": ["web", "waf", "attack", "path_traversal"],
        "src_ip": "203.0.113.195",
        "method": "GET",
        "url": "/admin/../../../etc/passwd",
        "process": "nginx",
        "status": "200",
    },
    "xss": {
        "name": "Cross-Site Scripting (XSS)",
        "rule_id": "31102",
        "level": 8,
        "description": "Reflected XSS script payload detected in query string",
        "groups": ["web", "waf", "attack", "xss"],
        "src_ip": "203.0.113.196",
        "method": "GET",
        "url": "/search?q=<script>alert('xss')</script>",
        "process": "nginx",
        "status": "200",
    },
    "command_injection": {
        "name": "OS Command Injection",
        "rule_id": "31104",
        "level": 13,
        "description": "Command injection characters detected in HTTP parameter",
        "groups": ["web", "waf", "attack", "command_injection"],
        "src_ip": "198.51.100.99",
        "method": "POST",
        "url": "/tools/ping?target=127.0.0.1;cat /etc/passwd",
        "process": "nginx",
        "status": "200",
    },
    "brute_force": {
        "name": "Web Login Brute-force",
        "rule_id": "30101",
        "level": 10,
        "description": "Multiple failed web authentications from single source",
        "groups": ["web", "authentication_failed", "attack"],
        "src_ip": "198.51.100.200",
        "method": "POST",
        "url": "/login",
        "process": "nginx",
        "status": "401",
    },
    "webshell": {
        "name": "Webshell Command Execution Spawning Shell",
        "rule_id": "31105",
        "level": 14,
        "description": "Webshell backdoor command execution spawning powershell/cmd",
        "groups": ["web", "attack", "webshell", "command_execution"],
        "src_ip": "192.168.1.45",
        "method": "GET",
        "url": "/uploads/shell.php?cmd=powershell.exe -enc aQB3AHIA...",
        "process": "powershell.exe",
        "status": "200",
    },
    "low_risk": {
        "name": "Normal 404 Resource Not Found",
        "rule_id": "30001",
        "level": 3,
        "description": "Requested URL not found on web server",
        "groups": ["web"],
        "src_ip": "203.0.113.50",
        "method": "GET",
        "url": "/favicon.ico",
        "process": "nginx",
        "status": "404",
    },
}


def build_wazuh_alert(scenario_key: str = "sqli", event_id: Optional[str] = None, timestamp: Optional[str] = None) -> Dict[str, Any]:
    """Tạo payload alert chuẩn format Wazuh JSON."""
    scenario = SCENARIOS.get(scenario_key, SCENARIOS["sqli"])
    alert_id = event_id or f"sim-{scenario_key}-{int(time.time() * 1000)}"
    now_str = timestamp or ("2026-10-12T10:00:00Z" if event_id else utc_now_iso())

    return {
        "id": alert_id,
        "timestamp": now_str,
        "source_type": "wazuh",
        "source_mode": "simulation",
        "simulation_scenario": scenario_key,
        "rule": {
            "id": scenario["rule_id"],
            "level": scenario["level"],
            "description": scenario["description"],
            "groups": scenario["groups"],
        },
        "agent": {
            "id": "agent-web-prod-01",
            "name": "ecommerce-web-production",
            "ip": "10.0.1.15",
        },
        "manager": {
            "name": "wazuh-master-node",
        },
        "location": "/var/log/nginx/access.log",
        "decoder": {
            "name": "web-accesslog",
        },
        "data": {
            "srcip": scenario["src_ip"],
            "dstip": "10.0.1.15",
            "url": scenario["url"],
            "method": scenario["method"],
            "protocol": "HTTP/1.1",
            "process": scenario["process"],
            "status": scenario["status"],
        },
        "full_log": f"{scenario['src_ip']} - [{now_str}] \"{scenario['method']} {scenario['url']} HTTP/1.1\" {scenario['status']}",
    }


def send_alert_http(
    alert_payload: Dict[str, Any],
    endpoint: str = "http://127.0.0.1:8765/api/webhook/wazuh",
    timeout: float = 30.0,
) -> Dict[str, Any]:
    """Gửi HTTP POST alert tới endpoint của SOAR Agent."""
    body_bytes = json.dumps(alert_payload, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(
        endpoint,
        data=body_bytes,
        headers={"Content-Type": "application/json; charset=utf-8"},
        method="POST",
    )

    start_time = time.time()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as response:
            status_code = response.getcode()
            response_body = response.read().decode("utf-8")
            elapsed_ms = round((time.time() - start_time) * 1000, 2)
            try:
                data = json.loads(response_body)
            except Exception:
                data = {"raw": response_body}
            return {
                "success": status_code in (200, 201, 202),
                "status_code": status_code,
                "elapsed_ms": elapsed_ms,
                "data": data,
                "error": None,
            }
    except urllib.error.HTTPError as err:
        elapsed_ms = round((time.time() - start_time) * 1000, 2)
        err_body = err.read().decode("utf-8", errors="replace")
        try:
            err_data = json.loads(err_body)
        except Exception:
            err_data = {"raw": err_body}
        return {
            "success": False,
            "status_code": err.code,
            "elapsed_ms": elapsed_ms,
            "data": err_data,
            "error": err.reason,
        }
    except Exception as exc:
        elapsed_ms = round((time.time() - start_time) * 1000, 2)
        return {
            "success": False,
            "status_code": 0,
            "elapsed_ms": elapsed_ms,
            "data": None,
            "error": str(exc),
        }


def main():
    parser = argparse.ArgumentParser(description="Wazuh Alert Simulator CLI")
    parser.add_argument(
        "--scenario",
        default="sqli",
        choices=list(SCENARIOS.keys()),
        help="Kịch bản alert cần phát sinh (mặc định: sqli)",
    )
    parser.add_argument(
        "--endpoint",
        default="http://127.0.0.1:8765/api/webhook/wazuh",
        help="Endpoint nhận webhook của SOAR Agent",
    )
    parser.add_argument(
        "--event-id",
        default=None,
        help="ID cố định của event (dùng để test idempotency)",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=60.0,
        help="Thời gian timeout gửi HTTP request (giây, mặc định: 60.0)",
    )
    args = parser.parse_args()

    alert = build_wazuh_alert(args.scenario, event_id=args.event_id)
    print(f"[*] Phát sinh alert mô phỏng kịch bản [{args.scenario.upper()}]:")
    print(f"    - ID: {alert['id']}")
    print(f"    - Rule: {alert['rule']['id']} - {alert['rule']['description']}")
    print(f"    - URL: {alert['data']['url']}")
    print(f"[*] Đang gửi HTTP POST tới {args.endpoint}...")

    res = send_alert_http(alert, endpoint=args.endpoint, timeout=args.timeout)
    if res["success"]:
        print(f"[✓] Gửi thành công! HTTP {res['status_code']} ({res['elapsed_ms']} ms)")
        print(f"    - Response: {json.dumps(res['data'], ensure_ascii=False, indent=2)}")
    else:
        print(f"[✗] Thất bại: HTTP {res['status_code']} - {res['error']} ({res['elapsed_ms']} ms)")
        if res["data"]:
            print(f"    - Chi tiết lỗi: {json.dumps(res['data'], ensure_ascii=False)}")
        sys.exit(1)


if __name__ == "__main__":
    main()
