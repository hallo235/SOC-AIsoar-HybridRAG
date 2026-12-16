"""
tests/test_mission4n32_ssrf_edge_cases.py
Mission 4N.32 — bộ edge case SSRF/path traversal cố định trong repo.

Bối cảnh: báo cáo 4N.31A (AC-10) trích "28/28 edge cases passed (scratch/test_ssrf_edge_cases.py)" nhưng thư mục
scratch/ trống -> bằng chứng không tái lập được. Bộ này thay thế bằng test chạy trong CI.
F-21  'localhost.' (FQDN có dấu chấm cuối) và 100.64.0.1 (CGNAT, is_private=False) lọt qua bộ lọc.
Ghi chú: test chạy dưới pytest nên bước phân giải DNS bị bỏ qua (không truy vấn mạng); các ca dưới đây phải bị chặn
CHỈ bằng phân tích cú pháp/IP, không phụ thuộc DNS.
"""

from __future__ import annotations

import pytest

from soar.governance.knowledge_service import validate_safe_url_or_path

BLOCKED = [
    "http://127.0.0.1/", "http://127.1/", "http://2130706433/", "http://0x7f000001/", "http://0177.0.0.1/",
    "http://0/", "http://[::]/", "http://[::1]/", "http://[::ffff:127.0.0.1]/", "http://[::ffff:7f00:1]/",
    "http://[0:0:0:0:0:ffff:169.254.169.254]/", "http://169.254.169.254/latest/meta-data", "http://[fd00::1]/",
    "http://10.0.0.5/", "http://172.16.0.1/", "http://192.168.1.1/", "http://100.64.0.1/", "http://198.18.0.1/",
    "http://metadata.google.internal/", "http://localhost./", "http://LOCALHOST/", "http://LOCALHOST./",
    "http://svc.internal/", "http://printer.local/", "http://user@127.0.0.1/", "http://example.com@127.0.0.1/",
    "file:///etc/passwd", "gopher://127.0.0.1:6379/_", "ftp://example.com/x", "../../etc/passwd",
    "data/../../secrets", "/etc/shadow", "/proc/self/environ", "C:\\Windows\\system32",
]

ALLOWED = ["https://attack.mitre.org/techniques/T1003/", "https://github.com/SigmaHQ/sigma", "docs/knowledge/guide.md"]


@pytest.mark.parametrize("value", BLOCKED)
def test_ssrf_and_traversal_payloads_are_blocked(value):
    ok, reason = validate_safe_url_or_path(value)
    assert ok is False, f"{value!r} phải bị chặn"
    assert reason


@pytest.mark.parametrize("value", ALLOWED)
def test_public_sources_and_relative_paths_are_allowed(value):
    ok, reason = validate_safe_url_or_path(value)
    assert ok is True, reason
