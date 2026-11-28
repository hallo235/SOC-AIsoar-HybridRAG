"""
scripts/scan_secrets.py
Scans the working tree for sensitive credentials, API keys, private keys, and tokens.
"""

import os
import re

PATTERNS = [
    ("Private Key", re.compile(r"-----BEGIN (?:RSA|OPENSSH|EC|DSA) PRIVATE KEY-----")),
    ("GitHub Token", re.compile(r"gh[pousr]_[A-Za-z0-9_]{36,}")),
    ("AWS Access Key", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("Google API Key", re.compile(r"AIza[0-9A-Za-z_-]{35}")),
    ("Generic Bearer Secret", re.compile(r"(?i)bearer\s+[a-f0-9]{32,}")),
    ("Hardcoded Database Password", re.compile(r"(?i)(?:postgres|db)_password\s*=\s*['\"][^'\"]{8,}['\"]")),
]

IGNORED_DIRS = {".git", "__pycache__", ".venv", "node_modules", "chroma_db", ".pytest_cache"}
IGNORED_FILES = {".env.example", "scan_secrets.py"}

def scan():
    found = []
    for root, dirs, files in os.walk("."):
        dirs[:] = [d for d in dirs if d not in IGNORED_DIRS]
        for f in files:
            if f in IGNORED_FILES:
                continue
            if not f.endswith((".py", ".html", ".js", ".css", ".md", ".yml", ".yaml", ".ini", ".txt", ".sh")):
                continue
            path = os.path.join(root, f)
            try:
                content = open(path, "r", encoding="utf-8", errors="ignore").read()
                for name, pat in PATTERNS:
                    m = pat.search(content)
                    if m:
                        matched_str = m.group(0)
                        # Filter out synthetic fixtures or docs
                        if "synthetic" in matched_str.lower() or "example" in matched_str.lower() or "tests/" in path.replace("\\", "/"):
                            continue
                        found.append((path, name, matched_str[:30] + "..."))
            except Exception as e:
                pass
    print(f"Total potential sensitive matches in non-test source code: {len(found)}")
    for p, n, s in found:
        print(f"  [{n}] {p}: {s}")

if __name__ == "__main__":
    scan()
