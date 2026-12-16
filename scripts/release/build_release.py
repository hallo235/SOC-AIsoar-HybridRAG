"""
Build a deployable release archive from ONE git commit — never from the working tree (docs/operations/DEPLOYMENT.md).

    python scripts/release/build_release.py <commit-sha> [--out DIR] [--skip-import-check]

Steps: verify the commit exists → `git archive <sha>` into an empty temp directory → gate checks on that tree
(required runtime files present, exactly one Alembic head, entry points import in a clean subprocess without `.env`)
→ write VERSION.json → produce `soc-aisoar-<sha12>.tar.gz` + `.sha256`. Nothing is committed, staged, pushed or deployed;
no network access; the extracted tree is deleted afterwards. Exit code 0 only when every gate passed.
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import re
import subprocess
import sys
import tarfile
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import List

REPO = Path(__file__).resolve().parents[2]

# Files the API, worker, Indexer puller and migrations need at runtime (A-01 inventory; ADR-41).
REQUIRED_RUNTIME_FILES = (
    "requirements.txt", "alembic.ini", "migrations/env.py",
    "soc_dashboard/server.py", "soc_dashboard/webhook_guard.py", "soc_dashboard/routes/__init__.py",
    "soar/worker.py", "soar/__main__.py", "soar/orchestrator.py", "soar/durable_queue.py",
    "soar/ingest_envelope.py", "soar/timestamps.py", "soar/persistence/store.py", "soar/gemini_models.py",
    "soar/wazuh_indexer/puller.py", "soar/wazuh_indexer/client.py",
    "deploy/ubuntu/soar-api.service", "deploy/ubuntu/soar-worker.service", "deploy/ubuntu/nginx-soar.conf",
)
IMPORT_ENTRYPOINTS = ("soc_dashboard.server", "soar.worker", "soar.wazuh_indexer.puller")


def _git(*args: str) -> str:
    return subprocess.run(["git", *args], cwd=REPO, check=True, capture_output=True, text=True).stdout.strip()


def resolve_commit(ref: str) -> str:
    if not re.fullmatch(r"[0-9a-fA-F]{7,40}|[A-Za-z0-9._/-]{1,100}", ref):
        raise SystemExit("invalid commit reference")
    try:
        return _git("rev-parse", "--verify", f"{ref}^{{commit}}")
    except subprocess.CalledProcessError:
        raise SystemExit(f"commit not found: {ref}")


# Byte-exact repository content: Git for Windows ships core.autocrlf=true system-wide and `git archive` applies it,
# which turned every text file into CRLF and broke the shell scripts on Ubuntu (release 2026-11-28).
ARCHIVE_CMD = ("git", "-c", "core.autocrlf=false", "-c", "core.eol=lf", "archive", "--format=tar")
LF_ONLY_SUFFIXES = (".sh", ".service", ".conf", ".py", ".ini", ".mako", ".sql")


def extract(sha: str, dest: Path) -> None:
    data = subprocess.run([*ARCHIVE_CMD, sha], cwd=REPO, check=True, capture_output=True).stdout
    with tarfile.open(fileobj=io.BytesIO(data)) as tar:
        for member in tar.getmembers():  # archive comes from our own repo, but never follow absolute/.. paths
            if member.name.startswith(("/", "..")) or ".." in Path(member.name).parts:
                raise SystemExit(f"unsafe path in archive: {member.name}")
        tar.extractall(dest, filter="data")  # no links/devices/absolute paths (PEP 706)


def normalized_member(ti: tarfile.TarInfo) -> tarfile.TarInfo:
    """PERM-01 (2026-12-04): a tree extracted on Windows reports 0666/0777, and `cp -a` on the host kept those modes, so
    code under /opt/soc-aisoar became group/world-writable. Archive members get fixed modes and root ownership instead."""
    ti.uid = ti.gid = 0
    ti.uname = ti.gname = "root"
    if ti.isdir():
        ti.mode = 0o755
    elif ti.isfile():
        ti.mode = 0o755 if ti.name.endswith(".sh") else 0o644
    return ti


def crlf_files(tree: Path) -> List[str]:
    """Files executed or parsed on Linux must not contain CR (bash fails with `$'\\r': command not found`)."""
    candidates = [f for sub in ("deploy", "migrations", "soar", "soc_dashboard", "scripts") if (tree / sub).is_dir()
                  for f in (tree / sub).rglob("*") if f.is_file() and f.suffix in LF_ONLY_SUFFIXES]
    candidates += [tree / n for n in ("alembic.ini", "docker-entrypoint.sh", "quick_start.sh") if (tree / n).is_file()]
    return sorted(f.relative_to(tree).as_posix() for f in candidates if b"\r" in f.read_bytes())[:50]


def missing_runtime_files(tree: Path) -> List[str]:
    return [f for f in REQUIRED_RUNTIME_FILES if not (tree / f).is_file()]


def alembic_heads(tree: Path) -> List[str]:
    versions = tree / "migrations" / "versions"
    if not versions.is_dir():
        return []
    revs, downs = set(), set()
    for f in versions.glob("*.py"):
        text = f.read_text(encoding="utf-8", errors="ignore")
        rev = re.search(r'^revision[^=]*=\s*["\']([0-9a-f]+)["\']', text, re.M)
        down = re.search(r'^down_revision[^=]*=\s*["\']([0-9a-f]+)["\']', text, re.M)
        if rev:
            revs.add(rev.group(1))
        if down:
            downs.add(down.group(1))
    return sorted(revs - downs)


def import_problems(tree: Path) -> List[str]:
    """Import each entry point in a fresh interpreter with a scrubbed environment (no .env, no DB/LLM settings)."""
    env = {k: v for k, v in os.environ.items()
           if not k.startswith(("POSTGRES_", "IAM_DATABASE", "GOOGLE_", "GEMINI_", "NEO4J_", "SOAR_", "WAZUH_"))}
    env["PYTHONPATH"] = str(tree)
    problems = []
    for mod in IMPORT_ENTRYPOINTS:
        proc = subprocess.run([sys.executable, "-c", f"import {mod}"], cwd=tree, env=env, capture_output=True,
                              text=True, timeout=180)
        if proc.returncode != 0:
            last = (proc.stderr.strip().splitlines() or ["?"])[-1]
            problems.append(f"{mod}: {last[:200]}")
    return problems


def build(ref: str, out: Path, skip_import_check: bool = False) -> int:
    sha = resolve_commit(ref)
    with tempfile.TemporaryDirectory(prefix="soar-release-") as tmp:
        tree = Path(tmp) / "soc-aisoar"
        tree.mkdir()
        extract(sha, tree)
        report = {"commit": sha, "missing_runtime_files": missing_runtime_files(tree),
                  "alembic_heads": alembic_heads(tree), "crlf_files": crlf_files(tree)}
        if not skip_import_check and not report["missing_runtime_files"]:
            report["import_problems"] = import_problems(tree)
        ok = (not report["missing_runtime_files"] and len(report["alembic_heads"]) == 1
              and not report["crlf_files"] and not report.get("import_problems"))
        print(json.dumps(report, indent=2))
        if not ok:
            print("RELEASE GATE FAILED — no archive written", file=sys.stderr)
            return 1
        version = {"commit": sha, "short": sha[:12], "built_at": datetime.now(timezone.utc).isoformat(),
                   "alembic_head": report["alembic_heads"][0]}
        (tree / "VERSION.json").write_text(json.dumps(version, indent=2), encoding="utf-8")
        out.mkdir(parents=True, exist_ok=True)
        archive = out / f"soc-aisoar-{sha[:12]}.tar.gz"
        with tarfile.open(archive, "w:gz") as tar:
            tar.add(tree, arcname=f"soc-aisoar-{sha[:12]}", filter=normalized_member)
        digest = hashlib.sha256(archive.read_bytes()).hexdigest()
        # bytes, not text mode: on Windows write_text turned "\n" into CRLF and `sha256sum -c` failed on Ubuntu
        (out / f"{archive.name}.sha256").write_bytes(f"{digest}  {archive.name}\n".encode("ascii"))
        print(f"release written: {archive} (sha256 {digest})")
    return 0


def main(argv: List[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=(__doc__ or "").split("\n\n")[0])
    ap.add_argument("commit")
    ap.add_argument("--out", default=str(REPO / "dist"))
    ap.add_argument("--skip-import-check", action="store_true")
    a = ap.parse_args(argv)
    return build(a.commit, Path(a.out), a.skip_import_check)


if __name__ == "__main__":
    sys.exit(main())
