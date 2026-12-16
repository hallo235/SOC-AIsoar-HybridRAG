"""
Build a CODE-ONLY patch (business logic + console) from ONE git commit — never from the working tree.

    python scripts/release/build_patch.py <commit-sha> [--out DIR]

The archive contains only `soar/`, `soc_dashboard/` and `playbooks/` (runtime playbook data) plus PATCH.json (commit, alembic head, requirements.txt sha256).
`deploy/ubuntu/apply_patch.sh` refuses it on a host whose database head or requirements differ: schema and dependency
changes need the full release path (build_release.py + deploy.sh). Connection settings (.env, TLS, nginx, systemd,
Tailscale) are never part of a patch. Same byte-exact LF archiving and CR gate as build_release.py.
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import subprocess
import sys
import tarfile
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import List

sys.path.insert(0, str(Path(__file__).resolve().parent))
import build_release as br  # noqa: E402  (same directory)

PATCH_PATHS = ("soar", "soc_dashboard", "playbooks")  # playbooks/: runtime data the pipeline reads (LAB-01)
CHECK_PATHS = PATCH_PATHS + ("migrations", "requirements.txt")


def _archive(sha: str, dest: Path, paths: tuple) -> None:
    data = subprocess.run([*br.ARCHIVE_CMD, sha, *paths], cwd=br.REPO, check=True, capture_output=True).stdout
    with tarfile.open(fileobj=io.BytesIO(data)) as tar:
        for m in tar.getmembers():
            if m.name.startswith(("/", "..")) or ".." in Path(m.name).parts:
                raise SystemExit(f"unsafe path in archive: {m.name}")
        tar.extractall(dest, filter="data")


def build_patch(ref: str, out: Path) -> int:
    sha = br.resolve_commit(ref)
    with tempfile.TemporaryDirectory(prefix="soar-patch-") as tmp:
        tree = Path(tmp) / "tree"
        tree.mkdir()
        _archive(sha, tree, CHECK_PATHS)
        heads = br.alembic_heads(tree)
        crlf = br.crlf_files(tree)
        problems: List[str] = []
        if len(heads) != 1:
            problems.append(f"expected one alembic head, found {heads}")
        if crlf:
            problems.append(f"CR in Linux files: {crlf[:5]}")
        if not (tree / "requirements.txt").is_file():
            problems.append("requirements.txt missing")
        for p in PATCH_PATHS:
            if not (tree / p).is_dir():
                problems.append(f"{p}/ missing")
        if problems:
            print(json.dumps({"commit": sha, "problems": problems}, indent=2))
            print("PATCH GATE FAILED — no archive written", file=sys.stderr)
            return 1
        manifest = {
            "kind": "code-only-patch",
            "commit": sha, "short": sha[:12], "built_at": datetime.now(timezone.utc).isoformat(),
            "alembic_head": heads[0],
            "requirements_sha256": hashlib.sha256((tree / "requirements.txt").read_bytes()).hexdigest(),
            "paths": list(PATCH_PATHS),
        }
        stage = Path(tmp) / f"soar-patch-{sha[:12]}"
        stage.mkdir()
        for p in PATCH_PATHS:
            (tree / p).rename(stage / p)
        (stage / "PATCH.json").write_bytes((json.dumps(manifest, indent=2) + "\n").encode("utf-8"))
        out.mkdir(parents=True, exist_ok=True)
        archive = out / f"soar-patch-{sha[:12]}.tar.gz"
        with tarfile.open(archive, "w:gz") as tar:
            tar.add(stage, arcname=stage.name, filter=br.normalized_member)  # PERM-01
        digest = hashlib.sha256(archive.read_bytes()).hexdigest()
        (out / f"{archive.name}.sha256").write_bytes(f"{digest}  {archive.name}\n".encode("ascii"))
        print(json.dumps(manifest, indent=2))
        print(f"patch written: {archive} (sha256 {digest}, {archive.stat().st_size // 1024} KiB)")
    return 0


def main(argv: List[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=(__doc__ or "").split("\n\n")[0])
    ap.add_argument("commit")
    ap.add_argument("--out", default=str(br.REPO / "dist"))
    a = ap.parse_args(argv)
    return build_patch(a.commit, Path(a.out))


if __name__ == "__main__":
    sys.exit(main())
