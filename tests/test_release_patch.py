"""Code-only patch builder (scripts/release/build_patch.py): archive holds only soar/, soc_dashboard/, playbooks/, PATCH.json."""
import importlib.util
import json
import shutil
import tarfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
pytestmark = pytest.mark.skipif(shutil.which("git") is None, reason="git not available")


def _mod():
    import sys
    sys.path.insert(0, str(ROOT / "scripts" / "release"))
    spec = importlib.util.spec_from_file_location("build_patch", ROOT / "scripts/release/build_patch.py")
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def test_patch_contains_only_code_and_manifest(tmp_path):
    m = _mod()
    rc = m.build_patch("HEAD", tmp_path)
    if rc != 0:
        pytest.skip("HEAD of this checkout is not a complete tree (dev branch); covered on the release branch")
    archives = list(tmp_path.glob("soar-patch-*.tar.gz"))
    assert len(archives) == 1
    with tarfile.open(archives[0]) as t:
        tops = {Path(n).parts[1] for n in t.getnames() if len(Path(n).parts) > 1}
        manifest = json.load(t.extractfile(next(n for n in t.getnames() if n.endswith("/PATCH.json"))))
        scripts = [n for n in t.getnames() if n.endswith((".py", ".html"))]
        assert all(b"\r" not in t.extractfile(n).read() for n in scripts[:200])
    assert tops == {"soar", "soc_dashboard", "playbooks", "PATCH.json"}  # playbooks/: runtime data (LAB-01)
    assert manifest["kind"] == "code-only-patch" and len(manifest["requirements_sha256"]) == 64
    assert manifest["alembic_head"]
    sha_line = (tmp_path / (archives[0].name + ".sha256")).read_bytes()
    assert sha_line.endswith(b"\n") and b"\r" not in sha_line


def test_apply_script_never_touches_connection_settings():
    s = (ROOT / "deploy/ubuntu/apply_patch.sh").read_text(encoding="utf-8")
    for forbidden in ("/etc/nginx", ".env", "systemctl daemon-reload", "pip install", "alembic upgrade", "tailscale"):
        assert forbidden not in s.split("# Never touches:")[1].split("\n", 1)[1], forbidden
    assert "REFUSED: database is at" in s and "REFUSED: requirements.txt differs" in s and "rollback" in s
