"""
Release builder (scripts/release/build_release.py): builds only from a git commit and refuses trees that cannot run.
Read-only on the repository (git rev-parse / git archive into a temp dir); no archive is written when a gate fails.
"""

from __future__ import annotations

import importlib.util
import shutil
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
pytestmark = pytest.mark.skipif(shutil.which("git") is None, reason="git not available")


def _mod():
    spec = importlib.util.spec_from_file_location("build_release", ROOT / "scripts/release/build_release.py")
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def test_unknown_commit_rejected():
    with pytest.raises(SystemExit):
        _mod().resolve_commit("0000000000000000000000000000000000000000")


def test_invalid_reference_rejected():
    with pytest.raises(SystemExit):
        _mod().resolve_commit("HEAD; rm -rf /")


def test_current_head_fails_gate_without_writing_archive(tmp_path, capsys):
    """A-01 is open: HEAD lacks untracked runtime files, so the gate must fail and list them."""
    m = _mod()
    rc = m.build("HEAD", tmp_path / "dist", skip_import_check=True)
    out = capsys.readouterr().out
    assert rc == 1 and not (tmp_path / "dist").exists()
    assert "missing_runtime_files" in out and "soar/worker.py" in out


def test_gate_helpers_on_working_tree():
    m = _mod()
    assert m.missing_runtime_files(ROOT) == []
    assert m.alembic_heads(ROOT) == ["d3f5a7b9c1e2"]
