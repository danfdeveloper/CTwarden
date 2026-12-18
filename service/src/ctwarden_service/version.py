"""Which code a run used, so its results can be traced back to it."""

from __future__ import annotations

import importlib.metadata
import platform
import subprocess
from pathlib import Path


# Run git in the folder this file is in (the source tree, with an editable
# install). Returns its output, or None if git or the repository is missing.
def _git(*args: str) -> str | None:
    try:
        return subprocess.run(["git", "-C", str(Path(__file__).resolve().parent), *args], capture_output=True,
                              text=True, timeout=10, check=True).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return None


# The code this process runs: the git commit of the source tree, the files
# changed since that commit (if any, the commit alone does not describe the
# code), the Python version, and every installed package's version (what
# pip freeze would list).
def code_version() -> dict:
    commit = _git("rev-parse", "HEAD")
    status = _git("status", "--porcelain") if commit else None
    packages = {}
    for dist in importlib.metadata.distributions():
        name = dist.metadata["Name"]
        if name:
            packages[name] = dist.version
    return {
        "git_commit": commit,
        "git_changes": None if status is None else bool(status),
        "git_changed_files": [] if not status else status.splitlines()[:100],
        "python": platform.python_version(),
        "packages": dict(sorted(packages.items(), key=lambda kv: kv[0].lower())),
    }


# A short label for a run's code, e.g. 1a2b3c4d5e or 1a2b3c4d5e+changes.
def code_label(code: dict | None) -> str:
    commit = (code or {}).get("git_commit")
    if not commit:
        return "unknown"
    return commit[:10] + ("+changes" if code.get("git_changes") else "")
