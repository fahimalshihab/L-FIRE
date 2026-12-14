"""Read-only filesystem examination through The Sleuth Kit.

Nothing here mounts the evidence, and nothing writes to the source image.
``icat`` is used to stream file contents to a case output directory.
"""
from __future__ import annotations

import os
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Optional


@dataclass
class TskRun:
    returncode: int
    stdout: str
    stderr: str


def _run(args: list[str], timeout: int = 300) -> TskRun:
    proc = subprocess.run(args, capture_output=True, text=True, timeout=timeout, check=False)
    return TskRun(proc.returncode, proc.stdout, proc.stderr)


def bodyfile(image: str | Path, offset_bytes: int = 0) -> str:
    """Return ``fls -r -m /`` bodyfile output for the image/partition."""
    args = ["fls", "-r", "-m", "/"]
    if offset_bytes:
        args += ["-o", str(offset_bytes // 512)]
    args.append(str(image))
    r = _run(args)
    if r.returncode != 0:
        raise RuntimeError(r.stderr.strip() or "fls failed")
    return r.stdout


def list_paths(image: str | Path, offset_bytes: int = 0) -> list[str]:
    paths: list[str] = []
    for line in bodyfile(image, offset_bytes).splitlines():
        parts = line.split("|")
        if len(parts) >= 2:
            paths.append(parts[1])
    return paths


def is_safe_relative(path: str) -> bool:
    """Reject absolute paths and traversal components."""
    if path.startswith("/") or path.startswith("\\"):
        path = path.lstrip("/\\")
    p = Path(path)
    return not (p.is_absolute() or ".." in p.parts)


def icat(image: str | Path, inode: str, offset_bytes: int = 0,
         timeout: int = 300) -> bytes:
    """Extract a file by inode number (TSK ``icat`` takes an inode, not a path)."""
    if not str(inode).isdigit():
        raise ValueError(f"invalid inode: {inode!r}")
    args = ["icat"]
    if offset_bytes:
        args += ["-o", str(offset_bytes // 512)]
    args += [str(image), str(inode)]
    proc = subprocess.run(args, capture_output=True, timeout=timeout, check=False)
    if proc.returncode != 0:
        raise RuntimeError(proc.stderr.decode("utf-8", "replace").strip() or "icat failed")
    return proc.stdout


def extract_file(image: str | Path, fs_path: str, inode: str, output_dir: str | Path,
                 offset_bytes: int = 0) -> Path:
    rel = fs_path.lstrip("/")
    if not is_safe_relative(rel):
        raise ValueError(f"unsafe artifact path: {fs_path!r}")
    target = Path(output_dir) / rel
    target.parent.mkdir(parents=True, exist_ok=True)
    data = icat(image, inode, offset_bytes)
    target.write_bytes(data)
    return target


DEFAULT_ARTIFACT_GLOBS = (
    "/var/log/auth.log",
    "/var/log/auth.log.1",
    "/var/log/audit/audit.log",
    "/var/log/audit/audit.log.1",
    "/var/log/syslog",
    "/var/log/messages",
    "/var/log/remote/*",
    "/etc/passwd",
    "/etc/shadow",
    "/etc/sudoers",
    "/etc/sudoers.d/*",
    "/etc/crontab",
    "/etc/cron.d/*",
    "/etc/systemd/system/*",
    "/var/spool/cron/crontabs/*",
)


def _matches(path: str, patterns: Iterable[str]) -> bool:
    for pat in patterns:
        if pat.endswith("/*"):
            if path.startswith(pat[:-1]):
                return True
        elif path == pat:
            return True
    return False


def find_artifacts(image: str | Path, offset_bytes: int = 0,
                   patterns: Iterable[str] = DEFAULT_ARTIFACT_GLOBS) -> list[tuple[str, str]]:
    found: list[tuple[str, str]] = []
    for line in bodyfile(image, offset_bytes).splitlines():
        parts = line.split("|")
        if len(parts) < 3:
            continue
        name, inode = parts[1], parts[2]
        if _matches(name, patterns):
            found.append((name, inode))
    return found


def extract_artifacts(image: str | Path, output_dir: str | Path,
                      offset_bytes: int = 0,
                      patterns: Iterable[str] = DEFAULT_ARTIFACT_GLOBS) -> list[dict]:
    records: list[dict] = []
    from ..acquisition.image import sha256_file

    for fs_path, inode in find_artifacts(image, offset_bytes, patterns):
        try:
            target = extract_file(image, fs_path, inode, output_dir, offset_bytes)
        except Exception as exc:  # pragma: no cover - depends on image
            records.append({"path": fs_path, "status": "error", "error": str(exc)})
            continue
        records.append({
            "path": fs_path,
            "inode": inode,
            "output": str(target),
            "sha256": sha256_file(target),
            "status": "ok",
        })
    return records


def export_journal(directory: str | Path, output_file: str | Path,
                   timeout: int = 300) -> Optional[Path]:
    """Export an extracted journal directory to JSON using journalctl (read-only)."""
    from shutil import which

    if which("journalctl") is None:
        return None
    out = Path(output_file)
    with open(out, "w", encoding="utf-8") as fh:
        proc = subprocess.run(
            ["journalctl", f"--directory={directory}", "--output=json", "--no-pager"],
            stdout=fh, stderr=subprocess.PIPE, text=True, timeout=timeout, check=False,
        )
    if proc.returncode != 0:
        return None
    return out
