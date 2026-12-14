"""Forensic image intake: identity, integrity, format detection, partitioning.

Images are never modified.  All access is read-only through Sleuth Kit tools.
The acquisition hash proves integrity of the *collected bytes*; it does not
prove that the original artifact was authentic before collection.
"""
from __future__ import annotations

import hashlib
import os
import subprocess
from pathlib import Path
from typing import Any, Optional

MAGIC = {
    b"EVF\x09\x0d\x0a\xff\x00": "E01",
    b"KDMV": "VMDK",
    b"COWD": "VMDK",
    b"QFI\xfb": "QCOW2",
}


def sha256_file(path: str | Path, chunk: int = 1024 * 1024) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(chunk), b""):
            h.update(block)
    return h.hexdigest()


def detect_format(path: str | Path) -> str:
    with open(path, "rb") as fh:
        head = fh.read(16)
    for magic, name in MAGIC.items():
        if head.startswith(magic):
            return name
    return "raw"


def _tool(name: str) -> Optional[str]:
    from shutil import which

    return which(name)


def inspect_image(path: str | Path, compute_hash: bool = True) -> dict[str, Any]:
    p = Path(path)
    if not p.exists() or not p.is_file():
        raise FileNotFoundError(f"image not found: {p}")
    stat = p.stat()
    info: dict[str, Any] = {
        "path": str(p.resolve()),
        "size_bytes": stat.st_size,
        "format": detect_format(p),
        "read_only": True,
        "sha256": sha256_file(p) if compute_hash else None,
        "tsk_available": _tool("mmls") is not None and _tool("fls") is not None,
        "partitions": [],
    }
    if info["tsk_available"] and info["format"] == "raw":
        try:
            info["partitions"] = list_partitions(p)
        except Exception as exc:  # pragma: no cover - tool dependent
            info["partition_error"] = str(exc)
    return info


def verify_image(path: str | Path, expected_sha256: Optional[str] = None) -> dict[str, Any]:
    info = inspect_image(path, compute_hash=True)
    actual = info["sha256"]
    info["expected_sha256"] = expected_sha256
    if expected_sha256 is None:
        info["verified"] = None
        info["status"] = "no-expected-hash"
    else:
        ok = actual.lower() == expected_sha256.lower()
        info["verified"] = ok
        info["status"] = "verified" if ok else "hash-mismatch"
    return info


def list_partitions(path: str | Path) -> list[dict[str, Any]]:
    """Parse ``mmls`` output into a list of partitions (512-byte sectors)."""
    mmls = _tool("mmls")
    if mmls is None:
        return []
    proc = subprocess.run(
        [mmls, str(path)], capture_output=True, text=True, timeout=120, check=False,
    )
    if proc.returncode != 0:
        # A raw volume image (ext4 without a partition table) has no partition
        # list; ``fls`` can still read it directly.  Treat this as "no
        # partitions" rather than a fatal error.
        return []
    parts: list[dict[str, Any]] = []
    for line in proc.stdout.splitlines():
        if ":" not in line:
            continue
        head, _, rest = line.partition(":")
        cols = rest.split()
        if len(cols) < 4:
            continue
        # Columns: slot-type, start, end, length, description...
        try:
            start = int(cols[1])
            end = int(cols[2])
            length = int(cols[3])
        except (ValueError, IndexError):
            continue
        if len(cols) >= 5:
            desc = " ".join(cols[4:])
        else:
            desc = ""
        if "Meta" in line or "unallocated" in desc.lower():
            continue
        parts.append({
            "slot": head.strip(),
            "start_sector": start,
            "end_sector": end,
            "length_sectors": length,
            "description": desc,
        })
    return parts


def first_data_offset_bytes(path: str | Path, sector_size: int = 512) -> int:
    """Return the byte offset of the main data partition, or 0 for a volume image.

    GPT cloud images commonly contain small BIOS/EFI/boot partitions before
    the large ext4 root filesystem.  Choosing the first partition therefore
    fails ("Cannot determine file system type" on a BIOS-boot area).  The
    largest partition is the root filesystem on the supported Ubuntu/Debian
    cloud layouts; volume images return offset 0.
    """
    parts = list_partitions(path)
    if not parts:
        return 0
    largest = max(parts, key=lambda p: p["length_sectors"])
    return largest["start_sector"] * sector_size
