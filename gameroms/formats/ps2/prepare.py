"""Thin PS2 container and archive preparation helpers for binja-ps2psp-platform."""

from __future__ import annotations

from dataclasses import dataclass
import struct
from typing import Any

PS2VU_MAGIC = b"PS2VU\x00"
PS2VU_VERSION = 1


@dataclass(frozen=True)
class RomdirEntry:
    name: str
    offset: int
    size: int
    ext_info_size: int
    data: bytes


def parse_system_cnf(text: str) -> dict[str, str]:
    """Parse PS2 SYSTEM.CNF key=value entries (e.g. BOOT2, VER, VMODE)."""
    out: dict[str, str] = {}
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or "=" not in line:
            continue
        k, v = line.split("=", 1)
        out[k.strip().upper()] = v.strip()
    return out


def extract_romdir(img_bytes: bytes) -> list[RomdirEntry]:
    """Extract files from a PS2 IOPRP*.IMG ROMDIR archive."""
    reset_pos = -1
    search_from = 0
    while True:
        cand = img_bytes.find(b"RESET\x00\x00\x00\x00\x00", search_from)
        if cand < 0:
            return []
        if (cand & 0xF) == 0 and cand + 32 <= len(img_bytes):
            if img_bytes[cand + 16 : cand + 26] == b"ROMDIR\x00\x00\x00\x00":
                reset_pos = cand
                break
        search_from = cand + 1
    if reset_pos < 0:
        return []

    _, _, romdir_sz = struct.unpack_from("<10sHI", img_bytes, reset_pos + 16)
    dir_end = len(img_bytes)
    if romdir_sz >= 32 and (romdir_sz & 0xF) == 0:
        dir_end = min(dir_end, reset_pos + romdir_sz)

    raw_entries: list[tuple[str, int, int]] = []
    pos = reset_pos
    while pos + 16 <= dir_end:
        raw_name, ext_sz, file_sz = struct.unpack_from("<10sHI", img_bytes, pos)
        if raw_name == b"\x00" * 10 and ext_sz == 0 and file_sz == 0:
            break
        name = raw_name.split(b"\x00", 1)[0].decode("ascii", errors="replace")
        raw_entries.append((name, ext_sz, file_sz))
        pos += 16

    entries: list[RomdirEntry] = []
    data_off = 0
    for name, ext_sz, file_sz in raw_entries:
        end = min(len(img_bytes), data_off + file_sz)
        entries.append(
            RomdirEntry(
                name=name,
                offset=data_off,
                size=file_sz,
                ext_info_size=ext_sz,
                data=img_bytes[data_off:end] if file_sz > 0 else b"",
            )
        )
        # ROMDIR payloads are 16-byte aligned.
        data_off += (file_sz + 0xF) & ~0xF
    return entries


def pack_ps2vu(
    code: bytes,
    *,
    unit: int = 1,
    code_vma: int = 0,
    data: bytes = b"",
    flags: int = 0,
) -> bytes:
    """Wrap raw VU0/VU1 microcode in the 32-byte PS2VU container read by binja-ps2psp-platform."""
    if unit not in (0, 1):
        raise ValueError(f"unit must be 0 (VU0) or 1 (VU1), got {unit}")
    if not code or (len(code) & 7) != 0:
        raise ValueError("VU microcode size must be a non-zero multiple of 8 bytes")
    if (code_vma & 7) != 0:
        raise ValueError("VU code_vma must be 8-byte aligned")
    header = PS2VU_MAGIC + struct.pack(
        "<HIIIIII",
        PS2VU_VERSION,
        unit,
        flags,
        code_vma,
        len(code),
        len(data),
        0,
    )
    return header + code + data


def extract_vu_overlays_from_bv(bv: Any) -> list[tuple[str, bytes]]:
    """Build PS2VU containers from ps2psp.vu_overlays metadata on an opened PS2 EE BinaryView."""
    try:
        overlays = bv.query_metadata("ps2psp.vu_overlays")
    except KeyError:
        return []
    if not overlays:
        return []
    raw = bv.parent_view
    results: list[tuple[str, bytes]] = []
    for ov in overlays:
        size = int(ov.get("size", 0))
        foff = int(ov.get("file_offset", 0))
        lma = int(ov.get("lma", 0))
        vma = int(ov.get("vma", 0))
        unit = int(ov.get("unit", 1))
        name = str(ov.get("name", f"vu_overlay_{len(results)}"))
        if unit not in (0, 1) or size < 8 or (size & 7) != 0 or (vma & 7) != 0:
            continue
        code = raw.read(foff, size) if (raw is not None and foff > 0) else b""
        if len(code) != size and lma > 0:
            code = bv.read(lma, size)
        if len(code) != size:
            continue
        results.append((name, pack_ps2vu(code, unit=unit, code_vma=vma)))
    return results
