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


def parse_boot2_path(text: str) -> str | None:
    """Return the normalized disc-relative main ELF path from PS2 SYSTEM.CNF."""
    boot = parse_system_cnf(text).get("BOOT2")
    if not boot:
        return None
    if ":" in boot:
        boot = boot.split(":", 1)[1]
    boot = boot.replace("\\", "/").lstrip("/")
    stem, sep, ver = boot.rpartition(";")
    if sep and ver.isdigit():
        boot = stem
    return boot or None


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


_SHT_DVP_OVLYTAB = 0x7FFFF420
_SHT_DVP_OVERLAY = 0x7FFFF421


def extract_vu_overlays_from_elf(elf_bytes: bytes) -> list[tuple[str, bytes]]:
    """Extract DVP VU0/VU1 overlays directly from a PS2 EE ELF32 file into PS2VU containers."""
    if len(elf_bytes) < 52 or elf_bytes[:6] != b"\x7fELF\x01\x01":
        return []
    e_phoff, e_shoff = struct.unpack_from("<II", elf_bytes, 28)
    e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHHHH", elf_bytes, 42)
    if e_shoff == 0 or e_shnum == 0 or e_shentsize < 40 or e_shoff + e_shnum * e_shentsize > len(elf_bytes):
        return []

    phdrs: list[tuple[int, int, int]] = []
    if e_phoff and e_phentsize >= 32 and e_phoff + e_phnum * e_phentsize <= len(elf_bytes):
        for i in range(e_phnum):
            p_type, p_offset, p_vaddr, _, p_filesz = struct.unpack_from("<IIIII", elf_bytes, e_phoff + i * e_phentsize)
            if p_type == 1 and p_filesz > 0:
                phdrs.append((p_vaddr, p_offset, p_filesz))

    def vaddr_to_foff(vaddr: int) -> int | None:
        for pv, po, pfsz in phdrs:
            if pv <= vaddr < pv + pfsz:
                return po + (vaddr - pv)
        return None

    shdrs = [
        struct.unpack_from("<IIIIIIIIII", elf_bytes, e_shoff + i * e_shentsize)
        for i in range(e_shnum)
    ]
    shstr = b""
    if e_shstrndx < len(shdrs):
        s_off, s_sz = shdrs[e_shstrndx][4], shdrs[e_shstrndx][5]
        if s_off + s_sz <= len(elf_bytes):
            shstr = elf_bytes[s_off : s_off + s_sz]

    def read_cstr(blob: bytes, off: int) -> str:
        if off >= len(blob):
            return ""
        end = blob.find(b"\x00", off)
        raw_s = blob[off:] if end < 0 else blob[off:end]
        return raw_s.decode("ascii", errors="replace")

    by_name: dict[str, tuple[int, ...]] = {}
    ovly_sh = None
    for sh in shdrs:
        sname = read_cstr(shstr, sh[0])
        if sname:
            by_name[sname] = sh
        if sname == ".DVP.ovlytab" or (ovly_sh is None and sh[1] == _SHT_DVP_OVLYTAB):
            ovly_sh = sh

    if ovly_sh is None:
        return []
    tab_off, tab_sz, tab_link = ovly_sh[4], ovly_sh[5], ovly_sh[6]
    if tab_sz < 12 or tab_off + tab_sz > len(elf_bytes):
        return []

    str_sh = by_name.get(".DVP.ovlystrtab")
    if str_sh is None and tab_link < len(shdrs):
        str_sh = shdrs[tab_link]
    ovly_str = b""
    if str_sh is not None and str_sh[4] + str_sh[5] <= len(elf_bytes):
        ovly_str = elf_bytes[str_sh[4] : str_sh[4] + str_sh[5]]

    vutext = by_name.get(".vutext")
    vutext_end = (vutext[3] + vutext[5]) if vutext is not None else 0

    raw_entries: list[dict[str, Any]] = []
    for i in range(tab_sz // 12):
        name_off, lma, vma = struct.unpack_from("<III", elf_bytes, tab_off + i * 12)
        if lma == 0:
            continue
        foff = vaddr_to_foff(lma)
        if foff is None:
            continue
        name = read_cstr(ovly_str, name_off) or f"vu_overlay_{i}"
        unit = 0 if "vu0" in name.lower() else 1
        raw_entries.append({"name": name, "lma": lma, "vma": vma, "foff": foff, "unit": unit})

    raw_entries.sort(key=lambda e: e["lma"])
    results: list[tuple[str, bytes]] = []
    for i, entry in enumerate(raw_entries):
        lma = entry["lma"]
        foff = entry["foff"]
        end_lma = raw_entries[i + 1]["lma"] if i + 1 < len(raw_entries) else (vutext_end if vutext_end > lma else 0)
        raw_span = max(0, end_lma - lma)
        max_span = raw_span & ~7

        exact_sz = 0
        osh = by_name.get(entry["name"])
        if osh is not None and osh[1] == _SHT_DVP_OVERLAY and osh[5] >= 8:
            exact_sz = osh[5] & ~7
        if exact_sz == 0 and 4 <= foff <= len(elf_bytes):
            tag = struct.unpack_from("<I", elf_bytes, foff - 4)[0]
            if ((tag >> 24) & 0x7F) == 0x4A:
                num = (tag >> 16) & 0xFF
                exact_sz = (num or 256) * 8

        if exact_sz > 0:
            size = min(exact_sz, max_span) if max_span > 0 else exact_sz
        elif raw_span >= 8:
            span = raw_span
            if i + 1 < len(raw_entries) and span > 4:
                nfoff = raw_entries[i + 1]["foff"]
                if 4 <= nfoff <= len(elf_bytes):
                    ntag = struct.unpack_from("<I", elf_bytes, nfoff - 4)[0]
                    if ((ntag >> 24) & 0x7F) == 0x4A:
                        span -= 4
            size = span & ~7
        else:
            continue

        unit = entry["unit"]
        vma = entry["vma"]
        max_mem = 0x1000 if unit == 0 else 0x4000
        if size < 8 or (vma & 7) != 0 or vma + size > max_mem or foff + size > len(elf_bytes):
            continue
        code = elf_bytes[foff : foff + size]
        results.append((entry["name"], pack_ps2vu(code, unit=unit, code_vma=vma)))
    return results
