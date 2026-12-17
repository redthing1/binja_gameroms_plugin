"""Zero-JSON binary CXIEXE v2 writer matching binja-armgame-platform/src/loader/ctr_format.hpp."""

from __future__ import annotations

from dataclasses import dataclass
import re
import struct

CXIEXE_MAGIC = b"CXIEXE\x00\x00"
CXIEXE_VERSION = 2
CXIEXE_HEADER_SIZE = 40
CXIEXE_MODULE_ENTRY_SIZE = 48
CXIEXE_SYMBOL_ENTRY_SIZE = 16

KIND_CODE = 1
KIND_EXHEADER = 2
KIND_CRS = 3
KIND_CRO = 4


@dataclass(frozen=True)
class CxiBundleModule:
    kind: int
    name: str
    payload: bytes
    text_addr: int = 0
    text_size: int = 0
    rodata_addr: int = 0
    rodata_size: int = 0
    data_addr: int = 0
    data_size: int = 0
    bss_size: int = 0
    flags: int = 0


@dataclass(frozen=True)
class CxiBundleSymbol:
    addr: int
    size: int
    name: str
    kind: int = 0  # 0=auto/func, 1=func, 2=data, 3=thumb_func


def _align16(n: int) -> int:
    return (n + 15) & ~15


def build_cxiexe_v2(
    *,
    program_id: int,
    modules: list[CxiBundleModule],
    symbols: list[CxiBundleSymbol] | None = None,
    flags: int = 0,
) -> bytes:
    syms = symbols or []
    strtab = bytearray(b"\x00")
    str_cache: dict[str, int] = {"": 0}

    def intern(s: str) -> int:
        if s in str_cache:
            return str_cache[s]
        off = len(strtab)
        strtab.extend(s.encode("utf-8") + b"\x00")
        str_cache[s] = off
        return off

    mod_name_offs = [intern(m.name) for m in modules]
    sym_name_offs = [intern(s.name) for s in syms]

    strtab_off = (
        CXIEXE_HEADER_SIZE
        + len(modules) * CXIEXE_MODULE_ENTRY_SIZE
        + len(syms) * CXIEXE_SYMBOL_ENTRY_SIZE
    )
    payload_cursor = _align16(strtab_off + len(strtab))
    payload_offs: list[int] = []
    for m in modules:
        payload_offs.append(payload_cursor)
        payload_cursor = _align16(payload_cursor + len(m.payload))

    out = bytearray(payload_cursor)
    struct.pack_into(
        "<8sIIIIIIQ",
        out,
        0,
        CXIEXE_MAGIC,
        CXIEXE_VERSION,
        flags,
        len(modules),
        len(syms),
        strtab_off,
        len(strtab),
        program_id & 0xFFFFFFFFFFFFFFFF,
    )

    for i, m in enumerate(modules):
        pos = CXIEXE_HEADER_SIZE + i * CXIEXE_MODULE_ENTRY_SIZE
        struct.pack_into(
            "<12I",
            out,
            pos,
            m.kind,
            mod_name_offs[i],
            payload_offs[i],
            len(m.payload),
            m.text_addr,
            m.text_size,
            m.rodata_addr,
            m.rodata_size,
            m.data_addr,
            m.data_size,
            m.bss_size,
            m.flags,
        )

    sym_base = CXIEXE_HEADER_SIZE + len(modules) * CXIEXE_MODULE_ENTRY_SIZE
    for i, s in enumerate(syms):
        pos = sym_base + i * CXIEXE_SYMBOL_ENTRY_SIZE
        struct.pack_into("<4I", out, pos, s.addr & 0xFFFFFFFF, s.size & 0xFFFFFFFF, sym_name_offs[i], s.kind)

    out[strtab_off : strtab_off + len(strtab)] = strtab
    for i, m in enumerate(modules):
        p = payload_offs[i]
        out[p : p + len(m.payload)] = m.payload

    return bytes(out)


_HEX_ADDR_RE = re.compile(r"^(?:0x)?([0-9a-fA-F]{6,8})$")
_HEX_SIZE_RE = re.compile(r"^(?:0x([0-9a-fA-F]+)|([0-9]+|[0-9a-fA-F]{2,}))$")
_NM_TYPE_CHARS = frozenset("TtWwDdBbRrAaCcVvUuNnSsGgIi?")
_SYM_NAME_RE = re.compile(r"^[A-Za-z_.$@?][^\s]*$")


def _nm_kind(ch: str) -> int:
    if ch in ("T", "t", "W", "w"):
        return 1
    if ch in ("D", "d", "B", "b", "R", "r", "C", "c", "S", "s", "G", "g"):
        return 2
    return 0


def parse_ctr_symbol_map(text: str) -> list[CxiBundleSymbol]:
    """Parse `<addr> <name>`, `<addr> <size> <name>`, `nm`, and `nm -S` symbol map files."""
    out: list[CxiBundleSymbol] = []
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) < 2:
            continue
        m_addr = _HEX_ADDR_RE.match(parts[0])
        if not m_addr:
            continue
        addr = int(m_addr.group(1), 16)
        size = 0
        kind = 0
        if len(parts) == 2:
            name = parts[1]
        elif len(parts) == 3:
            if len(parts[1]) == 1 and parts[1] in _NM_TYPE_CHARS:
                kind = _nm_kind(parts[1])
                name = parts[2]
            else:
                m_sz = _HEX_SIZE_RE.match(parts[1])
                if not m_sz:
                    continue
                size = int(m_sz.group(1) or m_sz.group(2), 16)
                name = parts[2]
        elif len(parts) == 4 and len(parts[2]) == 1 and parts[2] in _NM_TYPE_CHARS:
            m_sz = _HEX_SIZE_RE.match(parts[1])
            if not m_sz:
                continue
            size = int(m_sz.group(1) or m_sz.group(2), 16)
            kind = _nm_kind(parts[2])
            name = parts[3]
        else:
            continue
        if not _SYM_NAME_RE.match(name):
            continue
        out.append(CxiBundleSymbol(addr=addr, size=size, name=name, kind=kind))
    return out
