"""Zero-JSON binary NXEXE v2 writer matching binja-armgame-platform/src/loader/nx_format.hpp."""

from __future__ import annotations

from dataclasses import dataclass
import re
import struct

NXEXE_MAGIC = b"NXEXE\x00\x00\x00"
NXEXE_VERSION = 2
NXEXE_HEADER_SIZE = 40
NXEXE_MODULE_ENTRY_SIZE = 96
NXEXE_SYMBOL_ENTRY_SIZE = 24

KIND_NSO = 1
KIND_NRO = 2
KIND_KIP = 3
KIND_NPDM = 4


@dataclass(frozen=True)
class NxBundleModule:
    kind: int
    name: str
    payload: bytes
    base_addr: int = 0
    text_off: int = 0
    text_size: int = 0
    rodata_off: int = 0
    rodata_size: int = 0
    data_off: int = 0
    data_size: int = 0
    bss_off: int = 0
    bss_size: int = 0
    mod0_off: int = 0
    flags: int = 0
    build_id: bytes = b"\x00" * 32


@dataclass(frozen=True)
class NxBundleSymbol:
    addr: int
    size: int
    name: str
    kind: int = 0  # 0=auto/func, 1=func, 2=data, 3=thumb_func
    mod_idx: int = 0


def _align16(n: int) -> int:
    return (n + 15) & ~15


def build_nxexe_v2(
    *,
    modules: list[NxBundleModule],
    is_aarch32: bool = False,
    explicit_arch: bool = False,
    base_addr: int = 0,
    symbols: list[NxBundleSymbol] | None = None,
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
        NXEXE_HEADER_SIZE
        + len(modules) * NXEXE_MODULE_ENTRY_SIZE
        + len(syms) * NXEXE_SYMBOL_ENTRY_SIZE
    )
    payload_cursor = _align16(strtab_off + len(strtab))
    payload_offs: list[int] = []
    for m in modules:
        payload_offs.append(payload_cursor)
        payload_cursor = _align16(payload_cursor + len(m.payload))

    out = bytearray(payload_cursor)
    hdr_flags = (1 if is_aarch32 else 0) | (2 if explicit_arch else 0)
    struct.pack_into(
        "<8sIIIIIIQ",
        out,
        0,
        NXEXE_MAGIC,
        NXEXE_VERSION,
        hdr_flags,
        len(modules),
        len(syms),
        strtab_off,
        len(strtab),
        base_addr & 0xFFFFFFFFFFFFFFFF,
    )

    for i, m in enumerate(modules):
        pos = NXEXE_HEADER_SIZE + i * NXEXE_MODULE_ENTRY_SIZE
        bid = (m.build_id + b"\x00" * 32)[:32]
        struct.pack_into(
            "<IIQ12I32s",
            out,
            pos,
            m.kind,
            mod_name_offs[i],
            m.base_addr & 0xFFFFFFFFFFFFFFFF,
            payload_offs[i],
            len(m.payload),
            m.text_off,
            m.text_size,
            m.rodata_off,
            m.rodata_size,
            m.data_off,
            m.data_size,
            m.bss_off,
            m.bss_size,
            m.mod0_off,
            m.flags,
            bid,
        )

    sym_base = NXEXE_HEADER_SIZE + len(modules) * NXEXE_MODULE_ENTRY_SIZE
    for i, s in enumerate(syms):
        pos = sym_base + i * NXEXE_SYMBOL_ENTRY_SIZE
        km = (s.kind & 0xFF) | ((s.mod_idx & 0xFFFFFF) << 8)
        struct.pack_into(
            "<QQII",
            out,
            pos,
            s.addr & 0xFFFFFFFFFFFFFFFF,
            s.size & 0xFFFFFFFFFFFFFFFF,
            sym_name_offs[i],
            km,
        )

    out[strtab_off : strtab_off + len(strtab)] = strtab
    for i, m in enumerate(modules):
        p = payload_offs[i]
        out[p : p + len(m.payload)] = m.payload

    return bytes(out)


_NX_ADDR_RE = re.compile(r"^(?:0x)?([0-9a-fA-F]{4,16})$")
_NX_SIZE_RE = re.compile(r"^(?:0x([0-9a-fA-F]+)|([0-9]+|[0-9a-fA-F]{2,}))$")
_NM_TYPE_CHARS = frozenset("TtWwDdBbRrAaCcVvUuNnSsGgIi?")
_SYM_NAME_RE = re.compile(r"^[A-Za-z_.$@?][^\s]*$")


def _nm_kind(ch: str) -> int:
    if ch in ("T", "t", "W", "w"):
        return 1
    if ch in ("D", "d", "B", "b", "R", "r", "C", "c", "S", "s", "G", "g"):
        return 2
    return 0


def parse_nx_symbol_map(text: str) -> list[NxBundleSymbol]:
    """Parse `<addr> <name>`, `<addr> <size> <name>`, `nm`, and `nm -S` symbol map files."""
    out: list[NxBundleSymbol] = []
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) < 2:
            continue
        m_addr = _NX_ADDR_RE.match(parts[0])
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
                m_sz = _NX_SIZE_RE.match(parts[1])
                if not m_sz:
                    continue
                size = int(m_sz.group(1) or m_sz.group(2), 16)
                name = parts[2]
        elif len(parts) == 4 and len(parts[2]) == 1 and parts[2] in _NM_TYPE_CHARS:
            m_sz = _NX_SIZE_RE.match(parts[1])
            if not m_sz:
                continue
            size = int(m_sz.group(1) or m_sz.group(2), 16)
            kind = _nm_kind(parts[2])
            name = parts[3]
        else:
            continue
        if not _SYM_NAME_RE.match(name):
            continue
        out.append(NxBundleSymbol(addr=addr, size=size, name=name, kind=kind))
    return out
