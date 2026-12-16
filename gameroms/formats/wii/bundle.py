"""GCWIIEXE v1 multi-module bundle serializer (matches binja-wii-platform GcWiiExeBinaryView)."""

from __future__ import annotations

import struct
from dataclasses import dataclass

from .archives import SymbolEntry

MOD_DOL = 1
MOD_REL = 2
MOD_RSO = 3
MOD_SEL = 4
MOD_APPLOADER = 5


@dataclass(frozen=True)
class BundleModule:
    kind: int
    name: str
    data: bytes
    module_id: int = 0
    base_addr: int = 0


def build_gcwiiexe(
    modules: list[BundleModule],
    symbols: list[SymbolEntry] = (),
    *,
    is_wii: bool = False,
) -> bytes:
    """Serialize modules (DOL/REL/RSO/SEL/Apploader) + symbols into a GCWIIEXE v1 `.gcwii` bundle."""
    if not (1 <= len(modules) <= 4096):
        raise ValueError(f"GCWIIEXE module count out of bounds: {len(modules)} (expected 1..4096)")
    if len(symbols) > 1_000_000:
        raise ValueError(f"GCWIIEXE symbol count out of bounds: {len(symbols)} (max 1,000,000)")

    strtab = bytearray()

    def add_str(s: str) -> int:
        off = len(strtab)
        strtab.extend(s.encode("utf-8") + b"\x00")
        return off

    mod_name_offs = [add_str(m.name) for m in modules]
    sym_name_offs = [add_str(s.name) for s in symbols]

    hdr_size = 32
    mod_tbl_size = len(modules) * 24
    sym_tbl_size = len(symbols) * 16
    strtab_off = hdr_size + mod_tbl_size + sym_tbl_size
    payload_cursor = (strtab_off + len(strtab) + 15) & ~15

    payload_offs: list[int] = []
    for m in modules:
        payload_offs.append(payload_cursor)
        payload_cursor = (payload_cursor + len(m.data) + 15) & ~15
    if payload_cursor > 0xFFFFFFFF or len(strtab) > 0xFFFFFFFF:
        raise ValueError(f"GCWIIEXE bundle exceeds 32-bit offset space: 0x{payload_cursor:x}")

    out = bytearray(payload_cursor)
    struct.pack_into(
        ">8sIIIIII",
        out,
        0,
        b"GCWIIEXE",
        1,
        1 if is_wii else 0,
        len(modules),
        len(symbols),
        strtab_off,
        len(strtab),
    )

    pos = hdr_size
    for m, name_off, p_off in zip(modules, mod_name_offs, payload_offs):
        struct.pack_into(">IIIIII", out, pos, m.kind, name_off, p_off, len(m.data), m.base_addr, m.module_id)
        pos += 24

    for s, name_off in zip(symbols, sym_name_offs):
        struct.pack_into(">IIII", out, pos, s.addr, s.size, name_off, s.kind)
        pos += 16

    out[strtab_off : strtab_off + len(strtab)] = strtab

    for m, p_off in zip(modules, payload_offs):
        out[p_off : p_off + len(m.data)] = m.data

    return bytes(out)
