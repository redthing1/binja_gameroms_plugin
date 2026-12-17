"""Signed Switch MOD0 header parser (supports libnx LNY0..2 and Horizon 19.0+ extensions)."""

from __future__ import annotations

from dataclasses import dataclass
import struct


@dataclass(frozen=True)
class Mod0Info:
    mod0_off: int
    dynamic_off: int
    bss_start: int
    bss_end: int
    eh_frame_hdr_start: int
    eh_frame_hdr_end: int
    module_object: int
    lny_tag: str = ""
    lny_start: int = 0
    lny_end: int = 0


def parse_mod0(flat: bytes, mod0_off: int | None = None) -> Mod0Info | None:
    if len(flat) < 0x20:
        return None
    if mod0_off is None:
        mod0_off = struct.unpack_from("<I", flat, 4)[0]
    if mod0_off < 0 or mod0_off + 0x1C > len(flat):
        return None
    if flat[mod0_off : mod0_off + 4] != b"MOD0":
        return None

    # All MOD0 fields are signed 32-bit offsets relative to `mod0_off`!
    dyn_rel, bss_s_rel, bss_e_rel, eh_s_rel, eh_e_rel, modobj_rel = struct.unpack_from(
        "<6i", flat, mod0_off + 4
    )

    def _rel(delta: int) -> int:
        return (mod0_off + delta) if delta != 0 else 0

    lny_tag = ""
    lny_s = 0
    lny_e = 0
    if mod0_off + 0x28 <= len(flat):
        ext = flat[mod0_off + 0x1C : mod0_off + 0x20]
        if ext in (b"LNY0", b"LNY1", b"LNY2"):
            lny_tag = ext.decode("ascii")
            s_rel, e_rel = struct.unpack_from("<2i", flat, mod0_off + 0x20)
            lny_s = _rel(s_rel)
            lny_e = _rel(e_rel)

    return Mod0Info(
        mod0_off=mod0_off,
        dynamic_off=_rel(dyn_rel),
        bss_start=_rel(bss_s_rel),
        bss_end=_rel(bss_e_rel),
        eh_frame_hdr_start=_rel(eh_s_rel),
        eh_frame_hdr_end=_rel(eh_e_rel),
        module_object=_rel(modobj_rel),
        lny_tag=lny_tag,
        lny_start=lny_s,
        lny_end=lny_e,
    )


def detect_is_aarch32(flat: bytes, mod0: Mod0Info | None) -> bool:
    """Detect AArch32 vs AArch64 from .dynamic entries when NPDM/KIP flags are unavailable."""
    if mod0 is None or mod0.dynamic_off <= 0 or mod0.dynamic_off + 16 > len(flat):
        return False
    dyn_off = mod0.dynamic_off
    votes64 = 0
    votes32 = 0
    for i in range(64):
        pos = dyn_off + i * 16
        if pos + 16 > len(flat):
            break
        tag, val = struct.unpack_from("<QQ", flat, pos)
        if tag == 0:
            break
        if (tag >> 32) != 0:
            votes32 += 10
            break
        if tag == 11:  # DT_SYMENT
            if val == 24:
                votes64 += 20
            elif val == 16:
                votes32 += 20
        if tag == 9 and val == 24:
            votes64 += 15
        if tag == 19 and val == 8:
            votes32 += 15
        if tag <= 40 or (0x60000000 <= tag <= 0x7FFFFFFF):
            votes64 += 1
    for i in range(64):
        pos = dyn_off + i * 8
        if pos + 8 > len(flat):
            break
        tag, val = struct.unpack_from("<II", flat, pos)
        if tag == 0:
            break
        if tag == 11 and val == 16:
            votes32 += 20
        if tag == 19 and val == 8:
            votes32 += 15
    return votes32 > votes64
