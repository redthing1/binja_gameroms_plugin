"""Switch NSO0, NRO0, and KIP1 parsers producing flat decompressed module images."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import struct

from .blz12 import blz12_decompress
from .lz4 import decompress_block
from .mod0 import detect_is_aarch32, parse_mod0

_MAX_FLAT_SIZE = 512 * 1024 * 1024


@dataclass(frozen=True)
class ParsedNxModule:
    kind: int  # 1=NSO, 2=NRO, 3=KIP
    name: str
    flat: bytes
    text_off: int
    text_size: int
    rodata_off: int
    rodata_size: int
    data_off: int
    data_size: int
    bss_off: int
    bss_size: int
    mod0_off: int
    is_aarch32: bool
    flag_aligned_header: bool = False
    build_id: bytes = b"\x00" * 32
    zbic_warning: bool = False


def parse_nso0(data: bytes, name: str = "main", *, verify_hashes: bool = True) -> ParsedNxModule:
    if len(data) < 0x100 or data[:4] != b"NSO0":
        raise ValueError("not a valid NSO0 binary")
    flags = struct.unpack_from("<I", data, 0x0C)[0]
    zbic = bool(flags & 0x80)
    if zbic and (flags & 0x07):
        raise ValueError("NSO0 uses Switch 2 ZBIC compression (flags bit 7), which is not supported")

    text_foff, text_moff, text_sz, mod_name_off = struct.unpack_from("<4I", data, 0x10)
    ro_foff, ro_moff, ro_sz, mod_name_sz = struct.unpack_from("<4I", data, 0x20)
    da_foff, da_moff, da_sz, bss_sz = struct.unpack_from("<4I", data, 0x30)
    build_id = data[0x40:0x60]
    text_csz, ro_csz, da_csz = struct.unpack_from("<3I", data, 0x60)
    hashes = (data[0xA0:0xC0], data[0xC0:0xE0], data[0xE0:0x100])

    if not name and mod_name_off > 0 and mod_name_sz > 0 and mod_name_off + mod_name_sz <= len(data):
        name = data[mod_name_off : mod_name_off + mod_name_sz].split(b"\x00", 1)[0].decode("ascii", "replace")
    if not name:
        name = "main"

    segs: list[tuple[int, bytes]] = []
    specs = (
        (0, text_foff, text_moff, text_csz, text_sz),
        (1, ro_foff, ro_moff, ro_csz, ro_sz),
        (2, da_foff, da_moff, da_csz, da_sz),
    )
    for idx, foff, moff, csz, dsz in specs:
        if dsz == 0:
            segs.append((moff, b""))
            continue
        if dsz > _MAX_FLAT_SIZE or moff + dsz > _MAX_FLAT_SIZE:
            raise ValueError(f"NSO0 segment {idx} size 0x{dsz:X} exceeds 512 MiB limit")
        compressed = bool(flags & (1 << idx))
        src_len = csz if compressed else dsz
        if foff + src_len > len(data):
            raise ValueError(f"NSO0 segment {idx} exceeds file bounds")
        raw_seg = data[foff : foff + src_len]
        buf = decompress_block(raw_seg, dsz) if compressed else raw_seg
        if verify_hashes and bool(flags & (1 << (idx + 3))):
            if hashlib.sha256(buf).digest() != hashes[idx]:
                raise ValueError(f"NSO0 segment {idx} SHA-256 verification failed")
        segs.append((moff, buf))

    flat_end = max((moff + len(buf) for moff, buf in segs), default=0)
    if flat_end > _MAX_FLAT_SIZE:
        raise ValueError(f"NSO0 flat image size 0x{flat_end:X} exceeds 512 MiB limit")
    flat = bytearray(flat_end)
    for moff, buf in segs:
        if buf:
            flat[moff : moff + len(buf)] = buf

    flat_b = bytes(flat)
    mod0_off = (
        struct.unpack_from("<I", flat_b, text_moff + 4)[0]
        if text_moff + 8 <= len(flat_b)
        else 0
    )
    m0 = parse_mod0(flat_b, text_moff + mod0_off) if mod0_off else None
    is32 = detect_is_aarch32(flat_b, m0)
    bss_off = da_moff + da_sz
    if bss_sz == 0 and m0 is not None and m0.bss_end > m0.bss_start:
        bss_off = m0.bss_start
        bss_sz = m0.bss_end - m0.bss_start

    return ParsedNxModule(
        kind=1,
        name=name,
        flat=flat_b,
        text_off=text_moff,
        text_size=text_sz,
        rodata_off=ro_moff,
        rodata_size=ro_sz,
        data_off=da_moff,
        data_size=da_sz,
        bss_off=bss_off,
        bss_size=bss_sz,
        mod0_off=mod0_off,
        is_aarch32=is32,
        build_id=build_id,
        zbic_warning=zbic,
    )


def parse_nro0(data: bytes, name: str = "nro") -> ParsedNxModule:
    if len(data) < 0x80 or data[0x10:0x14] != b"NRO0":
        raise ValueError("not a valid NRO0 binary")
    mod0_off = struct.unpack_from("<I", data, 0x04)[0]
    aligned_hdr = bool(struct.unpack_from("<I", data, 0x08)[0] & 1)
    nro_size = struct.unpack_from("<I", data, 0x18)[0]
    if nro_size < 0x80 or nro_size > len(data):
        raise ValueError(f"invalid NRO0 size 0x{nro_size:X}")
    text_off, text_sz = struct.unpack_from("<II", data, 0x20)
    ro_off, ro_sz = struct.unpack_from("<II", data, 0x28)
    da_off, da_sz = struct.unpack_from("<II", data, 0x30)
    bss_sz = struct.unpack_from("<I", data, 0x38)[0]
    build_id = data[0x40:0x60]

    flat_b = bytes(data[:nro_size])  # trims trailing ASET bundle
    m0 = parse_mod0(flat_b, mod0_off)
    is32 = detect_is_aarch32(flat_b, m0)
    return ParsedNxModule(
        kind=2,
        name=name,
        flat=flat_b,
        text_off=text_off,
        text_size=text_sz,
        rodata_off=ro_off,
        rodata_size=ro_sz,
        data_off=da_off,
        data_size=da_sz,
        bss_off=da_off + da_sz,
        bss_size=bss_sz,
        mod0_off=mod0_off,
        is_aarch32=is32,
        flag_aligned_header=aligned_hdr,
        build_id=build_id,
    )


def parse_kip1(data: bytes, name: str = "") -> ParsedNxModule:
    if len(data) < 0x100 or data[:4] != b"KIP1":
        raise ValueError("not a valid KIP1 binary")
    hdr_name = data[0x04:0x10].split(b"\x00", 1)[0].decode("ascii", "replace")
    flags = data[0x1F]
    is_64 = bool(flags & 0x08)

    secs = [struct.unpack_from("<4I", data, 0x20 + i * 16) for i in range(4)]
    fpos = 0x100
    bufs: list[bytes] = []
    for i in range(3):
        moff, dsz, csz, _attr = secs[i]
        if dsz > _MAX_FLAT_SIZE or moff + dsz > _MAX_FLAT_SIZE:
            raise ValueError(f"KIP1 section {i} size 0x{dsz:X} exceeds 512 MiB limit")
        if csz > 0:
            if fpos + csz > len(data):
                raise ValueError(f"KIP1 section {i} truncated")
            raw = data[fpos : fpos + csz]
            fpos += csz
            buf = blz12_decompress(raw) if (flags & (1 << i)) else raw
            if len(buf) > _MAX_FLAT_SIZE or moff + len(buf) > _MAX_FLAT_SIZE:
                raise ValueError(f"KIP1 section {i} decompressed size exceeds 512 MiB limit")
        else:
            buf = b""
        if len(buf) < dsz:
            buf = buf + (b"\x00" * (dsz - len(buf)))
        bufs.append(buf)

    flat_end = max((secs[i][0] + len(bufs[i]) for i in range(3)), default=0)
    if flat_end > _MAX_FLAT_SIZE:
        raise ValueError(f"KIP1 flat image size 0x{flat_end:X} exceeds 512 MiB limit")
    flat = bytearray(flat_end)
    for i in range(3):
        if bufs[i]:
            flat[secs[i][0] : secs[i][0] + len(bufs[i])] = bufs[i]
    flat_b = bytes(flat)
    text_moff = secs[0][0]
    mod0_off = (
        struct.unpack_from("<I", flat_b, text_moff + 4)[0]
        if text_moff + 8 <= len(flat_b)
        else 0
    )
    bss_off = secs[3][0] if secs[3][0] else (secs[2][0] + len(bufs[2]))
    return ParsedNxModule(
        kind=3,
        name=name or hdr_name or "kip",
        flat=flat_b,
        text_off=secs[0][0],
        text_size=len(bufs[0]),
        rodata_off=secs[1][0],
        rodata_size=len(bufs[1]),
        data_off=secs[2][0],
        data_size=len(bufs[2]),
        bss_off=bss_off,
        bss_size=secs[3][1],
        mod0_off=mod0_off,
        is_aarch32=not is_64,
    )
