"""Hardened 3DS / NDS 8-byte-footer Backward-LZ77 (BLZ) decompressor."""

from __future__ import annotations

import struct

MAX_BLZ_OUTPUT = 64 * 1024 * 1024  # 64 MiB safety cap


def lzss_decompress(data: bytes, *, max_out: int = MAX_BLZ_OUTPUT) -> bytes:
    if len(data) < 8:
        raise ValueError("BLZ data too short (< 8 bytes)")

    total = len(data)
    top_and_bottom, extra = struct.unpack_from("<II", data, total - 8)
    comp_size = top_and_bottom & 0x00FFFFFF
    init_size = (top_and_bottom >> 24) & 0xFF

    if comp_size == 0:
        return bytes(data)
    if comp_size < 8 or comp_size > total:
        raise ValueError(f"invalid BLZ comp_size 0x{comp_size:X} for input 0x{total:X}")
    if init_size < 8 or init_size > comp_size:
        raise ValueError(f"invalid BLZ init_size 0x{init_size:X}")
    out_size = total + extra
    if out_size > max_out:
        raise ValueError(f"BLZ output size 0x{out_size:X} exceeds limit 0x{max_out:X}")

    prefix_len = total - comp_size
    out = bytearray(out_size)
    if prefix_len:
        out[:prefix_len] = data[:prefix_len]

    src = total - init_size
    dst = out_size
    src_min = prefix_len
    dst_min = prefix_len

    while src > src_min and dst > dst_min:
        src -= 1
        flags = data[src]
        for bit in range(8):
            if dst <= dst_min:
                break
            if (flags & (0x80 >> bit)) == 0:
                if src <= src_min:
                    raise ValueError("BLZ literal read out of bounds")
                src -= 1
                dst -= 1
                out[dst] = data[src]
            else:
                if src < src_min + 2:
                    raise ValueError("BLZ match descriptor out of bounds")
                src -= 1
                hi = data[src]
                src -= 1
                lo = data[src]
                length = ((hi >> 4) & 0x0F) + 3
                disp = ((hi & 0x0F) << 8) | lo
                offset = disp + 3
                if dst < dst_min + length:
                    raise ValueError("BLZ match writes past start of buffer")
                for _ in range(length):
                    ref = dst - 1 + offset
                    if ref >= out_size:
                        raise ValueError("BLZ match reference out of bounds")
                    out[dst - 1] = out[ref]
                    dst -= 1
            if src == src_min:
                break

    if dst != dst_min:
        raise ValueError(f"BLZ decompression ended prematurely ({dst - dst_min} bytes remaining)")
    return bytes(out)
