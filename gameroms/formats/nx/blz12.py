"""Switch KIP1 12-byte-footer Backward-LZ77 (BLZ12) decompressor."""

from __future__ import annotations

import struct

MAX_BLZ12_OUTPUT = 64 * 1024 * 1024


def blz12_decompress(data: bytes, *, max_out: int = MAX_BLZ12_OUTPUT) -> bytes:
    if len(data) < 12:
        raise ValueError("KIP1 BLZ12 data too short (< 12 bytes)")

    total = len(data)
    comp_size, init_size, addl_size = struct.unpack_from("<III", data, total - 12)
    if comp_size == 0:
        return bytes(data)
    if comp_size < 12 or comp_size > total:
        raise ValueError(f"invalid BLZ12 comp_size 0x{comp_size:X}")
    if init_size < 12 or init_size > comp_size:
        raise ValueError(f"invalid BLZ12 init_size 0x{init_size:X}")
    out_size = total + addl_size
    if out_size > max_out:
        raise ValueError(f"BLZ12 output size 0x{out_size:X} exceeds cap")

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
                    raise ValueError("BLZ12 literal out of bounds")
                src -= 1
                dst -= 1
                out[dst] = data[src]
            else:
                if src < src_min + 2:
                    raise ValueError("BLZ12 match out of bounds")
                src -= 1
                hi = data[src]
                src -= 1
                lo = data[src]
                length = ((hi >> 4) & 0x0F) + 3
                offset = (((hi & 0x0F) << 8) | lo) + 3
                if dst < dst_min + length:
                    raise ValueError("BLZ12 match underflow")
                for _ in range(length):
                    ref = dst - 1 + offset
                    if ref >= out_size:
                        raise ValueError("BLZ12 reference out of bounds")
                    out[dst - 1] = out[ref]
                    dst -= 1
            if src == src_min:
                break

    if dst != dst_min:
        raise ValueError("BLZ12 decompression ended prematurely")
    return bytes(out)
