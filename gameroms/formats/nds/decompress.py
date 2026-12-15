from __future__ import annotations

import struct

MAX_DECOMPRESSED_SIZE = 0x20000000


def mii_uncompress_backward(data: bytes) -> bytes:
    """Decompress NitroSDK backward LZ77 (BLZ / MI_UncompressBackward)."""
    if len(data) < 8:
        raise ValueError("data too short for BLZ decompression")

    extra = struct.unpack_from("<I", data, len(data) - 4)[0]
    total_size = len(data) + extra
    if total_size <= 0 or total_size > MAX_DECOMPRESSED_SIZE:
        raise ValueError(f"decompressed size out of range: 0x{total_size:x}")

    header_val = struct.unpack_from("<I", data, len(data) - 8)[0]
    header_size = (header_val >> 24) & 0xFF
    comp_len = header_val & 0x00FFFFFF

    if comp_len == 0:
        return data
    if header_size < 8 or comp_len > len(data) or header_size > comp_len:
        raise ValueError(
            f"invalid BLZ trailer: header_size={header_size} comp_len=0x{comp_len:x} data_len=0x{len(data):x}"
        )

    result = bytearray(total_size)
    result[: len(data)] = data

    stop_offset = len(data) - comp_len
    src_offset = len(data) - header_size
    dest_offset = total_size

    while src_offset > stop_offset:
        if src_offset <= 0:
            raise EOFError("source exhausted (flags)")
        flags = result[src_offset - 1]
        src_offset -= 1

        for _ in range(8):
            if (flags & 0x80) == 0:
                if src_offset <= 0:
                    raise EOFError("source exhausted (literal)")
                dest_offset -= 1
                src_offset -= 1
                if dest_offset < 0:
                    raise IndexError("destination offset negative")
                result[dest_offset] = result[src_offset]
            else:
                if src_offset < 2:
                    raise EOFError("source exhausted (lz params)")
                byte_a = result[src_offset - 1]
                byte_b = result[src_offset - 2]
                src_offset -= 2

                disp = (((byte_a & 0x0F) << 8) | byte_b) + 2
                length = ((byte_a >> 4) & 0x0F) + 3
                for _ in range(length):
                    if dest_offset <= 0:
                        raise IndexError("destination offset negative")
                    read_idx = dest_offset + disp
                    if read_idx >= total_size:
                        raise IndexError("lz77 read out of bounds")
                    result[dest_offset - 1] = result[read_idx]
                    dest_offset -= 1

            if src_offset <= stop_offset:
                return bytes(result)
            flags = (flags << 1) & 0xFF

    return bytes(result)
