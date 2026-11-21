from __future__ import annotations

import struct


_HEADER = struct.Struct("<4siI")
_ENTRY = struct.Struct("<ii")


def function_starts(
    image: bytes, header_start: int, header_end: int, text_start: int, text_end: int
) -> list[int]:
    """Read AArch64 function starts from the MOD0 unwind search table."""
    if header_start == header_end:
        return []
    table_start = header_start + _HEADER.size
    if not 0 <= header_start < table_start <= header_end <= len(image):
        raise ValueError("unwind header outside image")

    encoding, frame_delta, count = _HEADER.unpack_from(image, header_start)
    # Version 1, pcrel sdata4 frame pointer, udata4 count, datarel sdata4 pairs.
    if encoding != b"\x01\x1b\x03\x3b":
        raise ValueError(f"unsupported unwind header encoding {encoding.hex()}")
    frame_start = header_start + 4 + frame_delta
    table_end = table_start + count * _ENTRY.size
    if table_end > header_end or not 0 <= frame_start <= len(image) - 4:
        raise ValueError("unwind table outside its bounds")

    text_start = max(text_start, 0)
    text_end = min(text_end, len(image))
    starts = []
    for start_delta, fde_delta in _ENTRY.iter_unpack(memoryview(image)[table_start:table_end]):
        start = header_start + start_delta
        if start % 4 or not text_start <= start <= text_end - 4:
            raise ValueError("unwind start outside aligned code")
        if not frame_start <= header_start + fde_delta <= len(image) - 4:
            raise ValueError("unwind record outside image")
        if starts and start < starts[-1]:
            raise ValueError("unordered unwind search table")
        if not starts or start != starts[-1]:
            starts.append(start)
    return starts
