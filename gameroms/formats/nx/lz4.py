"""Raw LZ4 block decompressor for Switch NSO0 segments (uses lz4.block when available, fast pure-Python fallback)."""

from __future__ import annotations


class Lz4DecompressionError(RuntimeError):
    pass


def _read_ext_len(src: bytes, pos: int, base: int) -> tuple[int, int]:
    total = base
    if base != 15:
        return total, pos
    n = len(src)
    while True:
        if pos >= n:
            raise Lz4DecompressionError("truncated LZ4 extended length")
        b = src[pos]
        pos += 1
        total += b
        if b != 255:
            break
    return total, pos


def decompress_block(src: bytes, out_size: int) -> bytes:
    if out_size == 0:
        return b""
    try:
        import lz4.block  # type: ignore[import-not-found]
    except ImportError:
        lz4 = None  # type: ignore[assignment]

    if lz4 is not None:
        try:
            out = lz4.block.decompress(src, uncompressed_size=out_size)
        except Exception as exc:
            raise Lz4DecompressionError(f"LZ4 block decompression failed: {exc}") from exc
        if len(out) != out_size:
            raise Lz4DecompressionError(f"LZ4 output mismatch: got 0x{len(out):X}, expected 0x{out_size:X}")
        return bytes(out)

    dst = bytearray(out_size)
    n = len(src)
    si = 0
    di = 0

    while si < n:
        token = src[si]
        si += 1

        lit_len, si = _read_ext_len(src, si, token >> 4)
        if si + lit_len > n or di + lit_len > out_size:
            raise Lz4DecompressionError("LZ4 literal out of bounds")
        if lit_len:
            dst[di : di + lit_len] = src[si : si + lit_len]
            si += lit_len
            di += lit_len
        if si >= n:
            break

        if si + 2 > n:
            raise Lz4DecompressionError("LZ4 missing match offset")
        offset = src[si] | (src[si + 1] << 8)
        si += 2
        if offset == 0 or offset > di:
            raise Lz4DecompressionError(f"invalid LZ4 match offset {offset}")

        match_len, si = _read_ext_len(src, si, token & 0x0F)
        match_len += 4
        if di + match_len > out_size:
            raise Lz4DecompressionError("LZ4 match exceeds output size")

        if offset >= match_len:
            dst[di : di + match_len] = dst[di - offset : di - offset + match_len]
        else:
            # Overlapping RLE copy via doubling slice bursts
            src_pos = di - offset
            copied = 0
            while copied < match_len:
                step = min(offset, match_len - copied)
                dst[di + copied : di + copied + step] = dst[src_pos : src_pos + step]
                copied += step
                offset = min(offset * 2, match_len)
        di += match_len

    if di != out_size:
        raise Lz4DecompressionError(f"LZ4 output mismatch: got 0x{di:X}, expected 0x{out_size:X}")
    return bytes(dst)
