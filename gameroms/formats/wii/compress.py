"""Decompressors for GameCube / Wii archives and disc containers (Yaz0, Yay0, LZ10/11, Zstd, RVZ)."""

from __future__ import annotations

import bz2
import ctypes
import ctypes.util
import hashlib
import io
import lzma
import struct
import subprocess
import threading
import zlib
from functools import lru_cache


def decompress_yaz0(data: bytes | memoryview) -> bytes:
    """Decompress Nintendo Yaz0 ('Yaz0') stream."""
    mv = memoryview(data)
    if len(mv) < 16 or mv[:4] != b"Yaz0":
        raise ValueError("not a Yaz0 stream")
    uncomp_size = struct.unpack_from(">I", mv, 4)[0]
    if uncomp_size > 256 * 1024 * 1024:
        raise ValueError(f"Yaz0 output size out of bounds: {uncomp_size}")

    out = bytearray(uncomp_size)
    src = 16
    dst = 0
    src_len = len(mv)
    code = 0
    bits = 0

    while dst < uncomp_size:
        if bits == 0:
            if src >= src_len:
                raise ValueError("truncated Yaz0 stream")
            code = mv[src]
            src += 1
            bits = 8
        if code & 0x80:
            if src >= src_len:
                raise ValueError("truncated Yaz0 literal")
            out[dst] = mv[src]
            src += 1
            dst += 1
        else:
            if src + 2 > src_len:
                raise ValueError("truncated Yaz0 backreference")
            b1 = mv[src]
            b2 = mv[src + 1]
            src += 2
            dist = (((b1 & 0x0F) << 8) | b2) + 1
            if dist > dst:
                raise ValueError("Yaz0 backreference precedes output start")
            n = b1 >> 4
            if n == 0:
                if src >= src_len:
                    raise ValueError("truncated Yaz0 extended length")
                length = mv[src] + 0x12
                src += 1
            else:
                length = n + 2
            if dst + length > uncomp_size:
                length = uncomp_size - dst
            if dist >= length:
                out[dst : dst + length] = out[dst - dist : dst - dist + length]
                dst += length
            elif dist == 1:
                out[dst : dst + length] = bytes((out[dst - 1],)) * length
                dst += length
            else:
                for _ in range(length):
                    out[dst] = out[dst - dist]
                    dst += 1
        code = (code << 1) & 0xFF
        bits -= 1

    return bytes(out)


def decompress_yay0(data: bytes | memoryview) -> bytes:
    """Decompress Nintendo Yay0 ('Yay0') stream."""
    mv = memoryview(data)
    if len(mv) < 16 or mv[:4] != b"Yay0":
        raise ValueError("not a Yay0 stream")
    uncomp_size, link_off, chunk_off = struct.unpack_from(">III", mv, 4)
    if (
        uncomp_size > 256 * 1024 * 1024
        or link_off < 16
        or chunk_off < 16
        or link_off > len(mv)
        or chunk_off > len(mv)
    ):
        raise ValueError("invalid Yay0 header")

    out = bytearray(uncomp_size)
    mask_pos = 16
    link_pos = link_off
    chunk_pos = chunk_off
    dst = 0
    mask = 0
    bits = 0

    while dst < uncomp_size:
        if bits == 0:
            if mask_pos + 4 > len(mv):
                raise ValueError("truncated Yay0 mask table")
            mask = struct.unpack_from(">I", mv, mask_pos)[0]
            mask_pos += 4
            bits = 32
        if mask & 0x80000000:
            if chunk_pos >= len(mv):
                raise ValueError("truncated Yay0 chunk literal")
            out[dst] = mv[chunk_pos]
            chunk_pos += 1
            dst += 1
        else:
            if link_pos + 2 > len(mv):
                raise ValueError("truncated Yay0 backreference")
            pair = struct.unpack_from(">H", mv, link_pos)[0]
            link_pos += 2
            dist = (pair & 0x0FFF) + 1
            if dist > dst:
                raise ValueError("Yay0 backreference precedes output start")
            n = pair >> 12
            if n == 0:
                if chunk_pos >= len(mv):
                    raise ValueError("truncated Yay0 extended length")
                length = mv[chunk_pos] + 0x12
                chunk_pos += 1
            else:
                length = n + 2
            if dst + length > uncomp_size:
                length = uncomp_size - dst
            if dist >= length:
                out[dst : dst + length] = out[dst - dist : dst - dist + length]
                dst += length
            elif dist == 1:
                out[dst : dst + length] = bytes((out[dst - 1],)) * length
                dst += length
            else:
                for _ in range(length):
                    out[dst] = out[dst - dist]
                    dst += 1
        mask = (mask << 1) & 0xFFFFFFFF
        bits -= 1

    return bytes(out)


def decompress_lz77(data: bytes | memoryview) -> bytes:
    """Decompress Nintendo LZ10 (0x10) or LZ11 (0x11) stream (with optional 'LZ77' 4-byte prefix)."""
    mv = memoryview(data)
    off = 4 if len(mv) >= 8 and mv[:4] == b"LZ77" else 0
    if len(mv) - off < 4:
        raise ValueError("truncated LZ77 header")
    tag = mv[off]
    if tag not in (0x10, 0x11):
        raise ValueError(f"unsupported LZ77 tag: 0x{tag:02x}")
    uncomp_size = mv[off + 1] | (mv[off + 2] << 8) | (mv[off + 3] << 16)
    src = off + 4
    if tag == 0x11 and uncomp_size == 0:
        if src + 4 > len(mv):
            raise ValueError("truncated LZ11 extended size")
        uncomp_size = struct.unpack_from("<I", mv, src)[0]
        src += 4
    if uncomp_size > 256 * 1024 * 1024:
        raise ValueError(f"LZ77 output size out of bounds: {uncomp_size}")

    out = bytearray(uncomp_size)
    dst = 0
    src_len = len(mv)

    while dst < uncomp_size:
        if src >= src_len:
            raise ValueError("truncated LZ77 flags")
        flags = mv[src]
        src += 1
        for bit in range(8):
            if dst >= uncomp_size:
                break
            if (flags & (0x80 >> bit)) == 0:
                if src >= src_len:
                    raise ValueError("truncated LZ77 literal")
                out[dst] = mv[src]
                src += 1
                dst += 1
            elif tag == 0x10:
                if src + 2 > src_len:
                    raise ValueError("truncated LZ10 backreference")
                b1, b2 = mv[src], mv[src + 1]
                src += 2
                length = (b1 >> 4) + 3
                dist = (((b1 & 0x0F) << 8) | b2) + 1
                if dist > dst:
                    raise ValueError("LZ10 backreference precedes output start")
                length = min(length, uncomp_size - dst)
                for _ in range(length):
                    out[dst] = out[dst - dist]
                    dst += 1
            else:
                if src + 2 > src_len:
                    raise ValueError("truncated LZ11 backreference")
                b1 = mv[src]
                ind = b1 >> 4
                if ind == 0:
                    if src + 3 > src_len:
                        raise ValueError("truncated LZ11 ind=0")
                    b2, b3 = mv[src + 1], mv[src + 2]
                    src += 3
                    length = (((b1 & 0x0F) << 4) | (b2 >> 4)) + 0x11
                    dist = (((b2 & 0x0F) << 8) | b3) + 1
                elif ind == 1:
                    if src + 4 > src_len:
                        raise ValueError("truncated LZ11 ind=1")
                    b2, b3, b4 = mv[src + 1], mv[src + 2], mv[src + 3]
                    src += 4
                    length = (((b1 & 0x0F) << 12) | (b2 << 4) | (b3 >> 4)) + 0x111
                    dist = (((b3 & 0x0F) << 8) | b4) + 1
                else:
                    b2 = mv[src + 1]
                    src += 2
                    length = ind + 1
                    dist = (((b1 & 0x0F) << 8) | b2) + 1
                if dist > dst:
                    raise ValueError("LZ11 backreference precedes output start")
                length = min(length, uncomp_size - dst)
                for _ in range(length):
                    out[dst] = out[dst - dist]
                    dst += 1

    return bytes(out)


def maybe_decompress(data: bytes) -> tuple[bytes, str | None]:
    """Unwrap Yaz0, Yay0, or explicit 'LZ77' wrapper if present."""
    if len(data) >= 16 and data[:4] == b"Yaz0":
        return decompress_yaz0(data), "yaz0"
    if len(data) >= 16 and data[:4] == b"Yay0":
        return decompress_yay0(data), "yay0"
    if len(data) >= 8 and data[:4] == b"LZ77" and data[4] in (0x10, 0x11):
        return decompress_lz77(data), "lz77"
    return data, None


_ZSTD_CONTENTSIZE_UNKNOWN = (1 << 64) - 1
_ZSTD_CONTENTSIZE_ERROR = (1 << 64) - 2


class _ZstdInBuffer(ctypes.Structure):
    _fields_ = [("src", ctypes.c_void_p), ("size", ctypes.c_size_t), ("pos", ctypes.c_size_t)]


class _ZstdOutBuffer(ctypes.Structure):
    _fields_ = [("dst", ctypes.c_void_p), ("size", ctypes.c_size_t), ("pos", ctypes.c_size_t)]


@lru_cache(maxsize=1)
def _load_libzstd():
    """Load libzstd via ctypes if available on the host (zero pip dependencies!)."""
    candidates = [ctypes.util.find_library("zstd"), "libzstd.so.1", "libzstd.so", "libzstd.dylib"]
    for name in candidates:
        if not name:
            continue
        try:
            lib = ctypes.CDLL(name)
            lib.ZSTD_isError.argtypes = [ctypes.c_size_t]
            lib.ZSTD_isError.restype = ctypes.c_uint
            lib.ZSTD_getErrorName.argtypes = [ctypes.c_size_t]
            lib.ZSTD_getErrorName.restype = ctypes.c_char_p
            lib.ZSTD_getFrameContentSize.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
            lib.ZSTD_getFrameContentSize.restype = ctypes.c_ulonglong
            lib.ZSTD_createDStream.argtypes = []
            lib.ZSTD_createDStream.restype = ctypes.c_void_p
            lib.ZSTD_freeDStream.argtypes = [ctypes.c_void_p]
            lib.ZSTD_freeDStream.restype = ctypes.c_size_t
            lib.ZSTD_initDStream.argtypes = [ctypes.c_void_p]
            lib.ZSTD_initDStream.restype = ctypes.c_size_t
            lib.ZSTD_decompressStream.argtypes = [
                ctypes.c_void_p,
                ctypes.POINTER(_ZstdOutBuffer),
                ctypes.POINTER(_ZstdInBuffer),
            ]
            lib.ZSTD_decompressStream.restype = ctypes.c_size_t
            lib.ZSTD_DStreamOutSize.argtypes = []
            lib.ZSTD_DStreamOutSize.restype = ctypes.c_size_t
            return lib
        except (OSError, AttributeError):
            continue
    return None


def _decompress_zstd_libzstd(lib, raw: bytes, cap: int) -> bytes:
    """Stream-decompress a Zstd frame via ctypes libzstd (handles content-size-less RVZ frames cleanly!)."""
    if not raw:
        raise ValueError("empty zstd input")
    content_sz = int(lib.ZSTD_getFrameContentSize(raw, len(raw)))
    if content_sz == _ZSTD_CONTENTSIZE_ERROR:
        raise ValueError("invalid zstd frame header")
    if content_sz != _ZSTD_CONTENTSIZE_UNKNOWN and content_sz > cap:
        raise ValueError(f"zstd frame size {content_sz} exceeds cap {cap}")

    dstream = lib.ZSTD_createDStream()
    if not dstream:
        raise RuntimeError("ZSTD_createDStream failed")
    try:
        rc = lib.ZSTD_initDStream(dstream)
        if lib.ZSTD_isError(rc):
            err = lib.ZSTD_getErrorName(rc).decode("ascii", errors="replace")
            raise ValueError(f"ZSTD_initDStream failed: {err}")

        src_buf = ctypes.create_string_buffer(raw, len(raw))
        in_buf = _ZstdInBuffer(ctypes.addressof(src_buf), len(raw), 0)
        chunk_sz = max(4096, min(int(lib.ZSTD_DStreamOutSize()), 131072))
        dst_buf = ctypes.create_string_buffer(chunk_sz)
        dst_addr = ctypes.addressof(dst_buf)
        out = bytearray()

        last_ret = 1
        while in_buf.pos < in_buf.size or last_ret != 0:
            out_buf = _ZstdOutBuffer(dst_addr, chunk_sz, 0)
            prev_in_pos = in_buf.pos
            last_ret = int(lib.ZSTD_decompressStream(dstream, ctypes.byref(out_buf), ctypes.byref(in_buf)))
            if lib.ZSTD_isError(last_ret):
                err = lib.ZSTD_getErrorName(last_ret).decode("ascii", errors="replace")
                raise ValueError(f"zstd decompression failed: {err}")
            if out_buf.pos > 0:
                if len(out) + out_buf.pos > cap:
                    raise ValueError(f"zstd output exceeds cap {cap}")
                out.extend(dst_buf.raw[: out_buf.pos])
            if in_buf.pos == prev_in_pos and out_buf.pos == 0:
                if last_ret != 0:
                    raise ValueError("truncated zstd frame")
                break
            if last_ret == 0 and in_buf.pos >= in_buf.size:
                break
        return bytes(out)
    finally:
        lib.ZSTD_freeDStream(dstream)


def decompress_zstd(data: bytes | bytearray | memoryview, max_output_size: int | None = None) -> bytes:
    """Decompress a Zstandard frame using stdlib/package/ctypes-libzstd/CLI streaming fallback."""
    raw = bytes(data)
    cap = max_output_size if max_output_size is not None else 64 * 1024 * 1024
    if cap < 0:
        raise ValueError(f"invalid max_output_size: {cap}")

    # 1. Python 3.14+ stdlib compression.zstd (bounded!)
    try:
        from compression import zstd as _stdlib_zstd  # type: ignore[import-not-found]

        dec = _stdlib_zstd.ZstdDecompressor()
        try:
            out = dec.decompress(raw, max_length=cap)
        except Exception as exc:
            raise ValueError(f"zstd decompression failed: {exc}") from exc
        if not dec.eof:
            raise ValueError(f"zstd output exceeds cap {cap}")
        return out
    except ImportError:
        pass

    # 2. pip zstandard (streaming reader handles Dolphin RVZ frames with contentSizeFlag=0!)
    try:
        import zstandard as _zstd  # type: ignore[import-not-found]

        dctx = _zstd.ZstdDecompressor()
        out = bytearray()
        try:
            with dctx.stream_reader(io.BytesIO(raw), closefd=False) as reader:
                while True:
                    rem = cap - len(out)
                    chunk = reader.read(min(65536, rem + 1))
                    if not chunk:
                        break
                    if len(out) + len(chunk) > cap:
                        raise ValueError(f"zstd output exceeds cap {cap}")
                    out.extend(chunk)
        except ValueError:
            raise
        except Exception as exc:
            raise ValueError(f"zstd decompression failed: {exc}") from exc
        return bytes(out)
    except ImportError:
        pass

    # 3. Direct ctypes streaming call into system libzstd.so.1 (in-process, zero subprocess overhead!)
    lib = _load_libzstd()
    if lib is not None:
        return _decompress_zstd_libzstd(lib, raw, cap)

    # 4. Bounded system `zstd` binary fallback (threaded stdin writer prevents pipe deadlock on large chunks)
    return _decompress_zstd_cli(raw, cap)


def _decompress_zstd_cli(raw: bytes, cap: int) -> bytes:
    """Decompress zstd via `zstd -dc` subprocess without deadlocking on multi-MiB chunks."""
    try:
        proc = subprocess.Popen(["zstd", "-dc"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    except FileNotFoundError as exc:
        raise RuntimeError(
            "zstd decompression requires Python 3.14+, pip zstandard, system libzstd, or the zstd CLI"
        ) from exc
    assert proc.stdin is not None and proc.stdout is not None and proc.stderr is not None

    def _feed_stdin() -> None:
        try:
            mv = memoryview(raw)
            pos = 0
            while pos < len(mv):
                written = proc.stdin.write(mv[pos : pos + 65536])
                if not written:
                    break
                pos += written
            proc.stdin.flush()
        except (BrokenPipeError, OSError, ValueError):
            pass
        finally:
            try:
                proc.stdin.close()
            except OSError:
                pass

    writer = threading.Thread(target=_feed_stdin, daemon=True)
    writer.start()
    try:
        out = bytearray()
        while True:
            rem = cap - len(out)
            chunk = proc.stdout.read(min(65536, rem + 1))
            if not chunk:
                break
            if len(out) + len(chunk) > cap:
                proc.kill()
                proc.wait()
                raise ValueError(f"zstd output exceeds cap {cap}")
            out.extend(chunk)
        stderr = proc.stderr.read()
        rc = proc.wait()
        if rc != 0:
            raise ValueError(f"zstd decompression failed: {stderr.decode('utf-8', errors='replace').strip()}")
        return bytes(out)
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
        for pipe in (proc.stdout, proc.stderr):
            try:
                pipe.close()
            except OSError:
                pass
        writer.join(timeout=2.0)


def decompress_wia_chunk(
    comp_type: int,
    raw: bytes,
    out_size: int,
    comp_data: bytes = b"",
    *,
    exc_prefix: bytes = b"",
) -> bytes:
    """Decompress one WIA/RVZ compressed payload (comp_type: 0=None,1=Purge,2=Bzip2,3=LZMA,4=LZMA2,5=Zstd)."""
    if out_size < 0 or out_size > 64 * 1024 * 1024:
        raise ValueError(f"WIA/RVZ chunk output size out of bounds: {out_size}")
    max_out = max(out_size * 2, out_size + 65536)

    if comp_type == 0:
        return raw[:out_size]
    if comp_type == 1:  # Purge: sequence of (u32 offset, u32 length, payload) + mandatory 20-byte SHA-1 trailer
        if len(raw) < 20:
            raise ValueError("truncated WIA Purge chunk")
        payload_end = len(raw) - 20
        expected_sha1 = raw[payload_end:]
        actual_sha1 = hashlib.sha1(exc_prefix + raw[:payload_end]).digest()
        if actual_sha1 != expected_sha1:
            raise ValueError("WIA Purge chunk SHA-1 mismatch")
        out = bytearray(out_size)
        pos = 0
        while pos + 8 <= payload_end:
            off, length = struct.unpack_from(">II", raw, pos)
            pos += 8
            if pos + length > payload_end or off + length > out_size:
                raise ValueError("invalid WIA Purge chunk")
            out[off : off + length] = raw[pos : pos + length]
            pos += length
        if pos != payload_end:
            raise ValueError("trailing bytes in WIA Purge chunk")
        return bytes(out)
    if comp_type == 2:
        dec = bz2.BZ2Decompressor()
        try:
            res = dec.decompress(raw, max_length=max_out)
        except OSError as exc:
            raise ValueError(f"WIA Bzip2 decompression failed: {exc}") from exc
        if not dec.eof:
            raise ValueError(f"WIA Bzip2 chunk exceeds output cap {max_out}")
        return res
    if comp_type == 3:
        # WIA LZMA: comp_data[0..4] holds 5-byte LZMA properties (lc/lp/pb + dict_size LE).
        if len(comp_data) < 5:
            raise ValueError("missing WIA LZMA properties")
        props = comp_data[:5]
        # Build standard .lzma header: 5B props + 8B LE uncompressed size (-1 = unknown)
        hdr = props + struct.pack("<q", -1)
        dec = lzma.LZMADecompressor(format=lzma.FORMAT_ALONE)
        try:
            res = dec.decompress(hdr + raw, max_length=max_out)
        except lzma.LZMAError as exc:
            raise ValueError(f"WIA LZMA decompression failed: {exc}") from exc
        if not dec.eof:
            raise ValueError(f"WIA LZMA chunk exceeds output cap {max_out}")
        return res
    if comp_type == 4:
        # WIA LZMA2: comp_data[0] holds LZMA2 dict size byte (0..40 per XZ/LZMA2 spec).
        dict_byte = comp_data[0] if comp_data else 0x18
        if dict_byte > 40:
            raise ValueError(f"invalid WIA LZMA2 dictionary size byte: {dict_byte}")
        if dict_byte == 40:
            dict_size = 0xFFFFFFFF
        else:
            dict_size = (2 | (dict_byte & 1)) << ((dict_byte >> 1) + 11)
        dec = lzma.LZMADecompressor(
            format=lzma.FORMAT_RAW,
            filters=[{"id": lzma.FILTER_LZMA2, "dict_size": dict_size}],
        )
        try:
            res = dec.decompress(raw, max_length=max_out)
        except lzma.LZMAError as exc:
            raise ValueError(f"WIA LZMA2 decompression failed: {exc}") from exc
        if not dec.eof:
            raise ValueError(f"WIA LZMA2 chunk exceeds output cap {max_out}")
        return res
    if comp_type == 5:
        return decompress_zstd(raw, max_output_size=max_out)
    raise ValueError(f"unsupported WIA/RVZ compression type: {comp_type}")


class _RvzLfg:
    """Dolphin exact Lagged Fibonacci Generator (K=521, J=32, SEED_SIZE=17) for RVZ junk reconstruction."""

    K = 521
    J = 32
    SEED_SIZE = 17

    def __init__(self, seed_bytes: bytes) -> None:
        buf = list(struct.unpack(">17I", seed_bytes)) + [0] * (self.K - self.SEED_SIZE)
        for i in range(self.SEED_SIZE, self.K):
            buf[i] = ((buf[i - 17] << 23) ^ (buf[i - 16] >> 9) ^ buf[i - 1]) & 0xFFFFFFFF
        for i in range(self.K):
            x = buf[i]
            v = (x & 0xFF00FFFF) | ((x >> 2) & 0x00FF0000)
            # Store as big-endian bytes matching Dolphin's swap32 on little-endian host
            buf[i] = v
        self._buf = buf
        self._pos = 0
        for _ in range(4):
            self._forward()
        self._bytes = struct.pack(f">{self.K}I", *self._buf)

    def _forward(self) -> None:
        buf = self._buf
        j, k = self.J, self.K
        for i in range(j):
            buf[i] ^= buf[i + k - j]
        for i in range(j, k):
            buf[i] ^= buf[i - j]

    def skip(self, count: int) -> None:
        block = self.K * 4
        self._pos += count
        advanced = False
        while self._pos >= block:
            self._forward()
            self._pos -= block
            advanced = True
        if advanced:
            self._bytes = struct.pack(f">{self.K}I", *self._buf)

    def read(self, count: int) -> bytes:
        block = self.K * 4
        chunks: list[bytes] = []
        rem = count
        while rem > 0:
            avail = block - self._pos
            take = min(rem, avail)
            chunks.append(self._bytes[self._pos : self._pos + take])
            self._pos += take
            rem -= take
            if self._pos == block:
                self._forward()
                self._bytes = struct.pack(f">{self.K}I", *self._buf)
                self._pos = 0
        return b"".join(chunks)


def unpack_rvz_stream(packed: bytes, expected_size: int, data_offset: int) -> bytes:
    """Decode an RVZ-packed chunk (rvz_packed_size > 0) back into raw disc bytes."""
    out = bytearray()
    pos = 0
    plen = len(packed)
    cur_off = data_offset

    while len(out) < expected_size and pos + 4 <= plen:
        size_word = struct.unpack_from(">I", packed, pos)[0]
        pos += 4
        is_junk = bool(size_word & 0x80000000)
        run_len = min(size_word & 0x7FFFFFFF, expected_size - len(out))
        if is_junk:
            if pos + 68 > plen:
                raise ValueError("truncated RVZ LFG seed")
            lfg = _RvzLfg(packed[pos : pos + 68])
            pos += 68
            lfg.skip(cur_off % 0x8000)
            out.extend(lfg.read(run_len))
        else:
            if pos + run_len > plen:
                raise ValueError("truncated RVZ literal run")
            out.extend(packed[pos : pos + run_len])
            pos += run_len
        cur_off += run_len

    if len(out) < expected_size:
        out.extend(b"\x00" * (expected_size - len(out)))
    return bytes(out[:expected_size])


def decompress_zlib(data: bytes, max_length: int = 64 * 1024 * 1024) -> bytes:
    """Bounded zlib decompression (prevents GCZ decompression bombs and rejects truncated streams)."""
    if max_length < 0:
        raise ValueError(f"invalid zlib max_length: {max_length}")
    dec = zlib.decompressobj()
    try:
        if max_length == 0:
            out = dec.decompress(data, 1)
            if out or dec.unconsumed_tail:
                raise ValueError("zlib output exceeds cap 0")
            tail = dec.flush(1)
            if tail:
                raise ValueError("zlib output exceeds cap 0")
            if not dec.eof:
                raise ValueError("truncated zlib stream")
            return b""
        out = dec.decompress(data, max_length)
        if dec.unconsumed_tail:
            raise ValueError(f"zlib output exceeds cap {max_length}")
        tail = dec.flush(max_length - len(out) + 1)
        if len(out) + len(tail) > max_length:
            raise ValueError(f"zlib output exceeds cap {max_length}")
        if not dec.eof:
            raise ValueError("truncated zlib stream")
        return out + tail
    except zlib.error as exc:
        raise ValueError(f"zlib decompression failed: {exc}") from exc
