"""Universal GameCube / Wii disc, container, partition, FST, and WAD reader.

Supports:
  - Raw GameCube ISO / GCM
  - Raw Wii ISO (encrypted & decrypted partitions)
  - WBFS (single .wbfs and split .wbf1 / .wbf2 / ...)
  - RVZ and WIA (including zero-key Wii decrypted partition reading & LFG unpacking)
  - GCZ (Dolphin GameCube/Wii compressed ISO)
  - CISO (sparse 2 MiB block-mapped ISO)
  - NKit v1 (GC & Wii)
  - TGC (embedded GameCube disc)
  - WAD (WiiWare / Virtual Console / IOS WAD)
"""

from __future__ import annotations

import hashlib
import struct
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from pathlib import Path
from typing import BinaryIO

from .compress import decompress_wia_chunk, decompress_zlib, unpack_rvz_stream
from .crypto import WiiKeySet, aes_cbc_decrypt, decrypt_wii_title_key

GC_MAGIC = 0xC2339F3D
WII_MAGIC = 0x5D1C9EA3
WII_BLOCK_TOTAL = 0x8000
WII_BLOCK_HASH = 0x0400
WII_BLOCK_DATA = 0x7C00
WII_GROUP_DATA = 64 * WII_BLOCK_DATA


class DiscStream(ABC):
    """Random-access virtual disc image stream."""

    format_name: str = "raw"

    @abstractmethod
    def read_at(self, offset: int, size: int) -> bytes: ...

    def supports_wii_decrypted(self, partition_data_offset: int) -> bool:
        return False

    def read_wii_decrypted(self, partition_data_offset: int, offset: int, size: int) -> bytes:
        raise NotImplementedError

    def close(self) -> None:
        pass

    def __enter__(self) -> DiscStream:
        return self

    def __exit__(self, *exc) -> None:
        self.close()


class RawDiscStream(DiscStream):
    def __init__(self, path: Path, base_offset: int = 0, format_name: str = "iso") -> None:
        self._fh: BinaryIO = path.open("rb")
        self._base = base_offset
        self.format_name = format_name

    def read_at(self, offset: int, size: int) -> bytes:
        self._fh.seek(self._base + offset)
        data = self._fh.read(size)
        if len(data) < size:
            return data + b"\x00" * (size - len(data))
        return data

    def close(self) -> None:
        self._fh.close()


class CisoDiscStream(DiscStream):
    format_name = "ciso"

    def __init__(self, path: Path) -> None:
        self._fh = path.open("rb")
        hdr = self._fh.read(0x8000)
        if len(hdr) < 0x8000 or hdr[:4] != b"CISO":
            self._fh.close()
            raise ValueError("invalid CISO header")
        self._block_size = struct.unpack_from("<I", hdr, 4)[0]
        if self._block_size == 0:
            self._fh.close()
            raise ValueError("invalid CISO block size")
        self._map: dict[int, int] = {}
        phys = 0
        for idx, flag in enumerate(hdr[8:0x8000]):
            if flag == 1:
                self._map[idx] = 0x8000 + phys * self._block_size
                phys += 1

    def read_at(self, offset: int, size: int) -> bytes:
        out = bytearray()
        rem = size
        pos = offset
        bs = self._block_size
        while rem > 0:
            bidx = pos // bs
            boff = pos % bs
            take = min(rem, bs - boff)
            p_off = self._map.get(bidx)
            if p_off is None:
                out.extend(b"\x00" * take)
            else:
                self._fh.seek(p_off + boff)
                chunk = self._fh.read(take)
                out.extend(chunk)
                if len(chunk) < take:
                    out.extend(b"\x00" * (take - len(chunk)))
            pos += take
            rem -= take
        return bytes(out)

    def close(self) -> None:
        self._fh.close()


class GczDiscStream(DiscStream):
    format_name = "gcz"

    def __init__(self, path: Path) -> None:
        self._fh = path.open("rb")
        try:
            hdr = self._fh.read(32)
            if len(hdr) < 32:
                raise ValueError("truncated GCZ header")
            magic, _sub_type, comp_size, data_size, block_size, num_blocks = struct.unpack("<IIQQII", hdr)
            if (
                magic != 0xB10BC001
                or block_size == 0
                or block_size > 16 * 1024 * 1024
                or num_blocks == 0
                or num_blocks > 1_000_000
            ):
                raise ValueError("invalid GCZ header")
            self._block_size = block_size
            self._num_blocks = num_blocks
            self._comp_size = comp_size
            self._data_size = data_size
            off_raw = self._fh.read(num_blocks * 8)
            if len(off_raw) < num_blocks * 8:
                raise ValueError("truncated GCZ offset table")
            self._offsets = list(struct.unpack(f"<{num_blocks}Q", off_raw))
            prev_off = 0
            for raw_off in self._offsets:
                cur_off = raw_off & ((1 << 63) - 1)
                if cur_off < prev_off or cur_off > comp_size:
                    raise ValueError("non-monotonic or out-of-range GCZ block offset")
                prev_off = cur_off
            self._data_base = 32 + num_blocks * 8 + num_blocks * 4
            self._cache: dict[int, bytes] = {}
        except Exception:
            self._fh.close()
            raise

    def _read_block(self, idx: int) -> bytes:
        if idx in self._cache:
            return self._cache[idx]
        if idx < 0 or idx >= self._num_blocks:
            return b"\x00" * self._block_size
        raw_off = self._offsets[idx]
        uncompressed = bool(raw_off & (1 << 63))
        off = raw_off & ((1 << 63) - 1)
        if idx + 1 < self._num_blocks:
            next_off = self._offsets[idx + 1] & ((1 << 63) - 1)
        else:
            next_off = self._comp_size
        if next_off < off:
            raise ValueError("corrupt GCZ block offset ordering")
        comp_len = next_off - off
        if comp_len > self._block_size * 2 + 65536:
            raise ValueError(f"GCZ block compressed length out of bounds: {comp_len}")
        self._fh.seek(self._data_base + off)
        raw = self._fh.read(comp_len)
        block = raw if uncompressed else decompress_zlib(raw, max_length=self._block_size)
        if len(block) < self._block_size:
            block = block + b"\x00" * (self._block_size - len(block))
        if len(self._cache) >= 16:
            self._cache.clear()
        self._cache[idx] = block
        return block

    def read_at(self, offset: int, size: int) -> bytes:
        out = bytearray()
        rem = size
        pos = offset
        bs = self._block_size
        while rem > 0:
            bidx = pos // bs
            boff = pos % bs
            take = min(rem, bs - boff)
            out.extend(self._read_block(bidx)[boff : boff + take])
            pos += take
            rem -= take
        return bytes(out)

    def close(self) -> None:
        self._fh.close()


class WbfsDiscStream(DiscStream):
    """WBFS single-file (.wbfs) and split-file (.wbfs + .wbf1, .wbf2, ...) reader."""

    format_name = "wbfs"

    def __init__(self, path: Path, disc_slot: int | None = None) -> None:
        self._files: list[tuple[BinaryIO, int]] = []
        self._parts: list[Path] = [path]
        # Discover split siblings (.wbf1/.WBF1, .wbf2/.WBF2, ...)
        if path.suffix.lower() == ".wbfs":
            stem = path.with_suffix("")
            for i in range(1, 100):
                cand_same = path.with_suffix(f"{path.suffix[:-1]}{i}")
                cand_low = Path(f"{stem}.wbf{i}")
                cand_up = Path(f"{stem}.WBF{i}")
                sib = next((c for c in (cand_same, cand_low, cand_up) if c.is_file()), None)
                if sib is not None:
                    self._parts.append(sib)
                else:
                    break
        total = 0
        try:
            for p in self._parts:
                sz = p.stat().st_size
                self._files.append((p.open("rb"), sz))
                total += sz
        except Exception:
            self.close()
            raise
        self._total_file_size = total

        hdr = self._read_raw(0, 512)
        if len(hdr) < 12 or hdr[:4] != b"WBFS":
            self.close()
            raise ValueError("invalid WBFS header")
        hd_sec_cnt, hd_sec_shift, wbfs_sec_shift = struct.unpack_from(">IBB", hdr, 4)
        if not (9 <= hd_sec_shift <= 16) or not (15 <= wbfs_sec_shift <= 28):
            self.close()
            raise ValueError(f"invalid WBFS sector shifts: hd={hd_sec_shift}, wbfs={wbfs_sec_shift}")
        self._hd_sec_size = 1 << hd_sec_shift
        self._wbfs_sec_size = 1 << wbfs_sec_shift
        max_discs = self._hd_sec_size - 12
        disc_tbl = self._read_raw(12, max_discs)

        used_slots = [i for i, b in enumerate(disc_tbl) if b != 0]
        if not used_slots:
            self.close()
            raise ValueError("WBFS image contains no discs")
        slot = used_slots[0] if disc_slot is None else disc_slot
        if slot not in used_slots:
            self.close()
            raise ValueError(f"WBFS slot {slot} is empty (available: {used_slots})")

        # Wii dual-layer disc: ceiling division per Dolphin WbfsBlob.cpp
        disc_info_off = self._hd_sec_size + slot * self._calc_disc_info_size()
        n_blocks = (143432 * 2 * 0x8000 + self._wbfs_sec_size - 1) // self._wbfs_sec_size
        info_raw = self._read_raw(disc_info_off, 0x100 + n_blocks * 2)
        self._wlba = list(struct.unpack_from(f">{n_blocks}H", info_raw, 0x100))

    def _calc_disc_info_size(self) -> int:
        n_blocks = (143432 * 2 * 0x8000 + self._wbfs_sec_size - 1) // self._wbfs_sec_size
        raw = 0x100 + n_blocks * 2
        align = self._hd_sec_size
        return (raw + align - 1) & ~(align - 1)

    def _read_raw(self, offset: int, size: int) -> bytes:
        out = bytearray()
        rem = size
        pos = offset
        for fh, fsz in self._files:
            if pos >= fsz:
                pos -= fsz
                continue
            take = min(rem, fsz - pos)
            fh.seek(pos)
            chunk = fh.read(take)
            out.extend(chunk)
            if len(chunk) < take:
                out.extend(b"\x00" * (take - len(chunk)))
            rem -= take
            pos = 0
            if rem == 0:
                break
        if rem > 0:
            out.extend(b"\x00" * rem)
        return bytes(out)

    def read_at(self, offset: int, size: int) -> bytes:
        out = bytearray()
        rem = size
        pos = offset
        bs = self._wbfs_sec_size
        while rem > 0:
            bidx = pos // bs
            boff = pos % bs
            take = min(rem, bs - boff)
            wlba = self._wlba[bidx] if bidx < len(self._wlba) else 0
            if wlba == 0:
                out.extend(b"\x00" * take)
            else:
                out.extend(self._read_raw(wlba * bs + boff, take))
            pos += take
            rem -= take
        return bytes(out)

    def close(self) -> None:
        for fh, _ in self._files:
            fh.close()
        self._files.clear()


@dataclass
class _WiaPartData:
    first_sector: int
    num_sectors: int
    group_index: int
    num_groups: int


@dataclass
class _WiaPart:
    key: bytes
    entries: list[_WiaPartData]


@dataclass
class _WiaRawEntry:
    data_offset: int
    data_size: int
    group_index: int
    num_groups: int


@dataclass
class _WiaGroup:
    data_offset: int  # already shifted << 2
    data_size: int    # masked (bit 31 cleared for RVZ)
    is_compressed: bool
    rvz_packed_size: int


class WiaRvzDiscStream(DiscStream):
    """Full Dolphin WIA & RVZ reader with zero-key Wii decrypted partition reading!"""

    def __init__(self, path: Path) -> None:
        self._fh = path.open("rb")
        h1 = self._fh.read(0x48)
        if len(h1) < 0x48 or h1[:4] not in (b"WIA\x01", b"RVZ\x01"):
            self._fh.close()
            raise ValueError("not a WIA/RVZ file")
        self._is_rvz = h1[:4] == b"RVZ\x01"
        self.format_name = "rvz" if self._is_rvz else "wia"
        _magic, _ver, _ver_compat, h2_size = struct.unpack_from(">4sIII", h1, 0)

        try:
            if h2_size < 0xD5 or h2_size > 65536:
                raise ValueError(f"invalid WIA/RVZ header 2 size: {h2_size}")
            h2 = self._fh.read(h2_size)
            if len(h2) < 0xD5:
                raise ValueError("truncated WIA/RVZ header 2")

            _disc_type, self._comp_type, self._comp_level, self._chunk_size = struct.unpack_from(
                ">IIiI", h2, 0
            )
            if self._chunk_size < 0x8000 or self._chunk_size > 32 * 1024 * 1024:
                raise ValueError(f"invalid WIA/RVZ chunk size: {self._chunk_size}")
            self._disc_header = h2[0x10:0x90]
            n_part, part_sz, part_off = struct.unpack_from(">IIQ", h2, 0x90)
            n_raw, raw_off, raw_sz = struct.unpack_from(">IQI", h2, 0xB4)
            n_grp, grp_off, grp_sz = struct.unpack_from(">IQI", h2, 0xC4)
            comp_data_len = h2[0xD4]
            self._comp_data = h2[0xD5 : 0xD5 + min(comp_data_len, len(h2) - 0xD5, 7)]

            # 1. Partition entries (stored UNCOMPRESSED)
            self._partitions: list[_WiaPart] = []
            if n_part > 0 and part_sz >= 0x30:
                if n_part > 1024 or part_sz > 4096:
                    raise ValueError("invalid WIA/RVZ partition table")
                self._fh.seek(part_off)
                pbuf = self._fh.read(n_part * part_sz)
                if len(pbuf) < n_part * part_sz:
                    raise ValueError("truncated WIA/RVZ partition table")
                for i in range(n_part):
                    po = i * part_sz
                    key = pbuf[po : po + 16]
                    e0 = _WiaPartData(*struct.unpack_from(">IIII", pbuf, po + 16))
                    e1 = _WiaPartData(*struct.unpack_from(">IIII", pbuf, po + 32))
                    self._partitions.append(_WiaPart(key=key, entries=[e0, e1]))

            # 2. Raw data entries (COMPRESSED with self._comp_type)
            self._raw_entries: list[_WiaRawEntry] = []
            if n_raw > 0:
                if n_raw > 1_000_000 or raw_sz > 64 * 1024 * 1024:
                    raise ValueError("invalid WIA/RVZ raw entry table header")
                self._fh.seek(raw_off)
                raw_in = self._fh.read(raw_sz)
                if len(raw_in) < raw_sz:
                    raise ValueError("truncated WIA/RVZ raw entry table")
                rbuf = decompress_wia_chunk(self._comp_type, raw_in, n_raw * 24, self._comp_data)
                if len(rbuf) < n_raw * 24:
                    raise ValueError("truncated WIA/RVZ raw entry table")
                for i in range(n_raw):
                    self._raw_entries.append(_WiaRawEntry(*struct.unpack_from(">QQII", rbuf, i * 24)))

            # 3. Group entries (COMPRESSED with self._comp_type)
            self._groups: list[_WiaGroup] = []
            g_stride = 12 if self._is_rvz else 8
            if n_grp > 0:
                if n_grp > 4_000_000 or grp_sz > 64 * 1024 * 1024:
                    raise ValueError("invalid WIA/RVZ group entry table header")
                self._fh.seek(grp_off)
                grp_in = self._fh.read(grp_sz)
                if len(grp_in) < grp_sz:
                    raise ValueError("truncated WIA/RVZ group table")
                gbuf = decompress_wia_chunk(self._comp_type, grp_in, n_grp * g_stride, self._comp_data)
                if len(gbuf) < n_grp * g_stride:
                    raise ValueError("truncated WIA/RVZ group table")
                for i in range(n_grp):
                    if self._is_rvz:
                        doff, dsz, rvz_psz = struct.unpack_from(">III", gbuf, i * 12)
                        is_comp = bool(dsz & 0x80000000)
                        self._groups.append(_WiaGroup(doff << 2, dsz & 0x7FFFFFFF, is_comp, rvz_psz))
                    else:
                        doff, dsz = struct.unpack_from(">II", gbuf, i * 8)
                        self._groups.append(_WiaGroup(doff << 2, dsz, True, 0))

            self._chunk_cache: dict[tuple[int, int], bytes] = {}
        except Exception:
            self._fh.close()
            raise

    @property
    def compression_name(self) -> str:
        return {0: "none", 1: "purge", 2: "bzip2", 3: "lzma", 4: "lzma2", 5: "zstd"}.get(
            self._comp_type, str(self._comp_type)
        )

    @property
    def chunk_size(self) -> int:
        return self._chunk_size

    @property
    def compression_level(self) -> int:
        return self._comp_level

    def _skip_exception_lists(self, buf: bytes, count: int, align4: bool) -> int:
        pos = 0
        for idx in range(count):
            if pos + 2 > len(buf):
                raise ValueError("truncated WIA/RVZ exception list")
            n_exc = struct.unpack_from(">H", buf, pos)[0]
            step = 2 + n_exc * 22
            if align4 and idx == count - 1:
                pos = (pos + step + 3) & ~3
            else:
                pos += step
            if pos > len(buf):
                raise ValueError("WIA/RVZ exception list exceeds buffer bounds")
        return pos

    def _decode_group(
        self,
        group_idx: int,
        out_size: int,
        exception_lists: int,
        data_offset: int,
    ) -> bytes:
        cache_key = (group_idx, exception_lists)
        if cache_key in self._chunk_cache:
            return self._chunk_cache[cache_key]
        if group_idx < 0 or group_idx >= len(self._groups):
            raise ValueError(f"WIA/RVZ group index out of range: {group_idx}")

        g = self._groups[group_idx]
        if g.data_size == 0:
            res = b"\x00" * out_size
        else:
            max_group_raw = max(out_size * 2 + exception_lists * 73218 + 65536, 64 * 1024 * 1024)
            if g.data_size > max_group_raw:
                raise ValueError(f"WIA/RVZ group data_size out of bounds: {g.data_size}")
            self._fh.seek(g.data_offset)
            raw = self._fh.read(g.data_size)
            if len(raw) < g.data_size:
                raise ValueError(f"truncated WIA/RVZ group {group_idx}")
            comp_type = self._comp_type if g.is_compressed else 0
            # Per Dolphin WIABlob.cpp:608, exception lists are compressed iff comp_type > 1 (BOTH WIA & RVZ!).
            compressed_exc = comp_type > 1

            exc_prefix = b""
            if exception_lists > 0 and not compressed_exc:
                # Uncompressed / Purge groups store exception lists uncompressed at front (4-byte aligned).
                skip = self._skip_exception_lists(raw, exception_lists, align4=True)
                exc_prefix = raw[:skip]
                raw = raw[skip:]

            target_sz = g.rvz_packed_size if g.rvz_packed_size > 0 else out_size
            if target_sz > 64 * 1024 * 1024:
                raise ValueError(f"WIA/RVZ target size out of bounds: {target_sz}")
            if exception_lists > 0 and compressed_exc:
                # Bzip2/LZMA/LZMA2/Zstd store exception lists inside the compressed frame (max 73218B each).
                decompressed = decompress_wia_chunk(
                    comp_type, raw, target_sz + exception_lists * 73218, self._comp_data
                )
                skip = self._skip_exception_lists(decompressed, exception_lists, align4=False)
                payload = decompressed[skip:]
            else:
                payload = decompress_wia_chunk(comp_type, raw, target_sz, self._comp_data, exc_prefix=exc_prefix)

            if g.rvz_packed_size > 0:
                res = unpack_rvz_stream(payload, out_size, data_offset)
            else:
                res = payload[:out_size]
                if len(res) < out_size:
                    res = res + b"\x00" * (out_size - len(res))

        if len(self._chunk_cache) >= 16:
            self._chunk_cache.clear()
        self._chunk_cache[cache_key] = res
        return res

    def _read_from_groups(
        self,
        offset: int,
        size: int,
        chunk_size: int,
        sector_size: int,
        data_offset: int,
        data_size: int,
        group_index: int,
        num_groups: int,
        exception_lists: int,
    ) -> bytes:
        skipped = data_offset % sector_size
        base_off = data_offset - skipped
        total_sz = data_size + skipped

        out = bytearray()
        cur = offset
        rem = size
        while rem > 0 and cur < base_off + total_sz:
            gi = (cur - base_off) // chunk_size
            if gi >= num_groups:
                break
            g_off_in_data = gi * chunk_size
            in_g_off = cur - base_off - g_off_in_data
            this_chunk = min(chunk_size, total_sz - g_off_in_data)
            take = min(rem, this_chunk - in_g_off)
            buf = self._decode_group(group_index + gi, this_chunk, exception_lists, g_off_in_data)
            out.extend(buf[in_g_off : in_g_off + take])
            cur += take
            rem -= take
        return bytes(out)

    def read_at(self, offset: int, size: int) -> bytes:
        out = bytearray()
        cur = offset
        rem = size
        while rem > 0:
            if cur < 0x80 and not any(
                e.data_offset <= cur < e.data_offset + e.data_size for e in self._raw_entries
            ):
                take = min(rem, 0x80 - cur)
                out.extend(self._disc_header[cur : cur + take])
                cur += take
                rem -= take
                continue

            matched = None
            for e in self._raw_entries:
                if e.data_size > 0 and e.data_offset <= cur < e.data_offset + e.data_size:
                    matched = e
                    break
            if matched is None:
                # Zero-filled gap outside raw entries
                next_starts = [e.data_offset for e in self._raw_entries if e.data_offset > cur]
                gap = min(next_starts) - cur if next_starts else rem
                take = min(rem, gap)
                out.extend(b"\x00" * take)
                cur += take
                rem -= take
                continue

            avail = matched.data_offset + matched.data_size - cur
            take = min(rem, avail)
            chunk = self._read_from_groups(
                cur,
                take,
                self._chunk_size,
                WII_BLOCK_TOTAL,
                matched.data_offset,
                matched.data_size,
                matched.group_index,
                matched.num_groups,
                0,
            )
            out.extend(chunk)
            cur += len(chunk)
            rem -= len(chunk)
            if not chunk:
                out.extend(b"\x00" * rem)
                break
        return bytes(out)

    def _find_partition(self, partition_data_offset: int) -> tuple[_WiaPart, int] | None:
        if partition_data_offset % WII_BLOCK_TOTAL != 0:
            return None
        sec = partition_data_offset // WII_BLOCK_TOTAL
        for p in self._partitions:
            non_empty = [e for e in p.entries if e.num_sectors > 0]
            if not non_empty:
                continue
            first = min(e.first_sector for e in non_empty)
            if first == sec:
                return p, first
        return None

    def supports_wii_decrypted(self, partition_data_offset: int) -> bool:
        return self._find_partition(partition_data_offset) is not None

    def read_wii_decrypted(self, partition_data_offset: int, offset: int, size: int) -> bytes:
        found = self._find_partition(partition_data_offset)
        if found is None:
            raise ValueError(f"RVZ/WIA partition not found at 0x{partition_data_offset:x}")
        part, first_sec = found
        chunk_data_sz = self._chunk_size * WII_BLOCK_DATA // WII_BLOCK_TOTAL
        exc_lists = max(1, chunk_data_sz // WII_GROUP_DATA)

        out = bytearray()
        cur = offset
        rem = size
        for e in part.entries:
            if rem == 0 or e.num_sectors == 0:
                continue
            e_off = (e.first_sector - first_sec) * WII_BLOCK_DATA
            e_sz = e.num_sectors * WII_BLOCK_DATA
            if cur >= e_off + e_sz:
                continue
            if cur < e_off:
                pad = min(rem, e_off - cur)
                out.extend(b"\x00" * pad)
                cur += pad
                rem -= pad
                if rem == 0:
                    break
            take = min(rem, e_off + e_sz - cur)
            chunk = self._read_from_groups(
                cur,
                take,
                chunk_data_sz,
                WII_BLOCK_DATA,
                e_off,
                e_sz,
                e.group_index,
                e.num_groups,
                exc_lists,
            )
            out.extend(chunk)
            cur += len(chunk)
            rem -= len(chunk)
        if rem > 0:
            out.extend(b"\x00" * rem)
        return bytes(out)

    def close(self) -> None:
        self._fh.close()


class TgcDiscStream(DiscStream):
    """Nintendo TGC embedded GameCube disc reader (patches DOL/FST & file offsets per Dolphin TGCBlob.cpp)."""

    format_name = "tgc"

    def __init__(self, path: Path) -> None:
        self._fh = path.open("rb")
        try:
            hdr = self._fh.read(0x38)
            if len(hdr) < 0x38 or struct.unpack_from(">I", hdr, 0)[0] != 0xAE0F38A2:
                raise ValueError("invalid TGC header")
            (
                _magic,
                _u1,
                self._hdr_size,
                _disc_hdr_sz,
                self._fst_real_off,
                self._fst_size,
                _fst_max_sz,
                self._dol_real_off,
                _dol_sz,
                self._file_area_real_off,
                _u2,
                _u3,
                _u4,
                self._file_area_virt_off,
            ) = struct.unpack_from(">14I", hdr, 0)
            if self._fst_size > 32 * 1024 * 1024:
                raise ValueError(f"invalid TGC FST size: {self._fst_size}")

            self._repl_dol_off = (self._dol_real_off - self._hdr_size) & 0xFFFFFFFF
            self._repl_fst_off = (self._fst_real_off - self._hdr_size) & 0xFFFFFFFF
            self._fh.seek(self._fst_real_off)
            fst = bytearray(self._fh.read(self._fst_size))
            if len(fst) >= 12:
                file_shift = (
                    self._file_area_real_off - self._file_area_virt_off - self._hdr_size
                ) & 0xFFFFFFFF
                total = min(struct.unpack_from(">I", fst, 8)[0], len(fst) // 12)
                for i in range(total):
                    if fst[i * 12] == 0:
                        old_off = struct.unpack_from(">I", fst, i * 12 + 4)[0]
                        struct.pack_into(">I", fst, i * 12 + 4, (old_off + file_shift) & 0xFFFFFFFF)
            self._fst = bytes(fst)
        except Exception:
            self._fh.close()
            raise

    @staticmethod
    def _patch(buf: bytearray, offset: int, repl_off: int, repl_bytes: bytes) -> None:
        start = max(offset, repl_off)
        end = min(offset + len(buf), repl_off + len(repl_bytes))
        if end > start:
            buf[start - offset : end - offset] = repl_bytes[start - repl_off : end - repl_off]

    def read_at(self, offset: int, size: int) -> bytes:
        self._fh.seek(self._hdr_size + offset)
        raw = self._fh.read(size)
        if len(raw) < size:
            raw = raw + b"\x00" * (size - len(raw))
        buf = bytearray(raw)
        self._patch(buf, offset, 0x0420, struct.pack(">I", self._repl_dol_off))
        self._patch(buf, offset, 0x0424, struct.pack(">I", self._repl_fst_off))
        if self._fst:
            self._patch(buf, offset, self._repl_fst_off, self._fst)
        return bytes(buf)

    def close(self) -> None:
        self._fh.close()


def open_disc_stream(path: Path, *, wbfs_slot: int | None = None) -> DiscStream:
    """Auto-detect and open any GameCube/Wii disc container."""
    with path.open("rb") as fh:
        head = fh.read(0x240)
    if len(head) < 0x40:
        raise ValueError(f"file too small to be a GC/Wii disc image: {path}")

    magic4 = head[:4]
    if magic4 in (b"RVZ\x01", b"WIA\x01"):
        return WiaRvzDiscStream(path)
    if magic4 == b"WBFS":
        return WbfsDiscStream(path, disc_slot=wbfs_slot)
    if magic4 == b"CISO":
        return CisoDiscStream(path)
    if struct.unpack_from("<I", head, 0)[0] == 0xB10BC001:
        return GczDiscStream(path)
    if struct.unpack_from(">I", head, 0)[0] == 0xAE0F38A2:
        return TgcDiscStream(path)

    wii_m = struct.unpack_from(">I", head, 0x18)[0]
    gc_m = struct.unpack_from(">I", head, 0x1C)[0]
    if wii_m == WII_MAGIC or gc_m == GC_MAGIC:
        fmt = "nkit" if len(head) >= 0x204 and head[0x200:0x204] == b"NKIT" else "iso"
        return RawDiscStream(path, format_name=fmt)

    raise ValueError(f"unrecognized GC/Wii disc container: {path}")


# ---------------------------------------------------------------------------
# Logical Partition & FST Reader (shared across GC & Wii)
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class FstFile:
    path: str
    offset: int
    size: int


@dataclass
class DiscSummary:
    format_name: str
    console: str  # "gamecube" or "wii"
    game_id: str
    title: str
    partitions: list[dict] = field(default_factory=list)
    extra: dict = field(default_factory=dict)


class PartitionView(ABC):
    is_wii: bool = False

    @abstractmethod
    def read_at(self, offset: int, size: int) -> bytes: ...

    def read_boot_header(self) -> tuple[str, str, int, int, int]:
        hdr = self.read_at(0, 0x440)
        gid = hdr[0:6].decode("ascii", errors="replace").rstrip("\x00")
        title = hdr[0x20:0x60].split(b"\x00", 1)[0].decode("latin-1", errors="replace")
        dol_off, fst_off, fst_size = struct.unpack_from(">III", hdr, 0x420)
        if self.is_wii:
            dol_off <<= 2
            fst_off <<= 2
            fst_size <<= 2
        return gid, title, dol_off, fst_off, fst_size

    def read_apploader(self) -> bytes:
        hdr = self.read_at(0x2440, 0x20)
        if len(hdr) < 0x20:
            return b""
        body_sz, trailer_sz = struct.unpack_from(">II", hdr, 0x14)
        if body_sz == 0 or body_sz > 16 * 1024 * 1024 or trailer_sz > 16 * 1024 * 1024:
            return b""
        return self.read_at(0x2440, 0x20 + body_sz + trailer_sz)

    def read_main_dol(self) -> bytes:
        _, _, dol_off, _, _ = self.read_boot_header()
        if dol_off == 0:
            raise ValueError("partition has no main.dol offset")
        dhdr = self.read_at(dol_off, 0x100)
        max_end = 0x100
        for i in range(18):
            off = struct.unpack_from(">I", dhdr, i * 4)[0]
            sz = struct.unpack_from(">I", dhdr, 0x90 + i * 4)[0]
            if sz > 0 and off + sz > max_end:
                max_end = off + sz
        if max_end > 128 * 1024 * 1024:
            raise ValueError(f"implausible DOL size 0x{max_end:x}")
        return self.read_at(dol_off, max_end)

    def list_files(self) -> list[FstFile]:
        _, _, _, fst_off, fst_size = self.read_boot_header()
        if fst_off == 0 or fst_size < 12 or fst_size > 32 * 1024 * 1024:
            return []
        fst = self.read_at(fst_off, fst_size)
        total = struct.unpack_from(">I", fst, 8)[0]
        strtab_off = total * 12
        if strtab_off > len(fst):
            return []

        files: list[FstFile] = []
        dir_stack: list[tuple[str, int]] = [("", total)]
        skip_until = 0
        for idx in range(1, total):
            if idx < skip_until:
                continue
            while len(dir_stack) > 1 and idx >= dir_stack[-1][1]:
                dir_stack.pop()
            tn, foff_raw, sz_or_end = struct.unpack_from(">III", fst, idx * 12)
            ntype = tn >> 24
            name_off = tn & 0x00FFFFFF
            end = fst.find(b"\x00", strtab_off + name_off)
            raw_name = fst[strtab_off + name_off : (end if end >= 0 else len(fst))].decode(
                "latin-1", errors="replace"
            )
            bad = not raw_name or raw_name in (".", "..") or "/" in raw_name or "\\" in raw_name
            prefix, parent_end = dir_stack[-1]
            if ntype == 1:
                child_end = min(sz_or_end, parent_end)
                if bad:
                    skip_until = max(skip_until, child_end)
                elif child_end > idx:
                    dir_stack.append((f"{prefix}/{raw_name}" if prefix else raw_name, child_end))
            elif ntype == 0 and not bad:
                rel = f"{prefix}/{raw_name}" if prefix else raw_name
                real_off = (foff_raw << 2) if self.is_wii else foff_raw
                files.append(FstFile(path=rel, offset=real_off, size=sz_or_end))
        return files


class GameCubePartitionView(PartitionView):
    is_wii = False

    def __init__(self, stream: DiscStream) -> None:
        self._stream = stream

    def read_at(self, offset: int, size: int) -> bytes:
        return self._stream.read_at(offset, size)


class WiiPartitionView(PartitionView):
    """Logical Wii partition view (uses zero-key RVZ/WIA stream or AES-128-CBC cluster decrypt)."""

    is_wii = True

    def __init__(
        self,
        stream: DiscStream,
        part_offset: int,
        keys: WiiKeySet | None = None,
    ) -> None:
        self._stream = stream
        self._part_offset = part_offset
        phdr = stream.read_at(part_offset, 0x2C0)
        self._ticket = phdr[0:0x2A4]
        self._tmd_size, tmd_off_sh, _cert_sz, _cert_off_sh, _h3_off_sh, data_off_sh, data_sz_sh = (
            struct.unpack_from(">IIIIIII", phdr, 0x2A4)
        )
        self._tmd_offset = part_offset + (tmd_off_sh << 2)
        self._data_offset = part_offset + (data_off_sh << 2)
        self._data_size = data_sz_sh << 2
        self._use_zero_key = stream.supports_wii_decrypted(self._data_offset)
        self._title_key: bytes | None = None
        self._cluster_cache: dict[int, bytes] = {}
        disc_hdr = stream.read_at(0, 0x64)
        self._no_hashes = len(disc_hdr) >= 0x62 and disc_hdr[0x60] != 0
        disc_no_enc = len(disc_hdr) >= 0x62 and disc_hdr[0x61] != 0

        if self._no_hashes:
            # Unhashed dev/RVT-R/`wit --no-hash` Wii ISO: flat partition data with no 0x400 hash blocks.
            self._plaintext_clusters = True
        elif not self._use_zero_key:
            # Check if partition data is already plaintext (disc flag 0x61 or plaintext WII_MAGIC probe)
            probe = stream.read_at(self._data_offset + WII_BLOCK_HASH, 0x40)
            if disc_no_enc or (len(probe) >= 0x20 and struct.unpack_from(">I", probe, 0x18)[0] == WII_MAGIC):
                self._plaintext_clusters = True
            else:
                self._plaintext_clusters = False
                self._title_key = decrypt_wii_title_key(self._ticket, keys or WiiKeySet())
                # Verify WII_MAGIC on decrypted cluster 0 immediately so a wrong key fails clearly.
                dec0 = self._read_cluster_data(0)
                if len(dec0) < 0x20 or struct.unpack_from(">I", dec0, 0x18)[0] != WII_MAGIC:
                    raise ValueError(
                        "Wii partition decryption failed (WII_MAGIC mismatch — check --common-key / --keys / --title-key)"
                    )
        else:
            self._plaintext_clusters = False

    def _read_cluster_data(self, cidx: int) -> bytes:
        if cidx in self._cluster_cache:
            return self._cluster_cache[cidx]
        raw = self._stream.read_at(self._data_offset + cidx * WII_BLOCK_TOTAL, WII_BLOCK_TOTAL)
        if self._plaintext_clusters:
            data = raw[WII_BLOCK_HASH:]
        else:
            assert self._title_key is not None
            iv = raw[0x3D0:0x3E0]
            data = aes_cbc_decrypt(self._title_key, iv, raw[WII_BLOCK_HASH:])
        if len(self._cluster_cache) >= 32:
            self._cluster_cache.clear()
        self._cluster_cache[cidx] = data
        return data

    def read_at(self, offset: int, size: int) -> bytes:
        if self._no_hashes:
            return self._stream.read_at(self._data_offset + offset, size)
        if self._use_zero_key:
            return self._stream.read_wii_decrypted(self._data_offset, offset, size)
        out = bytearray()
        cur = offset
        rem = size
        while rem > 0:
            cidx = cur // WII_BLOCK_DATA
            coff = cur % WII_BLOCK_DATA
            take = min(rem, WII_BLOCK_DATA - coff)
            out.extend(self._read_cluster_data(cidx)[coff : coff + take])
            cur += take
            rem -= take
        return bytes(out)


def list_wii_partitions(stream: DiscStream) -> list[tuple[int, int]]:
    """Return list of (partition_type, partition_offset) from Wii partition table at 0x40000."""
    ptbl = stream.read_at(0x40000, 32)
    parts: list[tuple[int, int]] = []
    for grp in range(4):
        cnt, off_sh = struct.unpack_from(">II", ptbl, grp * 8)
        if cnt == 0 or off_sh == 0 or cnt > 64:
            continue
        entries = stream.read_at(off_sh << 2, cnt * 8)
        for i in range(cnt):
            poff_sh, ptype = struct.unpack_from(">II", entries, i * 8)
            parts.append((ptype, poff_sh << 2))
    return parts


def inspect_disc(path: Path, *, wbfs_slot: int | None = None) -> DiscSummary:
    """Fast metadata inspection of any GC/Wii disc container (works even without Wii keys!)."""
    with open_disc_stream(path, wbfs_slot=wbfs_slot) as stream:
        hdr = stream.read_at(0, 0x100)
        wii_m = struct.unpack_from(">I", hdr, 0x18)[0]
        gc_m = struct.unpack_from(">I", hdr, 0x1C)[0]
        is_wii = wii_m == WII_MAGIC
        if not is_wii and gc_m != GC_MAGIC:
            raise ValueError(f"disc header magic invalid in {path}")
        gid = hdr[0:6].decode("ascii", errors="replace").rstrip("\x00")
        title = hdr[0x20:0x60].split(b"\x00", 1)[0].decode("latin-1", errors="replace")

        extra: dict = {}
        if isinstance(stream, WiaRvzDiscStream):
            extra["compression"] = stream.compression_name
            extra["compression_level"] = stream.compression_level
            extra["chunk_size"] = stream.chunk_size

        parts: list[dict] = []
        if is_wii:
            type_names = {0: "DATA", 1: "UPDATE", 2: "CHANNEL"}
            disc_no_hash = len(hdr) >= 0x62 and hdr[0x60] != 0
            disc_no_enc = len(hdr) >= 0x62 and hdr[0x61] != 0
            for ptype, poff in list_wii_partitions(stream):
                phdr = stream.read_at(poff + 0x2A4, 0x1C)
                data_off_sh, data_sz_sh = struct.unpack_from(">II", phdr, 0x14)
                data_abs = poff + (data_off_sh << 2)
                zero_key = stream.supports_wii_decrypted(data_abs)
                plaintext = disc_no_hash or disc_no_enc
                if not zero_key and not plaintext:
                    probe = stream.read_at(data_abs + WII_BLOCK_HASH, 0x20)
                    if len(probe) >= 0x20 and struct.unpack_from(">I", probe, 0x18)[0] == WII_MAGIC:
                        plaintext = True
                parts.append(
                    {
                        "type": type_names.get(ptype, f"0x{ptype:x}"),
                        "type_id": ptype,
                        "offset": poff,
                        "data_offset": data_abs,
                        "data_size": data_sz_sh << 2,
                        "zero_key_decrypted": zero_key or plaintext,
                        "plaintext": plaintext,
                    }
                )
        else:
            parts.append({"type": "GAMECUBE", "type_id": 0, "offset": 0, "zero_key_decrypted": True})

        return DiscSummary(
            format_name=stream.format_name,
            console="wii" if is_wii else "gamecube",
            game_id=gid,
            title=title,
            partitions=parts,
            extra=extra,
        )


# ---------------------------------------------------------------------------
# Wii WAD Parser (WiiWare / Virtual Console / IOS WAD)
# ---------------------------------------------------------------------------
@dataclass
class WadContent:
    content_id: int
    index: int
    content_type: int
    size: int
    data: bytes


@dataclass
class WadPackage:
    title_id: int
    ios_version: int
    boot_index: int
    contents: list[WadContent]


def _align64(v: int) -> int:
    return (v + 63) & ~63


def parse_wad(path: Path, keys: WiiKeySet | None = None, *, decrypt: bool = True) -> WadPackage:
    """Parse a Wii installable WAD (`Is`/`ib`) archive, optionally decrypting & SHA-1 verifying contents."""
    max_content_size = 512 * 1024 * 1024
    with path.open("rb") as fh:
        fh.seek(0, 2)
        file_size = fh.tell()
        fh.seek(0)
        hdr = fh.read(0x20)
        if len(hdr) < 0x20:
            raise ValueError("truncated WAD header")
        hdr_sz, wtype, cert_sz, _res, tik_sz, tmd_sz, data_sz, _footer_sz = struct.unpack_from(
            ">I4sIIIIII", hdr, 0
        )
        if hdr_sz != 0x20 or wtype not in (b"Is\x00\x00", b"ib\x00\x00"):
            raise ValueError("not an installable Wii WAD file")
        if cert_sz > 16 * 1024 * 1024 or tik_sz > 16 * 1024 * 1024 or tmd_sz > 16 * 1024 * 1024:
            raise ValueError("WAD metadata section size out of bounds")

        tik_off = _align64(hdr_sz) + _align64(cert_sz)
        tmd_off = tik_off + _align64(tik_sz)
        data_start = tmd_off + _align64(tmd_sz)
        data_end = min(file_size, data_start + data_sz) if data_sz > 0 else file_size

        fh.seek(tik_off)
        ticket = fh.read(tik_sz)
        if len(ticket) < tik_sz:
            raise ValueError("truncated WAD ticket")
        fh.seek(tmd_off)
        tmd = fh.read(tmd_sz)
        if len(tmd) < 0x1E4:
            raise ValueError("truncated WAD TMD")

        ios_ver = struct.unpack_from(">Q", tmd, 0x184)[0]
        title_id = struct.unpack_from(">Q", tmd, 0x18C)[0]
        num_contents, boot_idx = struct.unpack_from(">HH", tmd, 0x1DE)
        if 0x1E4 + num_contents * 36 > len(tmd):
            raise ValueError("truncated WAD TMD content table")

        title_key = decrypt_wii_title_key(ticket, keys or WiiKeySet()) if decrypt else None
        contents: list[WadContent] = []
        cur = data_start
        for i in range(num_contents):
            rec_off = 0x1E4 + i * 36
            cid, cidx, ctype, csize = struct.unpack_from(">IHHQ", tmd, rec_off)
            if csize > max_content_size:
                raise ValueError(f"WAD content {i} size out of bounds: {csize}")
            expected_sha1 = tmd[rec_off + 16 : rec_off + 36]
            if not decrypt:
                contents.append(WadContent(content_id=cid, index=cidx, content_type=ctype, size=csize, data=b""))
                cur += _align64(csize)
                continue
            assert title_key is not None
            enc_sz = (csize + 15) & ~15
            if cur + enc_sz > file_size or (data_sz > 0 and cur + enc_sz > data_end):
                raise ValueError(f"truncated WAD content {i} (expected {enc_sz} bytes at 0x{cur:x})")
            fh.seek(cur)
            enc = fh.read(enc_sz)
            cur += _align64(csize)
            if len(enc) < enc_sz:
                raise ValueError(f"truncated WAD content {i} (expected {enc_sz} bytes, got {len(enc)})")
            iv = struct.pack(">H", cidx) + b"\x00" * 14
            dec = aes_cbc_decrypt(title_key, iv, enc)[:csize]
            if hashlib.sha1(dec).digest() != expected_sha1:
                raise ValueError(
                    f"WAD content {i} (id=0x{cid:08x}) SHA-1 mismatch — wrong common/title key or corrupt WAD"
                )
            contents.append(WadContent(content_id=cid, index=cidx, content_type=ctype, size=csize, data=dec))

    return WadPackage(title_id=title_id, ios_version=ios_ver, boot_index=boot_idx, contents=contents)
