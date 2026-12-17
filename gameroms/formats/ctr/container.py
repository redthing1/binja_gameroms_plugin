"""3DS container parsers: .cia (O(1) random-access CBC), .3ds/.cci (NCSD), NCCH, ExeFS, and lazy RomFS."""

from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
from pathlib import Path
import struct
from typing import BinaryIO, Protocol

from .crypto import (
    CtrKeySet,
    aes_cbc_decrypt,
    aes_ctr_crypt,
    derive_ncch_keys,
    increment_counter,
    ncch_counter,
)
from .lzss import lzss_decompress


def align_up(v: int, a: int) -> int:
    return (v + (a - 1)) & ~(a - 1)


class ByteStream(Protocol):
    size: int

    def read_at(self, offset: int, length: int) -> bytes: ...


class FileSliceStream:
    """Zero-copy slice of a seekable binary file."""

    def __init__(self, fp: BinaryIO, base: int, size: int) -> None:
        self._fp = fp
        self._base = base
        self.size = size

    def read_at(self, offset: int, length: int) -> bytes:
        if offset < 0 or offset >= self.size or length <= 0:
            return b""
        want = min(length, self.size - offset)
        self._fp.seek(self._base + offset)
        return self._fp.read(want)


class CiaContentStream:
    """O(1) random-access AES-128-CBC decrypting stream over a CIA content entry."""

    def __init__(self, raw: ByteStream, key: bytes, iv0: bytes) -> None:
        self._raw = raw
        self._key = key
        self._iv0 = iv0
        self.size = raw.size

    def read_at(self, offset: int, length: int) -> bytes:
        if offset < 0 or offset >= self.size or length <= 0:
            return b""
        want = min(length, self.size - offset)
        blk_start = offset & ~0xF
        blk_end = align_up(offset + want, 16)
        if blk_end > self._raw.size:
            blk_end = self._raw.size & ~0xF
        if blk_end <= blk_start:
            return b""
        if blk_start == 0:
            iv = self._iv0
            ct = self._raw.read_at(0, blk_end)
        else:
            raw_chunk = self._raw.read_at(blk_start - 16, 16 + (blk_end - blk_start))
            iv = raw_chunk[:16]
            ct = raw_chunk[16:]
        pt = aes_cbc_decrypt(self._key, iv, ct)
        rel = offset - blk_start
        return pt[rel : rel + want]


class CtrCtrStream:
    """O(1) random-access AES-128-CTR stream over an NCCH region."""

    def __init__(self, raw: ByteStream, base_off: int, size: int, key: bytes | None, ctr0: bytes | None) -> None:
        self._raw = raw
        self._base = base_off
        self.size = size
        self._key = key
        self._ctr0 = ctr0

    def read_at(self, offset: int, length: int) -> bytes:
        if offset < 0 or offset >= self.size or length <= 0:
            return b""
        want = min(length, self.size - offset)
        if self._key is None or self._ctr0 is None:
            return self._raw.read_at(self._base + offset, want)
        blk_start = offset & ~0xF
        blk_off = offset - blk_start
        raw_len = blk_off + want
        ct = self._raw.read_at(self._base + blk_start, raw_len)
        ctr = increment_counter(self._ctr0, blk_start // 16)
        pt = aes_ctr_crypt(self._key, ctr, ct)
        return pt[blk_off : blk_off + want]


def _sig_block_size(sig_type: int) -> int:
    if sig_type in (0x010000, 0x010003):  # RSA-4096
        return 0x240
    if sig_type in (0x010001, 0x010004):  # RSA-2048
        return 0x140
    if sig_type in (0x010002, 0x010005):  # ECDSA
        return 0x80
    raise ValueError(f"unsupported 3DS signature type 0x{sig_type:08X}")


@dataclass
class ExtractedCxi:
    program_id: int
    product_code: str
    app_name: str
    code_bytes: bytes
    exheader_bytes: bytes
    text_addr: int
    text_size: int
    rodata_addr: int
    rodata_size: int
    data_addr: int
    data_size: int
    bss_size: int
    crs_bytes: bytes | None = None
    crs_name: str = ""
    cros: list[tuple[str, bytes]] = field(default_factory=list)
    encryption_note: str = "plaintext"


def _open_cia_cxi_stream(fp: BinaryIO, file_size: int, keys: CtrKeySet) -> tuple[ByteStream, str]:
    fp.seek(0)
    hdr = fp.read(0x20)
    if len(hdr) < 0x20:
        raise ValueError("truncated CIA header")
    hdr_sz, _cia_type, _ver, cert_sz, tik_sz, tmd_sz, _meta_sz, content_sz = struct.unpack("<IHHIIIIQ", hdr)
    if hdr_sz < 0x2020:
        raise ValueError(f"invalid CIA header size 0x{hdr_sz:X}")

    cert_off = align_up(hdr_sz, 64)
    tik_off = cert_off + align_up(cert_sz, 64)
    tmd_off = tik_off + align_up(tik_sz, 64)
    content_off = tmd_off + align_up(tmd_sz, 64)
    if content_off >= file_size:
        raise ValueError("CIA content offset past end of file")

    fp.seek(tik_off)
    tik = fp.read(tik_sz)
    fp.seek(tmd_off)
    tmd = fp.read(tmd_sz)

    # Parse Ticket for title key
    if len(tik) < 4:
        raise ValueError("truncated CIA ticket")
    tik_sig_type = struct.unpack_from(">I", tik, 0)[0]
    tik_body_off = _sig_block_size(tik_sig_type)
    tik_body = tik[tik_body_off:]
    if len(tik_body) < 0xB2:
        raise ValueError("truncated CIA ticket")
    enc_tkey = tik_body[0x7F:0x8F]
    title_id = tik_body[0x9C:0xA4]
    common_idx = tik_body[0xB1]

    # Parse TMD for content 0 (CXI) offset, size, and encryption flag
    if len(tmd) < 4:
        raise ValueError("truncated CIA TMD")
    tmd_sig_type = struct.unpack_from(">I", tmd, 0)[0]
    tmd_body_off = _sig_block_size(tmd_sig_type)
    tmd_body = tmd[tmd_body_off:]
    if len(tmd_body) < 0xA4:
        raise ValueError("truncated CIA TMD")
    tmd_ver = tmd_body[0x40]
    content_count = struct.unpack_from(">H", tmd_body, 0x9E)[0]
    rec_stride = 48 if tmd_ver >= 1 else 36
    rec_base = 0x9C4 if tmd_ver >= 1 else 0xA4
    if len(tmd_body) < rec_base:
        raise ValueError("truncated CIA TMD")

    cur_off = content_off
    cxi_off: int | None = None
    cxi_size = 0
    cxi_idx = 0
    cxi_encrypted = False

    for i in range(content_count):
        pos = rec_base + i * rec_stride
        if pos + 16 > len(tmd_body):
            break
        _cid, cidx, ctype, csize = struct.unpack_from(">IHHQ", tmd_body, pos)
        if cidx == 0:
            cxi_off = cur_off
            cxi_size = csize
            cxi_idx = cidx
            cxi_encrypted = bool(ctype & 1)
            break
        cur_off += align_up(csize, 16)

    if cxi_off is None or cxi_size < 0x200:
        raise ValueError("CIA contains no index-0 CXI content")
    if cxi_off + cxi_size > file_size:
        cxi_size = min(cxi_size, file_size - cxi_off)

    raw_slice = FileSliceStream(fp, cxi_off, cxi_size)
    if not cxi_encrypted:
        return raw_slice, "cia-plaintext"

    if keys.title_key is not None:
        title_key = keys.title_key
    else:
        ckey = keys.get_common_key(common_idx)
        if ckey is None:
            raise ValueError(
                f"encrypted CIA requires common key index {common_idx} "
                "(supply --keys <aes_keys.txt>, --common-key, or --title-key)"
            )
        title_key = aes_cbc_decrypt(ckey, title_id + (b"\x00" * 8), enc_tkey)

    iv0 = cxi_idx.to_bytes(2, "big") + (b"\x00" * 14)
    return CiaContentStream(raw_slice, title_key, iv0), "cia-cbc"


def _open_ncsd_cxi_stream(fp: BinaryIO, file_size: int) -> tuple[ByteStream, str]:
    fp.seek(0)
    hdr = fp.read(0x200)
    if len(hdr) < 0x200 or hdr[0x100:0x104] != b"NCSD":
        raise ValueError("not a valid NCSD (.3ds/.cci) image")
    part0_off_u, part0_sz_u = struct.unpack_from("<II", hdr, 0x120)
    off = part0_off_u * 0x200
    sz = part0_sz_u * 0x200
    if sz < 0x200 or off + sz > file_size:
        raise ValueError("invalid NCSD partition 0 bounds")
    return FileSliceStream(fp, off, sz), "ncsd"


def _extract_romfs_modules(romfs: ByteStream) -> tuple[tuple[str, bytes] | None, list[tuple[str, bytes]]]:
    """Lazily parse IVFC Level 3 RomFS and extract ONLY .crs and .cro files."""
    if romfs.size < 0x100:
        return None, []
    ivfc = romfs.read_at(0, 0x60)
    if len(ivfc) < 0x60 or ivfc[:4] != b"IVFC":
        return None, []
    master_hash_sz = struct.unpack_from("<I", ivfc, 0x08)[0]
    # Level 3 descriptor (0-indexed level[2] at IVFC + 0x3C) carries the RomFS alignment block size
    # (block_size_log at +0x4C, falling back to Level 2 at +0x34 if unset).
    blk_log = struct.unpack_from("<I", ivfc, 0x4C)[0]
    if blk_log < 9 or blk_log > 24:
        blk_log = struct.unpack_from("<I", ivfc, 0x34)[0]
    if blk_log < 9 or blk_log > 24:
        return None, []
    l3_phys_off = align_up(0x60 + master_hash_sz, 1 << blk_log)
    if l3_phys_off + 0x28 > romfs.size:
        return None, []

    rhdr = romfs.read_at(l3_phys_off, 0x28)
    if len(rhdr) < 0x28:
        return None, []
    rhdr_sz, _dh_off, _dh_sz, dir_meta_off, dir_meta_sz, _fh_off, _fh_sz, file_meta_off, file_meta_sz, data_off = (
        struct.unpack("<10I", rhdr)
    )
    if rhdr_sz != 0x28 or dir_meta_sz == 0 or file_meta_sz == 0:
        return None, []
    if dir_meta_sz > 32 * 1024 * 1024 or file_meta_sz > 32 * 1024 * 1024:
        return None, []

    dir_meta = romfs.read_at(l3_phys_off + dir_meta_off, dir_meta_sz)
    file_meta = romfs.read_at(l3_phys_off + file_meta_off, file_meta_sz)

    crs: tuple[str, bytes] | None = None
    cros: list[tuple[str, bytes]] = []
    sent = 0xFFFFFFFF

    # Iterative directory walk starting at root dir (offset 0).
    stack: list[int] = [0]
    visited_dirs: set[int] = set()
    while stack:
        doff = stack.pop()
        if doff == sent or doff in visited_dirs or doff + 0x18 > len(dir_meta):
            continue
        visited_dirs.add(doff)
        _parent, sibling, first_child, first_file, _hash_next, _name_len = struct.unpack_from(
            "<6I", dir_meta, doff
        )
        if sibling != sent:
            stack.append(sibling)
        if first_child != sent:
            stack.append(first_child)

        # Walk files in this directory
        foff = first_file
        seen_files: set[int] = set()
        while foff != sent and foff not in seen_files and foff + 0x20 <= len(file_meta):
            seen_files.add(foff)
            _fparent, fsib, fdata_off, fdata_sz, _fnext, fname_len = struct.unpack_from(
                "<IIQQII", file_meta, foff
            )
            if fname_len > 0 and foff + 0x20 + fname_len <= len(file_meta):
                raw_name = file_meta[foff + 0x20 : foff + 0x20 + fname_len]
                fname = raw_name.decode("utf-16-le", errors="replace").rstrip("\x00")
                low = fname.lower()
                if (low.endswith(".crs") or low.endswith(".cro")) and 0x138 <= fdata_sz <= 64 * 1024 * 1024:
                    blob = romfs.read_at(l3_phys_off + data_off + fdata_off, fdata_sz)
                    if len(blob) == fdata_sz and blob[0x80:0x84] in (b"CRO0", b"FIXD"):
                        if low.endswith(".crs") and crs is None:
                            crs = (fname, blob)
                        elif low.endswith(".cro"):
                            cros.append((fname, blob))
            foff = fsib

    cros.sort(key=lambda item: item[0].lower())
    return crs, cros


def extract_ncch_stream(
    stream: ByteStream,
    keys: CtrKeySet,
    *,
    extract_romfs: bool = True,
    container_note: str = "ncch",
) -> ExtractedCxi:
    hdr = stream.read_at(0, 0x200)
    if len(hdr) < 0x200 or hdr[0x100:0x104] != b"NCCH":
        raise ValueError("NCCH magic not found (check CIA title/common key if input is an encrypted CIA)")

    sig_prefix16 = hdr[0x00:0x10]
    partition_id = struct.unpack_from("<Q", hdr, 0x108)[0]
    fmt_ver = struct.unpack_from("<H", hdr, 0x112)[0]
    seed_chk = hdr[0x114:0x118]
    program_id = struct.unpack_from("<Q", hdr, 0x118)[0]
    product_code = hdr[0x150:0x160].split(b"\x00", 1)[0].decode("ascii", "replace")
    exhdr_hash = hdr[0x160:0x180]
    exhdr_sz = struct.unpack_from("<I", hdr, 0x180)[0]
    flags = hdr[0x188:0x190]

    media_unit = 1 if fmt_ver == 1 else (1 << (flags[6] + 9))
    exefs_off = struct.unpack_from("<I", hdr, 0x1A0)[0] * media_unit
    exefs_sz = struct.unpack_from("<I", hdr, 0x1A4)[0] * media_unit
    romfs_off = struct.unpack_from("<I", hdr, 0x1B0)[0] * media_unit
    romfs_sz = struct.unpack_from("<I", hdr, 0x1B4)[0] * media_unit

    if exhdr_sz < 0x400:
        raise ValueError("NCCH has no ExHeader (CFA / non-executable content)")
    if exefs_sz < 0x200:
        raise ValueError("NCCH has no ExeFS")

    # Detect GodMode9 unflagged plaintext BEFORE attempting AES decryption!
    raw_exhdr = stream.read_at(0x200, 0x400)
    if len(raw_exhdr) < 0x400:
        raise ValueError("truncated NCCH ExHeader")
    is_plaintext = bool(flags[7] & 0x04) or (hashlib.sha256(raw_exhdr).digest() == exhdr_hash)

    key0: bytes | None = None
    key1: bytes | None = None
    enc_note = f"{container_note}/plaintext"

    if is_plaintext:
        exhdr = raw_exhdr
    else:
        derived = derive_ncch_keys(
            ncch_sig_prefix16=sig_prefix16,
            program_id=program_id,
            flags=flags,
            seed_checksum=seed_chk,
            keys=keys,
        )
        assert derived is not None
        key0, key1 = derived
        exhdr_ctr = ncch_counter(fmt_ver, partition_id, 1, 0x200)
        exhdr = aes_ctr_crypt(key0, exhdr_ctr, raw_exhdr)
        if hashlib.sha256(exhdr).digest() != exhdr_hash:
            raise ValueError(
                "NCCH ExHeader SHA-256 verification failed after decryption "
                "(wrong slot0x2CKeyX / generatorConstant or corrupt dump)"
            )
        enc_note = f"{container_note}/ncch-ctr"

    # Parse ExHeader SCI
    app_name = exhdr[0x00:0x08].split(b"\x00", 1)[0].decode("ascii", "replace")
    sci_flags = exhdr[0x0D]
    text_addr, _text_pages, text_size = struct.unpack_from("<III", exhdr, 0x10)
    rodata_addr, _ro_pages, rodata_size = struct.unpack_from("<III", exhdr, 0x20)
    data_addr, _da_pages, data_size = struct.unpack_from("<III", exhdr, 0x30)
    bss_size = struct.unpack_from("<I", exhdr, 0x3C)[0]
    code_compressed = bool(sci_flags & 0x01)

    # Decrypt ExeFS header (always uses key0!)
    exefs_raw_hdr = stream.read_at(exefs_off, 0x200)
    if len(exefs_raw_hdr) < 0x200:
        raise ValueError("truncated NCCH ExeFS header")
    if key0 is not None:
        exefs_ctr0 = ncch_counter(fmt_ver, partition_id, 2, exefs_off)
        exefs_hdr = aes_ctr_crypt(key0, exefs_ctr0, exefs_raw_hdr)
    else:
        exefs_ctr0 = None
        exefs_hdr = exefs_raw_hdr

    code_entry: tuple[int, int, bytes] | None = None
    for idx in range(10):
        ename = exefs_hdr[idx * 16 : idx * 16 + 8].split(b"\x00", 1)[0].decode("ascii", "replace")
        eoff, esz = struct.unpack_from("<II", exefs_hdr, idx * 16 + 8)
        if ename == ".code" and esz > 0:
            # SHA-256 hashes in ExeFS header are stored in reverse slot order (index 9 - idx)!
            hash_off = 0xC0 + (9 - idx) * 32
            ehash = exefs_hdr[hash_off : hash_off + 32]
            code_entry = (eoff, esz, ehash)
            break

    if code_entry is None:
        raise ValueError("ExeFS contains no '.code' file")

    code_rel_off, code_file_sz, code_expected_hash = code_entry
    code_exefs_off = 0x200 + code_rel_off

    if key1 is not None and exefs_ctr0 is not None:
        # ExeFS `.code` uses secondary key1!
        blk_start = code_exefs_off & ~0xF
        blk_rem = code_exefs_off - blk_start
        ct = stream.read_at(exefs_off + blk_start, blk_rem + code_file_sz)
        if len(ct) < blk_rem + code_file_sz:
            raise ValueError("truncated ExeFS .code")
        ctr = increment_counter(exefs_ctr0, blk_start // 16)
        code_dec = aes_ctr_crypt(key1, ctr, ct)[blk_rem : blk_rem + code_file_sz]
    else:
        code_dec = stream.read_at(exefs_off + code_exefs_off, code_file_sz)
        if len(code_dec) < code_file_sz:
            raise ValueError("truncated ExeFS .code")

    if any(code_expected_hash) and hashlib.sha256(code_dec).digest() != code_expected_hash:
        raise ValueError(
            "ExeFS .code SHA-256 verification failed "
            "(check secondary slot KeyX / --seeddb for 7.x/9.3/9.6 SeedCrypto titles)"
        )

    code_bytes = lzss_decompress(code_dec) if code_compressed else code_dec

    crs: tuple[str, bytes] | None = None
    cros: list[tuple[str, bytes]] = []
    no_romfs = bool(flags[7] & 0x02)
    if extract_romfs and not no_romfs and romfs_off > 0 and romfs_sz >= 0x100:
        romfs_ctr0 = ncch_counter(fmt_ver, partition_id, 3, romfs_off) if key1 is not None else None
        romfs_stream = CtrCtrStream(stream, romfs_off, romfs_sz, key1, romfs_ctr0)
        crs, cros = _extract_romfs_modules(romfs_stream)

    return ExtractedCxi(
        program_id=program_id,
        product_code=product_code,
        app_name=app_name,
        code_bytes=code_bytes,
        exheader_bytes=exhdr,
        text_addr=text_addr,
        text_size=text_size,
        rodata_addr=rodata_addr,
        rodata_size=rodata_size,
        data_addr=data_addr,
        data_size=data_size,
        bss_size=bss_size,
        crs_bytes=crs[1] if crs else None,
        crs_name=crs[0] if crs else "",
        cros=cros,
        encryption_note=enc_note,
    )


def extract_ctr_input(
    path: Path,
    keys: CtrKeySet,
    *,
    extract_romfs: bool = True,
) -> ExtractedCxi:
    """Extract .code + ExHeader + optional RomFS .crs/.cro from .cia, .3ds/.cci, .cxi/.ncch, or directory."""
    if path.is_dir():
        return _extract_from_directory(path, extract_romfs=extract_romfs)

    file_size = path.stat().st_size
    with path.open("rb") as fp:
        head = fp.read(0x200)
        if len(head) >= 0x104 and head[0x100:0x104] == b"NCCH":
            return extract_ncch_stream(
                FileSliceStream(fp, 0, file_size),
                keys,
                extract_romfs=extract_romfs,
                container_note="ncch",
            )
        if len(head) >= 0x104 and head[0x100:0x104] == b"NCSD":
            stream, note = _open_ncsd_cxi_stream(fp, file_size)
            return extract_ncch_stream(stream, keys, extract_romfs=extract_romfs, container_note=note)
        # Try CIA (header_size == 0x2020)
        if len(head) >= 0x20 and struct.unpack_from("<I", head, 0)[0] == 0x2020:
            stream, note = _open_cia_cxi_stream(fp, file_size, keys)
            return extract_ncch_stream(stream, keys, extract_romfs=extract_romfs, container_note=note)

    raise ValueError(f"unrecognized 3DS input format: {path} (expected .cia, .3ds/.cci, .cxi/.ncch, or directory)")


def _extract_from_directory(root: Path, *, extract_romfs: bool = True) -> ExtractedCxi:
    code_p: Path | None = None
    exh_p: Path | None = None
    crs: tuple[str, bytes] | None = None
    cros: list[tuple[str, bytes]] = []

    for p in sorted(root.rglob("*")):
        if not p.is_file():
            continue
        low = p.name.lower()
        if low in (".code", "code.bin") and code_p is None:
            code_p = p
        elif low in ("exheader.bin", "exheader", "extendedheader.bin") and exh_p is None:
            exh_p = p
        elif extract_romfs and low.endswith(".crs") and crs is None:
            blob = p.read_bytes()
            if len(blob) >= 0x138 and blob[0x80:0x84] in (b"CRO0", b"FIXD"):
                crs = (p.name, blob)
        elif extract_romfs and low.endswith(".cro"):
            blob = p.read_bytes()
            if len(blob) >= 0x138 and blob[0x80:0x84] in (b"CRO0", b"FIXD"):
                cros.append((p.name, blob))

    if code_p is None:
        raise ValueError(f"no .code or code.bin found under {root}")

    raw_code = code_p.read_bytes()
    exhdr = exh_p.read_bytes()[:0x400] if exh_p is not None else b""
    if len(exhdr) >= 0x400:
        app_name = exhdr[0x00:0x08].split(b"\x00", 1)[0].decode("ascii", "replace")
        sci_flags = exhdr[0x0D]
        text_addr, _tp, text_size = struct.unpack_from("<III", exhdr, 0x10)
        rodata_addr, _rp, rodata_size = struct.unpack_from("<III", exhdr, 0x20)
        data_addr, _dp, data_size = struct.unpack_from("<III", exhdr, 0x30)
        bss_size = struct.unpack_from("<I", exhdr, 0x3C)[0]
        program_id = struct.unpack_from("<Q", exhdr, 0x200)[0]
        # Auto-decompress if ExHeader flags bit 0 is set AND raw_code is smaller than uncompressed sum.
        code_bytes = raw_code
        if (sci_flags & 1) and len(raw_code) < (text_size + rodata_size + data_size):
            try:
                code_bytes = lzss_decompress(raw_code)
            except ValueError:
                code_bytes = raw_code
    else:
        app_name = root.name
        text_addr, text_size = 0x00100000, len(raw_code)
        rodata_addr, rodata_size = 0, 0
        data_addr, data_size, bss_size = 0, 0, 0
        program_id = 0
        code_bytes = raw_code

    return ExtractedCxi(
        program_id=program_id,
        product_code="",
        app_name=app_name,
        code_bytes=code_bytes,
        exheader_bytes=exhdr,
        text_addr=text_addr,
        text_size=text_size,
        rodata_addr=rodata_addr,
        rodata_size=rodata_size,
        data_addr=data_addr,
        data_size=data_size,
        bss_size=bss_size,
        crs_bytes=crs[1] if crs else None,
        crs_name=crs[0] if crs else "",
        cros=cros,
        encryption_note="directory",
    )
