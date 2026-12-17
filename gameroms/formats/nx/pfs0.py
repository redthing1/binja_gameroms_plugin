"""Switch PFS0 / HFS0 partition readers and NPDM (META / ACI0) parser."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import struct


@dataclass(frozen=True)
class PartitionFileEntry:
    name: str
    offset: int  # absolute offset in file
    size: int


@dataclass(frozen=True)
class NpdmInfo:
    title_name: str
    is_64bit: bool
    program_id: int
    sac_services: tuple[str, ...]
    allowed_svcs: tuple[int, ...]


def list_pfs0_or_hfs0(path: Path) -> tuple[str, list[PartitionFileEntry]]:
    """List files inside a raw PFS0 (ExeFS/NSP) or HFS0 (XCI) archive."""
    file_size = path.stat().st_size
    with path.open("rb") as fp:
        hdr = fp.read(16)
        if len(hdr) < 16:
            raise ValueError("file too small for PFS0/HFS0")
        magic = hdr[:4]
        if magic not in (b"PFS0", b"HFS0"):
            raise ValueError(f"expected PFS0/HFS0 magic, got {magic!r}")
        num_files, strtab_sz, _rsv = struct.unpack_from("<III", hdr, 4)
        stride = 24 if magic == b"PFS0" else 64
        table_sz = num_files * stride
        data_base = 16 + table_sz + strtab_sz
        if data_base > file_size:
            raise ValueError("PFS0/HFS0 header exceeds file size")
        table_raw = fp.read(table_sz)
        strtab = fp.read(strtab_sz)

    entries: list[PartitionFileEntry] = []
    for i in range(num_files):
        off = i * stride
        if magic == b"PFS0":
            foff, fsz, noff, _pad = struct.unpack_from("<QQII", table_raw, off)
        else:
            foff, fsz, noff = struct.unpack_from("<QQI", table_raw, off)
        if noff >= len(strtab):
            continue
        end = strtab.find(b"\x00", noff)
        name = strtab[noff : (end if end != -1 else len(strtab))].decode("utf-8", errors="replace")
        abs_off = data_base + foff
        if abs_off + fsz <= file_size:
            entries.append(PartitionFileEntry(name=name, offset=abs_off, size=fsz))
    return magic.decode("ascii"), entries


def read_pfs0_file(path: Path, entry: PartitionFileEntry) -> bytes:
    with path.open("rb") as fp:
        fp.seek(entry.offset)
        return fp.read(entry.size)


def parse_npdm(data: bytes) -> NpdmInfo:
    if len(data) < 0x80 or data[:4] != b"META":
        raise ValueError("not a valid NPDM (META magic missing)")
    is_64bit = bool(data[0x0C] & 1)
    title_name = data[0x10:0x20].split(b"\x00", 1)[0].decode("utf-8", errors="replace")
    aci0_off, aci0_sz = struct.unpack_from("<II", data, 0x70)

    program_id = 0
    sacs: list[str] = []
    svcs: list[int] = []
    if aci0_sz >= 0x40 and aci0_off + aci0_sz <= len(data) and data[aci0_off : aci0_off + 4] == b"ACI0":
        aci = data[aci0_off : aci0_off + aci0_sz]
        program_id = struct.unpack_from("<Q", aci, 0x10)[0]
        sac_off, sac_sz, kac_off, kac_sz = struct.unpack_from("<4I", aci, 0x28)
        if sac_off + sac_sz <= len(aci):
            pos = 0
            while pos < sac_sz:
                ctrl = aci[sac_off + pos]
                pos += 1
                slen = (ctrl & 0x07) + 1
                if pos + slen > sac_sz:
                    break
                sacs.append(aci[sac_off + pos : sac_off + pos + slen].decode("ascii", errors="replace"))
                pos += slen
        if kac_off + kac_sz <= len(aci):
            for off in range(0, kac_sz - 3, 4):
                d = struct.unpack_from("<I", aci, kac_off + off)[0]
                if d != 0xFFFFFFFF and (d & 0x1F) == 0x0F:
                    idx = (d >> 29) & 7
                    mask = (d >> 5) & 0xFFFFFF
                    for b in range(24):
                        if mask & (1 << b):
                            svcs.append(idx * 24 + b)
    return NpdmInfo(
        title_name=title_name,
        is_64bit=is_64bit,
        program_id=program_id,
        sac_services=tuple(sacs),
        allowed_svcs=tuple(sorted(set(svcs))),
    )
