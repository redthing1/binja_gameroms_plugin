"""GC/Wii archives (U8, RARC), symbol maps (.map / symbols.txt), and DSP microcode extraction."""

from __future__ import annotations

import re
import struct
from dataclasses import dataclass

from .compress import maybe_decompress


def _read_cstr(buf: bytes, off: int) -> str:
    if off < 0 or off >= len(buf):
        return ""
    end = buf.find(b"\x00", off)
    if end < 0:
        end = len(buf)
    return buf[off:end].decode("latin-1", errors="replace")


def _safe_entry_name(name: str) -> str | None:
    """Reject empty, dot/dotdot, or path-separator-bearing archive components."""
    if not name or name in (".", "..") or "/" in name or "\\" in name or "\x00" in name:
        return None
    return name


def parse_u8(data: bytes) -> dict[str, bytes]:
    """Parse Nintendo U8 archive (0x55AA382D) with exact absolute file data offsets."""
    data, _ = maybe_decompress(data)
    if len(data) < 0x20 or struct.unpack_from(">I", data, 0)[0] != 0x55AA382D:
        raise ValueError("not a U8 archive")
    root_off, _header_size, _data_off = struct.unpack_from(">III", data, 4)
    if root_off + 12 > len(data):
        raise ValueError("truncated U8 root node")

    total_nodes = struct.unpack_from(">I", data, root_off + 8)[0]
    strtab_off = root_off + total_nodes * 12
    if strtab_off > len(data) or total_nodes == 0:
        raise ValueError("invalid U8 node table")

    out: dict[str, bytes] = {}
    dir_stack: list[tuple[str, int]] = [("", total_nodes)]
    skip_until = 0

    for idx in range(1, total_nodes):
        if idx < skip_until:
            continue
        while len(dir_stack) > 1 and idx >= dir_stack[-1][1]:
            dir_stack.pop()
        type_and_name, foff_or_parent, size_or_end = struct.unpack_from(">III", data, root_off + idx * 12)
        ntype = type_and_name >> 24
        name_off = type_and_name & 0x00FFFFFF
        name = _safe_entry_name(_read_cstr(data, strtab_off + name_off))
        prefix, parent_end = dir_stack[-1]
        if ntype == 1:  # Directory
            child_end = min(size_or_end, parent_end)
            if name is None:
                # Skip entire subtree of a malicious/invalid directory name instead of flattening it.
                skip_until = max(skip_until, child_end)
            elif child_end > idx:
                dir_stack.append((f"{prefix}/{name}" if prefix else name, child_end))
        elif ntype == 0 and name is not None:  # File — foff_or_parent is ABSOLUTE offset from start of U8!
            rel = f"{prefix}/{name}" if prefix else name
            if foff_or_parent + size_or_end <= len(data):
                out[rel] = data[foff_or_parent : foff_or_parent + size_or_end]
    return out


def parse_rarc(data: bytes) -> dict[str, bytes]:
    """Parse Nintendo RARC archive ('RARC', commonly wrapped in Yaz0 '.szs'/'.arc')."""
    data, _ = maybe_decompress(data)
    if len(data) < 0x40 or data[:4] != b"RARC":
        raise ValueError("not a RARC archive")

    # 0x20-byte file header + 0x20-byte info block
    info_off = struct.unpack_from(">I", data, 0x08)[0]
    if info_off == 0:
        info_off = 0x20
    data_off = info_off + struct.unpack_from(">I", data, 0x0C)[0]
    if info_off + 0x20 > len(data):
        raise ValueError("truncated RARC info header")

    num_nodes, nodes_off, _num_entries, entries_off, _strtab_sz, strtab_off = struct.unpack_from(
        ">IIIIII", data, info_off
    )
    nodes_abs = info_off + nodes_off
    entries_abs = info_off + entries_off
    strtab_abs = info_off + strtab_off
    if nodes_abs + num_nodes * 16 > len(data):
        raise ValueError("invalid RARC node table")

    out: dict[str, bytes] = {}
    visited: set[int] = set()
    # Explicit iterative stack avoids RecursionError on crafted deeply-nested RARCs.
    stack: list[tuple[int, str]] = [(0, "")]
    while stack:
        node_idx, prefix = stack.pop()
        if node_idx < 0 or node_idx >= num_nodes or node_idx in visited:
            continue
        visited.add(node_idx)
        _tag, _name_off, _hash, entry_count, first_entry = struct.unpack_from(
            ">IIHHI", data, nodes_abs + node_idx * 16
        )
        child_dirs: list[tuple[int, str]] = []
        for k in range(entry_count):
            e_off = entries_abs + (first_entry + k) * 20
            if e_off + 20 > len(data):
                break
            _file_id, _nhash, type_and_name, d_off, d_sz = struct.unpack_from(">HHIII", data, e_off)
            etype = type_and_name >> 24
            ename_off = type_and_name & 0x00FFFFFF
            name = _safe_entry_name(_read_cstr(data, strtab_abs + ename_off))
            if name is None:
                continue
            rel = f"{prefix}/{name}" if prefix else name
            if etype & 0x02:  # Directory entry -> d_off is child node index
                child_dirs.append((d_off, rel))
            elif etype & 0x01:  # File entry
                abs_d = data_off + d_off
                if abs_d + d_sz <= len(data):
                    payload = data[abs_d : abs_d + d_sz]
                    # Unwrap nested Yaz0/Yay0 inside RARC if entry flag indicates compressed
                    if (etype & 0x04) and len(payload) >= 16 and payload[:4] in (b"Yaz0", b"Yay0"):
                        payload, _ = maybe_decompress(payload)
                    out[rel] = payload
        for child in reversed(child_dirs):
            stack.append(child)

    return out


def unpack_archive_if_known(data: bytes) -> dict[str, bytes] | None:
    """If `data` (possibly Yaz0/Yay0-wrapped) is a U8 or RARC archive, unpack it."""
    unwrapped, _ = maybe_decompress(data)
    if len(unwrapped) >= 0x20 and struct.unpack_from(">I", unwrapped, 0)[0] == 0x55AA382D:
        return parse_u8(unwrapped)
    if len(unwrapped) >= 0x40 and unwrapped[:4] == b"RARC":
        return parse_rarc(unwrapped)
    return None


@dataclass(frozen=True)
class SymbolEntry:
    addr: int
    size: int
    name: str
    kind: int = 0  # 0 = Function, 1 = Data, 2 = Label


_MWCC_MAP_RE = re.compile(
    r"^\s*[0-9A-Fa-f]{8}\s+([0-9A-Fa-f]{6,8})\s+([0-9A-Fa-f]{8})\s+(?:[0-9A-Fa-f]{8}\s+)?(?:\d+\s+)?(.+?)\s*$"
)
_DTK_SYM_RE = re.compile(r"^\s*([^\s=]+)\s*=\s*([^:]+):0x([0-9A-Fa-f]+)\s*;(.*)$")
_DTK_TYPE_RE = re.compile(r"\btype:(function|object|label)\b")
_DTK_SIZE_RE = re.compile(r"\bsize:0x([0-9A-Fa-f]+)\b")
_SIMPLE_SYM_RE = re.compile(r"^\s*(?:0x)?([0-9A-Fa-f]{8})\s+(?:(?:(0x[0-9A-Fa-f]+)|([0-9A-Fa-f]{6,8}))\s+)?(\S+)")
_HEX8_RE = re.compile(r"^[0-9A-Fa-f]{8}$")
_MWCC_OBJ_TRAIL_RE = re.compile(r"^(.*?)\s+(?:[^\s()]+(?:\.(?:o|obj|a|lib|cpp|c|s))(?:\s+.*)?)$", re.IGNORECASE)


def _is_ignored_map_symbol(name: str) -> bool:
    return (
        not name
        or name.startswith(".")
        or name.startswith("(")
        or name.startswith("@")
        or name in ("UNUSED", "entry")
    )


def parse_symbol_map(text: str) -> list[SymbolEntry]:
    """Parse Metrowerks CodeWarrior .map, decomp-toolkit symbols.txt, or simple addr-name maps."""
    syms: list[SymbolEntry] = []
    seen: set[tuple[int, str]] = set()
    cur_section_is_code = True

    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith("#") or s.startswith("//"):
            continue
        low = s.lower()
        if low.startswith("memory map:"):
            break
        if low.endswith("section layout"):
            sec_name = low.split()[0] if low.split() else ""
            cur_section_is_code = sec_name in (".init", ".text")
            continue

        m = _DTK_SYM_RE.match(line)
        if m:
            name = m.group(1)
            sec_name = m.group(2).strip().lower()
            addr = int(m.group(3), 16)
            rest = m.group(4)
            tm = _DTK_TYPE_RE.search(rest)
            sm = _DTK_SIZE_RE.search(rest)
            if tm:
                tstr = tm.group(1)
                kind = 0 if tstr == "function" else (1 if tstr == "object" else 2)
            else:
                kind = 0 if (sec_name.startswith(".text") or sec_name.startswith(".init")) else 1
            size = int(sm.group(1), 16) if sm else 0
            if (addr, name) not in seen and 0x80000000 <= addr < 0x98000000:
                seen.add((addr, name))
                syms.append(SymbolEntry(addr=addr, size=size, name=name, kind=kind))
            continue

        m = _MWCC_MAP_RE.match(line)
        if m:
            size = int(m.group(1), 16)
            addr = int(m.group(2), 16)
            tail = m.group(3).strip()
            if "\t" in tail:
                name = tail.split("\t", 1)[0].strip()
            else:
                om = _MWCC_OBJ_TRAIL_RE.match(tail)
                name = om.group(1).strip() if om else tail.split(None, 1)[0]
            if _is_ignored_map_symbol(name) or _HEX8_RE.match(name):
                continue
            kind = 0 if cur_section_is_code else 1
            if (addr, name) not in seen and 0x80000000 <= addr < 0x98000000:
                seen.add((addr, name))
                syms.append(SymbolEntry(addr=addr, size=size, name=name, kind=kind))
            continue

        m = _SIMPLE_SYM_RE.match(line)
        if m:
            addr = int(m.group(1), 16)
            sz_tok = m.group(2) or m.group(3)
            size = int(sz_tok, 16) if sz_tok else 0
            name = m.group(4)
            if _is_ignored_map_symbol(name) or _HEX8_RE.match(name):
                continue
            if (addr, name) not in seen and 0x80000000 <= addr < 0x98000000:
                seen.add((addr, name))
                syms.append(SymbolEntry(addr=addr, size=size, name=name, kind=0))

    return syms


def pack_gcdsp(
    iram: bytes,
    dram: bytes = b"",
    *,
    is_wii: bool = False,
    iram_load_word: int = 0,
    entry_word: int = 0,
) -> bytes:
    """Wrap raw Macronix GC/Wii DSP IRAM/DRAM into a 32-byte GCDSP v1 container."""
    if len(iram) == 0:
        raise ValueError("GCDSP IRAM payload cannot be empty")
    if len(iram) % 2 != 0:
        iram = iram + b"\x00"
    if len(dram) % 2 != 0:
        dram = dram + b"\x00"
    if not (0 <= iram_load_word < 0x1000):
        raise ValueError(f"GCDSP iram_load_word out of range: {iram_load_word:#x}")
    max_iram = 0x2000 - iram_load_word * 2
    iram = iram[:max_iram]
    dram = dram[:0x2000]
    iram_words = len(iram) // 2
    if not (iram_load_word <= entry_word < iram_load_word + iram_words):
        raise ValueError(
            f"GCDSP entry_word {entry_word:#x} outside IRAM range "
            f"[{iram_load_word:#x}, {iram_load_word + iram_words:#x})"
        )
    hdr = struct.pack(
        ">8sIIIIII",
        b"GCDSP\x00\x00\x00",
        1,
        1 if is_wii else 0,
        len(iram),
        len(dram),
        iram_load_word,
        entry_word,
    )
    return hdr + iram + dram


def _looks_like_dsp_ucode(buf: bytes, off: int) -> bool:
    if off + 0x80 > len(buf):
        return False
    jmp_vecs = 0
    rti_vecs = 0
    for v in range(8):
        w0, w1 = struct.unpack_from(">HH", buf, off + v * 4)
        valid_target = (0x0010 <= w1 < 0x1000) or (0x8000 <= w1 < 0x9000)
        if w0 in (0x029F, 0x02BF) and valid_target:
            jmp_vecs += 1
        elif (w0 == 0x02FF and w1 in (0x0000, 0x02FF)) or (w0 == 0x0000 and w1 == 0x02FF):
            rti_vecs += 1
        elif w0 == 0x0000 and w1 == 0x0000:
            if v == 0:
                return False
        else:
            return False
    if jmp_vecs < 1:
        return False

    probe_end = min(len(buf), off + 512)
    hits = 0
    pos = off + 32
    while pos + 4 <= probe_end:
        w0, w1 = struct.unpack_from(">HH", buf, pos)
        if w0 in (0x02BF, 0x029F) and 0x8000 <= w1 < 0x9000:
            hits += 2
            pos += 4
        elif ((w0 & 0xFFC0) == 0x00C0 or (w0 & 0xFFE0) == 0x0080) and w1 >= 0xFF00:
            hits += 1
            pos += 4
        elif (
            (w0 & 0xF8FC) == 0x20FC
            or (w0 & 0xFCFC) == 0x2CFC
            or (w0 & 0xFEFC) == 0x28FC
            or (w0 & 0xFFFC) == 0x16FC
        ):
            # 1-word LRS/SRS/SRSH (@0xFC..0xFF) or SI (@0xFFFC..0xFFFF) mailbox access
            hits += 1
            pos += 4 if (w0 & 0xFFFC) == 0x16FC else 2
        else:
            pos += 2
    min_hits = 2 if (jmp_vecs + rti_vecs) >= 4 else 3
    return hits >= min_hits


def scan_dsp_ucodes_in_dol(dol_bytes: bytes, *, is_wii: bool = False) -> list[tuple[int, bytes]]:
    """Scan DOL data sections for 32-byte-aligned embedded Macronix DSP microcode blobs."""
    if len(dol_bytes) < 0x100:
        return []
    found: list[tuple[int, bytes]] = []
    # Data sections are slots 7..17 in the DOL header
    for slot in range(7, 18):
        foff = struct.unpack_from(">I", dol_bytes, slot * 4)[0]
        vaddr = struct.unpack_from(">I", dol_bytes, 0x48 + slot * 4)[0]
        size = struct.unpack_from(">I", dol_bytes, 0x90 + slot * 4)[0]
        if size < 0x80 or foff + size > len(dol_bytes):
            continue
        sec = dol_bytes[foff : foff + size]
        off = 0
        while off + 0x80 <= len(sec):
            if _looks_like_dsp_ucode(sec, off):
                # Cap extracted IRAM at 8 KiB (max physical IRAM) or remaining section size,
                # stopping early if another back-to-back DSP ucode header starts inside the window!
                blob_len = min(0x2000, (len(sec) - off) & ~0x1F)
                for next_rel in range(0x80, blob_len, 32):
                    if _looks_like_dsp_ucode(sec, off + next_rel):
                        blob_len = next_rel
                        break
                # Trim trailing zero padding (preserving 32-byte alignment)
                end = blob_len
                while end > 0x80 and sec[off + end - 32 : off + end] == b"\x00" * 32:
                    end -= 32
                found.append((vaddr + off, pack_gcdsp(sec[off : off + end], is_wii=is_wii)))
                off += max(end, 0x80)
            else:
                off += 32
    return found
