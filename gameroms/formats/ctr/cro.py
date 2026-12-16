from __future__ import annotations

from dataclasses import dataclass
import struct

CRO0_MAGIC = b"CRO0"
CRO0_MAGIC_OFFSET = 0x80
CRO0_HEADER_MIN_SIZE = 0x138
CRO0_DEFAULT_LOAD_BASE = 0x00100000

CRO_SEG_TEXT = 0
CRO_SEG_RODATA = 1
CRO_SEG_DATA = 2
CRO_SEG_BSS = 3

R_ARM_NONE = 0
R_ARM_ABS32 = 2
R_ARM_REL32 = 3
R_ARM_THM_PC22 = 10
R_ARM_CALL = 28
R_ARM_JUMP24 = 29
R_ARM_TARGET1 = 38
R_ARM_PREL31 = 42


@dataclass(frozen=True)
class CroSegment:
    index: int
    seg_id: int
    file_offset: int
    size: int


@dataclass(frozen=True)
class CroExport:
    name: str
    seg_id: int
    seg_offset: int


@dataclass(frozen=True)
class CroImport:
    name: str
    batch_offset: int


@dataclass(frozen=True)
class CroReloc:
    target_seg_id: int
    target_offset: int
    reloc_type: int
    is_end: bool
    is_last: bool
    sym_seg_id: int
    addend: int


@dataclass(frozen=True)
class CroImage:
    module_name: str
    file_size: int
    bss_size: int
    on_load_tag: int
    on_exit_tag: int
    on_unresolved_tag: int
    segments: tuple[CroSegment, ...]
    named_exports: tuple[CroExport, ...]
    indexed_exports: tuple[CroExport, ...]
    named_imports: tuple[CroImport, ...]
    internal_relocs: tuple[CroReloc, ...]


def _u32(buf: bytes, off: int) -> int:
    return struct.unpack_from("<I", buf, off)[0]


def _i32(buf: bytes, off: int) -> int:
    return struct.unpack_from("<i", buf, off)[0]


def _read_cstr(buf: bytes, off: int) -> str:
    if off <= 0 or off >= len(buf):
        return ""
    end = buf.find(b"\x00", off)
    if end == -1:
        end = len(buf)
    return buf[off:end].decode("ascii", "replace")


def decode_segment_tag(tag: int) -> tuple[int, int]:
    """Decode a 3DS CRO0 segment tag into (segment_id, offset_within_segment)."""
    if tag == 0xFFFFFFFF:
        return (-1, 0)
    return (tag & 0xF, tag >> 4)


def is_valid_cro0_bytes(header: bytes) -> bool:
    return (
        len(header) >= CRO0_HEADER_MIN_SIZE
        and header[CRO0_MAGIC_OFFSET : CRO0_MAGIC_OFFSET + 4] == CRO0_MAGIC
    )


def parse_cro0(data: bytes) -> CroImage:
    """Parse a 3DS CRO0 dynamic module according to the 3DBrew CRO0 specification."""
    if not is_valid_cro0_bytes(data):
        raise ValueError("not a valid CRO0 module")

    file_size = _u32(data, 0x90)
    bss_size = _u32(data, 0x94)
    on_load_tag = _u32(data, 0xA4)
    on_exit_tag = _u32(data, 0xA8)
    on_unresolved_tag = _u32(data, 0xAC)

    mod_name_off = _u32(data, 0xC0)
    mod_name_size = _u32(data, 0xC4)
    if 0 < mod_name_off < len(data):
        raw_mod = data[mod_name_off : min(len(data), mod_name_off + mod_name_size)]
        module_name = raw_mod.split(b"\x00", 1)[0].decode("ascii", "replace")
    else:
        module_name = _read_cstr(data, _u32(data, 0x84))

    seg_off = _u32(data, 0xC8)
    seg_num = _u32(data, 0xCC)
    segments: list[CroSegment] = []
    for idx in range(seg_num):
        pos = seg_off + idx * 12
        if pos + 12 > len(data):
            break
        s_off, s_size, s_id = struct.unpack_from("<III", data, pos)
        segments.append(CroSegment(index=idx, seg_id=s_id, file_offset=s_off, size=s_size))

    exp_named_off = _u32(data, 0xD0)
    exp_named_num = _u32(data, 0xD4)
    named_exports: list[CroExport] = []
    for idx in range(exp_named_num):
        pos = exp_named_off + idx * 8
        if pos + 8 > len(data):
            break
        name_off, tag = struct.unpack_from("<II", data, pos)
        seg_id, off = decode_segment_tag(tag)
        if seg_id >= 0:
            name = _read_cstr(data, name_off) or f"export_{idx}"
            named_exports.append(CroExport(name=name, seg_id=seg_id, seg_offset=off))

    exp_idx_off = _u32(data, 0xD8)
    exp_idx_num = _u32(data, 0xDC)
    indexed_exports: list[CroExport] = []
    for idx in range(exp_idx_num):
        pos = exp_idx_off + idx * 4
        if pos + 4 > len(data):
            break
        tag = _u32(data, pos)
        seg_id, off = decode_segment_tag(tag)
        if seg_id >= 0:
            indexed_exports.append(
                CroExport(name=f"cro_export_{idx}", seg_id=seg_id, seg_offset=off)
            )

    imp_named_off = _u32(data, 0x100)
    imp_named_num = _u32(data, 0x104)
    named_imports: list[CroImport] = []
    for idx in range(imp_named_num):
        pos = imp_named_off + idx * 8
        if pos + 8 > len(data):
            break
        name_off, batch_off = struct.unpack_from("<II", data, pos)
        name = _read_cstr(data, name_off)
        if name:
            named_imports.append(CroImport(name=name, batch_offset=batch_off))

    reloc_off = _u32(data, 0x128)
    reloc_num = _u32(data, 0x12C)
    internal_relocs: list[CroReloc] = []
    for idx in range(reloc_num):
        pos = reloc_off + idx * 12
        if pos + 12 > len(data):
            break
        target_tag = _u32(data, pos)
        rtype, is_end, is_last, sym_seg = struct.unpack_from("<BBBB", data, pos + 4)
        addend = _i32(data, pos + 8)
        t_seg, t_off = decode_segment_tag(target_tag)
        if t_seg >= 0:
            internal_relocs.append(
                CroReloc(
                    target_seg_id=t_seg,
                    target_offset=t_off,
                    reloc_type=rtype,
                    is_end=bool(is_end),
                    is_last=bool(is_last),
                    sym_seg_id=sym_seg,
                    addend=addend,
                )
            )

    return CroImage(
        module_name=module_name,
        file_size=file_size,
        bss_size=bss_size,
        on_load_tag=on_load_tag,
        on_exit_tag=on_exit_tag,
        on_unresolved_tag=on_unresolved_tag,
        segments=tuple(segments),
        named_exports=tuple(named_exports),
        indexed_exports=tuple(indexed_exports),
        named_imports=tuple(named_imports),
        internal_relocs=tuple(internal_relocs),
    )


def apply_cro0_internal_relocs(
    seg_buffers: dict[int, bytearray],
    seg_bases: dict[int, int],
    relocs: tuple[CroReloc, ...] | list[CroReloc],
) -> int:
    """Apply CRO0 internal relocations in-place to per-segment mutable bytearrays."""
    applied = 0
    for rel in relocs:
        if rel.reloc_type == R_ARM_NONE:
            continue
        buf = seg_buffers.get(rel.target_seg_id)
        patch_base = seg_bases.get(rel.target_seg_id)
        sym_base = seg_bases.get(rel.sym_seg_id)
        if buf is None or patch_base is None or sym_base is None:
            continue
        off = rel.target_offset
        if off < 0 or off + 4 > len(buf):
            continue

        patch_addr = patch_base + off
        target_val = (sym_base + rel.addend) & 0xFFFFFFFF

        if rel.reloc_type in (R_ARM_ABS32, R_ARM_TARGET1):
            struct.pack_into("<I", buf, off, target_val)
            applied += 1
        elif rel.reloc_type == R_ARM_REL32:
            struct.pack_into("<I", buf, off, (target_val - patch_addr) & 0xFFFFFFFF)
            applied += 1
        elif rel.reloc_type in (R_ARM_CALL, R_ARM_JUMP24):
            orig = struct.unpack_from("<I", buf, off)[0]
            delta = (target_val - (patch_addr + 8)) >> 2
            patched = (orig & 0xFF000000) | (delta & 0x00FFFFFF)
            struct.pack_into("<I", buf, off, patched)
            applied += 1
        elif rel.reloc_type == R_ARM_PREL31:
            orig = struct.unpack_from("<I", buf, off)[0]
            delta = (target_val - patch_addr) & 0x7FFFFFFF
            struct.pack_into("<I", buf, off, (orig & 0x80000000) | delta)
            applied += 1
        elif rel.reloc_type == R_ARM_THM_PC22:
            hw0, hw1 = struct.unpack_from("<HH", buf, off)
            delta = target_val - (patch_addr + 4)
            hw0 = (hw0 & 0xF800) | ((delta >> 12) & 0x7FF)
            hw1 = (hw1 & 0xF800) | ((delta >> 1) & 0x7FF)
            struct.pack_into("<HH", buf, off, hw0, hw1)
            applied += 1
    return applied


def _align_up(val: int, align: int) -> int:
    return (val + align - 1) & ~(align - 1)


try:
    from binaryninja import (
        MetadataStoreFlag,
        SectionSemantics,
        SegmentFlag,
        Symbol,
        SymbolType,
        log_error,
    )

    from ...core.platform import select_arm_thumb_platforms
    from ...core.symbols import SymbolDemangler
    from ...core.tags import add_tag
    from ...core.view_base import BaseRomView

    class CtrCroView(BaseRomView):
        name = "3DS CRO0"
        long_name = "3DS CRO0 Dynamic Module"

        @classmethod
        def is_valid_for_data(cls, data) -> bool:
            header = data.read(0, CRO0_HEADER_MIN_SIZE)
            return is_valid_cro0_bytes(header)

        def init(self) -> bool:
            try:
                arm_arch, arm_plat, thumb_plat, is_native = select_arm_thumb_platforms(
                    "ctr-arm11", "ctr-arm11-thumb", ["armv7"]
                )
                if arm_arch is None or arm_plat is None:
                    return False
                self.arch = arm_arch
                self.platform = arm_plat

                raw_bytes = self.raw.read(0, self.raw.length)
                cro = parse_cro0(raw_bytes)

                seg_bases: dict[int, int] = {}
                seg_buffers: dict[int, bytearray] = {}
                seg_meta: list[tuple[CroSegment, int]] = []
                cursor = CRO0_DEFAULT_LOAD_BASE

                for seg in cro.segments:
                    if seg.size == 0:
                        continue
                    vaddr = cursor
                    seg_bases[seg.seg_id] = vaddr
                    seg_meta.append((seg, vaddr))
                    if seg.seg_id != CRO_SEG_BSS and seg.file_offset + seg.size <= len(raw_bytes):
                        seg_buffers[seg.seg_id] = bytearray(
                            raw_bytes[seg.file_offset : seg.file_offset + seg.size]
                        )
                    cursor = _align_up(vaddr + seg.size, 0x1000)

                if CRO_SEG_BSS not in seg_bases and cro.bss_size > 0:
                    seg_bases[CRO_SEG_BSS] = cursor
                    seg_meta.append(
                        (
                            CroSegment(
                                index=len(cro.segments),
                                seg_id=CRO_SEG_BSS,
                                file_offset=0,
                                size=cro.bss_size,
                            ),
                            cursor,
                        )
                    )
                    cursor = _align_up(cursor + cro.bss_size, 0x1000)

                apply_cro0_internal_relocs(seg_buffers, seg_bases, cro.internal_relocs)

                seg_styles = {
                    CRO_SEG_TEXT: (
                        ".text",
                        SegmentFlag.SegmentReadable | SegmentFlag.SegmentExecutable,
                        SectionSemantics.ReadOnlyCodeSectionSemantics,
                        "Code",
                    ),
                    CRO_SEG_RODATA: (
                        ".rodata",
                        SegmentFlag.SegmentReadable,
                        SectionSemantics.ReadOnlyDataSectionSemantics,
                        "Data",
                    ),
                    CRO_SEG_DATA: (
                        ".data",
                        SegmentFlag.SegmentReadable | SegmentFlag.SegmentWritable,
                        SectionSemantics.ReadWriteDataSectionSemantics,
                        "Data",
                    ),
                    CRO_SEG_BSS: (
                        ".bss",
                        SegmentFlag.SegmentReadable | SegmentFlag.SegmentWritable,
                        SectionSemantics.ReadWriteDataSectionSemantics,
                        "BSS",
                    ),
                }

                code_ranges: list[list[int]] = []
                for seg, vaddr in seg_meta:
                    sec_name, flags, sem, sec_type = seg_styles.get(
                        seg.seg_id,
                        (
                            f".seg{seg.seg_id}",
                            SegmentFlag.SegmentReadable,
                            SectionSemantics.ReadOnlyDataSectionSemantics,
                            "Data",
                        ),
                    )
                    buf = seg_buffers.get(seg.seg_id)
                    self.add_auto_segment(vaddr, seg.size, 0, 0, flags)
                    self.add_auto_section(
                        name=sec_name,
                        start=vaddr,
                        length=seg.size,
                        semantics=sem,
                        type=sec_type,
                    )
                    if buf is not None and not self.file.has_database:
                        self.memory_map.add_memory_region(f"cro_{sec_name}", vaddr, bytes(buf), flags)
                    add_tag(self, vaddr, "Region", f"CRO0 {sec_name}")
                    if seg.seg_id == CRO_SEG_TEXT:
                        code_ranges.append([vaddr, vaddr + seg.size])

                demangler = SymbolDemangler(self)

                # Synthesize extern slots for named imports so analysts can browse module dependencies.
                if cro.named_imports:
                    ext_base = cursor
                    ext_size = _align_up(len(cro.named_imports) * 4, 0x1000)
                    self.add_auto_segment(
                        ext_base, ext_size, 0, 0, SegmentFlag.SegmentReadable | SegmentFlag.SegmentExecutable
                    )
                    self.add_auto_section(
                        name=".extern",
                        start=ext_base,
                        length=ext_size,
                        semantics=SectionSemantics.ExternalSectionSemantics,
                        type="Extern",
                    )
                    for idx, imp in enumerate(cro.named_imports):
                        slot = ext_base + idx * 4
                        self.define_auto_symbol(
                            demangler.make_symbol(SymbolType.ImportedFunctionSymbol, slot, imp.name)
                        )

                def _resolve_tag(tag: int) -> tuple[int, bool] | None:
                    sid, soff = decode_segment_tag(tag)
                    if sid < 0 or sid not in seg_bases:
                        return None
                    raw_addr = seg_bases[sid] + soff
                    return (raw_addr & ~1, bool(raw_addr & 1))

                # Define lifecycle callbacks (OnLoad / OnExit / OnUnresolved).
                first_entry: int | None = None
                for cb_name, cb_tag in (
                    ("nnroControlObject_OnLoad", cro.on_load_tag),
                    ("nnroControlObject_OnExit", cro.on_exit_tag),
                    ("nnroControlObject_OnUnresolved", cro.on_unresolved_tag),
                ):
                    resolved = _resolve_tag(cb_tag)
                    if resolved is None:
                        continue
                    addr, is_thumb = resolved
                    plat = thumb_plat if (is_thumb and thumb_plat is not None) else self.platform
                    self.add_entry_point(addr, plat)
                    self.define_auto_symbol_and_var_or_function(
                        Symbol(SymbolType.FunctionSymbol, addr, cb_name), plat=plat
                    )
                    if first_entry is None:
                        first_entry = addr

                # Define named and indexed exports.
                for exp in (*cro.named_exports, *cro.indexed_exports):
                    base = seg_bases.get(exp.seg_id)
                    if base is None:
                        continue
                    raw_addr = base + exp.seg_offset
                    addr = raw_addr & ~1
                    if exp.seg_id == CRO_SEG_TEXT:
                        plat = (
                            thumb_plat
                            if ((raw_addr & 1) and thumb_plat is not None)
                            else self.platform
                        )
                        self.add_entry_point(addr, plat)
                        self.define_auto_symbol_and_var_or_function(
                            demangler.make_symbol(SymbolType.FunctionSymbol, addr, exp.name),
                            plat=plat,
                        )
                        if first_entry is None:
                            first_entry = addr
                    else:
                        self.define_auto_symbol(
                            demangler.make_symbol(SymbolType.DataSymbol, addr, exp.name)
                        )

                self._entry_point = first_entry if first_entry is not None else seg_bases.get(CRO_SEG_TEXT, CRO0_DEFAULT_LOAD_BASE)
                if cro.module_name:
                    add_tag(self, self._entry_point, "Module", f"CRO0 {cro.module_name}")

                if is_native and code_ranges:
                    self.store_metadata(
                        "armgame.context",
                        {
                            "version": 1,
                            "console": "ctr",
                            "abi_float": "hard",
                            "code_ranges": code_ranges,
                        },
                        MetadataStoreFlag.MetadataStorePersistent,
                    )

                return True
            except Exception as exc:
                log_error(f"[3DS CRO0] init failed: {exc}")
                return False

    CtrCroView.register()
except ImportError:
    pass
