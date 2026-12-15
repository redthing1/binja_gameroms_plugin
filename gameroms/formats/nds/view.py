from __future__ import annotations

from dataclasses import dataclass
import json
from typing import Optional

from binaryninja import (
    BinaryViewType,
    SectionSemantics,
    SegmentFlag,
    Settings,
    Symbol,
    SymbolType,
    Type,
    log_error,
)

from ...core.platform import select_arm_thumb_platforms
from ...core.regions import RegionSpec
from ...core.tags import add_tag
from ...core.view_base import BaseRomView
from .annotate import (
    annotate_bios_swi_stubs,
    annotate_rom_metadata,
    annotate_system_memory,
    register_nds_types,
)
from .loader import (
    LoadedAutoload,
    LoadedBinary,
    load_main_binary,
    load_overlay_bytes,
    overlay_effective_size,
    pad_overlay_data,
    parse_overlay_sinit_table,
    ranges_overlap,
    select_non_overlapping_overlays,
    subtract_ranges,
)
from .mmio import nds_mmio_registers
from .model import NdsImage, NdsOverlayInfo, read_nds_image
from .parse import is_valid_nds

OVERLAY_SETTING_KEY = "loader.nds.overlay"
OVERLAY_SETTING_GROUP = "loader.nds"
OVERLAY_SETTING_GROUP_TITLE = "NDS"

_CODE_FLAGS = (
    SegmentFlag.SegmentReadable
    | SegmentFlag.SegmentExecutable
    | SegmentFlag.SegmentContainsCode
    | SegmentFlag.SegmentContainsData
)
_RW_DATA_FLAGS = (
    SegmentFlag.SegmentReadable
    | SegmentFlag.SegmentWritable
    | SegmentFlag.SegmentContainsData
)


@dataclass(frozen=True)
class OverlaySelection:
    entry: NdsOverlayInfo
    data: bytes
    size: int


def _root_view(view):
    root = view
    while getattr(root, "parent_view", None) is not None:
        root = root.parent_view
    return root


def _is_arm9_itcm(vma: int) -> bool:
    return 0x00000000 <= vma < 0x02000000


def _is_arm9_dtcm(vma: int, *, is_dsi: bool = False) -> bool:
    if 0x027E0000 <= vma < 0x027E4000:
        return True
    return is_dsi and (0x02FE0000 <= vma < 0x02FE4000)


def _detect_tcm_bases(loaded: LoadedBinary, *, is_dsi: bool) -> tuple[int, int]:
    """Return (itcm_base, dtcm_base) from ARM9 autoloads, falling back to NitroSDK defaults."""
    itcm_base = 0x01FF8000
    dtcm_base = 0x02FE0000 if is_dsi else 0x027E0000
    for block in loaded.autoloads:
        if _is_arm9_itcm(block.vma):
            itcm_base = block.vma & ~0x7FFF
        elif _is_arm9_dtcm(block.vma, is_dsi=is_dsi):
            dtcm_base = block.vma & ~0x3FFF
    return itcm_base, dtcm_base


def _autoload_label(
    cpu: str, block: LoadedAutoload, *, is_dsi: bool = False
) -> tuple[str, bool]:
    """Return (section_base_name, is_executable) for an autoload block."""
    if cpu == "ARM9":
        if _is_arm9_itcm(block.vma):
            return ".itcm", True
        if _is_arm9_dtcm(block.vma, is_dsi=is_dsi):
            return ".dtcm", False
    elif 0x037F8000 <= block.vma < 0x03810000:
        return ".arm7.wram", True
    return f".{cpu.lower()}.autoload.{block.index}", True


def _hardware_regions(
    cpu: str,
    *,
    is_dsi: bool,
    itcm_base: int = 0x01FF8000,
    dtcm_base: int = 0x027E0000,
) -> list[RegionSpec]:
    main_ram_size = 0x01000000 if is_dsi else 0x00400000
    rw = SectionSemantics.ReadWriteDataSectionSemantics
    # Map dedicated TCM and System RAM windows before Main RAM so DSi 16MB Main RAM
    # carves around them cleanly instead of swallowing them.
    if cpu == "ARM9":
        return [
            RegionSpec("ITCM", itcm_base, 0x00008000, _RW_DATA_FLAGS, section=".itcm.free", section_semantics=rw, section_type="RAM"),
            RegionSpec("DTCM", dtcm_base, 0x00004000, _RW_DATA_FLAGS, section=".dtcm.free", section_semantics=rw, section_type="RAM"),
            RegionSpec("System RAM", 0x027FF000, 0x00001000, _RW_DATA_FLAGS, section=".sysram", section_semantics=rw, section_type="RAM"),
            RegionSpec("Main RAM", 0x02000000, main_ram_size, _RW_DATA_FLAGS, section=".ram", section_semantics=rw, section_type="RAM"),
            RegionSpec("Shared WRAM", 0x03000000, 0x00008000, _RW_DATA_FLAGS, section=".wram.shared", section_semantics=rw, section_type="RAM"),
            RegionSpec("IO", 0x04000000, 0x00001080, _RW_DATA_FLAGS, section=".io", section_semantics=rw, section_type="MMIO"),
            RegionSpec("IO-IPC", 0x04100000, 0x00000020, _RW_DATA_FLAGS, section=".io.ipc", section_semantics=rw, section_type="MMIO"),
            RegionSpec("Palette", 0x05000000, 0x00000800, _RW_DATA_FLAGS, section=".palette", section_semantics=rw, section_type="RAM"),
            RegionSpec("VRAM", 0x06000000, 0x000A4000, _RW_DATA_FLAGS, section=".vram", section_semantics=rw, section_type="RAM"),
            RegionSpec("VRAM LCDC", 0x06800000, 0x000A4000, _RW_DATA_FLAGS, section=".vram.lcdc", section_semantics=rw, section_type="RAM"),
            RegionSpec("OAM", 0x07000000, 0x00000800, _RW_DATA_FLAGS, section=".oam", section_semantics=rw, section_type="RAM"),
        ]
    return [
        RegionSpec("System RAM", 0x027FF000, 0x00001000, _RW_DATA_FLAGS, section=".sysram", section_semantics=rw, section_type="RAM"),
        RegionSpec("Main RAM", 0x02000000, main_ram_size, _RW_DATA_FLAGS, section=".ram", section_semantics=rw, section_type="RAM"),
        RegionSpec("Shared WRAM", 0x03000000, 0x00008000, _RW_DATA_FLAGS, section=".wram.shared", section_semantics=rw, section_type="RAM"),
        RegionSpec("ARM7 WRAM", 0x037F8000, 0x00018000, _RW_DATA_FLAGS, section=".wram.arm7", section_semantics=rw, section_type="RAM"),
        RegionSpec("IO", 0x04000000, 0x00000600, _RW_DATA_FLAGS, section=".io", section_semantics=rw, section_type="MMIO"),
        RegionSpec("IO-IPC", 0x04100000, 0x00000020, _RW_DATA_FLAGS, section=".io.ipc", section_semantics=rw, section_type="MMIO"),
        RegionSpec("Wifi", 0x04800000, 0x00008000, _RW_DATA_FLAGS, section=".wifi", section_semantics=rw, section_type="MMIO"),
    ]


def _platform_for_address(addr: int, arm_platform, thumb_platform):
    if (addr & 1) and thumb_platform is not None:
        return thumb_platform
    return arm_platform


def _strip_thumb_bit(addr: int) -> int:
    return addr & ~1


def _overlay_choices(overlays: list[NdsOverlayInfo]) -> tuple[list[str], list[str]]:
    overlay_ids = sorted({ovl.overlay_id for ovl in overlays})
    choices = ["auto", "none"] + [str(oid) for oid in overlay_ids]
    descs = [
        "Automatically map all non-overlapping overlays",
        "Do not map any overlays",
    ]
    by_id = {ovl.overlay_id: ovl for ovl in overlays}
    for oid in overlay_ids:
        ovl = by_id[oid]
        size = ovl.ram_size if ovl.ram_size > 0 else ovl.file_size
        comp = "compressed" if ovl.is_compressed else "raw"
        descs.append(
            f"ram=0x{ovl.ram_address:08x} size=0x{size:x} bss=0x{ovl.bss_size:x} file_id={ovl.file_id} {comp}"
        )
    return choices, descs


def _load_settings_with_defaults(cls, data):
    registered_view = cls.registered_view_type
    if registered_view is not None:
        try:
            parsed = registered_view.parse(data)
            if parsed is not None:
                return registered_view.get_default_load_settings_for_data(parsed)
        except Exception:
            pass
        try:
            return registered_view.get_default_load_settings_for_data(data)
        except Exception:
            pass
    return Settings("nds_load_settings")


class NdsViewBase(BaseRomView):
    cpu_name = "ARM9"

    @classmethod
    def is_valid_for_data(cls, data) -> bool:
        return is_valid_nds(data)

    @classmethod
    def get_load_settings_for_data(cls, data):
        load_settings = _load_settings_with_defaults(cls, data)
        load_settings.register_group(OVERLAY_SETTING_GROUP, OVERLAY_SETTING_GROUP_TITLE)

        overlays: list[NdsOverlayInfo] = []
        try:
            image = read_nds_image(_root_view(data))
            if image is not None:
                overlays = (
                    image.arm9_overlays
                    if cls.cpu_name == "ARM9"
                    else image.arm7_overlays
                )
        except Exception:
            overlays = []

        choices, descs = _overlay_choices(overlays)
        props = {
            "title": "Overlay",
            "type": "string",
            "default": "auto",
            "description": "Overlay selection: 'auto' (all non-overlapping), 'none', or an overlay ID.",
            "optional": True,
            "enum": choices,
            "enumDescriptions": descs,
        }
        if not load_settings.contains(OVERLAY_SETTING_KEY):
            load_settings.register_setting(OVERLAY_SETTING_KEY, json.dumps(props))
        load_settings.update_property(OVERLAY_SETTING_KEY, json.dumps(props))
        return load_settings

    def init(self) -> bool:
        try:
            if self.cpu_name == "ARM9":
                arch, platform, thumb_platform, _ = select_arm_thumb_platforms(
                    "nds-arm9",
                    "nds-arm9-thumb",
                    ["armv5t", "armv5te", "armv5tej", "armv5", "armv7"],
                )
            else:
                arch, platform, thumb_platform, _ = select_arm_thumb_platforms(
                    "nds-arm7",
                    "nds-arm7-thumb",
                    ["armv4t", "armv4", "armv5t", "armv5te", "armv5tej", "armv7"],
                )
            if arch is None or platform is None:
                log_error(f"[NDS {self.cpu_name}] failed to resolve architecture")
                return False
            self.arch = arch
            self.platform = platform
            self._thumb_platform = thumb_platform

            image = read_nds_image(self.raw)
            if image is None:
                return False

            loaded = load_main_binary(image, self.cpu_name)
            if loaded is None:
                return False

            occupied: list[tuple[int, int]] = []
            itcm_base, dtcm_base = _detect_tcm_bases(loaded, is_dsi=image.header.is_dsi)
            register_nds_types(self)
            self._map_main_binary(loaded, occupied)
            self._map_autoloads(loaded, occupied, is_dsi=image.header.is_dsi)

            selections = self._select_overlays(image, occupied)
            for selection in selections:
                self._map_overlay(selection, occupied)

            self._map_hardware_regions(
                image, occupied, itcm_base=itcm_base, dtcm_base=dtcm_base
            )
            self.define_mmio_registers(nds_mmio_registers(self.cpu_name))
            annotate_system_memory(self, self.cpu_name, dtcm_base=dtcm_base)
            annotate_rom_metadata(self, image, loaded, self.cpu_name)
            return True
        except Exception as exc:
            log_error(f"[NDS {self.cpu_name}] init failed: {exc}")
            return False

    def _get_overlay_setting(self) -> str:
        load_settings = self.get_load_settings(self.name)
        if load_settings is None or not load_settings.contains(OVERLAY_SETTING_KEY):
            return "auto"
        choice = load_settings.get_string(OVERLAY_SETTING_KEY, self)
        return choice.strip() if choice else "auto"

    def _select_overlays(
        self, image: NdsImage, occupied: list[tuple[int, int]]
    ) -> list[OverlaySelection]:
        overlays = (
            image.arm9_overlays if self.cpu_name == "ARM9" else image.arm7_overlays
        )
        if not overlays:
            return []

        choice = self._get_overlay_setting()
        if choice == "none":
            return []

        if choice == "auto":
            chosen = select_non_overlapping_overlays(overlays, occupied)
        else:
            by_id = {ovl.overlay_id: ovl for ovl in overlays}
            chosen = []
            chosen_spans: list[tuple[int, int]] = []
            for token in choice.split(","):
                token = token.strip()
                if not token:
                    continue
                try:
                    oid = int(token, 10)
                except ValueError:
                    continue
                entry = by_id.get(oid)
                if entry is None:
                    continue
                span = (entry.ram_address, entry.ram_address + entry.total_ram_size)
                if any(ranges_overlap(span, prev) for prev in chosen_spans):
                    log_error(
                        f"[NDS {self.cpu_name}] skipping overlapping overlay {oid}"
                    )
                    continue
                if any(ranges_overlap(span, occ) for occ in occupied):
                    log_error(
                        f"[NDS {self.cpu_name}] skipping overlay {oid} overlapping main binary"
                    )
                    continue
                chosen.append(entry)
                chosen_spans.append(span)

        selections: list[OverlaySelection] = []
        for entry in chosen:
            data = load_overlay_bytes(image, entry)
            size = overlay_effective_size(entry, data)
            if size <= 0:
                continue
            selections.append(OverlaySelection(entry=entry, data=data, size=size))
        return selections

    def _map_segment(
        self,
        region_name: str,
        addr: int,
        size: int,
        file_offset: int,
        file_len: int,
        flags: SegmentFlag,
        section_name: str,
        section_semantics: SectionSemantics,
        section_type: str,
        data: Optional[bytes] = None,
    ) -> None:
        if size <= 0:
            return
        self.add_auto_segment(addr, size, file_offset, file_len, flags)
        self.add_auto_section(
            name=section_name,
            start=addr,
            length=size,
            semantics=section_semantics,
            type=section_type,
        )
        if data and not self.file.has_database:
            self.memory_map.add_memory_region(region_name, addr, data, flags)

    def _map_main_binary(
        self, loaded: LoadedBinary, occupied: list[tuple[int, int]]
    ) -> None:
        prefix = self.cpu_name.lower()
        size = loaded.effective_size
        if size > 0:
            if loaded.decompressed:
                file_offset, file_len, data = 0, 0, loaded.data
            else:
                file_offset = loaded.rom_offset
                file_len = min(loaded.rom_size, size)
                data = None
            self._map_segment(
                f"{prefix}_main",
                loaded.load_addr,
                size,
                file_offset,
                file_len,
                _CODE_FLAGS,
                f".{prefix}",
                SectionSemantics.ReadOnlyCodeSectionSemantics,
                "CODE",
                data,
            )
            occupied.append((loaded.load_addr, loaded.load_addr + size))
            add_tag(self, loaded.load_addr, "Region", f"{self.cpu_name} main")

        if loaded.bss_start is not None and loaded.bss_size:
            bss_pieces = subtract_ranges(loaded.bss_start, loaded.bss_size, occupied)
            for idx, (bss_addr, bss_size) in enumerate(bss_pieces):
                sec = f".{prefix}.bss" if len(bss_pieces) == 1 else f".{prefix}.bss.{idx}"
                self._map_segment(
                    f"{prefix}_bss_{idx}",
                    bss_addr,
                    bss_size,
                    0,
                    0,
                    _RW_DATA_FLAGS,
                    sec,
                    SectionSemantics.ReadWriteDataSectionSemantics,
                    "BSS",
                    None,
                )
                occupied.append((bss_addr, bss_addr + bss_size))

        entry_addr = _strip_thumb_bit(loaded.entry)
        entry_platform = _platform_for_address(
            loaded.entry, self.platform, self._thumb_platform
        )
        self.add_entry_point(entry_addr, entry_platform)
        self._entry_point = entry_addr
        entry_name = f"nds_{prefix}_entry"
        self.define_auto_symbol_and_var_or_function(
            Symbol(SymbolType.FunctionSymbol, entry_addr, entry_name),
            plat=entry_platform,
        )
        add_tag(self, entry_addr, "Entry", entry_name)

        if loaded.autoload_hook:
            hook_addr = _strip_thumb_bit(loaded.autoload_hook)
            if loaded.load_addr <= hook_addr < loaded.load_addr + size:
                hook_platform = _platform_for_address(
                    loaded.autoload_hook, self.platform, self._thumb_platform
                )
                self.define_auto_symbol_and_var_or_function(
                    Symbol(
                        SymbolType.FunctionSymbol,
                        hook_addr,
                        f"nds_{prefix}_autoload_done",
                    ),
                    plat=hook_platform,
                )

    def _map_autoloads(
        self,
        loaded: LoadedBinary,
        occupied: list[tuple[int, int]],
        *,
        is_dsi: bool = False,
    ) -> None:
        prefix = self.cpu_name.lower()
        used_names: dict[str, int] = {}
        for block in loaded.autoloads:
            base_name, is_exec = _autoload_label(self.cpu_name, block, is_dsi=is_dsi)
            count = used_names.get(base_name, 0)
            used_names[base_name] = count + 1
            sec_name = base_name if count == 0 else f"{base_name}.{count}"

            if block.size > 0 and not any(
                ranges_overlap((block.vma, block.end), occ) for occ in occupied
            ):
                self._map_segment(
                    f"{prefix}_autoload_{block.index}",
                    block.vma,
                    block.size,
                    0,
                    0,
                    _CODE_FLAGS if is_exec else _RW_DATA_FLAGS,
                    sec_name,
                    SectionSemantics.ReadOnlyCodeSectionSemantics
                    if is_exec
                    else SectionSemantics.ReadWriteDataSectionSemantics,
                    "CODE" if is_exec else "DATA",
                    block.data,
                )
                occupied.append((block.vma, block.end))
                add_tag(self, block.vma, "Region", f"{self.cpu_name} {sec_name}")
                if block.static_init:
                    init_addr = _strip_thumb_bit(block.static_init)
                    if block.vma <= init_addr < block.end:
                        init_plat = _platform_for_address(
                            block.static_init, self.platform, self._thumb_platform
                        )
                        self.add_entry_point(init_addr, init_plat)
                        self.define_auto_symbol_and_var_or_function(
                            Symbol(
                                SymbolType.FunctionSymbol,
                                init_addr,
                                f"{prefix}_autoload_{block.index}_init",
                            ),
                            plat=init_plat,
                        )

            if block.bss_size > 0:
                bss_pieces = subtract_ranges(block.bss_start, block.bss_size, occupied)
                for idx, (bss_addr, bss_size) in enumerate(bss_pieces):
                    bss_sec = (
                        f"{sec_name}.bss"
                        if len(bss_pieces) == 1
                        else f"{sec_name}.bss.{idx}"
                    )
                    self._map_segment(
                        f"{prefix}_autoload_{block.index}_bss_{idx}",
                        bss_addr,
                        bss_size,
                        0,
                        0,
                        _RW_DATA_FLAGS,
                        bss_sec,
                        SectionSemantics.ReadWriteDataSectionSemantics,
                        "BSS",
                        None,
                    )
                    occupied.append((bss_addr, bss_addr + bss_size))

    def _map_overlay(
        self, selection: OverlaySelection, occupied: list[tuple[int, int]]
    ) -> None:
        prefix = self.cpu_name.lower()
        entry = selection.entry
        data = selection.data
        size = selection.size
        overlay_addr = entry.ram_address
        overlay_end = overlay_addr + size

        file_offset = 0
        file_len = 0
        data_region = None
        if entry.is_compressed or entry.file_size < size:
            data_region = pad_overlay_data(data, size)
        else:
            file_offset = entry.file_start
            file_len = min(entry.file_size, size)

        self._map_segment(
            f"{prefix}_ovl_{entry.overlay_id}",
            overlay_addr,
            size,
            file_offset,
            file_len,
            _CODE_FLAGS,
            f".{prefix}.ovl.{entry.overlay_id}",
            SectionSemantics.ReadOnlyCodeSectionSemantics,
            "Overlay",
            data_region,
        )
        occupied.append((overlay_addr, overlay_end))

        add_tag(
            self,
            overlay_addr,
            "Overlay",
            f"{self.cpu_name} overlay {entry.overlay_id}",
        )
        self.set_comment_at(
            overlay_addr,
            (
                f"Overlay {entry.overlay_id} file_id={entry.file_id} "
                f"ram=0x{overlay_addr:08x} size=0x{size:x} bss=0x{entry.bss_size:x} "
                f"compressed={entry.is_compressed}"
            ),
        )

        # Static initializer table: array of function pointers, NOT a single function.
        sinit_ptrs = parse_overlay_sinit_table(entry, pad_overlay_data(data, size))
        if sinit_ptrs:
            table_addr = entry.static_initializer_start_address
            table_count = (
                entry.static_initializer_end_address - table_addr
            ) // 4
            fn_ptr_type = Type.pointer(self.arch, Type.function(Type.void(), []))
            self.define_data_var(
                table_addr,
                Type.array(fn_ptr_type, table_count),
                f"{prefix}_ovl_{entry.overlay_id}_sinit_table",
            )
            for idx, ptr in enumerate(sinit_ptrs):
                fn_addr = _strip_thumb_bit(ptr)
                if overlay_addr <= fn_addr < overlay_end:
                    fn_platform = _platform_for_address(
                        ptr, self.platform, self._thumb_platform
                    )
                    self.add_entry_point(fn_addr, fn_platform)
                    self.define_auto_symbol_and_var_or_function(
                        Symbol(
                            SymbolType.FunctionSymbol,
                            fn_addr,
                            f"{prefix}_ovl_{entry.overlay_id}_sinit_{idx}",
                        ),
                        plat=fn_platform,
                    )

        if entry.bss_size > 0:
            bss_pieces = subtract_ranges(overlay_end, entry.bss_size, occupied)
            for idx, (bss_addr, bss_size) in enumerate(bss_pieces):
                bss_sec = (
                    f".{prefix}.ovl.{entry.overlay_id}.bss"
                    if len(bss_pieces) == 1
                    else f".{prefix}.ovl.{entry.overlay_id}.bss.{idx}"
                )
                self._map_segment(
                    f"{prefix}_ovl_{entry.overlay_id}_bss_{idx}",
                    bss_addr,
                    bss_size,
                    0,
                    0,
                    _RW_DATA_FLAGS,
                    bss_sec,
                    SectionSemantics.ReadWriteDataSectionSemantics,
                    "BSS",
                    None,
                )
                occupied.append((bss_addr, bss_addr + bss_size))

    def _map_hardware_regions(
        self,
        image: NdsImage,
        occupied: list[tuple[int, int]],
        *,
        itcm_base: int = 0x01FF8000,
        dtcm_base: int = 0x027E0000,
    ) -> None:
        regions = _hardware_regions(
            self.cpu_name,
            is_dsi=image.header.is_dsi,
            itcm_base=itcm_base,
            dtcm_base=dtcm_base,
        )
        for region in regions:
            pieces = subtract_ranges(region.vaddr, region.length, occupied)
            for idx, (addr, length) in enumerate(pieces):
                sec_name = (
                    region.section
                    if len(pieces) == 1
                    else f"{region.section}.{idx}"
                )
                self.add_auto_segment(addr, length, 0, 0, region.flags)
                if sec_name:
                    self.add_auto_section(
                        name=sec_name,
                        start=addr,
                        length=length,
                        semantics=region.section_semantics
                        if region.section_semantics is not None
                        else SectionSemantics.DefaultSectionSemantics,
                        type=region.section_type,
                    )
                occupied.append((addr, addr + length))
            if pieces:
                first_addr = pieces[0][0]
                add_tag(self, first_addr, "Region", region.name)
                if region.section_type == "MMIO":
                    add_tag(self, first_addr, "MMIO", region.name)


class NdsArm9View(NdsViewBase):
    name = "NDS ARM9"
    long_name = "DS ROM (ARM9)"
    cpu_name = "ARM9"


class NdsArm7View(NdsViewBase):
    name = "NDS ARM7"
    long_name = "DS ROM (ARM7)"
    cpu_name = "ARM7"


def _on_nds_initial_analysis_complete(bv) -> None:
    if bv.file.has_database:
        return
    plat_name = bv.platform.name if bv.platform is not None else ""
    if plat_name in ("nds-arm9", "nds-arm9-thumb", "nds-arm7", "nds-arm7-thumb"):
        return
    if bv.view_type == NdsArm9View.name:
        annotate_bios_swi_stubs(bv, "ARM9")
    elif bv.view_type == NdsArm7View.name:
        annotate_bios_swi_stubs(bv, "ARM7")


NdsArm9View.register()
NdsArm7View.register()
BinaryViewType.add_binaryview_initial_analysis_completion_event(
    _on_nds_initial_analysis_complete
)
