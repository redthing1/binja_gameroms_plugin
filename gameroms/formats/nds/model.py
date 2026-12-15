from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

from .parse import (
    NdsFatEntry,
    NdsHeader,
    NdsOverlayTable,
    parse_header,
    read_fat,
    read_overlay_table,
)


@dataclass(frozen=True)
class NdsBinary:
    rom_offset: int
    rom_size: int
    ram_address: int
    entry_address: int
    autoload_hook: int = 0


@dataclass(frozen=True)
class NdsOverlayInfo:
    overlay_id: int
    ram_address: int
    ram_size: int
    bss_size: int
    static_initializer_start_address: int
    static_initializer_end_address: int
    file_id: int
    flags: int
    compressed_size: int
    is_compressed: bool
    has_auth_code: bool
    file_start: int
    file_end: int

    @property
    def file_size(self) -> int:
        return max(0, self.file_end - self.file_start)

    @property
    def total_ram_size(self) -> int:
        base = self.ram_size if self.ram_size > 0 else self.file_size
        return base + max(0, self.bss_size)


@dataclass(frozen=True)
class NdsImage:
    raw: object
    header: NdsHeader
    arm9: NdsBinary
    arm7: NdsBinary
    arm9_overlays: list[NdsOverlayInfo]
    arm7_overlays: list[NdsOverlayInfo]
    fat_entries: list[NdsFatEntry]


def _build_overlay_infos(
    table: Optional[NdsOverlayTable],
    fat_entries: list[NdsFatEntry],
) -> list[NdsOverlayInfo]:
    overlays: list[NdsOverlayInfo] = []
    if table is None:
        return overlays
    for entry in table.entries:
        if entry.file_id == 0xFFFF or entry.file_id >= len(fat_entries):
            continue
        fat = fat_entries[entry.file_id]
        overlays.append(
            NdsOverlayInfo(
                overlay_id=entry.overlay_id,
                ram_address=entry.ram_address,
                ram_size=entry.ram_size,
                bss_size=entry.bss_size,
                static_initializer_start_address=entry.static_initializer_start_address,
                static_initializer_end_address=entry.static_initializer_end_address,
                file_id=entry.file_id,
                flags=entry.flags,
                compressed_size=entry.compressed_size,
                is_compressed=entry.is_compressed,
                has_auth_code=entry.has_auth_code,
                file_start=fat.start_address,
                file_end=fat.end_address,
            )
        )
    return overlays


def read_nds_image(raw) -> Optional[NdsImage]:
    header = parse_header(raw)
    if header is None:
        return None

    arm9_ovt = read_overlay_table(
        raw, header.arm9_overlay_offset, header.arm9_overlay_size
    )
    arm7_ovt = read_overlay_table(
        raw, header.arm7_overlay_offset, header.arm7_overlay_size
    )
    fat_entries = read_fat(raw, header.fat_offset, header.fat_size)

    arm9 = NdsBinary(
        rom_offset=header.arm9_rom_offset,
        rom_size=header.arm9_size,
        ram_address=header.arm9_ram_address,
        entry_address=header.arm9_entry_address,
        autoload_hook=header.arm9_autoload_hook,
    )
    arm7 = NdsBinary(
        rom_offset=header.arm7_rom_offset,
        rom_size=header.arm7_size,
        ram_address=header.arm7_ram_address,
        entry_address=header.arm7_entry_address,
        autoload_hook=header.arm7_autoload_hook,
    )

    return NdsImage(
        raw=raw,
        header=header,
        arm9=arm9,
        arm7=arm7,
        arm9_overlays=_build_overlay_infos(arm9_ovt, fat_entries),
        arm7_overlays=_build_overlay_infos(arm7_ovt, fat_entries),
        fat_entries=fat_entries,
    )
