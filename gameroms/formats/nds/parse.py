from __future__ import annotations

from dataclasses import dataclass, field
import struct
from typing import Optional

NDS_HEADER_SIZE = 0x160
NDS_EXT_HEADER_SIZE = 0x200

NITRO_FOOTER_MAGIC = 0xDEC00621
NITRO_SDK_MODULE_PARAMS_MAGIC = b"\x21\x06\xc0\xde\xde\xc0\x06\x21"
NITRO_SDK_MODULE_PARAMS_SIZE = 36
NITRO_SDK_MODULE_PARAMS_MAGIC_OFFSET = 0x1C

# ARM7 NitroSDK do_autoload core sequence:
#   ldr r1, [r0]       ; 0xe5901000
#   ldr r2, [r0, #4]   ; 0xe5902004
#   ldr r3, [r0, #8]   ; 0xe5903008
_ARM7_DO_AUTOLOAD_SEQ = struct.pack("<3I", 0xE5901000, 0xE5902004, 0xE5903008)


def crc16(data: bytes) -> int:
    crc = 0xFFFF
    for ch in data:
        crc ^= ch
        for _ in range(8):
            if crc & 1:
                crc = (crc >> 1) ^ 0xA001
            else:
                crc >>= 1
    return crc & 0xFFFF


def read_bytes(source, offset: int, length: int) -> bytes:
    if length <= 0:
        return b""
    if isinstance(source, (bytes, bytearray, memoryview)):
        return bytes(source[offset : offset + length])
    return source.read(offset, length)


def source_length(source) -> int:
    if isinstance(source, (bytes, bytearray, memoryview)):
        return len(source)
    return source.length


@dataclass(frozen=True)
class NdsHeader:
    title: str
    game_code: str
    maker_code: str
    unit_code: int
    arm9_rom_offset: int
    arm9_entry_address: int
    arm9_ram_address: int
    arm9_size: int
    arm7_rom_offset: int
    arm7_entry_address: int
    arm7_ram_address: int
    arm7_size: int
    fnt_offset: int
    fnt_size: int
    fat_offset: int
    fat_size: int
    arm9_overlay_offset: int
    arm9_overlay_size: int
    arm7_overlay_offset: int
    arm7_overlay_size: int
    arm9_autoload_hook: int = 0
    arm7_autoload_hook: int = 0
    total_rom_size: int = 0
    header_size: int = 0

    @property
    def is_dsi(self) -> bool:
        return bool(self.unit_code & 0x02)


@dataclass(frozen=True)
class NdsOverlayEntry:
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


@dataclass(frozen=True)
class NdsOverlayTable:
    entries: list[NdsOverlayEntry] = field(default_factory=list)


@dataclass(frozen=True)
class NdsFatEntry:
    start_address: int
    end_address: int


@dataclass(frozen=True)
class ModuleParamsInfo:
    offset: int
    autoload_list_start: int
    autoload_list_end: int
    autoload_start: int
    bss_start: int
    bss_end: int
    compressed_static_end: int
    sdk_version: int = 0


@dataclass(frozen=True)
class AutoloadEntry:
    vma: int
    size: int
    bss_size: int
    static_init: int = 0


def is_valid_nds(data) -> bool:
    header = read_bytes(data, 0, NDS_HEADER_SIZE)
    if len(header) < NDS_HEADER_SIZE:
        return False
    try:
        logo_crc, header_crc = struct.unpack_from("<2H", header, 0x15C)
    except struct.error:
        return False
    return logo_crc == crc16(header[0xC0:0x15C]) and header_crc == crc16(
        header[0:0x15E]
    )


def parse_header(data) -> Optional[NdsHeader]:
    header = read_bytes(data, 0, NDS_EXT_HEADER_SIZE)
    if len(header) < NDS_HEADER_SIZE:
        return None
    try:
        title = header[0x00:0x0C].split(b"\x00", 1)[0].decode("ascii", errors="replace")
        game_code = header[0x0C:0x10].split(b"\x00", 1)[0].decode("ascii", errors="replace")
        maker_code = header[0x10:0x12].split(b"\x00", 1)[0].decode("ascii", errors="replace")
        unit_code = header[0x12]
        arm9_rom_offset, arm9_entry_address, arm9_ram_address, arm9_size = (
            struct.unpack_from("<4I", header, 0x20)
        )
        arm7_rom_offset, arm7_entry_address, arm7_ram_address, arm7_size = (
            struct.unpack_from("<4I", header, 0x30)
        )
        fnt_offset, fnt_size, fat_offset, fat_size = struct.unpack_from(
            "<4I", header, 0x40
        )
        arm9_overlay_offset, arm9_overlay_size, arm7_overlay_offset, arm7_overlay_size = (
            struct.unpack_from("<4I", header, 0x50)
        )
        arm9_autoload_hook, arm7_autoload_hook = struct.unpack_from(
            "<2I", header, 0x70
        )
        total_rom_size, header_size = struct.unpack_from("<2I", header, 0x80)
        return NdsHeader(
            title=title,
            game_code=game_code,
            maker_code=maker_code,
            unit_code=unit_code,
            arm9_rom_offset=arm9_rom_offset,
            arm9_entry_address=arm9_entry_address,
            arm9_ram_address=arm9_ram_address,
            arm9_size=arm9_size,
            arm7_rom_offset=arm7_rom_offset,
            arm7_entry_address=arm7_entry_address,
            arm7_ram_address=arm7_ram_address,
            arm7_size=arm7_size,
            fnt_offset=fnt_offset,
            fnt_size=fnt_size,
            fat_offset=fat_offset,
            fat_size=fat_size,
            arm9_overlay_offset=arm9_overlay_offset,
            arm9_overlay_size=arm9_overlay_size,
            arm7_overlay_offset=arm7_overlay_offset,
            arm7_overlay_size=arm7_overlay_size,
            arm9_autoload_hook=arm9_autoload_hook,
            arm7_autoload_hook=arm7_autoload_hook,
            total_rom_size=total_rom_size,
            header_size=header_size,
        )
    except struct.error:
        return None


def parse_overlay_table(data: bytes) -> Optional[NdsOverlayTable]:
    entry_size = 0x20
    if len(data) < entry_size:
        return None
    entries: list[NdsOverlayEntry] = []
    for base in range(0, len(data) - (len(data) % entry_size), entry_size):
        (
            overlay_id,
            ram_address,
            ram_size,
            bss_size,
            sinit_start,
            sinit_end,
            file_id,
            flags,
        ) = struct.unpack_from("<8I", data, base)
        flag_byte = (flags >> 24) & 0xFF
        entries.append(
            NdsOverlayEntry(
                overlay_id=overlay_id,
                ram_address=ram_address,
                ram_size=ram_size,
                bss_size=bss_size,
                static_initializer_start_address=sinit_start,
                static_initializer_end_address=sinit_end,
                file_id=file_id,
                flags=flags,
                compressed_size=flags & 0x00FFFFFF,
                is_compressed=bool(flag_byte & 0x1),
                has_auth_code=bool(flag_byte & 0x2),
            )
        )
    return NdsOverlayTable(entries=entries)


def read_overlay_table(raw, offset: int, size: int) -> Optional[NdsOverlayTable]:
    if offset == 0 or size == 0 or offset + size > source_length(raw):
        return None
    return parse_overlay_table(read_bytes(raw, offset, size))


def parse_fat(data: bytes) -> list[NdsFatEntry]:
    entries: list[NdsFatEntry] = []
    for base in range(0, len(data) - (len(data) % 8), 8):
        start, end = struct.unpack_from("<2I", data, base)
        entries.append(NdsFatEntry(start_address=start, end_address=end))
    return entries


def read_fat(raw, offset: int, size: int) -> list[NdsFatEntry]:
    if offset == 0 or size == 0 or offset + size > source_length(raw):
        return []
    return parse_fat(read_bytes(raw, offset, size))


def parse_nitro_footer(footer_bytes: bytes) -> Optional[int]:
    """Parse the 12-byte Nitro footer immediately following arm9.bin in ROM.

    Returns the offset of _start_ModuleParams within arm9.bin if present.
    """
    if len(footer_bytes) < 12:
        return None
    magic, module_params_offset, _ = struct.unpack_from("<3I", footer_bytes, 0)
    if magic != NITRO_FOOTER_MAGIC:
        return None
    return module_params_offset


def _parse_module_params_at(data: bytes, offset: int) -> Optional[ModuleParamsInfo]:
    if offset < 0 or offset + 24 > len(data):
        return None
    (
        autoload_list_start,
        autoload_list_end,
        autoload_start,
        bss_start,
        bss_end,
        compressed_static_end,
    ) = struct.unpack_from("<6I", data, offset)
    sdk_version = 0
    if (
        offset + NITRO_SDK_MODULE_PARAMS_SIZE <= len(data)
        and data[
            offset + NITRO_SDK_MODULE_PARAMS_MAGIC_OFFSET : offset
            + NITRO_SDK_MODULE_PARAMS_SIZE
        ]
        == NITRO_SDK_MODULE_PARAMS_MAGIC
    ):
        sdk_version = struct.unpack_from("<I", data, offset + 24)[0]
    return ModuleParamsInfo(
        offset=offset,
        autoload_list_start=autoload_list_start,
        autoload_list_end=autoload_list_end,
        autoload_start=autoload_start,
        bss_start=bss_start,
        bss_end=bss_end,
        compressed_static_end=compressed_static_end,
        sdk_version=sdk_version,
    )


def find_arm9_module_params(
    arm9_raw: bytes, footer_bytes: bytes = b""
) -> Optional[ModuleParamsInfo]:
    """Locate ARM9 _start_ModuleParams via the Nitro footer or magic signature."""
    footer_offset = parse_nitro_footer(footer_bytes)
    if footer_offset is not None:
        info = _parse_module_params_at(arm9_raw, footer_offset)
        if info is not None:
            return info

    idx = arm9_raw.find(NITRO_SDK_MODULE_PARAMS_MAGIC)
    if idx == -1:
        return None
    start = idx - NITRO_SDK_MODULE_PARAMS_MAGIC_OFFSET
    if start < 0 or start + NITRO_SDK_MODULE_PARAMS_SIZE > len(arm9_raw):
        return None
    return _parse_module_params_at(arm9_raw, start)


def parse_autoload_entries(
    data: bytes, ram_address: int, params: ModuleParamsInfo
) -> Optional[list[AutoloadEntry]]:
    """Parse and mathematically validate NitroSDK autoload entries (12-byte or 16-byte)."""
    al_start = params.autoload_list_start
    al_end = params.autoload_list_end
    al_src = params.autoload_start
    if not (ram_address <= al_src <= al_start <= al_end <= ram_address + len(data)):
        return None

    table_size = al_end - al_start
    payload_size = al_start - al_src
    if table_size == 0:
        return [] if payload_size == 0 else None

    al_off = al_start - ram_address
    table_bytes = data[al_off : al_off + table_size]

    # Try standard 12-byte entries (vma, size, bss_size) first, then 16-byte TWL/SDK5 entries.
    for entry_size in (12, 16):
        if table_size % entry_size != 0:
            continue
        entries: list[AutoloadEntry] = []
        total = 0
        valid = True
        for off in range(0, table_size, entry_size):
            if entry_size == 12:
                vma, size, bss_size = struct.unpack_from("<3I", table_bytes, off)
                static_init = 0
            else:
                vma, size, static_init, bss_size = struct.unpack_from(
                    "<4I", table_bytes, off
                )
            if (
                vma >= 0x10000000
                or (vma & 3) != 0
                or (vma == 0 and size == 0 and bss_size == 0)
                or size > len(data)
                or bss_size > 0x04000000
            ):
                valid = False
                break
            entries.append(
                AutoloadEntry(
                    vma=vma, size=size, bss_size=bss_size, static_init=static_init
                )
            )
            total += size
        if valid and total == payload_size:
            return entries
    return None


def find_arm7_module_params(
    arm7_data: bytes, ram_address: int, autoload_hook: int = 0
) -> Optional[ModuleParamsInfo]:
    """Locate ARM7 _start_ModuleParams via the autoload hook or do_autoload sequence."""
    candidates: list[int] = []

    # 1. NitroSDK places the pointer to _start_ModuleParams immediately before autoload_hook.
    if ram_address + 4 <= autoload_hook <= ram_address + len(arm7_data):
        hook_off = autoload_hook - ram_address
        ptr = struct.unpack_from("<I", arm7_data, hook_off - 4)[0]
        if ram_address <= ptr < ram_address + len(arm7_data):
            candidates.append(ptr - ram_address)

    # 2. Fallback: find `ldr r0, [pc, #imm]` immediately before `ldr r1..r3, [r0, #0..8]`.
    search_pos = 0
    while True:
        seq_idx = arm7_data.find(_ARM7_DO_AUTOLOAD_SEQ, search_pos)
        if seq_idx == -1:
            break
        search_pos = seq_idx + 1
        if seq_idx < 4 or (seq_idx % 4) != 0:
            continue
        ldr_insn = struct.unpack_from("<I", arm7_data, seq_idx - 4)[0]
        # ARM `ldr r0, [pc, #+/-imm12]`: cond=AL(0xE), 0101 U001 1111 0000 imm12
        if (ldr_insn & 0xFF7FF000) == 0xE51F0000:
            imm12 = ldr_insn & 0xFFF
            up = bool(ldr_insn & 0x00800000)
            pool_off = (seq_idx - 4) + 8 + (imm12 if up else -imm12)
            if 0 <= pool_off <= len(arm7_data) - 4:
                ptr = struct.unpack_from("<I", arm7_data, pool_off)[0]
                if ram_address <= ptr < ram_address + len(arm7_data):
                    off = ptr - ram_address
                    if off not in candidates:
                        candidates.append(off)

    for off in candidates:
        params = _parse_module_params_at(arm7_data, off)
        if params is None:
            continue
        # Only accept if the autoload list validates cleanly against the binary size.
        entries = parse_autoload_entries(arm7_data, ram_address, params)
        if entries is not None:
            return params
    return None
