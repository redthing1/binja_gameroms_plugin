from __future__ import annotations

from binaryninja import (
    BinaryView,
    LowLevelILOperation,
    Symbol,
    SymbolType,
    Type,
    log_error,
)

from .loader import LoadedBinary
from .model import NdsImage

_NDS_TYPES_C = """
struct NdsRomHeader {
    char title[12];
    char game_code[4];
    char maker_code[2];
    uint8_t unit_code;
    uint8_t encryption_seed_select;
    uint8_t device_capacity;
    uint8_t reserved_15[7];
    uint8_t reserved_1c;
    uint8_t region;
    uint8_t rom_version;
    uint8_t autostart_flags;
    uint32_t arm9_rom_offset;
    uint32_t arm9_entry_address;
    uint32_t arm9_ram_address;
    uint32_t arm9_size;
    uint32_t arm7_rom_offset;
    uint32_t arm7_entry_address;
    uint32_t arm7_ram_address;
    uint32_t arm7_size;
    uint32_t fnt_offset;
    uint32_t fnt_size;
    uint32_t fat_offset;
    uint32_t fat_size;
    uint32_t arm9_overlay_offset;
    uint32_t arm9_overlay_size;
    uint32_t arm7_overlay_offset;
    uint32_t arm7_overlay_size;
    uint32_t port_40001a4_normal;
    uint32_t port_40001a4_key1;
    uint32_t icon_title_offset;
    uint16_t secure_area_crc;
    uint16_t secure_area_delay;
    uint32_t arm9_autoload_hook;
    uint32_t arm7_autoload_hook;
    uint64_t secure_area_disable;
    uint32_t total_rom_size;
    uint32_t header_size;
    uint8_t reserved_88[0x38];
    uint8_t nintendo_logo[0x9C];
    uint16_t logo_crc;
    uint16_t header_crc;
    uint32_t debug_rom_offset;
    uint32_t debug_size;
    uint32_t debug_ram_address;
    uint32_t reserved_16c;
};

struct NdsModuleParams {
    void* autoload_list_start;
    void* autoload_list_end;
    void* autoload_start;
    void* bss_start;
    void* bss_end;
    void* compressed_static_end;
    uint32_t sdk_version;
    uint32_t nitro_code_be;
    uint32_t nitro_code_le;
};

struct NdsArm7ModuleParams {
    void* autoload_list_start;
    void* autoload_list_end;
    void* autoload_start;
    void* bss_start;
    void* bss_end;
    void* compressed_static_end;
};

struct NdsAutoloadEntry {
    void* vma;
    uint32_t size;
    uint32_t bss_size;
};

struct NdsOverlayEntry {
    uint32_t overlay_id;
    void* ram_address;
    uint32_t ram_size;
    uint32_t bss_size;
    void* static_init_start;
    void* static_init_end;
    uint32_t file_id;
    uint32_t flags;
};
"""

# Standard GBATEK shared Main RAM system work area (0x027FF800..0x027FFFFF)
# (address, type_str, name, comment)
_SHARED_SYSRAM_VARS: list[tuple[int, str, str, str]] = [
    (0x027FF800, "uint32_t", "SYS_CHIP_ID_1", "Cartridge Chip ID 1"),
    (0x027FF804, "uint32_t", "SYS_CHIP_ID_2", "Cartridge Chip ID 2"),
    (0x027FF808, "uint16_t", "SYS_HEADER_CRC", "Cartridge Header CRC16"),
    (0x027FF80A, "uint16_t", "SYS_SECURE_AREA_CRC", "Secure Area CRC16"),
    (0x027FF850, "uint16_t", "SYS_ARM7_BIOS_CRC", "ARM7 BIOS CRC16"),
    (0x027FF864, "uint32_t", "SYS_USER_SETTINGS_BAD", "Firmware User Settings Bad Flag"),
    (0x027FF868, "uint32_t", "SYS_USER_SETTINGS_ADDR", "Firmware User Settings Offset"),
    (0x027FFC00, "uint32_t", "SYS_CHIP_ID_1_MIRROR", "Cartridge Chip ID 1 (Mirror)"),
    (0x027FFC04, "uint32_t", "SYS_CHIP_ID_2_MIRROR", "Cartridge Chip ID 2 (Mirror)"),
    (0x027FFC3C, "uint32_t", "SYS_FRAME_COUNT", "Frame Counter"),
    (0x027FFC40, "uint16_t", "SYS_BOOT_INDICATOR", "Boot Indicator"),
    (0x027FFC80, "uint8_t[0x70]", "SYS_FW_USER_SETTINGS", "Firmware User Settings Copy"),
    (0x027FFE00, "struct NdsRomHeader", "SYS_CART_HEADER", "Cartridge Header Copy in RAM"),
    (0x027FFFF8, "uint16_t", "SYS_IS_DEBUGGER_ARM9", "SWI IsDebugger Scratch (ARM9)"),
    (0x027FFFFA, "uint16_t", "SYS_IS_DEBUGGER_ARM7", "SWI IsDebugger Scratch (ARM7)"),
]

# Standard GBATEK NDS BIOS SWI table: swi_number -> (name, c_signature, doc)
_SHARED_BIOS_SWIS: dict[int, tuple[str, str, str]] = {
    0x00: ("SVC_SoftReset", "void SVC_SoftReset(void) __noreturn", "SoftReset"),
    0x03: ("SVC_WaitByLoop", "void SVC_WaitByLoop(int32_t count)", "WaitByLoop"),
    0x04: ("SVC_WaitIntr", "void SVC_WaitIntr(uint32_t discard, uint32_t flags)", "IntrWait"),
    0x05: ("SVC_WaitVBlankIntr", "void SVC_WaitVBlankIntr(void)", "VBlankIntrWait"),
    0x06: ("SVC_Halt", "void SVC_Halt(void)", "Halt"),
    0x09: ("SVC_Div", "int32_t SVC_Div(int32_t num, int32_t denom)", "Div"),
    0x0B: ("SVC_CpuSet", "void SVC_CpuSet(void const* src, void* dst, uint32_t mode)", "CpuSet"),
    0x0C: ("SVC_CpuFastSet", "void SVC_CpuFastSet(void const* src, void* dst, uint32_t mode)", "CpuFastSet"),
    0x0D: ("SVC_Sqrt", "uint16_t SVC_Sqrt(uint32_t value)", "Sqrt"),
    0x0E: ("SVC_GetCRC16", "uint16_t SVC_GetCRC16(uint16_t initial, void const* buf, uint32_t length)", "GetCRC16"),
    0x0F: ("SVC_IsDebugger", "uint32_t SVC_IsDebugger(void)", "IsDebugger"),
    0x10: ("SVC_UnpackBits", "void SVC_UnpackBits(void const* src, void* dst, void const* info)", "BitUnPack"),
    0x11: ("SVC_LZ77UnCompWram", "void SVC_LZ77UnCompWram(void const* src, void* dst)", "LZ77UnCompWram"),
    0x12: ("SVC_LZ77UnCompVram", "int32_t SVC_LZ77UnCompVram(void const* src, void* dst, void* param, void const* callbacks)", "LZ77UnCompVram"),
    0x13: ("SVC_HuffUnComp", "int32_t SVC_HuffUnComp(void const* src, void* dst, void* param, void const* callbacks)", "HuffUnComp"),
    0x14: ("SVC_RLUnCompWram", "void SVC_RLUnCompWram(void const* src, void* dst)", "RLUnCompWram"),
    0x15: ("SVC_RLUnCompVram", "int32_t SVC_RLUnCompVram(void const* src, void* dst, void* param, void const* callbacks)", "RLUnCompVram"),
}

_ARM9_BIOS_SWIS: dict[int, tuple[str, str, str]] = {
    **_SHARED_BIOS_SWIS,
    0x16: ("SVC_Diff8bitUnFilterWram", "void SVC_Diff8bitUnFilterWram(void const* src, void* dst)", "Diff8bitUnFilterWram"),
    0x18: ("SVC_Diff16bitUnFilter", "void SVC_Diff16bitUnFilter(void const* src, void* dst)", "Diff16bitUnFilter"),
    0x1F: ("SVC_CustomPost", "void SVC_CustomPost(uint32_t value)", "CustomPost"),
}

_ARM7_BIOS_SWIS: dict[int, tuple[str, str, str]] = {
    **_SHARED_BIOS_SWIS,
    0x07: ("SVC_Sleep", "void SVC_Sleep(void)", "Sleep"),
    0x08: ("SVC_SoundBias", "void SVC_SoundBias(uint32_t level, int32_t delay)", "SoundBias"),
    0x1A: ("SVC_GetSineTable", "int16_t SVC_GetSineTable(int32_t index)", "GetSineTable"),
    0x1B: ("SVC_GetPitchTable", "uint16_t SVC_GetPitchTable(int32_t index)", "GetPitchTable"),
    0x1C: ("SVC_GetVolumeTable", "uint8_t SVC_GetVolumeTable(int32_t index)", "GetVolumeTable"),
    0x1F: ("SVC_CustomHalt", "void SVC_CustomHalt(uint8_t mode)", "CustomHalt"),
}


def bios_swi_table(cpu: str) -> dict[int, tuple[str, str, str]]:
    return _ARM9_BIOS_SWIS if cpu.upper() == "ARM9" else _ARM7_BIOS_SWIS


def register_nds_types(bv: BinaryView) -> None:
    try:
        parsed = bv.parse_types_from_string(_NDS_TYPES_C)
        for name, typ in parsed.types.items():
            bv.define_type(Type.generate_auto_type_id("nds", str(name)), str(name), typ)
    except Exception as exc:
        log_error(f"[NDS] failed to register types: {exc}")


def format_sdk_version(sdk_version: int) -> str:
    if sdk_version == 0:
        return ""
    major = (sdk_version >> 24) & 0xFF
    minor = (sdk_version >> 16) & 0xFF
    relstep = sdk_version & 0xFFFF
    return f"NitroSDK {major}.{minor}.{relstep}"


def annotate_rom_metadata(
    bv: BinaryView, image: NdsImage, loaded: LoadedBinary, cpu: str
) -> None:
    prefix = cpu.lower()
    if loaded.module_params is not None:
        mp_addr = loaded.load_addr + loaded.module_params.offset
        type_name = "NdsModuleParams" if cpu == "ARM9" else "NdsArm7ModuleParams"
        mp_type = bv.get_type_by_name(type_name)
        if (
            mp_type is not None
            and loaded.load_addr <= mp_addr
            and mp_addr + mp_type.width <= loaded.load_addr + loaded.effective_size
        ):
            bv.define_data_var(mp_addr, mp_type, f"nds_{prefix}_module_params")

    hdr = image.header
    parts = [f"NDS {cpu}"]
    if hdr.title or hdr.game_code:
        parts.append(f"{hdr.title} [{hdr.game_code}]".strip())
    if loaded.module_params is not None and loaded.module_params.sdk_version:
        parts.append(format_sdk_version(loaded.module_params.sdk_version))
    overlays = image.arm9_overlays if cpu == "ARM9" else image.arm7_overlays
    if overlays:
        label = "overlay" if len(overlays) == 1 else "overlays"
        parts.append(f"{len(overlays)} {label}")
    if loaded.autoloads:
        label = "autoload" if len(loaded.autoloads) == 1 else "autoloads"
        parts.append(f"{len(loaded.autoloads)} {label}")
    bv.set_comment_at(loaded.entry & ~1, " | ".join(parts))


def annotate_system_memory(
    bv: BinaryView, cpu: str, dtcm_base: int = 0x027E0000
) -> None:
    irq_fn_ptr = Type.pointer(bv.arch, Type.function(Type.void(), []))
    u32 = Type.int(4, sign=False)

    if cpu == "ARM9":
        irq_check, irq_handler = dtcm_base + 0x3FF8, dtcm_base + 0x3FFC
    else:
        irq_check, irq_handler = 0x0380FFF8, 0x0380FFFC

    if bv.is_valid_offset(irq_check):
        bv.define_data_var(irq_check, u32, "BIOS_IRQ_CHECK_FLAGS")
        bv.set_comment_at(irq_check, "BIOS IntrWait IRQ Check Flags")
    if bv.is_valid_offset(irq_handler):
        bv.define_data_var(irq_handler, irq_fn_ptr, "BIOS_IRQ_HANDLER")
        bv.set_comment_at(irq_handler, "BIOS IRQ Handler Pointer")

    for addr, type_str, name, comment in _SHARED_SYSRAM_VARS:
        if not bv.is_valid_offset(addr):
            continue
        try:
            typ, _ = bv.parse_type_string(type_str)
            bv.define_data_var(addr, typ, name)
            bv.set_comment_at(addr, comment)
        except Exception as exc:
            log_error(f"[NDS] failed to define {name} at 0x{addr:08x}: {exc}")


def _extract_swi_wrapper_number(func) -> int | None:
    """Return the BIOS SWI number if func is a straight-line SWI stub or ARM-to-Thumb veneer."""
    blocks = func.basic_blocks
    if not (1 <= len(blocks) <= 2) or sum(b.length for b in blocks) > 24:
        return None
    llil = func.llil
    if llil is None or not (1 <= len(llil.basic_blocks) <= 2):
        return None
    insns = list(llil.instructions)
    if len(insns) > 8:
        return None

    swi_imm: int | None = None
    swi_addr: int | None = None
    syscall_count = 0
    for idx, insn in enumerate(insns):
        if insn.operation == LowLevelILOperation.LLIL_IF:
            return None
        if insn.operation == LowLevelILOperation.LLIL_SYSCALL:
            syscall_count += 1
            swi_addr = insn.address
            if idx > 0:
                prev = insns[idx - 1]
                if (
                    prev.operation == LowLevelILOperation.LLIL_SET_REG
                    and str(prev.dest) == "syscall_info"
                    and prev.src.operation == LowLevelILOperation.LLIL_CONST
                ):
                    swi_imm = int(prev.src.constant)
    if syscall_count != 1 or swi_imm is None or swi_addr is None:
        return None

    # Determine ARM vs Thumb from the basic block containing the svc instruction
    # (an ARM-to-Thumb veneer starts in ARM mode and branches to a Thumb stub).
    arch = next(
        (bb.arch for bb in blocks if bb.start <= swi_addr < bb.end and bb.arch is not None),
        func.arch,
    )
    if arch is not None and arch.name.startswith("thumb"):
        return swi_imm & 0xFF
    if swi_imm >= 0x10000 and (swi_imm & 0xFFFF) == 0:
        return (swi_imm >> 16) & 0xFF
    return swi_imm & 0xFF


def annotate_bios_swi_stubs(bv: BinaryView, cpu: str) -> int:
    """Name and type discovered NDS BIOS SWI wrapper functions via their LLIL."""
    table = bios_swi_table(cpu)
    used_names: dict[str, int] = {}
    annotated = 0

    for func in sorted(bv.functions, key=lambda f: f.start):
        if func.symbol is not None and (
            not func.symbol.auto or not func.symbol.name.startswith("sub_")
        ):
            continue
        swi_num = _extract_swi_wrapper_number(func)
        if swi_num is None or swi_num not in table:
            continue
        base_name, sig, doc = table[swi_num]
        count = used_names.get(base_name, 0)
        used_names[base_name] = count + 1
        sym_name = base_name if count == 0 else f"{base_name}_{count}"
        try:
            func_type, _ = bv.parse_type_string(sig)
            bv.define_auto_symbol(
                Symbol(SymbolType.FunctionSymbol, func.start, sym_name)
            )
            func.type = func_type
            func.comment = f"NDS BIOS SWI 0x{swi_num:02X}: {doc}"
            annotated += 1
        except Exception as exc:
            log_error(f"[NDS] failed to annotate SWI 0x{swi_num:02x} at 0x{func.start:08x}: {exc}")
    return annotated
