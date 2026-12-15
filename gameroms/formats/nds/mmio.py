from __future__ import annotations

from ...core.view_base import MmioRegister

# (address, width_bytes, name, description)
_SHARED_MMIO: list[tuple[int, int, str, str]] = [
    (0x04000004, 2, "DISPSTAT", "LCD Status"),
    (0x04000006, 2, "VCOUNT", "Vertical Counter"),
    (0x040000B0, 4, "DMA0SAD", "DMA0 Source Address"),
    (0x040000B4, 4, "DMA0DAD", "DMA0 Destination Address"),
    (0x040000B8, 4, "DMA0CNT", "DMA0 Control and Word Count"),
    (0x040000BC, 4, "DMA1SAD", "DMA1 Source Address"),
    (0x040000C0, 4, "DMA1DAD", "DMA1 Destination Address"),
    (0x040000C4, 4, "DMA1CNT", "DMA1 Control and Word Count"),
    (0x040000C8, 4, "DMA2SAD", "DMA2 Source Address"),
    (0x040000CC, 4, "DMA2DAD", "DMA2 Destination Address"),
    (0x040000D0, 4, "DMA2CNT", "DMA2 Control and Word Count"),
    (0x040000D4, 4, "DMA3SAD", "DMA3 Source Address"),
    (0x040000D8, 4, "DMA3DAD", "DMA3 Destination Address"),
    (0x040000DC, 4, "DMA3CNT", "DMA3 Control and Word Count"),
    (0x04000100, 2, "TM0CNT_L", "Timer 0 Counter/Reload"),
    (0x04000102, 2, "TM0CNT_H", "Timer 0 Control"),
    (0x04000104, 2, "TM1CNT_L", "Timer 1 Counter/Reload"),
    (0x04000106, 2, "TM1CNT_H", "Timer 1 Control"),
    (0x04000108, 2, "TM2CNT_L", "Timer 2 Counter/Reload"),
    (0x0400010A, 2, "TM2CNT_H", "Timer 2 Control"),
    (0x0400010C, 2, "TM3CNT_L", "Timer 3 Counter/Reload"),
    (0x0400010E, 2, "TM3CNT_H", "Timer 3 Control"),
    (0x04000130, 2, "KEYINPUT", "Key Status"),
    (0x04000132, 2, "KEYCNT", "Key Interrupt Control"),
    (0x04000180, 2, "IPCSYNC", "IPC Synchronize"),
    (0x04000184, 2, "IPCFIFOCNT", "IPC FIFO Control"),
    (0x04000188, 4, "IPCFIFOSEND", "IPC Send FIFO"),
    (0x040001A0, 2, "AUXSPICNT", "Gamecard ROM and SPI Control"),
    (0x040001A2, 2, "AUXSPIDATA", "Gamecard SPI Data"),
    (0x040001A4, 4, "ROMCTRL", "Gamecard Bus Control"),
    (0x040001A8, 8, "CARDCMD", "Gamecard Command Output"),
    (0x040001B0, 4, "CARD_SEED0_LO", "Gamecard Encryption Seed 0 Low"),
    (0x040001B4, 4, "CARD_SEED1_LO", "Gamecard Encryption Seed 1 Low"),
    (0x040001B8, 2, "CARD_SEED0_HI", "Gamecard Encryption Seed 0 High"),
    (0x040001BA, 2, "CARD_SEED1_HI", "Gamecard Encryption Seed 1 High"),
    (0x04000208, 4, "IME", "Interrupt Master Enable"),
    (0x04000210, 4, "IE", "Interrupt Enable"),
    (0x04000214, 4, "IF", "Interrupt Request Flags"),
    (0x04100000, 4, "IPCFIFORECV", "IPC Receive FIFO"),
    (0x04100010, 4, "CARDDATA_RD", "Gamecard Data Input"),
]


def _engine_2d_regs(base: int, suffix: str) -> list[tuple[int, int, str, str]]:
    label = f"2D Engine {suffix}"
    return [
        (base + 0x00, 4, f"DISPCNT_{suffix}", f"{label} LCD Control"),
        (base + 0x08, 2, f"BG0CNT_{suffix}", f"{label} BG0 Control"),
        (base + 0x0A, 2, f"BG1CNT_{suffix}", f"{label} BG1 Control"),
        (base + 0x0C, 2, f"BG2CNT_{suffix}", f"{label} BG2 Control"),
        (base + 0x0E, 2, f"BG3CNT_{suffix}", f"{label} BG3 Control"),
        (base + 0x10, 2, f"BG0HOFS_{suffix}", f"{label} BG0 X-Offset"),
        (base + 0x12, 2, f"BG0VOFS_{suffix}", f"{label} BG0 Y-Offset"),
        (base + 0x14, 2, f"BG1HOFS_{suffix}", f"{label} BG1 X-Offset"),
        (base + 0x16, 2, f"BG1VOFS_{suffix}", f"{label} BG1 Y-Offset"),
        (base + 0x18, 2, f"BG2HOFS_{suffix}", f"{label} BG2 X-Offset"),
        (base + 0x1A, 2, f"BG2VOFS_{suffix}", f"{label} BG2 Y-Offset"),
        (base + 0x1C, 2, f"BG3HOFS_{suffix}", f"{label} BG3 X-Offset"),
        (base + 0x1E, 2, f"BG3VOFS_{suffix}", f"{label} BG3 Y-Offset"),
        (base + 0x20, 2, f"BG2PA_{suffix}", f"{label} BG2 Affine PA"),
        (base + 0x22, 2, f"BG2PB_{suffix}", f"{label} BG2 Affine PB"),
        (base + 0x24, 2, f"BG2PC_{suffix}", f"{label} BG2 Affine PC"),
        (base + 0x26, 2, f"BG2PD_{suffix}", f"{label} BG2 Affine PD"),
        (base + 0x28, 4, f"BG2X_{suffix}", f"{label} BG2 Reference X"),
        (base + 0x2C, 4, f"BG2Y_{suffix}", f"{label} BG2 Reference Y"),
        (base + 0x30, 2, f"BG3PA_{suffix}", f"{label} BG3 Affine PA"),
        (base + 0x32, 2, f"BG3PB_{suffix}", f"{label} BG3 Affine PB"),
        (base + 0x34, 2, f"BG3PC_{suffix}", f"{label} BG3 Affine PC"),
        (base + 0x36, 2, f"BG3PD_{suffix}", f"{label} BG3 Affine PD"),
        (base + 0x38, 4, f"BG3X_{suffix}", f"{label} BG3 Reference X"),
        (base + 0x3C, 4, f"BG3Y_{suffix}", f"{label} BG3 Reference Y"),
        (base + 0x40, 2, f"WIN0H_{suffix}", f"{label} Window 0 Horizontal"),
        (base + 0x42, 2, f"WIN1H_{suffix}", f"{label} Window 1 Horizontal"),
        (base + 0x44, 2, f"WIN0V_{suffix}", f"{label} Window 0 Vertical"),
        (base + 0x46, 2, f"WIN1V_{suffix}", f"{label} Window 1 Vertical"),
        (base + 0x48, 2, f"WININ_{suffix}", f"{label} Inside Window Control"),
        (base + 0x4A, 2, f"WINOUT_{suffix}", f"{label} Outside Window Control"),
        (base + 0x4C, 2, f"MOSAIC_{suffix}", f"{label} Mosaic Size"),
        (base + 0x50, 2, f"BLDCNT_{suffix}", f"{label} Color Special Effects"),
        (base + 0x52, 2, f"BLDALPHA_{suffix}", f"{label} Alpha Blending"),
        (base + 0x54, 2, f"BLDY_{suffix}", f"{label} Brightness Fade"),
        (base + 0x6C, 2, f"MASTER_BRIGHT_{suffix}", f"{label} Master Brightness"),
    ]


_ARM9_MMIO: list[tuple[int, int, str, str]] = [
    *_engine_2d_regs(0x04000000, "A"),
    (0x04000060, 2, "DISP3DCNT", "3D Display Control"),
    (0x04000064, 4, "DISPCAPCNT", "Display Capture Control"),
    (0x04000068, 4, "DISP_MMEM_FIFO", "Main Memory Display FIFO"),
    (0x040000E0, 4, "DMA0FILL", "DMA0 Fill Data"),
    (0x040000E4, 4, "DMA1FILL", "DMA1 Fill Data"),
    (0x040000E8, 4, "DMA2FILL", "DMA2 Fill Data"),
    (0x040000EC, 4, "DMA3FILL", "DMA3 Fill Data"),
    (0x04000204, 2, "EXMEMCNT", "External Memory Control"),
    (0x04000240, 1, "VRAMCNT_A", "VRAM Bank A Control"),
    (0x04000241, 1, "VRAMCNT_B", "VRAM Bank B Control"),
    (0x04000242, 1, "VRAMCNT_C", "VRAM Bank C Control"),
    (0x04000243, 1, "VRAMCNT_D", "VRAM Bank D Control"),
    (0x04000244, 1, "VRAMCNT_E", "VRAM Bank E Control"),
    (0x04000245, 1, "VRAMCNT_F", "VRAM Bank F Control"),
    (0x04000246, 1, "VRAMCNT_G", "VRAM Bank G Control"),
    (0x04000247, 1, "WRAMCNT", "Shared WRAM Bank Control"),
    (0x04000248, 1, "VRAMCNT_H", "VRAM Bank H Control"),
    (0x04000249, 1, "VRAMCNT_I", "VRAM Bank I Control"),
    (0x04000280, 2, "DIVCNT", "Division Control"),
    (0x04000290, 8, "DIV_NUMER", "Division Numerator"),
    (0x04000298, 8, "DIV_DENOM", "Division Denominator"),
    (0x040002A0, 8, "DIV_RESULT", "Division Quotient"),
    (0x040002A8, 8, "DIVREM_RESULT", "Division Remainder"),
    (0x040002B0, 2, "SQRTCNT", "Square Root Control"),
    (0x040002B4, 4, "SQRT_RESULT", "Square Root Result"),
    (0x040002B8, 8, "SQRT_PARAM", "Square Root Parameter"),
    (0x04000300, 1, "POSTFLG", "POST Boot Flag"),
    (0x04000304, 2, "POWCNT1", "Graphics Power Control"),
    (0x04000400, 4, "GXFIFO", "3D Geometry Command FIFO"),
    (0x04000600, 4, "GXSTAT", "3D Geometry Engine Status"),
    *_engine_2d_regs(0x04001000, "B"),
]


def _arm7_sound_regs() -> list[tuple[int, int, str, str]]:
    regs: list[tuple[int, int, str, str]] = []
    for ch in range(16):
        base = 0x04000400 + ch * 0x10
        regs.extend([
            (base + 0x00, 4, f"SOUND{ch}CNT", f"Sound Channel {ch} Control"),
            (base + 0x04, 4, f"SOUND{ch}SAD", f"Sound Channel {ch} Source Address"),
            (base + 0x08, 2, f"SOUND{ch}TMR", f"Sound Channel {ch} Timer"),
            (base + 0x0A, 2, f"SOUND{ch}PNT", f"Sound Channel {ch} Loop Start"),
            (base + 0x0C, 4, f"SOUND{ch}LEN", f"Sound Channel {ch} Length"),
        ])
    return regs


_ARM7_MMIO: list[tuple[int, int, str, str]] = [
    (0x04000120, 4, "SIODATA32", "Debug SIO Data"),
    (0x04000128, 2, "SIOCNT", "Debug SIO Control"),
    (0x04000134, 2, "RCNT", "Debug SIO Mode"),
    (0x04000136, 2, "EXTKEYIN", "Extended Key Input"),
    (0x04000138, 1, "RTCCNT", "Real-Time Clock I/O"),
    (0x040001C0, 2, "SPICNT", "SPI Bus Control"),
    (0x040001C2, 2, "SPIDATA", "SPI Bus Data"),
    (0x04000204, 2, "EXMEMSTAT", "External Memory Status"),
    (0x04000206, 2, "WIFIWAITCNT", "Wifi Wait State Control"),
    (0x04000240, 1, "VRAMSTAT", "VRAM C/D Bank Status"),
    (0x04000241, 1, "WRAMSTAT", "Shared WRAM Bank Status"),
    (0x04000300, 1, "POSTFLG", "POST Boot Flag"),
    (0x04000301, 1, "HALTCNT", "Halt Control"),
    (0x04000304, 2, "POWCNT2", "Sound and Wifi Power Control"),
    (0x04000308, 2, "BIOSPROT", "BIOS Read Protection Address"),
    *_arm7_sound_regs(),
    (0x04000500, 2, "SOUNDCNT", "Sound Control"),
    (0x04000504, 2, "SOUNDBIAS", "Sound Bias"),
    (0x04000508, 1, "SNDCAP0CNT", "Sound Capture 0 Control"),
    (0x04000509, 1, "SNDCAP1CNT", "Sound Capture 1 Control"),
    (0x04000510, 4, "SNDCAP0DAD", "Sound Capture 0 Destination"),
    (0x04000514, 2, "SNDCAP0LEN", "Sound Capture 0 Length"),
    (0x04000518, 4, "SNDCAP1DAD", "Sound Capture 1 Destination"),
    (0x0400051C, 2, "SNDCAP1LEN", "Sound Capture 1 Length"),
]


def nds_mmio_registers(cpu: str = "ARM9") -> list[MmioRegister]:
    specific = _ARM9_MMIO if cpu.upper() == "ARM9" else _ARM7_MMIO
    combined = sorted(_SHARED_MMIO + specific, key=lambda item: item[0])
    return [
        MmioRegister(addr=addr, name=name, width=width, description=desc)
        for addr, width, name, desc in combined
    ]
