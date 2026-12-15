from __future__ import annotations

import struct
import unittest

from gameroms.formats.nds.decompress import mii_uncompress_backward
from gameroms.formats.nds.loader import (
    load_main_binary,
    parse_overlay_sinit_table,
    select_non_overlapping_overlays,
    subtract_ranges,
)
from gameroms.formats.nds.model import NdsOverlayInfo, read_nds_image
from gameroms.formats.nds.parse import (
    NITRO_FOOTER_MAGIC,
    NITRO_SDK_MODULE_PARAMS_MAGIC,
    crc16,
    find_arm7_module_params,
    find_arm9_module_params,
    is_valid_nds,
    parse_autoload_entries,
    parse_header,
)


def _build_synthetic_nds(
    *,
    arm9: bytes = b"\x00" * 0x100,
    arm9_footer: bytes = b"",
    arm7: bytes = b"\x00" * 0x80,
    arm9_ram: int = 0x02000000,
    arm9_entry: int = 0x02000000,
    arm7_ram: int = 0x02380000,
    arm7_entry: int = 0x02380000,
    arm7_autoload_hook: int = 0,
) -> bytes:
    header = bytearray(0x200)
    header[0x00:0x08] = b"TESTROM\x00"
    header[0x0C:0x10] = b"TEST"
    header[0x10:0x12] = b"01"
    arm9_off = 0x400
    arm7_off = (arm9_off + len(arm9) + len(arm9_footer) + 0xFF) & ~0xFF
    struct.pack_into("<4I", header, 0x20, arm9_off, arm9_entry, arm9_ram, len(arm9))
    struct.pack_into("<4I", header, 0x30, arm7_off, arm7_entry, arm7_ram, len(arm7))
    struct.pack_into("<2I", header, 0x70, 0, arm7_autoload_hook)
    struct.pack_into("<H", header, 0x15C, crc16(bytes(header[0xC0:0x15C])))
    struct.pack_into("<H", header, 0x15E, crc16(bytes(header[0:0x15E])))

    rom = bytearray(arm7_off + len(arm7))
    rom[0 : len(header)] = header
    rom[arm9_off : arm9_off + len(arm9)] = arm9
    rom[arm9_off + len(arm9) : arm9_off + len(arm9) + len(arm9_footer)] = arm9_footer
    rom[arm7_off : arm7_off + len(arm7)] = arm7
    return bytes(rom)


class NdsParserAndLoaderTests(unittest.TestCase):
    def test_validates_crc_and_parses_header(self):
        rom = _build_synthetic_nds()
        self.assertTrue(is_valid_nds(rom))
        hdr = parse_header(rom)
        self.assertIsNotNone(hdr)
        assert hdr is not None
        self.assertEqual(hdr.title, "TESTROM")
        self.assertEqual(hdr.game_code, "TEST")
        self.assertEqual(hdr.arm9_ram_address, 0x02000000)
        self.assertEqual(hdr.arm7_ram_address, 0x02380000)

        corrupted = bytearray(rom)
        corrupted[0] ^= 0xFF
        self.assertFalse(is_valid_nds(bytes(corrupted)))

    def test_arm9_footer_module_params_and_autoload_extraction(self):
        # Layout: 0x80 static + 0x20 ITCM + 0x10 DTCM + 24-byte autoload list
        ram = 0x02000000
        static = bytearray(0x80)
        mp_off = 0x40
        itcm_bytes = b"\x08\x40\x2d\xe9" * 8
        dtcm_bytes = b"\x11\x22\x33\x44" * 4
        al_src = ram + 0x80
        al_list_start = al_src + len(itcm_bytes) + len(dtcm_bytes)
        al_list_end = al_list_start + 24
        bss_start = al_src
        bss_end = al_src + 0x400

        struct.pack_into(
            "<7I",
            static,
            mp_off,
            al_list_start,
            al_list_end,
            al_src,
            bss_start,
            bss_end,
            0,
            0x04020000,
        )
        static[mp_off + 28 : mp_off + 36] = NITRO_SDK_MODULE_PARAMS_MAGIC
        al_table = struct.pack(
            "<3I3I",
            0x01FF8000,
            len(itcm_bytes),
            0x20,
            0x027E0000,
            len(dtcm_bytes),
            0x100,
        )
        arm9 = bytes(static) + itcm_bytes + dtcm_bytes + al_table
        footer = struct.pack("<3I", NITRO_FOOTER_MAGIC, mp_off, 0)

        rom = _build_synthetic_nds(arm9=arm9, arm9_footer=footer)
        image = read_nds_image(rom)
        self.assertIsNotNone(image)
        assert image is not None
        loaded = load_main_binary(image, "ARM9")
        self.assertIsNotNone(loaded)
        assert loaded is not None

        # Static RAM image is trimmed at autoload_start so it doesn't overlap BSS.
        self.assertEqual(loaded.effective_size, 0x80)
        self.assertEqual(loaded.bss_start, bss_start)
        self.assertEqual(loaded.bss_size, 0x400)
        self.assertEqual(len(loaded.autoloads), 2)
        self.assertEqual(loaded.autoloads[0].vma, 0x01FF8000)
        self.assertEqual(loaded.autoloads[0].data, itcm_bytes)
        self.assertEqual(loaded.autoloads[0].bss_size, 0x20)
        self.assertEqual(loaded.autoloads[1].vma, 0x027E0000)
        self.assertEqual(loaded.autoloads[1].data, dtcm_bytes)
        self.assertEqual(loaded.autoloads[1].bss_size, 0x100)

        # ITCM at hardware default base 0x00000000 must also be accepted.
        itcm0_table = struct.pack("<3I", 0x00000000, len(itcm_bytes), 0x20)
        itcm0_params = find_arm9_module_params(
            bytes(static),
            struct.pack("<3I", NITRO_FOOTER_MAGIC, mp_off, 0),
        )
        assert itcm0_params is not None
        itcm0_params = type(itcm0_params)(
            offset=itcm0_params.offset,
            autoload_list_start=al_src + len(itcm_bytes),
            autoload_list_end=al_src + len(itcm_bytes) + 12,
            autoload_start=al_src,
            bss_start=bss_start,
            bss_end=bss_end,
            compressed_static_end=0,
            sdk_version=itcm0_params.sdk_version,
        )
        itcm0_entries = parse_autoload_entries(
            bytes(static) + itcm_bytes + itcm0_table, ram, itcm0_params
        )
        self.assertEqual(len(itcm0_entries or []), 1)
        assert itcm0_entries is not None
        self.assertEqual(itcm0_entries[0].vma, 0x00000000)

    def test_arm7_autoload_discovery_via_hook(self):
        ram = 0x02380000
        crt0 = bytearray(0x60)
        mp_off = 0x40
        hook_addr = ram + 0x20
        struct.pack_into("<I", crt0, 0x1C, ram + mp_off)  # pointer at hook - 4
        wram_code = b"\x1e\xff\x2f\xe1" * 16
        al_src = ram + len(crt0)
        al_list_start = al_src + len(wram_code)
        al_list_end = al_list_start + 12
        struct.pack_into(
            "<6I", crt0, mp_off, al_list_start, al_list_end, al_src, al_src, al_src, 0
        )
        al_table = struct.pack("<3I", 0x037F8000, len(wram_code), 0x200)
        arm7 = bytes(crt0) + wram_code + al_table

        params = find_arm7_module_params(arm7, ram, hook_addr)
        self.assertIsNotNone(params)
        assert params is not None
        self.assertEqual(params.sdk_version, 0)
        entries = parse_autoload_entries(arm7, ram, params)
        self.assertEqual(len(entries or []), 1)

        rom = _build_synthetic_nds(arm7=arm7, arm7_autoload_hook=hook_addr)
        image = read_nds_image(rom)
        assert image is not None
        loaded = load_main_binary(image, "ARM7")
        assert loaded is not None
        self.assertEqual(loaded.effective_size, len(crt0))
        self.assertEqual(loaded.autoloads[0].vma, 0x037F8000)
        self.assertEqual(loaded.autoloads[0].data, wram_code)

    def test_blz_rejects_invalid_trailer(self):
        with self.assertRaises(ValueError):
            mii_uncompress_backward(b"\x00" * 4)
        # header_size < 8 is invalid
        bad = b"\x00" * 16 + struct.pack("<2I", (4 << 24) | 16, 4)
        with self.assertRaises(ValueError):
            mii_uncompress_backward(bad)

    def test_subtract_ranges_and_non_overlapping_overlay_selection(self):
        self.assertEqual(
            subtract_ranges(0x02000000, 0x400000, [(0x02000000, 0x020D0000), (0x02100000, 0x02120000)]),
            [(0x020D0000, 0x30000), (0x02120000, 0x2E0000)],
        )
        ov0 = NdsOverlayInfo(0, 0x021C0000, 0x1000, 0x100, 0, 0, 0, 0, 0, False, False, 0, 0x1000)
        ov1 = NdsOverlayInfo(1, 0x02200000, 0x2000, 0, 0, 0, 1, 0, 0, False, False, 0, 0x2000)
        ov2 = NdsOverlayInfo(2, 0x02200000, 0x1000, 0, 0, 0, 2, 0, 0, False, False, 0, 0x1000)
        chosen = select_non_overlapping_overlays([ov0, ov1, ov2], [(0x02000000, 0x02100000)])
        self.assertEqual([o.overlay_id for o in chosen], [0])

    def test_overlay_sinit_table_skips_null_entries(self):
        ov = NdsOverlayInfo(0, 0x021CC000, 0x40, 0, 0x021CC020, 0x021CC030, 0, 0, 0, False, False, 0, 0x40)
        buf = bytearray(0x40)
        struct.pack_into("<4I", buf, 0x20, 0x021CC000, 0x021CC009, 0x0, 0x021CC010)
        self.assertEqual(
            parse_overlay_sinit_table(ov, bytes(buf)),
            [0x021CC000, 0x021CC009, 0x021CC010],
        )

    def test_mmio_tables_have_no_overlapping_registers(self):
        try:
            from gameroms.formats.nds.mmio import nds_mmio_registers
        except ImportError:
            self.skipTest("binaryninja module not available")
        for cpu in ("ARM9", "ARM7"):
            regs = nds_mmio_registers(cpu)
            self.assertGreater(len(regs), 20)
            for prev, cur in zip(regs, regs[1:]):
                self.assertLessEqual(
                    prev.addr + prev.width,
                    cur.addr,
                    f"{cpu} MMIO overlap: {prev.name}@0x{prev.addr:x}+{prev.width} vs {cur.name}@0x{cur.addr:x}",
                )

    def test_view_types_annotations_and_bios_swi_stubs(self):
        try:
            import binaryninja as bn
            import gameroms.formats.nds.view  # noqa: F401
        except ImportError:
            self.skipTest("binaryninja module not available")

        # Synthetic ARM7 binary with:
        # - 0x02380000: entry calling the ARM-to-Thumb veneer and direct ARM stub
        # - 0x02380010: ARM-to-Thumb veneer -> Thumb `svc #0x06; bx lr` (SVC_Halt)
        # - 0x02380020: direct ARM stub `svc #0x0b0000; bx lr` (SVC_CpuSet)
        # - 0x02380028: direct Thumb stub `svc #0x05; bx lr` (SVC_WaitVBlankIntr)
        arm7 = bytearray(0x40)
        arm7[0x00:0x0C] = struct.pack("<3I", 0xEB000002, 0xEB000005, 0xEAFFFFFE)
        arm7[0x10:0x1C] = bytes.fromhex("00c09fe5" "1cff2fe1") + struct.pack("<I", 0x0238001D)
        arm7[0x1C:0x20] = bytes.fromhex("06df" "7047")
        arm7[0x20:0x28] = bytes.fromhex("00000bef" "1eff2fe1")
        arm7[0x28:0x2C] = bytes.fromhex("05df" "7047")

        rom = _build_synthetic_nds(arm7=bytes(arm7))
        raw = bn.BinaryView.new(rom)
        bv = bn.BinaryViewType["NDS ARM7"].create(raw)
        try:
            self.assertTrue(bv.init())
            thumb_plat = (
                bv.platform.get_related_platform(bn.Architecture["thumb-v4t"])
                if bv.platform is not None and bv.platform.name == "nds-arm7"
                else bn.Architecture["thumb2"].standalone_platform
            )
            bv.add_function(0x02380028, plat=thumb_plat)
            bv.update_analysis_and_wait()

            rom_hdr = bv.get_type_by_name("NdsRomHeader")
            self.assertIsNotNone(rom_hdr)
            assert rom_hdr is not None
            self.assertEqual(rom_hdr.width, 0x170)
            self.assertIsNotNone(bv.get_type_by_name("NdsModuleParams"))

            self.assertEqual(bv.get_symbol_at(0x02380000).name, "nds_arm7_entry")
            halt_sym = bv.get_symbol_by_raw_name("SVC_Halt")
            self.assertIsNotNone(halt_sym)
            self.assertIn(halt_sym.address, (0x02380010, 0x0238001C))
            self.assertEqual(bv.get_symbol_at(0x02380020).name, "SVC_CpuSet")
            self.assertEqual(bv.get_symbol_at(0x02380028).name, "SVC_WaitVBlankIntr")
            self.assertEqual(bv.get_symbol_at(0x0380FFFC).name, "BIOS_IRQ_HANDLER")
            self.assertEqual(bv.get_symbol_at(0x027FFE00).name, "SYS_CART_HEADER")
            self.assertEqual(bv.get_symbol_at(0x04000004).name, "DISPSTAT")
            if bv.platform is not None and bv.platform.name == "nds-arm7":
                self.assertIn("BIOS_CpuSet", str(bv.get_function_at(0x02380020).hlil))
                self.assertIn("BIOS_VBlankIntrWait", str(bv.get_function_at(0x02380028).hlil))
        finally:
            bv.file.close()


if __name__ == "__main__":
    unittest.main()
