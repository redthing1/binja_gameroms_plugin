from __future__ import annotations

import json
import struct
import unittest

from gameroms.formats.ctr.cro import (
    CRO0_HEADER_MIN_SIZE,
    CRO0_MAGIC,
    CRO0_MAGIC_OFFSET,
    CRO_SEG_BSS,
    CRO_SEG_DATA,
    CRO_SEG_RODATA,
    CRO_SEG_TEXT,
    R_ARM_ABS32,
    R_ARM_CALL,
    apply_cro0_internal_relocs,
    decode_segment_tag,
    parse_cro0,
)
from gameroms.formats.ctr.parse import parse_exheader_aci

try:
    import binaryninja as bn
except ImportError:
    bn = None


def _encode_tag(seg_id: int, seg_off: int) -> int:
    return (seg_off << 4) | (seg_id & 0xF)


def _build_synthetic_cro0() -> bytes:
    """Build a minimal valid 3DS CRO0 binary with segments, exports, imports, and internal relocs."""
    buf = bytearray(0x400)
    buf[CRO0_MAGIC_OFFSET : CRO0_MAGIC_OFFSET + 4] = CRO0_MAGIC

    # Layout:
    #   0x140: module name "demo_mod\0"
    #   0x150: segment table (4 * 12 = 48 bytes -> 0x150..0x180)
    #   0x180: named exports (1 * 8 = 8 bytes)
    #   0x188: indexed exports (1 * 4 = 4 bytes)
    #   0x190: export strings ("demo_export\0")
    #   0x1A0: named imports (1 * 8 = 8 bytes)
    #   0x1B0: import strings ("ext_helper\0")
    #   0x1C0: internal relocs (2 * 12 = 24 bytes)
    #   0x200: .text (16 bytes: bl placeholder; bx lr; mov r0, #7; bx lr)
    #   0x240: .rodata (8 bytes: "hello\0\0\0")
    #   0x280: .data (8 bytes: placeholder pointer to .rodata + 0)
    mod_name_off = 0x140
    mod_name = b"demo_mod\x00"
    buf[mod_name_off : mod_name_off + len(mod_name)] = mod_name

    text_off, text_sz = 0x200, 0x10
    ro_off, ro_sz = 0x240, 0x08
    data_off, data_sz = 0x280, 0x08
    bss_sz = 0x20

    # .text:
    #   +0x00 (OnLoad): bl 0x0 (EB000000, patched by R_ARM_CALL to +0x08); bx lr (E12FFF1E)
    #   +0x08 (demo_export): mov r0, #7 (E3A00007); bx lr (E12FFF1E)
    struct.pack_into("<IIII", buf, text_off, 0xEB000000, 0xE12FFF1E, 0xE3A00007, 0xE12FFF1E)
    buf[ro_off : ro_off + 6] = b"hello\x00"

    seg_off = 0x150
    struct.pack_into("<III", buf, seg_off + 0, text_off, text_sz, CRO_SEG_TEXT)
    struct.pack_into("<III", buf, seg_off + 12, ro_off, ro_sz, CRO_SEG_RODATA)
    struct.pack_into("<III", buf, seg_off + 24, data_off, data_sz, CRO_SEG_DATA)
    struct.pack_into("<III", buf, seg_off + 36, 0, bss_sz, CRO_SEG_BSS)

    exp_str_off = 0x190
    buf[exp_str_off : exp_str_off + 12] = b"demo_export\x00"
    exp_named_off = 0x180
    struct.pack_into("<II", buf, exp_named_off, exp_str_off, _encode_tag(CRO_SEG_TEXT, 0x08))

    exp_idx_off = 0x188
    struct.pack_into("<I", buf, exp_idx_off, _encode_tag(CRO_SEG_RODATA, 0x00))

    imp_str_off = 0x1B0
    buf[imp_str_off : imp_str_off + 11] = b"ext_helper\x00"
    imp_named_off = 0x1A0
    struct.pack_into("<II", buf, imp_named_off, imp_str_off, 0)

    reloc_off = 0x1C0
    # Reloc 0: R_ARM_CALL at .text+0x00 targeting .text+0x08
    struct.pack_into(
        "<IBBBBi",
        buf,
        reloc_off,
        _encode_tag(CRO_SEG_TEXT, 0x00),
        R_ARM_CALL,
        0,
        0,
        CRO_SEG_TEXT,
        0x08,
    )
    # Reloc 1: R_ARM_ABS32 at .data+0x00 targeting .rodata+0x00
    struct.pack_into(
        "<IBBBBi",
        buf,
        reloc_off + 12,
        _encode_tag(CRO_SEG_DATA, 0x00),
        R_ARM_ABS32,
        1,
        1,
        CRO_SEG_RODATA,
        0x00,
    )

    # Header fields
    struct.pack_into("<I", buf, 0x90, len(buf))
    struct.pack_into("<I", buf, 0x94, bss_sz)
    struct.pack_into("<I", buf, 0xA4, _encode_tag(CRO_SEG_TEXT, 0x00))  # OnLoad
    struct.pack_into("<I", buf, 0xA8, 0xFFFFFFFF)  # OnExit
    struct.pack_into("<I", buf, 0xAC, 0xFFFFFFFF)  # OnUnresolved
    struct.pack_into("<II", buf, 0xB0, text_off, text_sz)
    struct.pack_into("<II", buf, 0xB8, data_off, data_sz)
    struct.pack_into("<II", buf, 0xC0, mod_name_off, len(mod_name))
    struct.pack_into("<II", buf, 0xC8, seg_off, 4)
    struct.pack_into("<II", buf, 0xD0, exp_named_off, 1)
    struct.pack_into("<II", buf, 0xD8, exp_idx_off, 1)
    struct.pack_into("<II", buf, 0xE0, exp_str_off, 12)
    struct.pack_into("<II", buf, 0x100, imp_named_off, 1)
    struct.pack_into("<II", buf, 0x118, imp_str_off, 11)
    struct.pack_into("<II", buf, 0x128, reloc_off, 2)
    return bytes(buf)


class CtrMetadataAndCroTests(unittest.TestCase):
    def test_parse_exheader_aci_services_and_svc_bitmap(self):
        exhdr = bytearray(0x400)
        # Program ID @ 0x200, core_version @ 0x208
        struct.pack_into("<Q", exhdr, 0x200, 0x0004000000123400)
        struct.pack_into("<I", exhdr, 0x208, 2)
        exhdr[0x20D] = 1  # new3ds_system_mode = 1
        exhdr[0x20E] = (0x3 << 4) | (0x1 << 2) | 0x0  # old3ds_mode=3, affinity=1, ideal=0
        exhdr[0x20F] = 0x30  # priority

        # Services @ 0x250
        for idx, name in enumerate((b"APT:U", b"fs:USER", b"gsp::Gpu")):
            exhdr[0x250 + idx * 8 : 0x250 + idx * 8 + len(name)] = name

        # Kernel caps @ 0x370: fill with 0xFFFFFFFF then write 2 SVC bitmaps
        for i in range(28):
            struct.pack_into("<I", exhdr, 0x370 + i * 4, 0xFFFFFFFF)
        # Group 0 (SVCs 0..23): allow 0x01 and 0x02
        struct.pack_into("<I", exhdr, 0x370, 0xF0000000 | (0 << 24) | (1 << 1) | (1 << 2))
        # Group 2 (SVCs 48..71): allow 0x32 (50 = 48 + 2)
        struct.pack_into("<I", exhdr, 0x374, 0xF0000000 | (2 << 24) | (1 << 2))

        aci = parse_exheader_aci(bytes(exhdr))
        self.assertEqual(aci.program_id, 0x0004000000123400)
        self.assertEqual(aci.core_version, 2)
        self.assertEqual(aci.old3ds_system_mode, 3)
        self.assertEqual(aci.new3ds_system_mode, 1)
        self.assertEqual(aci.priority, 0x30)
        self.assertEqual(aci.services, ("APT:U", "fs:USER", "gsp::Gpu"))
        self.assertEqual(aci.allowed_svcs, (0x01, 0x02, 0x32))

    def test_parse_cro0_and_apply_internal_relocs(self):
        raw = _build_synthetic_cro0()
        cro = parse_cro0(raw)
        self.assertEqual(cro.module_name, "demo_mod")
        self.assertEqual(len(cro.segments), 4)
        self.assertEqual(decode_segment_tag(cro.on_load_tag), (CRO_SEG_TEXT, 0))
        self.assertEqual(len(cro.named_exports), 1)
        self.assertEqual(cro.named_exports[0].name, "demo_export")
        self.assertEqual(cro.named_exports[0].seg_offset, 0x08)
        self.assertEqual(len(cro.indexed_exports), 1)
        self.assertEqual(len(cro.named_imports), 1)
        self.assertEqual(cro.named_imports[0].name, "ext_helper")
        self.assertEqual(len(cro.internal_relocs), 2)

        seg_bases = {CRO_SEG_TEXT: 0x00100000, CRO_SEG_RODATA: 0x00101000, CRO_SEG_DATA: 0x00102000}
        seg_bufs = {
            CRO_SEG_TEXT: bytearray(raw[0x200:0x210]),
            CRO_SEG_RODATA: bytearray(raw[0x240:0x248]),
            CRO_SEG_DATA: bytearray(raw[0x280:0x288]),
        }
        applied = apply_cro0_internal_relocs(seg_bufs, seg_bases, cro.internal_relocs)
        self.assertEqual(applied, 2)
        # BL at 0x100000 targeting 0x100008 -> pc=0x100008 -> delta=0 -> 0xEB000000
        self.assertEqual(struct.unpack_from("<I", seg_bufs[CRO_SEG_TEXT], 0)[0], 0xEB000000)
        # ABS32 at .data+0 -> 0x00101000
        self.assertEqual(struct.unpack_from("<I", seg_bufs[CRO_SEG_DATA], 0)[0], 0x00101000)


@unittest.skipIf(bn is None, "requires Binary Ninja")
class ArmGameViewIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import gameroms  # noqa: F401 — registers all views

    def test_cro0_view_loads_with_native_platform_and_symbols(self):
        raw = _build_synthetic_cro0()
        with bn.load(raw, update_analysis=True) as bv:
            self.assertEqual(bv.view_type, "3DS CRO0")
            if "ctr-arm11" in bn.Platform:
                self.assertEqual(bv.platform.name, "ctr-arm11")
            self.assertIsNotNone(bv.get_symbol_by_raw_name("nnroControlObject_OnLoad"))
            self.assertIsNotNone(bv.get_symbol_by_raw_name("demo_export"))
            self.assertIsNotNone(bv.get_symbol_by_raw_name("ext_helper"))
            # Verify R_ARM_ABS32 relocation patched .data+0 to .rodata start
            ro_sec = bv.get_section_by_name(".rodata")
            data_sec = bv.get_section_by_name(".data")
            self.assertIsNotNone(ro_sec)
            self.assertIsNotNone(data_sec)
            ptr = struct.unpack("<I", bv.read(data_sec.start, 4))[0]
            self.assertEqual(ptr, ro_sec.start)

    def test_gba_view_split_layout_and_native_irq_discovery(self):
        rom = bytearray(0x400)
        rom[0xB2] = 0x96  # GBA fixed header magic
        # Entry @ 0x08000000: b 0x080000C0
        struct.pack_into("<I", rom, 0x00, 0xEA00002E)
        # Main @ 0x080000C0: ldr r0, [0x0E0] (0x03007FFC); ldr r1, [0x0E4] (0x08000100); str r1, [r0]; bx lr
        struct.pack_into("<IIII", rom, 0xC0, 0xE59F0018, 0xE59F1018, 0xE5801000, 0xE12FFF1E)
        struct.pack_into("<II", rom, 0xE0, 0x03007FFC, 0x08000100)
        # IRQ handler @ 0x08000100: mov r0, #1; bx lr
        struct.pack_into("<II", rom, 0x100, 0xE3A00001, 0xE12FFF1E)

        with bn.load(bytes(rom), update_analysis=True) as bv:
            self.assertEqual(bv.view_type, "GBA")
            self.assertIsNotNone(bv.get_section_by_name(".entry"))
            self.assertIsNotNone(bv.get_section_by_name(".header"))
            self.assertIsNotNone(bv.get_section_by_name(".rom"))
            self.assertEqual(
                bv.get_section_by_name(".rom").semantics,
                bn.SectionSemantics.ReadOnlyDataSectionSemantics,
            )
            iwram = bv.get_segment_at(0x03000000)
            self.assertTrue(iwram.executable)
            self.assertIsNotNone(bv.get_data_var_at(0x03007FFC))
            self.assertIsNotNone(bv.get_data_var_at(0x03007FF8))
            if "gba-arm" in bn.Platform:
                self.assertEqual(bv.platform.name, "gba-arm")
                self.assertIsNotNone(bv.get_function_at(0x08000100))

    def test_cxiexe_view_exheader_aci_and_native_platform(self):
        code = bytearray(0x1000)
        # push {r4, lr}; mrc p15, 0, r1, c13, c0, 3; ldr r2, [pc, #0x10]; str r2, [r1, #0x80]; svc #0x32; pop {r4, pc}
        struct.pack_into(
            "<9I",
            code,
            0x00,
            0xE92D4010,
            0xEE1D1F70,
            0xE59F2010,
            0xE5812080,
            0xEF000032,
            0xE8BD8010,
            0xE1A00000,
            0xE1A00000,
            0x00010042,
        )
        meta = {
            "format": "cxiexe",
            "version": 1,
            "program_id": 0x0004000000123400,
            "product_code": "CTR-P-TEST",
            "title": "TestApp",
            "text_addr": 0x00100000,
            "text_size": 0x1000,
            "rodata_addr": 0x00101000,
            "rodata_size": 0,
            "data_addr": 0x00101000,
            "data_size": 0,
            "bss_addr": 0x00101000,
            "bss_size": 0,
            "stack_size": 0x4000,
            "entry": 0x00100000,
            "text_offset": 0,
            "rodata_offset": 0x1000,
            "data_offset": 0x1000,
            "aci": {"services": ["APT:U", "fs:USER"], "allowed_svcs": [1, 2, 0x32]},
        }
        meta_bytes = json.dumps(meta).encode("utf-8")
        cxiexe = struct.pack("<8sIIII", b"CXIEXE\x00\x00", 1, len(meta_bytes), len(code), 0) + meta_bytes + bytes(code)

        with bn.load(cxiexe, update_analysis=True) as bv:
            self.assertEqual(bv.view_type, "3DS CXI")
            exhdr = bv.query_metadata("ctr.exheader")
            self.assertEqual(exhdr["title"], "TestApp")
            self.assertEqual(exhdr["aci"]["services"], ["APT:U", "fs:USER"])
            if "ctr-arm11" in bn.Platform:
                self.assertEqual(bv.platform.name, "ctr-arm11")
                fn = bv.get_function_at(0x00100000)
                self.assertIsNotNone(fn)
                hlil_txt = str(fn.hlil)
                self.assertIn("CTR_IPC_CMD(0x0001, 1, 2)", hlil_txt)
                self.assertIn("svcSendSyncRequest", hlil_txt)

    def test_symbol_demangler_sets_short_full_raw_without_synthesized_this(self) -> None:
        from gameroms.core.symbols import SymbolDemangler

        code = struct.pack("<II", 0xD53BD060, 0xD65F03C0)  # mrs x0, tpidrro_el0 ; ret
        opts = {
            "loader.architecture": "aarch64",
            "loader.platform": "nx-aarch64" if "nx-aarch64" in bn.Platform else "linux-aarch64",
            "loader.imageBase": 0x7100000000,
        }
        with bn.load(code, update_analysis=False, options=opts) as bv:
            demangler = SymbolDemangler(bv)
            raw = "_ZN2nn2sf4hipc15SendSyncRequestENS_3svc6HandleEPvm"
            sym = demangler.make_symbol(bn.SymbolType.FunctionSymbol, 0x7100000000, raw)
            self.assertEqual(sym.short_name, "nn::sf::hipc::SendSyncRequest")
            self.assertEqual(
                sym.full_name,
                "nn::sf::hipc::SendSyncRequest(nn::svc::Handle, void*, unsigned long)",
            )
            self.assertEqual(sym.raw_name, raw)
            self.assertNotIn("this", sym.full_name)

            plain = demangler.make_symbol(bn.SymbolType.FunctionSymbol, 0x7100000004, "memset")
            self.assertEqual(plain.short_name, "memset")
            self.assertEqual(plain.raw_name, "memset")


if __name__ == "__main__":
    unittest.main()
