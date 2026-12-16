import struct
import unittest

from gameroms.formats.ps2 import (
    extract_romdir,
    extract_vu_overlays_from_bv,
    pack_ps2vu,
    parse_system_cnf,
)
from gameroms.formats.psp import classify_psp_executable, strip_sce_header


class Ps2PrepareTests(unittest.TestCase):
    def test_parse_system_cnf(self):
        cnf = "BOOT2 = cdrom0:\\SLUS_000.01;1\nVER = 1.00\nVMODE = NTSC\n"
        parsed = parse_system_cnf(cnf)
        self.assertEqual(parsed["BOOT2"], "cdrom0:\\SLUS_000.01;1")
        self.assertEqual(parsed["VER"], "1.00")
        self.assertEqual(parsed["VMODE"], "NTSC")

    def test_extract_romdir(self):
        # Synthetic ROMDIR: RESET (0 bytes), ROMDIR (64 bytes = 3 entries + terminator), TESTMOD (12 bytes)
        romdir = (
            struct.pack("<10sHI", b"RESET", 0, 0)
            + struct.pack("<10sHI", b"ROMDIR", 0, 64)
            + struct.pack("<10sHI", b"TESTMOD", 0, 12)
            + b"\x00" * 16
        )
        payload = b"\x7fELF" + b"ABCDEFGH" + b"\x00" * 4
        img = romdir + payload
        entries = extract_romdir(img)
        names = [e.name for e in entries]
        self.assertEqual(names, ["RESET", "ROMDIR", "TESTMOD"])
        self.assertEqual(entries[2].size, 12)
        self.assertEqual(entries[2].data, b"\x7fELFABCDEFGH")

        # False RESET marker before the real RESET + ROMDIR pair must be skipped cleanly.
        decoy = b"RESET\x00\x00\x00\x00\x00" + b"\x00" * 6
        romdir2 = (
            struct.pack("<10sHI", b"RESET", 0, len(decoy))
            + struct.pack("<10sHI", b"ROMDIR", 0, 64)
            + struct.pack("<10sHI", b"TESTMOD", 0, 12)
            + b"\x00" * 16
        )
        entries2 = extract_romdir(decoy + romdir2 + payload)
        self.assertEqual([e.name for e in entries2], ["RESET", "ROMDIR", "TESTMOD"])
        self.assertEqual(entries2[2].data, b"\x7fELFABCDEFGH")

    def test_pack_ps2vu_header_and_validation(self):
        code = struct.pack("<II", 0x8000033C, 0x400002FF) * 2
        data = b"\x00" * 16
        blob = pack_ps2vu(code, unit=1, code_vma=0x0080, data=data)
        self.assertEqual(blob[:6], b"PS2VU\x00")
        ver, unit, flags, vma, csz, dsz, rsv = struct.unpack_from("<HIIIIII", blob, 6)
        self.assertEqual((ver, unit, flags, vma, csz, dsz, rsv), (1, 1, 0, 0x0080, 16, 16, 0))
        self.assertEqual(blob[32:48], code)
        self.assertEqual(blob[48:64], data)

        with self.assertRaises(ValueError):
            pack_ps2vu(b"\x00" * 4)
        with self.assertRaises(ValueError):
            pack_ps2vu(code, unit=2)
        with self.assertRaises(ValueError):
            pack_ps2vu(code, code_vma=4)

    def test_extract_vu_overlays_from_bv(self):
        class FakeRaw:
            def __init__(self, blob):
                self.blob = blob

            def read(self, off, size):
                return self.blob[off : off + size]

        class FakeBv:
            def __init__(self, raw, overlays):
                self.parent_view = raw
                self._overlays = overlays

            def query_metadata(self, key):
                return self._overlays if key == "ps2psp.vu_overlays" else None

        code = struct.pack("<II", 0x8000033C, 0x400002FF) * 2
        bv = FakeBv(
            FakeRaw(b"\x00" * 16 + code),
            [{"name": "vu1_skin", "file_offset": 16, "size": 16, "vma": 0, "unit": 1}],
        )
        packed = extract_vu_overlays_from_bv(bv)
        self.assertEqual(len(packed), 1)
        self.assertEqual(packed[0][0], "vu1_skin")
        self.assertEqual(packed[0][1][:6], b"PS2VU\x00")
        self.assertEqual(packed[0][1][32:], code)

        # Missing metadata (KeyError) returns [] cleanly; file_offset == 0 falls back to bv.read(lma, size).
        class KeyErrorBv:
            parent_view = None

            def query_metadata(self, key):
                raise KeyError(key)

        self.assertEqual(extract_vu_overlays_from_bv(KeyErrorBv()), [])

        class FallbackBv:
            parent_view = None

            def query_metadata(self, key):
                return [{"name": "vu0_fb", "file_offset": 16, "lma": 0x1000, "size": 16, "vma": 0, "unit": 0}]

            def read(self, addr, size):
                if addr == 16:
                    raise AssertionError("must not read file_offset as virtual address when parent_view is None")
                return code if addr == 0x1000 and size == 16 else b""

        fb_packed = extract_vu_overlays_from_bv(FallbackBv())
        self.assertEqual(len(fb_packed), 1)
        self.assertEqual(fb_packed[0][0], "vu0_fb")
        self.assertEqual(fb_packed[0][1][32:], code)


class PspPrepareTests(unittest.TestCase):
    def test_classify_and_strip_sce_header(self):
        self.assertEqual(classify_psp_executable(b"\x7fELF\x01\x01"), "elf")
        self.assertEqual(classify_psp_executable(b"~PSP\x00\x00"), "~psp")
        wrapped = b"~SCE" + b"\x00" * 0x3C + b"~PSP" + b"payload"
        self.assertEqual(classify_psp_executable(wrapped), "~sce")
        stripped = strip_sce_header(wrapped)
        self.assertEqual(stripped, b"~PSPpayload")
        # Plain ~PSP passes through untouched.
        self.assertEqual(strip_sce_header(b"~PSPpayload"), b"~PSPpayload")
        # Custom ~SCE header size encoded at offset 4 is honored.
        custom = b"~SCE" + struct.pack("<I", 0x80) + b"\x00" * 0x78 + b"~PSPcustom"
        self.assertEqual(strip_sce_header(custom), b"~PSPcustom")
