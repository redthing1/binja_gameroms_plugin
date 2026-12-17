"""Unit tests for Switch LZ4, BLZ12, MOD0, PFS0/NPDM, NSO0/NRO0/KIP1, NXEXE v2 writer, and nx_prep CLI."""

from __future__ import annotations

import hashlib
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest

from gameroms.formats.nx.blz12 import blz12_decompress
from gameroms.formats.nx.bundle import (
    NXEXE_HEADER_SIZE,
    NXEXE_MAGIC,
    NXEXE_MODULE_ENTRY_SIZE,
    NXEXE_VERSION,
    parse_nx_symbol_map,
)
from gameroms.formats.nx.lz4 import Lz4DecompressionError, decompress_block
from gameroms.formats.nx.mod0 import parse_mod0
from gameroms.formats.nx.parse import parse_kip1, parse_nro0, parse_nso0
from gameroms.formats.nx.pfs0 import list_pfs0_or_hfs0, parse_npdm


def _build_synthetic_nso0() -> bytes:
    text = bytearray(0x100)
    struct.pack_into("<II", text, 0, 0x14000008, 0x20)
    text[0x20:0x24] = b"MOD0"
    struct.pack_into("<6i", text, 0x24, 0, 0x1E0, 0x2E0, 0, 0, 0)
    rodata = b"SDK MW+TestLib\x00\x00" + (b"\x00" * 0xF0)
    data = b"\x11\x22\x33\x44" + (b"\x00" * 0xFC)

    hdr = bytearray(0x100)
    hdr[0:4] = b"NSO0"
    struct.pack_into("<I", hdr, 0x0C, 0x38)
    struct.pack_into("<4I", hdr, 0x10, 0x100, 0x000, len(text), 0)
    struct.pack_into("<4I", hdr, 0x20, 0x200, 0x100, len(rodata), 0)
    struct.pack_into("<4I", hdr, 0x30, 0x300, 0x200, len(data), 0x100)
    hdr[0x40:0x60] = bytes(range(32))
    hdr[0xA0:0xC0] = hashlib.sha256(text).digest()
    hdr[0xC0:0xE0] = hashlib.sha256(rodata).digest()
    hdr[0xE0:0x100] = hashlib.sha256(data).digest()
    return bytes(hdr) + bytes(text) + rodata + data


def _build_synthetic_npdm() -> bytes:
    buf = bytearray(0x100)
    buf[0:4] = b"META"
    buf[0x0C] = 0x01
    buf[0x10:0x19] = b"TestTitle"
    struct.pack_into("<II", buf, 0x70, 0x80, 0x80)
    buf[0x80:0x84] = b"ACI0"
    struct.pack_into("<Q", buf, 0x90, 0x0100999900001000)
    struct.pack_into("<4I", buf, 0xA8, 0x40, 8, 0x48, 4)
    buf[0xC0] = 6
    buf[0xC1:0xC8] = b"fsp-srv"
    struct.pack_into("<I", buf, 0xC8, (1 << 29) | ((1 << 9) << 5) | 0x0F)
    return bytes(buf)


class NxPrepTests(unittest.TestCase):
    def test_lz4_overlapping_rle_and_errors(self) -> None:
        src = bytes([0x26, ord("X"), ord("Y"), 0x02, 0x00])
        self.assertEqual(decompress_block(src, 12), b"XYXYXYXYXYXY")
        with self.assertRaises(Lz4DecompressionError):
            decompress_block(src[:2], 12)

    def test_blz12_uncompressed_and_bounds(self) -> None:
        buf = b"KIP1DATA" + struct.pack("<III", 0, 0, 0)
        self.assertEqual(blz12_decompress(buf), buf)
        with self.assertRaises(ValueError):
            blz12_decompress(b"\x00" * 4)

    def test_mod0_signed_negative_offset(self) -> None:
        flat = bytearray(0x100)
        struct.pack_into("<I", flat, 4, 0x80)
        flat[0x80:0x84] = b"MOD0"
        struct.pack_into("<6i", flat, 0x84, -0x40, 0x80, 0xC0, 0, 0, 0)
        m0 = parse_mod0(bytes(flat))
        self.assertIsNotNone(m0)
        assert m0 is not None
        self.assertEqual(m0.dynamic_off, 0x40)
        self.assertEqual(m0.bss_start, 0x100)
        self.assertEqual(m0.bss_end, 0x140)

    def test_nro0_bss_at_0x38_and_aset_trim(self) -> None:
        nro = bytearray(0x200)
        nro[0x10:0x14] = b"NRO0"
        struct.pack_into("<I", nro, 0x18, 0x200)
        struct.pack_into("<II", nro, 0x20, 0x000, 0x100)
        struct.pack_into("<II", nro, 0x28, 0x100, 0x080)
        struct.pack_into("<II", nro, 0x30, 0x180, 0x080)
        struct.pack_into("<I", nro, 0x38, 0x400)
        mod = parse_nro0(bytes(nro) + b"ASET" + b"\x00" * 64)
        self.assertEqual(len(mod.flat), 0x200)
        self.assertEqual(mod.bss_size, 0x400)

    def test_kip1_parse(self) -> None:
        kip = bytearray(0x180)
        kip[0:4] = b"KIP1"
        kip[4:8] = b"fs\x00\x00"
        kip[0x1F] = 0x08
        struct.pack_into("<4I", kip, 0x20, 0, 0x80, 0x80, 0)
        mod = parse_kip1(bytes(kip))
        self.assertEqual(mod.name, "fs")
        self.assertFalse(mod.is_aarch32)
        self.assertEqual(mod.text_size, 0x80)

    def test_exefs_dir_and_pfs0_to_nxexe_v2_cli(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            exefs = tmp / "exefs"
            exefs.mkdir()
            nso = _build_synthetic_nso0()
            npdm = _build_synthetic_npdm()
            (exefs / "sdk").write_bytes(nso)
            (exefs / "main").write_bytes(nso)
            (exefs / "rtld").write_bytes(nso)
            (exefs / "main.npdm").write_bytes(npdm)

            parsed_npdm = parse_npdm(npdm)
            self.assertEqual(parsed_npdm.program_id, 0x0100999900001000)
            self.assertIn("fsp-srv", parsed_npdm.sac_services)
            self.assertIn(0x21, parsed_npdm.allowed_svcs)

            out_nxexe = tmp / "game.nxexe"
            tool = Path(__file__).resolve().parent.parent / "tools/nx_prep.py"
            res = subprocess.run(
                [sys.executable, str(tool), str(exefs), "-o", str(out_nxexe)],
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertIn("[nxexe]", res.stdout)

            blob = out_nxexe.read_bytes()
            self.assertEqual(blob[:8], NXEXE_MAGIC)
            ver, flags, nmods, nsyms, str_off, str_sz, _base = struct.unpack_from("<IIIIIIQ", blob, 8)
            self.assertEqual(ver, NXEXE_VERSION)
            self.assertEqual(flags, 0)
            self.assertEqual(nmods, 4)
            self.assertEqual(nsyms, 0)
            self.assertEqual(str_off, NXEXE_HEADER_SIZE + nmods * NXEXE_MODULE_ENTRY_SIZE)

            names = []
            for i in range(nmods):
                noff = struct.unpack_from("<I", blob, NXEXE_HEADER_SIZE + i * NXEXE_MODULE_ENTRY_SIZE + 4)[0]
                end = blob.find(b"\x00", str_off + noff, str_off + str_sz)
                names.append(blob[str_off + noff : end].decode("utf-8"))
            self.assertEqual(names, ["rtld", "main", "sdk", "main.npdm"])

            pfs0_path = tmp / "exefs.pfs0"
            strtab = b"main\x00"
            pfs0 = (
                b"PFS0"
                + struct.pack("<III", 1, len(strtab), 0)
                + struct.pack("<QQII", 0, len(nso), 0, 0)
                + strtab
                + nso
            )
            pfs0_path.write_bytes(pfs0)
            magic, entries = list_pfs0_or_hfs0(pfs0_path)
            self.assertEqual(magic, "PFS0")
            self.assertEqual(len(entries), 1)
            self.assertEqual(entries[0].name, "main")

            # Verify `.nsz --info` prints nstool `-x /0/` extraction instructions
            fake_nsz = tmp / "game.nsz"
            fake_nsz.write_bytes(b"\x00" * 16)
            info_res = subprocess.run(
                [sys.executable, str(tool), "--info", str(fake_nsz)],
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertIn("https://github.com/redthing1/nstool", info_res.stdout)
            self.assertIn("-x /0/", info_res.stdout)
            self.assertNotIn("--exefsdir", info_res.stdout)

            # Verify `-o new_dir/` creates new_dir/<stem>.nxexe
            out_dir_arg = str(tmp / "nx_out") + "/"
            subprocess.run([sys.executable, str(tool), str(exefs), "-o", out_dir_arg], check=True, capture_output=True)
            self.assertTrue((tmp / "nx_out" / "exefs.nxexe").is_file())

            # Verify explicit `--arch aarch32` / `--arch aarch64` sets explicit_arch flag bit 1
            out_a32 = tmp / "forced32.nxexe"
            subprocess.run(
                [sys.executable, str(tool), "--arch", "aarch32", str(exefs), "-o", str(out_a32)],
                check=True,
                capture_output=True,
            )
            self.assertEqual(struct.unpack_from("<I", out_a32.read_bytes(), 12)[0], 3)

            out_a64 = tmp / "forced64.nxexe"
            subprocess.run(
                [sys.executable, str(tool), "--arch", "aarch64", str(exefs), "-o", str(out_a64)],
                check=True,
                capture_output=True,
            )
            self.assertEqual(struct.unpack_from("<I", out_a64.read_bytes(), 12)[0], 2)

    def test_blz12_compressed_and_nm_symbol_map_and_zbic(self) -> None:
        # Real compressed BLZ-12 backward stream: 3 literals ('C','B','A') + 1 match (len=18 -> nibble 15, disp=3 -> raw 0)
        comp_payload = bytes([0x00, 0xF0, ord("A"), ord("B"), ord("C"), 0x10])
        comp_size = len(comp_payload) + 12
        footer = struct.pack("<III", comp_size, 12, 21 - comp_size)
        self.assertEqual(blz12_decompress(comp_payload + footer), b"ABC" * 7)

        # ZBIC compressed NSO0 raises a clear ValueError
        bad_nso = bytearray(_build_synthetic_nso0())
        struct.pack_into("<I", bad_nso, 0x0C, 0x81)
        with self.assertRaises(ValueError):
            parse_nso0(bytes(bad_nso))

        # Pre-allocation 512 MiB cap rejects hostile 4 GiB NSO0/KIP1 sizes immediately
        huge_nso = bytearray(0x100)
        huge_nso[:4] = b"NSO0"
        struct.pack_into("<IIII", huge_nso, 0x0C, 1, 0x100, 0, 0xFFFFFFFF)
        with self.assertRaises(ValueError):
            parse_nso0(bytes(huge_nso))
        huge_kip = bytearray(0x100)
        huge_kip[:4] = b"KIP1"
        struct.pack_into("<4I", huge_kip, 0x20, 0, 0xFFFFFFFF, 0, 0)
        with self.assertRaises(ValueError):
            parse_kip1(bytes(huge_kip))

        # `nm` and `nm -S` symbol map lines
        syms = parse_nx_symbol_map("7100001000 T nnMain\n7100002000 D g_ctx\n7100003000 0x40 R kTable\n")
        self.assertEqual(len(syms), 3)
        self.assertEqual((syms[0].addr, syms[0].name, syms[0].kind), (0x7100001000, "nnMain", 1))
        self.assertEqual((syms[1].addr, syms[1].name, syms[1].kind), (0x7100002000, "g_ctx", 2))
        self.assertEqual((syms[2].addr, syms[2].size, syms[2].name, syms[2].kind), (0x7100003000, 0x40, "kTable", 2))


if __name__ == "__main__":
    unittest.main()
