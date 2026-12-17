"""Unit tests for 3DS crypto, container extraction, BLZ decompression, CXIEXE v2 writer, and ctr_prep CLI."""

from __future__ import annotations

import hashlib
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest

from gameroms.formats.ctr.bundle import (
    CXIEXE_HEADER_SIZE,
    CXIEXE_MAGIC,
    CXIEXE_MODULE_ENTRY_SIZE,
    CXIEXE_VERSION,
    CxiBundleSymbol,
    parse_ctr_symbol_map,
)
from gameroms.formats.ctr.container import extract_ctr_input
from gameroms.formats.ctr.crypto import (
    CtrKeySet,
    aes_ctr_crypt,
    derive_normal_key,
    increment_counter,
    ncch_counter,
    parse_aes_keys_txt,
)
from gameroms.formats.ctr.lzss import lzss_decompress


def _build_synthetic_ncch(
    *, encrypt_with_keys: tuple[bytes, bytes] | None = None, zero_key: bool = False
) -> bytes:
    """Build a minimal valid plaintext or AES-CTR encrypted NCCH (ExHeader + ExeFS .code)."""
    code = b"\x1e\xff\x2f\xe1" * 64  # 256B ARM bx lr

    exhdr = bytearray(0x400)
    exhdr[0:8] = b"TESTAPP\x00"
    exhdr[0x0D] = 0x00
    struct.pack_into("<III", exhdr, 0x10, 0x00100000, 1, len(code))
    struct.pack_into("<Q", exhdr, 0x200, 0x0004000000012300)

    exefs_hdr = bytearray(0x200)
    exefs_hdr[0:8] = b".code\x00\x00\x00"
    struct.pack_into("<II", exefs_hdr, 8, 0, len(code))
    exefs_hdr[0xC0 + 9 * 32 : 0xC0 + 10 * 32] = hashlib.sha256(code).digest()

    exefs_raw = bytes(exefs_hdr) + code + b"\x00" * (0x200 - len(code))
    exefs_off = 0x600

    hdr = bytearray(0x200)
    hdr[0x00:0x10] = bytes(range(16))
    hdr[0x100:0x104] = b"NCCH"
    struct.pack_into("<I", hdr, 0x104, (exefs_off + len(exefs_raw)) // 0x200)
    part_id = 0x0004000000012300
    struct.pack_into("<Q", hdr, 0x108, part_id)
    struct.pack_into("<H", hdr, 0x112, 2)
    struct.pack_into("<Q", hdr, 0x118, part_id)
    hdr[0x150:0x160] = b"CTR-P-TEST\x00\x00\x00\x00\x00\x00"
    hdr[0x160:0x180] = hashlib.sha256(exhdr).digest()
    struct.pack_into("<I", hdr, 0x180, 0x400)
    if encrypt_with_keys is not None:
        hdr[0x188 + 3] = 0x00
        hdr[0x188 + 7] = 0x00
    elif zero_key:
        hdr[0x188 + 7] = 0x01
    else:
        hdr[0x188 + 7] = 0x04
    struct.pack_into("<II", hdr, 0x1A0, exefs_off // 0x200, len(exefs_raw) // 0x200)

    if encrypt_with_keys is not None:
        k0, k1 = encrypt_with_keys
        exhdr_enc = aes_ctr_crypt(k0, ncch_counter(2, part_id, 1, 0x200), bytes(exhdr))
        ctr_exefs = ncch_counter(2, part_id, 2, exefs_off)
        exefs_hdr_enc = aes_ctr_crypt(k0, ctr_exefs, bytes(exefs_hdr))
        code_enc = aes_ctr_crypt(k1, increment_counter(ctr_exefs, 0x200 // 16), exefs_raw[0x200:])
        return bytes(hdr) + exhdr_enc + exefs_hdr_enc + code_enc
    if zero_key:
        z = b"\x00" * 16
        exhdr_enc = aes_ctr_crypt(z, ncch_counter(2, part_id, 1, 0x200), bytes(exhdr))
        ctr_exefs = ncch_counter(2, part_id, 2, exefs_off)
        exefs_enc = aes_ctr_crypt(z, ctr_exefs, exefs_raw)
        return bytes(hdr) + exhdr_enc + exefs_enc

    return bytes(hdr) + bytes(exhdr) + exefs_raw


class CtrPrepTests(unittest.TestCase):
    def test_3ds_key_scrambler_and_aes_keys_txt(self) -> None:
        ks = CtrKeySet()
        parse_aes_keys_txt(
            """
            # synthetic test keys (not retail)
            generatorConstant=112233445566778899AABBCCDDEEFF00
            slot0x2CKeyX=0102030405060708090A0B0C0D0E0F10
            slot0x3DKeyX=100F0E0D0C0B0A090807060504030201
            common0=AABBCCDDEEFF00112233445566778899
            """,
            ks,
        )
        self.assertEqual(ks.generator, bytes.fromhex("112233445566778899AABBCCDDEEFF00"))
        k0 = ks.get_common_key(0)
        self.assertIsNotNone(k0)
        assert k0 is not None
        self.assertEqual(len(k0), 16)
        self.assertEqual(k0, derive_normal_key(ks.slot_keyx[0x3D], ks.common_keyy[0], ks.generator))

    def test_ncch_plaintext_encrypted_and_zero_key_extraction(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            p_plain = tmp / "plain.cxi"
            p_plain.write_bytes(_build_synthetic_ncch())
            ext = extract_ctr_input(p_plain, CtrKeySet())
            self.assertEqual(ext.app_name, "TESTAPP")
            self.assertEqual(ext.code_bytes[:4], b"\x1e\xff\x2f\xe1")

            p_zero = tmp / "zero.cxi"
            p_zero.write_bytes(_build_synthetic_ncch(zero_key=True))
            ext_z = extract_ctr_input(p_zero, CtrKeySet())
            self.assertEqual(ext_z.code_bytes, ext.code_bytes)

            ks = CtrKeySet(
                generator=bytes.fromhex("00112233445566778899AABBCCDDEEFF"),
                slot_keyx={0x2C: bytes.fromhex("FFEEDDCCBBAA99887766554433221100")},
            )
            sig16 = bytes(range(16))
            k0 = derive_normal_key(ks.slot_keyx[0x2C], sig16, ks.generator)
            p_enc = tmp / "enc.cxi"
            p_enc.write_bytes(_build_synthetic_ncch(encrypt_with_keys=(k0, k0)))
            ext_e = extract_ctr_input(p_enc, ks)
            self.assertEqual(ext_e.code_bytes, ext.code_bytes)

    def test_cxiexe_v2_builder_and_cli(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            p_in = tmp / "game.cxi"
            p_in.write_bytes(_build_synthetic_ncch())
            p_out = tmp / "game.cxiexe"

            tool = Path(__file__).resolve().parent.parent / "tools/ctr_prep.py"
            res = subprocess.run(
                [sys.executable, str(tool), str(p_in), "-o", str(p_out)],
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertIn("[cxiexe]", res.stdout)
            blob = p_out.read_bytes()
            self.assertEqual(blob[:8], CXIEXE_MAGIC)
            ver, _flags, nmods, nsyms, str_off, str_sz, pid = struct.unpack_from("<IIIIIIQ", blob, 8)
            self.assertEqual(ver, CXIEXE_VERSION)
            self.assertEqual(nmods, 2)
            self.assertEqual(nsyms, 0)
            self.assertEqual(pid, 0x0004000000012300)
            self.assertEqual(str_off, CXIEXE_HEADER_SIZE + nmods * CXIEXE_MODULE_ENTRY_SIZE)
            self.assertGreater(str_sz, 0)

    def test_lzss_compressed_uncompressed_and_bounds_check(self) -> None:
        raw = b"ABCD1234" + struct.pack("<II", 0, 0)
        self.assertEqual(lzss_decompress(raw), raw)
        # Real compressed BLZ-8 backward stream: 3 literals ('C','B','A') + 1 match (len=18, disp=3) -> b"ABC" * 7.
        comp_payload = bytes([0x00, 0xF0, ord("A"), ord("B"), ord("C"), 0x10])
        comp_size = len(comp_payload) + 8
        footer = struct.pack("<II", (8 << 24) | comp_size, 21 - comp_size)
        self.assertEqual(lzss_decompress(comp_payload + footer), b"ABC" * 7)
        with self.assertRaises(ValueError):
            lzss_decompress(b"\x00\x01\x02")

    def test_cia_v0_tmd_and_ncsd_and_no_romfs_and_dir_out(self) -> None:
        ncch = _build_synthetic_ncch()
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            # 1. NCSD (.3ds) wrapping NCCH at offset 0x4000
            ncsd = bytearray(0x4000 + len(ncch))
            ncsd[0x100:0x104] = b"NCSD"
            struct.pack_into("<II", ncsd, 0x120, 0x4000 // 0x200, len(ncch) // 0x200)
            ncsd[0x4000 : 0x4000 + len(ncch)] = ncch
            p_3ds = tmp / "game.3ds"
            p_3ds.write_bytes(bytes(ncsd))
            self.assertEqual(extract_ctr_input(p_3ds, CtrKeySet()).app_name, "TESTAPP")

            # 2. Plaintext CIA with v0 TMD (no 0x900 content info records -> body size 0xA4 + 36 = 0xC8 < 0x9C4!)
            tik = struct.pack(">I", 0x00010004) + bytes(0x100 + 0x3C) + bytes(0xB4)
            tmd_body = bytearray(0xA4 + 36)
            tmd_body[0x40] = 0  # v0 TMD
            struct.pack_into(">H", tmd_body, 0x9E, 1)  # 1 content
            struct.pack_into(">IHHQ", tmd_body, 0xA4, 0, 0, 0, len(ncch))  # idx=0, unencrypted
            tmd = struct.pack(">I", 0x00010004) + bytes(0x100 + 0x3C) + bytes(tmd_body)
            hdr = bytearray(0x2020)
            struct.pack_into("<IHHIIIIQ", hdr, 0, 0x2020, 0, 0, 0, len(tik), len(tmd), 0, len(ncch))
            def _pad64(b: bytes) -> bytes:
                rem = len(b) & 63
                return b + (bytes(64 - rem) if rem else b"")
            cia = _pad64(bytes(hdr)) + _pad64(tik) + _pad64(tmd) + ncch
            p_cia = tmp / "v0.cia"
            p_cia.write_bytes(cia)
            self.assertEqual(extract_ctr_input(p_cia, CtrKeySet()).app_name, "TESTAPP")

            # 3. Directory input respects extract_romfs=False (--no-romfs)
            d = tmp / "dir_in"
            d.mkdir()
            (d / "code.bin").write_bytes(b"\x1e\xff\x2f\xe1" * 16)
            cro = bytearray(0x200)
            cro[0x80:0x84] = b"CRO0"
            (d / "mod.cro").write_bytes(bytes(cro))
            self.assertEqual(len(extract_ctr_input(d, CtrKeySet(), extract_romfs=True).cros), 1)
            self.assertEqual(len(extract_ctr_input(d, CtrKeySet(), extract_romfs=False).cros), 0)

            # 4. `-o new_dir/` creates new_dir/v0.cxiexe instead of file named `new_dir`
            tool = Path(__file__).resolve().parent.parent / "tools/ctr_prep.py"
            out_dir_arg = str(tmp / "new_out") + "/"
            subprocess.run([sys.executable, str(tool), str(p_cia), "-o", out_dir_arg], check=True, capture_output=True)
            self.assertTrue((tmp / "new_out" / "v0.cxiexe").is_file())

    def test_parse_ctr_symbol_map(self) -> None:
        text = (
            "0x00100000 0x20 _start\n"
            "00100100 helper\n"
            "00100200 T main_func\n"
            "00100300 D g_state\n"
            "00100400 B g_bss\n"
            "00100500 00000040 t static_fn\n"
        )
        syms = parse_ctr_symbol_map(text)
        self.assertEqual(len(syms), 6)
        self.assertEqual(syms[0], CxiBundleSymbol(0x00100000, 0x20, "_start", 0))
        self.assertEqual(syms[1], CxiBundleSymbol(0x00100100, 0, "helper", 0))
        self.assertEqual(syms[2], CxiBundleSymbol(0x00100200, 0, "main_func", 1))
        self.assertEqual(syms[3], CxiBundleSymbol(0x00100300, 0, "g_state", 2))
        self.assertEqual(syms[4], CxiBundleSymbol(0x00100400, 0, "g_bss", 2))
        self.assertEqual(syms[5], CxiBundleSymbol(0x00100500, 0x40, "static_fn", 1))

        # Common normal-key shorthand `common0N` and truncated RomFS graceful handling
        ks = CtrKeySet()
        parse_aes_keys_txt("common0N = " + "11" * 16 + "\n", ks)
        self.assertEqual(ks.common_keyn[0], bytes.fromhex("11" * 16))
        with tempfile.TemporaryDirectory() as td:
            trunc = bytearray(_build_synthetic_ncch())
            romfs_off = len(trunc)
            trunc.extend(b"IVFC" + bytes(0x20))  # partial < 0x60 IVFC header
            struct.pack_into("<II", trunc, 0x1B0, romfs_off // 0x200, 0x10)
            p_trunc = Path(td) / "trunc.cxi"
            p_trunc.write_bytes(bytes(trunc))
            ext = extract_ctr_input(p_trunc, CtrKeySet())
            self.assertIsNone(ext.crs_bytes)
            self.assertEqual(ext.cros, [])


if __name__ == "__main__":
    unittest.main()
