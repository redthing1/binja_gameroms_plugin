"""Unit tests for pure-Python GameCube / Wii container, archive, crypto, DSP, and bundle prep."""

from __future__ import annotations

import hashlib
import struct
import tempfile
import unittest
import zlib
from pathlib import Path

from gameroms.formats.wii import (
    MOD_DOL,
    BundleModule,
    WiiKeySet,
    build_gcwiiexe,
    decompress_lz77,
    decompress_yay0,
    decompress_yaz0,
    inspect_disc,
    load_wii_keys,
    open_disc_stream,
    pack_gcdsp,
    parse_rarc,
    parse_symbol_map,
    parse_u8,
    scan_dsp_ucodes_in_dol,
)
from gameroms.formats.wii.compress import unpack_rvz_stream
from gameroms.formats.wii.crypto import aes_cbc_decrypt


def _make_yaz0_literal(raw: bytes) -> bytes:
    out = bytearray(b"Yaz0")
    out.extend(struct.pack(">III", len(raw), 0, 0))
    for i in range(0, len(raw), 8):
        out.append(0xFF)
        out.extend(raw[i : i + 8])
    return bytes(out)


def _make_yay0_literal(raw: bytes) -> bytes:
    num_masks = (len(raw) + 31) // 32
    masks = b"\xFF\xFF\xFF\xFF" * num_masks
    link_off = 16 + len(masks)
    chunk_off = link_off
    return b"Yay0" + struct.pack(">III", len(raw), link_off, chunk_off) + masks + raw


def _make_synthetic_gc_iso(dol: bytes, extra_files: dict[str, bytes]) -> bytes:
    """Build a minimal valid GameCube ISO with boot.bin, apploader, main.dol, and FST."""
    apploader = b"2001/09/14\x00\x00\x00\x00\x00\x00" + struct.pack(">IIII", 0x81200000, 0x20, 0, 0) + b"\x4e\x80\x00\x20" + b"\x00" * 0x1C
    dol_off = 0x4000
    fst_off = (dol_off + len(dol) + 0xFF) & ~0xFF

    # Build flat FST: root + len(extra_files) file nodes
    names = sorted(extra_files.keys())
    total_nodes = 1 + len(names)
    strtab = bytearray()
    name_offs: list[int] = []
    for n in names:
        name_offs.append(len(strtab))
        strtab.extend(n.encode("latin-1") + b"\x00")

    fst_size = total_nodes * 12 + len(strtab)
    data_cursor = (fst_off + fst_size + 0xFF) & ~0xFF
    file_offs: list[int] = []
    for n in names:
        file_offs.append(data_cursor)
        data_cursor = (data_cursor + len(extra_files[n]) + 0xFF) & ~0xFF

    img = bytearray(data_cursor)
    img[0:6] = b"GTST01"
    struct.pack_into(">I", img, 0x1C, 0xC2339F3D)
    img[0x20:0x29] = b"Test Game"
    struct.pack_into(">III", img, 0x420, dol_off, fst_off, fst_size)
    img[0x2440 : 0x2440 + len(apploader)] = apploader
    img[dol_off : dol_off + len(dol)] = dol

    # FST root node
    struct.pack_into(">III", img, fst_off, 0x01000000, 0, total_nodes)
    for idx, (n, noff, foff) in enumerate(zip(names, name_offs, file_offs), start=1):
        struct.pack_into(">III", img, fst_off + idx * 12, noff, foff, len(extra_files[n]))
        img[foff : foff + len(extra_files[n])] = extra_files[n]
    str_base = fst_off + total_nodes * 12
    img[str_base : str_base + len(strtab)] = strtab
    return bytes(img)


def _make_minimal_dol_with_dsp() -> bytes:
    buf = bytearray(0x220)
    # text0 @ 0x100 -> 0x80003100, sz=0x20
    struct.pack_into(">I", buf, 0x00, 0x100)
    struct.pack_into(">I", buf, 0x48, 0x80003100)
    struct.pack_into(">I", buf, 0x90, 0x20)
    # data0 @ 0x120 -> 0x80004000, sz=0x100 (holds embedded DSP ucode!)
    struct.pack_into(">I", buf, 0x1C, 0x120)
    struct.pack_into(">I", buf, 0x64, 0x80004000)
    struct.pack_into(">I", buf, 0xAC, 0x100)
    struct.pack_into(">I", buf, 0xE0, 0x80003100)
    struct.pack_into(">I", buf, 0x100, 0x4E800020)

    # Embedded DSP ucode at data0+0x00 (VA 0x80004000)
    dsp = bytearray(0x100)
    struct.pack_into(">HH", dsp, 0, 0x029F, 0x0020)
    for v in range(1, 8):
        struct.pack_into(">HH", dsp, v * 4, 0x02FF, 0x0000)
    struct.pack_into(">HH", dsp, 0x14, 0x029F, 0x0030)
    struct.pack_into(">HH", dsp, 0x40, 0x02BF, 0x8078)
    struct.pack_into(">HH", dsp, 0x44, 0x0080, 0xFFFC)
    buf[0x120 : 0x220] = dsp
    return bytes(buf)


class GcWiiPrepTests(unittest.TestCase):
    def test_yaz0_yay0_lz10_lz11_roundtrip(self):
        payload = b"Hello GameCube & Wii! " * 12
        self.assertEqual(decompress_yaz0(_make_yaz0_literal(payload)), payload)
        self.assertEqual(decompress_yay0(_make_yay0_literal(payload)), payload)

        # LZ10 literal-only encoding (flag byte 0x00 = 8 literals)
        lz10 = bytearray(b"LZ77")
        lz10.append(0x10)
        lz10.extend(len(payload).to_bytes(3, "little"))
        for i in range(0, len(payload), 8):
            lz10.append(0x00)
            lz10.extend(payload[i : i + 8])
        self.assertEqual(decompress_lz77(bytes(lz10)), payload)

    def test_u8_absolute_offset_fix_and_rarc(self):
        content = b"U8_PAYLOAD_DATA"
        u8 = bytearray(0x80)
        struct.pack_into(">IIII", u8, 0, 0x55AA382D, 0x20, 0x30, 0x60)
        struct.pack_into(">III", u8, 0x20, 0x01000000, 0, 2)
        struct.pack_into(">III", u8, 0x2C, 0x00000001, 0x60, len(content))
        u8[0x38:0x43] = b"\x00stage.rel\x00"
        u8[0x60 : 0x60 + len(content)] = content
        self.assertEqual(parse_u8(bytes(u8)), {"stage.rel": content})

        rarc = bytearray(0x100)
        rarc[0:4] = b"RARC"
        struct.pack_into(">IIII", rarc, 4, len(rarc), 0x20, 0xA0, 0x40)
        struct.pack_into(">IIIIII", rarc, 0x20, 1, 0x20, 1, 0x30, 0x20, 0x50)
        struct.pack_into(">IIHHI", rarc, 0x40, 0x524F4F54, 0, 0, 1, 0)
        struct.pack_into(">HHIII", rarc, 0x50, 0, 0, (0x01 << 24) | 5, 0, len(content))
        rarc[0x70:0x80] = b"ROOT\x00test.rel\x00\x00\x00"
        rarc[0xC0 : 0xC0 + len(content)] = content
        self.assertEqual(parse_rarc(_make_yaz0_literal(bytes(rarc))), {"test.rel": content})

    def test_symbol_map_dsp_scan_and_gcwiiexe(self):
        text = """
        .text section layout
          00000000 00000040 80003100 00000100 4 Init__7CPlayerFv main.o
        .ctors section layout
          00000000 00000004 80005000 4 __ctor_entry main.o
        Foo__Fv = .text:0x80003140; // type:function size:0x20
        g_Global = .data:0x80006000; // type:object size:0x10
        """
        syms = parse_symbol_map(text)
        self.assertEqual(len(syms), 4)
        self.assertEqual((syms[0].name, syms[0].addr, syms[0].kind), ("Init__7CPlayerFv", 0x80003100, 0))
        self.assertEqual((syms[1].name, syms[1].addr, syms[1].kind), ("__ctor_entry", 0x80005000, 1))
        self.assertEqual((syms[2].name, syms[2].addr, syms[2].size, syms[2].kind), ("Foo__Fv", 0x80003140, 0x20, 0))
        self.assertEqual((syms[3].name, syms[3].addr, syms[3].size, syms[3].kind), ("g_Global", 0x80006000, 0x10, 1))

        dol = _make_minimal_dol_with_dsp()
        ucodes = scan_dsp_ucodes_in_dol(dol, is_wii=False)
        self.assertEqual(len(ucodes), 1)
        va, gcdsp = ucodes[0]
        self.assertEqual(va, 0x80004000)
        self.assertEqual(gcdsp[:8], b"GCDSP\x00\x00\x00")

        bundle = build_gcwiiexe([BundleModule(MOD_DOL, "main.dol", dol)], syms, is_wii=False)
        self.assertEqual(bundle[:8], b"GCWIIEXE")
        self.assertEqual(struct.unpack_from(">II", bundle, 0x10), (1, 4))

    def test_ciso_gcz_and_rvz_pack_decoding(self):
        with tempfile.TemporaryDirectory() as td:
            tmp_path = Path(td)
            dol = _make_minimal_dol_with_dsp()
            iso = _make_synthetic_gc_iso(dol, {"hello.txt": b"world"})
            iso_p = tmp_path / "test.iso"
            iso_p.write_bytes(iso)
            summary = inspect_disc(iso_p)
            self.assertEqual(summary.format_name, "iso")
            self.assertEqual(summary.console, "gamecube")
            self.assertEqual(summary.game_id, "GTST01")

            bs = 0x8000
            nblk = (len(iso) + bs - 1) // bs
            ciso = bytearray(0x8000)
            ciso[0:4] = b"CISO"
            struct.pack_into("<I", ciso, 4, bs)
            for i in range(nblk):
                ciso[8 + i] = 1
                blk = iso[i * bs : (i + 1) * bs]
                ciso.extend(blk + b"\x00" * (bs - len(blk)))
            ciso_p = tmp_path / "test.ciso"
            ciso_p.write_bytes(bytes(ciso))
            with open_disc_stream(ciso_p) as st:
                self.assertEqual(st.format_name, "ciso")
                self.assertEqual(st.read_at(0, len(iso)), iso)

            gcz_blocks = [zlib.compress(iso[i * bs : (i + 1) * bs].ljust(bs, b"\x00")) for i in range(nblk)]
            offs = []
            cur = 0
            for b in gcz_blocks:
                offs.append(cur)
                cur += len(b)
            gcz_hdr = struct.pack("<IIQQII", 0xB10BC001, 0, cur, len(iso), bs, nblk)
            gcz = gcz_hdr + struct.pack(f"<{nblk}Q", *offs) + b"\x00" * (nblk * 4) + b"".join(gcz_blocks)
            gcz_p = tmp_path / "test.gcz"
            gcz_p.write_bytes(gcz)
            with open_disc_stream(gcz_p) as st:
                self.assertEqual(st.format_name, "gcz")
                self.assertEqual(st.read_at(0, len(iso)), iso)

            seed = bytes(range(68))
            packed = struct.pack(">I", 6) + b"ABCDEF" + struct.pack(">I", 0x80000000 | 10) + seed
            unpacked = unpack_rvz_stream(packed, 16, 0)
            self.assertEqual(unpacked[:6], b"ABCDEF")
            self.assertEqual(len(unpacked), 16)

    def test_external_key_loader_and_aes_cbc(self):
        from gameroms.formats.wii.compress import decompress_wia_chunk
        from gameroms.formats.wii.disc import GameCubePartitionView

        with tempfile.TemporaryDirectory() as td:
            tmp_path = Path(td)
            fake_ck = bytes.fromhex("00112233445566778899aabbccddeeff")
            fake_kk = bytes.fromhex("ffeeddccbbaa99887766554433221100")
            kbin = bytearray(1024)
            kbin[0:9] = b"BackupMii"
            kbin[0x114:0x124] = fake_ck
            kbin[0x274:0x284] = fake_kk
            kp = tmp_path / "keys.bin"
            kp.write_bytes(bytes(kbin))

            ks = load_wii_keys(keys_path=kp)
            self.assertEqual(ks.common_key, fake_ck)
            self.assertEqual(ks.korean_key, fake_kk)

            ct = bytes.fromhex("66e94bd4ef8a2c3b884cfa59ca342b2e")
            self.assertEqual(aes_cbc_decrypt(b"\x00" * 16, b"\x00" * 16, ct), b"\x00" * 16)

            # WIA Purge chunk with mandatory 20-byte SHA-1 trailer
            purge_body = struct.pack(">II", 4, 3) + b"XYZ"
            purge_raw = purge_body + hashlib.sha1(purge_body).digest()
            self.assertEqual(decompress_wia_chunk(1, purge_raw, 10), b"\x00\x00\x00\x00XYZ\x00\x00\x00")
            with self.assertRaises(ValueError):
                decompress_wia_chunk(1, purge_body + (b"\xAB" * 20), 10)

            # TGC virtual-to-real offset patching (DOL, FST, and FST file entries)
            dol = _make_minimal_dol_with_dsp()
            iso = bytearray(_make_synthetic_gc_iso(dol, {"data.bin": b"TGC_OK"}))
            dol_off, fst_off, fst_sz = struct.unpack_from(">III", iso, 0x420)
            tgc_hdr_sz = 0x8000
            file_off_orig = struct.unpack_from(">I", iso, fst_off + 12 + 4)[0]
            # Corrupt virtual 0x420/0x424 and shift FST file entry by +0x100000 virtual offset
            struct.pack_into(">II", iso, 0x420, 0x12340000, 0x12350000)
            struct.pack_into(">I", iso, fst_off + 12 + 4, file_off_orig + 0x100000)
            tgc_hdr = bytearray(tgc_hdr_sz)
            struct.pack_into(
                ">14I",
                tgc_hdr,
                0,
                0xAE0F38A2,
                0,
                tgc_hdr_sz,
                0x2440,
                tgc_hdr_sz + fst_off,
                fst_sz,
                fst_sz,
                tgc_hdr_sz + dol_off,
                len(dol),
                tgc_hdr_sz + file_off_orig,
                0,
                0,
                0,
                file_off_orig + 0x100000,
            )
            tgc_p = tmp_path / "embedded.tgc"
            tgc_p.write_bytes(bytes(tgc_hdr) + bytes(iso))
            with open_disc_stream(tgc_p) as st:
                self.assertEqual(st.format_name, "tgc")
                pv = GameCubePartitionView(st)
                self.assertEqual(pv.read_main_dol(), dol)
                files = pv.list_files()
                self.assertEqual(len(files), 1)
                self.assertEqual(files[0].path, "data.bin")
                self.assertEqual(pv.read_at(files[0].offset, files[0].size), b"TGC_OK")

            # Synthetic WAD prep: 16-byte-header Starlet IOS ELF stripping + tiny NAND loader skip
            import subprocess
            import sys

            from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

            def _aes_enc(key: bytes, iv: bytes, pt: bytes) -> bytes:
                pad = (-len(pt)) % 16
                enc = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
                return enc.update(pt + b"\x00" * pad) + enc.finalize()

            def _make_wad(title_id: int, boot_idx: int, contents: list[bytes], ckey: bytes, tkey: bytes) -> bytes:
                tik = bytearray(0x2A4)
                tid_b = struct.pack(">Q", title_id)
                tik[0x1DC:0x1E4] = tid_b
                tik[0x1BF:0x1CF] = _aes_enc(ckey, tid_b + b"\x00" * 8, tkey)
                tmd = bytearray(0x1E4 + len(contents) * 36)
                struct.pack_into(">Q", tmd, 0x18C, title_id)
                struct.pack_into(">HH", tmd, 0x1DE, len(contents), boot_idx)
                cdata = bytearray()
                for idx, payload in enumerate(contents):
                    rec_off = 0x1E4 + idx * 36
                    struct.pack_into(">IHHQ", tmd, rec_off, idx, idx, 1, len(payload))
                    tmd[rec_off + 16 : rec_off + 36] = hashlib.sha1(payload).digest()
                    iv = struct.pack(">H", idx) + b"\x00" * 14
                    enc_c = _aes_enc(tkey, iv, payload)
                    cdata.extend(enc_c)
                    if len(cdata) % 64:
                        cdata.extend(b"\x00" * (64 - len(cdata) % 64))
                hdr = struct.pack(">I4sIIIIII", 0x20, b"Is\x00\x00", 0, 0, len(tik), len(tmd), len(cdata), 0)

                def _pad64(b: bytes) -> bytes:
                    return b + b"\x00" * ((-len(b)) % 64)

                return _pad64(hdr) + _pad64(bytes(tik)) + _pad64(bytes(tmd)) + bytes(cdata)

            # 1) IOS WAD with 16-byte IOS binary header wrapping an ARM ELF
            fake_elf = b"\x7fELF" + b"\x01\x02\x01" + b"\x00" * 0x59
            ios_bin = struct.pack(">IIII", 0x10, 0, len(fake_elf), 0) + fake_elf
            ios_wad = tmp_path / "ios58.wad"
            ios_wad.write_bytes(_make_wad(0x000000010000003A, 0, [ios_bin], fake_ck, fake_kk))
            ios_out = tmp_path / "ios_out"
            res = subprocess.run(
                [sys.executable, "tools/gcwii_prep.py", str(ios_wad), "-o", str(ios_out), "--common-key", fake_ck.hex()],
                check=True,
                capture_output=True,
                text=True,
            )
            extracted_elf = ios_out / "ios" / "ios_000000010000003a_00.elf"
            self.assertTrue(extracted_elf.exists(), res.stdout + res.stderr)
            self.assertEqual(extracted_elf.read_bytes(), fake_elf)

            # 2) WiiWare WAD: tiny NAND loader DOL @ index 0 vs larger real main DOL @ index 1
            big_dol = bytearray(dol)
            big_dol.extend(b"\x00" * 0x400)
            struct.pack_into(">I", big_dol, 0xAC, 0x500)
            ww_wad = tmp_path / "channel.wad"
            ww_wad.write_bytes(_make_wad(0x0001000157545354, 0, [dol, bytes(big_dol)], fake_ck, fake_kk))
            ww_out = tmp_path / "ww_out"
            subprocess.run(
                [sys.executable, "tools/gcwii_prep.py", str(ww_wad), "-o", str(ww_out), "--common-key", fake_ck.hex()],
                check=True,
                capture_output=True,
                text=True,
            )
            self.assertEqual((ww_out / "main.dol").read_bytes(), bytes(big_dol))

            # 3) Keyless --info on .wad succeeds without any Wii keys!
            info_res = subprocess.run(
                [sys.executable, "tools/gcwii_prep.py", str(ios_wad), "--info"],
                check=True,
                capture_output=True,
                text=True,
            )
            self.assertIn("000000010000003a", info_res.stdout)

            # 4) Reject Bk (SD backup) WAD cleanly
            from gameroms.formats.wii.disc import parse_wad

            bk_wad = bytearray(ios_wad.read_bytes())
            bk_wad[4:8] = b"Bk\x00\x00"
            bk_path = tmp_path / "bk.wad"
            bk_path.write_bytes(bytes(bk_wad))
            with self.assertRaises(ValueError):
                parse_wad(bk_path, decrypt=False)

    def test_unhashed_wii_map_dsp_lzma2_and_dir_prep(self):
        import subprocess
        import sys
        from gameroms.formats.wii.archives import _looks_like_dsp_ucode
        from gameroms.formats.wii.compress import decompress_wia_chunk
        from gameroms.formats.wii.disc import DiscStream, WiiPartitionView

        # 1. Unhashed + unencrypted Wii partition (0x60=1, 0x61=1 -> raw 32 KiB sectors, no 0x400 hash prefix)
        class _MemStream(DiscStream):
            format_name = "mem"

            def __init__(self, data: bytes):
                self._data = data
                self.size = len(data)

            def read_at(self, offset: int, size: int) -> bytes:
                return self._data[offset : offset + size]

        raw_img = bytearray(0x60000)
        raw_img[0x18:0x1C] = struct.pack(">I", 0x5D1C9EA3)
        raw_img[0x60] = 1  # no_hashes
        raw_img[0x61] = 1  # no_encryption
        part_off = 0x10000
        # Partition header: data_offset (>>2) = 0x10000 -> byte 0x10000 inside partition = 0x20000 absolute
        struct.pack_into(">II", raw_img, part_off + 0x2B8, 0x10000 >> 2, 0x30000 >> 2)
        part_data = part_off + 0x10000
        # Put a marker at virtual offset 0x0 and virtual offset 0x8000 (proving raw 32 KiB stride, not 0x7C00!)
        raw_img[part_data : part_data + 8] = b"WII_RAW0"
        raw_img[part_data + 0x8000 : part_data + 0x8008] = b"WII_RAW1"
        pv = WiiPartitionView(_MemStream(bytes(raw_img)), part_off, WiiKeySet())
        self.assertEqual(pv.read_at(0, 8), b"WII_RAW0")
        self.assertEqual(pv.read_at(0x8000, 8), b"WII_RAW1")

        # 2. Symbol map parser: stops at Memory map:, skips (entry of .text), handles 3-hex-column CW lines!
        map_text = """
        .text section layout
          00000000 00000040 80003100 4 (entry of .text)
          00000040 00000080 80003140 4 RealFunc__Fv main.o
          000000C0 00000020 800031C0 000001C0 4 FourColFunc__Fv main.o
        Memory map:
          00000000 00001000 80003100 00000100 .text
        """
        syms = parse_symbol_map(map_text)
        names = [s.name for s in syms]
        self.assertEqual(names, ["RealFunc__Fv", "FourColFunc__Fv"])

        # 3. _looks_like_dsp_ucode: odd-length buffer (no OOB) and 1-word SRS/SRSH (0x2CFC / 0x28FC) detection!
        odd_dsp = bytearray(0x81)
        struct.pack_into(">HH", odd_dsp, 0, 0x029F, 0x0020)
        for v in range(1, 8):
            struct.pack_into(">HH", odd_dsp, v * 4, 0x02FF, 0x0000)
        struct.pack_into(">HH", odd_dsp, 0x40, 0x2CFC, 0x28FC)  # SRS @0xFFFC, SRSH @0xFFFC!
        self.assertTrue(_looks_like_dsp_ucode(bytes(odd_dsp), 0))

        # 4. Malformed LZMA2 dict_byte > 40 rejected cleanly
        with self.assertRaises(ValueError):
            decompress_wia_chunk(4, b"\x00", 16, comp_data=bytes([41]))

        # 5. Extracted disc directory with DATA/sys/main.dol layout + --bundle path + conflict check
        with tempfile.TemporaryDirectory() as td:
            tmp_path = Path(td)
            ext_dir = tmp_path / "extracted_wii"
            (ext_dir / "DATA" / "sys").mkdir(parents=True)
            dol = _make_minimal_dol_with_dsp()
            (ext_dir / "DATA" / "sys" / "main.dol").write_bytes(dol)
            out_dir = tmp_path / "out_dir"
            bundle_out = tmp_path / "custom.gcwii"
            subprocess.run(
                [sys.executable, "tools/gcwii_prep.py", str(ext_dir), "-o", str(out_dir), "--bundle", str(bundle_out)],
                check=True,
                capture_output=True,
                text=True,
            )
            self.assertTrue((out_dir / "main.dol").exists())
            self.assertTrue(bundle_out.exists())
            self.assertEqual(bundle_out.read_bytes()[:8], b"GCWIIEXE")

            # --extract-only + --bundle together must fail cleanly
            bad = subprocess.run(
                [sys.executable, "tools/gcwii_prep.py", str(ext_dir), "-o", str(out_dir), "--extract-only", "--bundle", str(bundle_out)],
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(bad.returncode, 0)

    def test_zstd_streaming_bombs_keys_dsp_rarc_u8_cli(self):
        import subprocess
        import sys
        from unittest import mock

        from gameroms.formats.wii.compress import _load_libzstd, decompress_zstd
        from gameroms.formats.wii.disc import DiscStream, WiiPartitionView

        # 1. Streaming Zstd frame with contentSizeFlag=0 (Dolphin RVZ style: 1 MiB zeros -> ~51 bytes)!
        #    Test BOTH default decompress_zstd(frame) (max_output_size=None) AND ctypes libzstd streaming path,
        #    plus decompression-bomb cap enforcement!
        raw_1mb = b"\x00" * (1024 * 1024)
        zstd_frame: bytes | None = None
        try:
            import zstandard as _zstd

            cctx = _zstd.ZstdCompressor(write_content_size=False)
            zstd_frame = cctx.compress(raw_1mb)
        except ImportError:
            proc = subprocess.run(["zstd", "-c", "--no-check"], input=raw_1mb, capture_output=True, check=False)
            if proc.returncode == 0:
                zstd_frame = proc.stdout
        if zstd_frame is not None:
            self.assertEqual(len(decompress_zstd(zstd_frame)), len(raw_1mb))
            with self.assertRaises(ValueError):
                decompress_zstd(zstd_frame, max_output_size=65536)
            # Force ctypes libzstd path directly (bypassing pip zstandard)
            lib = _load_libzstd()
            if lib is not None:
                from gameroms.formats.wii.compress import _decompress_zstd_libzstd

                self.assertEqual(len(_decompress_zstd_libzstd(lib, zstd_frame, 2 * 1024 * 1024)), len(raw_1mb))
                with self.assertRaises(ValueError):
                    _decompress_zstd_libzstd(lib, zstd_frame, 65536)
                with self.assertRaises(ValueError):
                    _decompress_zstd_libzstd(lib, b"NOT_ZSTD", 65536)

        # 2. Yay0 invalid link_off < 16 & GCZ bomb / non-monotonic offsets rejected!
        with self.assertRaises(ValueError):
            decompress_yay0(b"Yay0" + struct.pack(">III", 8, 8, 16) + b"\x00" * 16)

        with tempfile.TemporaryDirectory() as td:
            tmp_path = Path(td)
            # Huge GCZ block_size (1 GiB) rejected
            bad_gcz = struct.pack("<IIQQII", 0xB10BC001, 0, 16, 1024, 0x40000000, 1) + struct.pack("<QI", 0, 0)
            p_gcz = tmp_path / "bomb.gcz"
            p_gcz.write_bytes(bad_gcz)
            with self.assertRaises(ValueError):
                open_disc_stream(p_gcz)

            # Non-monotonic GCZ block offsets rejected
            bad_mono = (
                struct.pack("<IIQQII", 0xB10BC001, 0, 32, 0x10000, 0x8000, 2)
                + struct.pack("<QQII", 16, 8, 0, 0)
                + b"\x00" * 32
            )
            p_mono = tmp_path / "mono.gcz"
            p_mono.write_bytes(bad_mono)
            with self.assertRaises(ValueError):
                open_disc_stream(p_mono)

            # 3. Key parser: 0x prefix, colon syntax, bare 32-hex, and 1024B ASCII keyfile NOT misdetected as keys.bin!
            fake_hex = "00112233445566778899aabbccddeeff"
            fake_b = bytes.fromhex(fake_hex)
            self.assertEqual(load_wii_keys(common_key_hex="0x" + fake_hex).common_key, fake_b)

            txt_1024 = (f"# comment\ncommon_key: 0x{fake_hex}\n" + ("# padding line\n" * 80)).encode("ascii")[:1024]
            self.assertEqual(len(txt_1024), 1024)
            kp_1024 = tmp_path / "keys_1024.txt"
            kp_1024.write_bytes(txt_1024)
            self.assertEqual(load_wii_keys(keys_path=kp_1024).common_key, fake_b)

            kp_bare = tmp_path / "bare.txt"
            kp_bare.write_text(f"0x{fake_hex}\n", encoding="ascii")
            self.assertEqual(load_wii_keys(keys_path=kp_bare).common_key, fake_b)

            # bytearray input on aes_cbc_decrypt (both cryptography & forced libcrypto path)
            ct = bytearray.fromhex("66e94bd4ef8a2c3b884cfa59ca342b2e")
            self.assertEqual(aes_cbc_decrypt(bytearray(16), bytearray(16), ct), b"\x00" * 16)
            with mock.patch.dict(sys.modules, {"cryptography": None, "cryptography.hazmat.primitives.ciphers": None}):
                self.assertEqual(aes_cbc_decrypt(bytearray(16), bytearray(16), ct), b"\x00" * 16)

            # 4. Wrong-key WiiPartitionView fails immediately on WII_MAGIC check!
            class _MemStream(DiscStream):
                format_name = "mem"

                def __init__(self, data: bytes):
                    self._data = data

                def read_at(self, offset: int, size: int) -> bytes:
                    return self._data[offset : offset + size].ljust(size, b"\x00")

            enc_img = bytearray(0x40000)
            enc_img[0x18:0x1C] = struct.pack(">I", 0x5D1C9EA3)
            struct.pack_into(">II", enc_img, 0x10000 + 0x2B8, 0x10000 >> 2, 0x20000 >> 2)
            with self.assertRaises(ValueError):
                WiiPartitionView(_MemStream(bytes(enc_img)), 0x10000, WiiKeySet(common_key=fake_b))

            # 5. Back-to-back DSP ucodes in a single DOL data section are BOTH extracted!
            dol = bytearray(0x320)
            struct.pack_into(">I", dol, 0x00, 0x100)
            struct.pack_into(">I", dol, 0x48, 0x80003100)
            struct.pack_into(">I", dol, 0x90, 0x20)
            struct.pack_into(">I", dol, 0x1C, 0x120)
            struct.pack_into(">I", dol, 0x64, 0x80004000)
            struct.pack_into(">I", dol, 0xAC, 0x200)
            struct.pack_into(">I", dol, 0xE0, 0x80003100)
            struct.pack_into(">I", dol, 0x100, 0x4E800020)

            def _make_dsp_blob() -> bytes:
                b = bytearray(0x100)
                struct.pack_into(">HH", b, 0, 0x029F, 0x0020)
                for v in range(1, 8):
                    struct.pack_into(">HH", b, v * 4, 0x02FF, 0x0000)
                struct.pack_into(">HH", b, 0x40, 0x02BF, 0x8078)
                struct.pack_into(">HH", b, 0x44, 0x0080, 0xFFFC)
                b[0xF0:0x100] = b"\xAA" * 16  # non-zero tail so naive scan would swallow next ucode!
                return bytes(b)

            dol[0x120:0x220] = _make_dsp_blob()
            dol[0x220:0x320] = _make_dsp_blob()
            ucodes = scan_dsp_ucodes_in_dol(bytes(dol))
            self.assertEqual([va for va, _ in ucodes], [0x80004000, 0x80004100])

            # 6. Deeply nested RARC (>1100 dirs) parses iteratively without RecursionError!
            depth = 1150
            nodes_off = 0x20
            entries_off = nodes_off + depth * 16
            strtab_off = entries_off + depth * 20
            strtab = b"d\x00f.bin\x00"
            data_rel = (strtab_off + len(strtab) + 15) & ~15
            payload = b"DEEP"
            rarc = bytearray(0x20 + data_rel + len(payload))
            rarc[0:4] = b"RARC"
            struct.pack_into(">IIII", rarc, 4, len(rarc), 0x20, data_rel, len(payload))
            struct.pack_into(">IIIIII", rarc, 0x20, depth, nodes_off, depth, entries_off, len(strtab), strtab_off)
            for i in range(depth):
                struct.pack_into(">IIHHI", rarc, 0x20 + nodes_off + i * 16, 0x44495230, 0, 0, 1, i)
                if i + 1 < depth:
                    struct.pack_into(">HHIII", rarc, 0x20 + entries_off + i * 20, 0xFFFF, 0, (0x02 << 24) | 0, i + 1, 0)
                else:
                    struct.pack_into(">HHIII", rarc, 0x20 + entries_off + i * 20, 0, 0, (0x01 << 24) | 2, 0, len(payload))
            rarc[0x20 + strtab_off : 0x20 + strtab_off + len(strtab)] = strtab
            rarc[0x20 + data_rel : 0x20 + data_rel + len(payload)] = payload
            parsed = parse_rarc(bytes(rarc))
            self.assertEqual(len(parsed), 1)
            self.assertEqual(next(iter(parsed.values())), payload)

            # 7. U8 malicious `..` dir skips its entire subtree instead of flattening!
            u8 = bytearray(0x90)
            struct.pack_into(">IIII", u8, 0, 0x55AA382D, 0x20, 0x44, 0x70)
            struct.pack_into(">III", u8, 0x20, 0x01000000, 0, 4)  # root: 4 nodes
            struct.pack_into(">III", u8, 0x2C, 0x01000001, 0, 3)  # idx 1: dir ".." (ends at 3)
            struct.pack_into(">III", u8, 0x38, 0x00000004, 0x70, 4)  # idx 2: file "bad.bin" inside ".."
            struct.pack_into(">III", u8, 0x44, 0x0000000C, 0x74, 4)  # idx 3: file "ok.bin" at root
            u8[0x50:0x64] = b"\x00..\x00bad.bin\x00ok.bin\x00"
            u8[0x70:0x78] = b"EVILGOOD"
            self.assertEqual(parse_u8(bytes(u8)), {"ok.bin": b"GOOD"})

            # 8. Symbol map: `.init_array` is NOT code, hex-word name `fade` isn't parsed as size, demangled spaces preserved!
            sym_text = """
            .init_array section layout
              00000000 00000004 80005100 4 __ctor_arr main.o
            .text section layout
              00000000 00000040 80003200 4 operator new(unsigned long) mem.o
            80003300 fade main.o
            """
            syms = parse_symbol_map(sym_text)
            by_addr = {s.addr: s for s in syms}
            self.assertEqual(by_addr[0x80005100].kind, 1)
            self.assertEqual(by_addr[0x80003200].name, "operator new(unsigned long)")
            self.assertEqual(by_addr[0x80003300].name, "fade")

            # 9. build_gcwiiexe bounds check & gcwii_prep.py clean CLI error exit (no traceback) + --info on .dol!
            with self.assertRaises(ValueError):
                build_gcwiiexe([])
            dol_p = tmp_path / "sample.dol"
            dol_p.write_bytes(bytes(dol))
            info_dol = subprocess.run(
                [sys.executable, "tools/gcwii_prep.py", "--info", "--json", str(dol_p)],
                check=True,
                capture_output=True,
                text=True,
            )
            self.assertIn('"format": "dol"', info_dol.stdout)
            bad_file = tmp_path / "junk.iso"
            bad_file.write_bytes(b"\x00" * 64)
            bad_cli = subprocess.run(
                [sys.executable, "tools/gcwii_prep.py", "--info", str(bad_file)],
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(bad_cli.returncode, 0)
            self.assertIn("error:", bad_cli.stderr)
            self.assertNotIn("Traceback", bad_cli.stderr)

    def test_wad_bounds_zlib_zstd_cli_dtk_symbols_gcdsp_and_cli_edge_cases(self):
        import os
        import shutil
        import subprocess
        import sys

        from gameroms.formats.wii.archives import _looks_like_dsp_ucode
        from gameroms.formats.wii.compress import _decompress_zstd_cli, decompress_zlib
        from gameroms.formats.wii.disc import parse_wad

        # 1. decompress_zlib rejects truncated streams and enforces max_length == 0 strictly.
        comp_hello = zlib.compress(b"hello world")
        with self.assertRaises(ValueError):
            decompress_zlib(comp_hello[:-4])
        with self.assertRaises(ValueError):
            decompress_zlib(comp_hello, max_length=0)
        self.assertEqual(decompress_zlib(zlib.compress(b""), max_length=0), b"")

        # 2. _decompress_zstd_cli handles >=2 MiB incompressible chunks without pipe deadlock.
        if shutil.which("zstd"):
            payload = os.urandom(2 * 1024 * 1024 + 17)
            cproc = subprocess.run(["zstd", "-1", "-c"], input=payload, capture_output=True, check=True)
            out = _decompress_zstd_cli(cproc.stdout, len(payload) + 64)
            self.assertEqual(out, payload)
            with self.assertRaises(ValueError):
                _decompress_zstd_cli(cproc.stdout, 1024)

        # 3. decomp-toolkit symbols.txt classifies type:label (kind=2) and untyped data sections (kind=1).
        dtk_text = """
        my_fn = .text:0x80003100; // type:function size:0x40
        my_lbl = .text:0x80003110; // type:label
        my_ro = .rodata:0x80100000; // size:0x10
        my_txt = .text:0x80003200; // size:0x20
        """
        dtk_syms = {s.name: s for s in parse_symbol_map(dtk_text)}
        self.assertEqual(dtk_syms["my_fn"].kind, 0)
        self.assertEqual(dtk_syms["my_lbl"].kind, 2)
        self.assertEqual(dtk_syms["my_ro"].kind, 1)
        self.assertEqual(dtk_syms["my_txt"].kind, 0)

        # 4. pack_gcdsp rejects empty IRAM or out-of-range entry_word.
        with self.assertRaises(ValueError):
            pack_gcdsp(b"")
        with self.assertRaises(ValueError):
            pack_gcdsp(b"\x00\x00" * 4, iram_load_word=0x10, entry_word=0x0)
        with self.assertRaises(ValueError):
            pack_gcdsp(b"\x00\x00" * 4, iram_load_word=0x10, entry_word=0x14)

        # 5. _looks_like_dsp_ucode does not double-count 2-word `sr @0xfffc` (0x0080 0xFFFC).
        single_hit_dsp = bytearray(0x80)
        struct.pack_into(">HH", single_hit_dsp, 0, 0x029F, 0x0020)
        for v in range(1, 8):
            struct.pack_into(">HH", single_hit_dsp, v * 4, 0x02FF, 0x0000)
        struct.pack_into(">HH", single_hit_dsp, 0x40, 0x0080, 0xFFFC)  # only 1 real hit (min_hits == 2)
        self.assertFalse(_looks_like_dsp_ucode(bytes(single_hit_dsp), 0))

        with tempfile.TemporaryDirectory() as td:
            tmp_path = Path(td)

            # 6. text keyfile supports wii_vwii_key alias matching WII_VWII_KEY env var.
            vhex = "11223344556677889900aabbccddeeff"
            kp = tmp_path / "vwii.txt"
            kp.write_text(f"wii_vwii_key = {vhex}\n", encoding="ascii")
            self.assertEqual(load_wii_keys(keys_path=kp).vwii_key, bytes.fromhex(vhex))

            # 7. parse_wad rejects huge 64-bit csize cleanly (no OOM).
            wad = bytearray(0x600)
            struct.pack_into(">I4sIIIIII", wad, 0, 0x20, b"Is\x00\x00", 0x40, 0, 0x2A4, 0x208, 0x40, 0)
            tmd_off = 0x40 + 0x40 + 0x2C0
            struct.pack_into(">HH", wad, tmd_off + 0x1DE, 1, 0)
            struct.pack_into(">IHHQ", wad, tmd_off + 0x1E4, 0, 0, 1, 0xFFFFFFFFFFFFFF00)
            wad_p = tmp_path / "huge_csize.wad"
            wad_p.write_bytes(bytes(wad))
            with self.assertRaises(ValueError):
                parse_wad(wad_p, WiiKeySet(title_key=b"\x01" * 16), decrypt=True)

            # 8. gcwii_prep.py rejects corrupt 32B .dol cleanly without traceback, and accepts `.` input dir.
            bad_dol = tmp_path / "bad.dol"
            bad_dol.write_bytes(b"\x00" * 32)
            r_bad = subprocess.run(
                [sys.executable, "tools/gcwii_prep.py", "--info", str(bad_dol)],
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(r_bad.returncode, 0)
            self.assertIn("error:", r_bad.stderr)
            self.assertNotIn("Traceback", r_bad.stderr)

            dot_dir = tmp_path / "dot_game"
            (dot_dir / "sys").mkdir(parents=True)
            (dot_dir / "sys" / "main.dol").write_bytes(_make_minimal_dol_with_dsp())
            script = str(Path("tools/gcwii_prep.py").resolve())
            r_dot = subprocess.run(
                [sys.executable, script, "."],
                cwd=dot_dir,
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertIn("[dol]", r_dot.stdout)
            self.assertTrue((tmp_path / "dot_game_prep" / "main.dol").exists())


if __name__ == "__main__":
    unittest.main()
