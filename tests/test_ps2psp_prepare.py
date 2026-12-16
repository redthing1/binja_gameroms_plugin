import struct
import tempfile
import unittest
from pathlib import Path

from gameroms.formats.ps2 import (
    extract_romdir,
    extract_vu_overlays_from_bv,
    extract_vu_overlays_from_elf,
    pack_ps2vu,
    parse_boot2_path,
    parse_system_cnf,
)
from gameroms.formats.psp import classify_psp_executable, strip_sce_header
from tools.ps2_prep import prepare_ps2
from tools.psp_prep import prepare_psp


def _iso_both(buf: bytearray, off: int, val: int, width: int) -> None:
    buf[off : off + width] = val.to_bytes(width, "little")
    buf[off + width : off + 2 * width] = val.to_bytes(width, "big")


def _iso_rec(name: bytes, lba: int, size: int, flags: int = 0) -> bytes:
    rec_len = 33 + len(name) + (0 if len(name) & 1 else 1)
    rec = bytearray(rec_len)
    rec[0] = rec_len
    _iso_both(rec, 2, lba, 4)
    _iso_both(rec, 10, size, 4)
    rec[25] = flags
    _iso_both(rec, 28, 1, 2)
    rec[32] = len(name)
    rec[33 : 33 + len(name)] = name
    return bytes(rec)


def _synth_iso(tree: dict[str, object]) -> bytes:
    """Build a minimal 2048-byte-sector ISO9660 image from a nested {name: bytes | dict} tree."""
    sec = 2048
    next_lba = 20
    dir_sectors: list[tuple[int, bytearray]] = []
    file_extents: list[tuple[int, bytes]] = []

    def emit_dir(node: dict[str, object], parent_lba: int) -> int:
        nonlocal next_lba
        my_lba = next_lba
        next_lba += 1
        recs = bytearray(_iso_rec(b"\x00", my_lba, sec, 2) + _iso_rec(b"\x01", parent_lba, sec, 2))
        for name, val in node.items():
            if isinstance(val, dict):
                child_lba = emit_dir(val, my_lba)
                recs.extend(_iso_rec(name.encode("ascii"), child_lba, sec, 2))
            else:
                assert isinstance(val, bytes)
                flba = next_lba
                nsecs = max(1, (len(val) + sec - 1) // sec)
                next_lba += nsecs
                file_extents.append((flba, val))
                recs.extend(_iso_rec((name + ";1").encode("ascii"), flba, len(val), 0))
        dir_sectors.append((my_lba, recs))
        return my_lba

    root_lba = emit_dir(tree, 20)
    total_secs = max(32, next_lba + 2)
    img = bytearray(total_secs * sec)
    pvd = bytearray(sec)
    pvd[:7] = b"\x01CD001\x01"
    _iso_both(pvd, 80, total_secs, 4)
    _iso_both(pvd, 128, sec, 2)
    root_rec = _iso_rec(b"\x00", root_lba, sec, 2)
    pvd[156 : 156 + len(root_rec)] = root_rec
    img[16 * sec : 17 * sec] = pvd
    img[17 * sec : 17 * sec + 7] = b"\xffCD001\x01"
    for lba, recs in dir_sectors:
        img[lba * sec : lba * sec + len(recs)] = recs
    for lba, data in file_extents:
        img[lba * sec : lba * sec + len(data)] = data
    return bytes(img)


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


def _synth_ee_elf_with_vu(vu_code: bytes) -> bytes:
    # Minimal ELF32 LE with 1 PT_LOAD covering .vutext at vaddr 0x100000 + .DVP.ovlystrtab + .DVP.ovlytab.
    load_off = 0x60
    shstr = b"\x00.vutext\x00.DVP.ovlystrtab\x00.DVP.ovlytab\x00.shstrtab\x00"
    ovly_str = b"\x00vu1_skin\x00"
    ovly_tab = struct.pack("<III", 1, 0x00100000, 0x0000)

    payload = bytearray(load_off)
    payload.extend(vu_code)
    ovly_str_off = len(payload)
    payload.extend(ovly_str)
    while len(payload) & 3:
        payload.append(0)
    ovly_tab_off = len(payload)
    payload.extend(ovly_tab)
    shstr_off = len(payload)
    payload.extend(shstr)
    while len(payload) & 3:
        payload.append(0)
    shoff = len(payload)

    def sh_off(name: bytes) -> int:
        return shstr.index(name + b"\x00")

    shdrs = [
        (0, 0, 0, 0, 0, 0, 0, 0, 0, 0),
        (sh_off(b".vutext"), 1, 6, 0x00100000, load_off, len(vu_code), 0, 0, 8, 0),
        (sh_off(b".DVP.ovlystrtab"), 3, 0, 0, ovly_str_off, len(ovly_str), 0, 0, 1, 0),
        (sh_off(b".DVP.ovlytab"), 0x7FFFF420, 0, 0, ovly_tab_off, len(ovly_tab), 2, 0, 4, 12),
        (sh_off(b".shstrtab"), 3, 0, 0, shstr_off, len(shstr), 0, 0, 1, 0),
    ]
    for s in shdrs:
        payload.extend(struct.pack("<IIIIIIIIII", *s))

    # ELF32 header (52 bytes) + 1 PT_LOAD (32 bytes)
    ehdr = struct.pack(
        "<16sHHIIIIIHHHHHH",
        b"\x7fELF\x01\x01\x01" + b"\x00" * 9,
        2,
        8,
        1,
        0x00100000,
        52,
        shoff,
        0x20924001,
        52,
        32,
        1,
        40,
        len(shdrs),
        4,
    )
    phdr = struct.pack("<IIIIIIII", 1, load_off, 0x00100000, 0x00100000, len(vu_code), len(vu_code), 5, 0x10)
    payload[0:52] = ehdr
    payload[52:84] = phdr
    return bytes(payload)


class Ps2PspCliPrepTests(unittest.TestCase):
    def test_parse_boot2_path_and_elf_vu_extraction(self):
        cnf = "BOOT2 = cdrom0:\\DIR\\SLUS_000.01;1\nVER = 1.00\n"
        self.assertEqual(parse_boot2_path(cnf), "DIR/SLUS_000.01")

        vu_code = struct.pack("<II", 0x8000033C, 0x400002FF) * 2
        elf = _synth_ee_elf_with_vu(vu_code)
        overlays = extract_vu_overlays_from_elf(elf)
        self.assertEqual(len(overlays), 1)
        self.assertEqual(overlays[0][0], "vu1_skin")
        self.assertEqual(overlays[0][1][:6], b"PS2VU\x00")
        self.assertEqual(overlays[0][1][32:], vu_code)

    def test_ps2_prep_iso_and_standalone_inputs(self):
        vu_code = struct.pack("<II", 0x8000033C, 0x400002FF) * 2
        ee_elf = _synth_ee_elf_with_vu(vu_code)
        irx_elf = b"\x7fELF" + b"\x01\x01\x01" + b"\x00" * 25
        romdir = (
            struct.pack("<10sHI", b"RESET", 0, 0)
            + struct.pack("<10sHI", b"ROMDIR", 0, 64)
            + struct.pack("<10sHI", b"MYMOD", 0, len(irx_elf))
            + b"\x00" * 16
        )
        ioprp = romdir + irx_elf
        disc = _synth_iso(
            {
                "SYSTEM.CNF": b"BOOT2 = cdrom0:\\SLUS_000.01;1\r\n",
                "SLUS_000.01": ee_elf,
                "IRX": {
                    "SAMPLE.IRX": irx_elf,
                    "IOPRP100.IMG": ioprp,
                },
            }
        )
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            iso_path = root / "game.iso"
            iso_path.write_bytes(disc)
            out_dir = root / "out"
            res = prepare_ps2(iso_path, out_dir, want_iop=True, want_vu=True)
            self.assertEqual(len(res["ee"]), 1)
            self.assertEqual(res["ee"][0].read_bytes(), ee_elf)
            self.assertEqual(len(res["irx"]), 1)
            self.assertEqual(len(res["ioprp"]), 1)
            self.assertEqual(res["ioprp"][0].name, "MYMOD.irx")
            self.assertEqual(len(res["vu"]), 1)
            self.assertTrue(res["vu"][0].name.endswith(".ps2vu"))

            # Standalone EE ELF extracts VU overlays directly.
            vu_only = prepare_ps2(res["ee"][0], root / "vu_only")
            self.assertEqual(len(vu_only["vu"]), 1)

            # Standalone IOPRP extracts ELF modules directly.
            ioprp_path = root / "IOPRP100.IMG"
            ioprp_path.write_bytes(ioprp)
            iop_only = prepare_ps2(ioprp_path, root / "iop_only")
            self.assertEqual([p.name for p in iop_only["ioprp"]], ["MYMOD.irx"])

    def test_psp_prep_iso_classifies_skips_update_and_unwraps_sce(self):
        boot_elf = b"\x7fELF" + b"\x01\x01\x01" + b"\x00" * 25
        eboot_enc = b"~PSP" + b"\x00" * 28
        sce_prx = b"~SCE" + b"\x00" * 0x3C + b"~PSP" + b"modbytes"
        disc = _synth_iso(
            {
                "PSP_GAME": {
                    "SYSDIR": {
                        "BOOT.BIN": boot_elf,
                        "EBOOT.BIN": eboot_enc,
                        "UPDATE": {"EBOOT.BIN": eboot_enc},
                    },
                    "USRDIR": {"MODULE": {"TEST.PRX": sce_prx}},
                }
            }
        )
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            iso_path = root / "umd.iso"
            iso_path.write_bytes(disc)
            out_dir = root / "out"
            results = prepare_psp(iso_path, out_dir, want_modules=True)
            by_name = {p.name: (p, status) for p, status in results}
            self.assertEqual(set(by_name), {"BOOT.BIN", "EBOOT.BIN", "TEST.PRX"})
            self.assertEqual(by_name["BOOT.BIN"][1], "elf")
            self.assertEqual(by_name["EBOOT.BIN"][1], "~psp")
            self.assertEqual(by_name["TEST.PRX"][1], "unwrapped ~sce -> ~psp")
            self.assertEqual(by_name["TEST.PRX"][0].read_bytes(), b"~PSPmodbytes")
