import struct
import unittest

from gameroms.formats.nx.reloc import (
    R_AARCH64_ABS64,
    R_AARCH64_JUMP_SLOT,
    R_ARM_GLOB_DAT,
    R_ARM_RELATIVE,
    Relocation,
    RelocationBundle,
    apply_relocations,
)
from gameroms.formats.nx.unwind import function_starts


class UnwindTests(unittest.TestCase):
    def setUp(self):
        self.image = bytearray(0x80)
        struct.pack_into("<4siI", self.image, 0x30, b"\x01\x1b\x03\x3b", 0x1C, 2)
        struct.pack_into("<iiii", self.image, 0x3C, -0x20, 0x28, -0x14, 0x38)

    def test_search_table_starts_are_header_relative(self):
        self.assertEqual(function_starts(self.image, 0x30, 0x4C, 0, 0x30), [0x10, 0x1C])
        self.assertEqual(function_starts(self.image, 0x30, 0x30, 0, 0x30), [])

    def test_truncated_table_does_not_read_into_next_section(self):
        with self.assertRaises(ValueError):
            function_starts(self.image, 0x30, 0x44, 0, 0x30)

    def test_invalid_entry_rejects_table(self):
        for offset, value in ((0x44, 0), (0x44, -0x13), (0x48, 0x100)):
            with self.subTest(offset=offset, value=value):
                image = bytearray(self.image)
                struct.pack_into("<i", image, offset, value)
                with self.assertRaises(ValueError):
                    function_starts(image, 0x30, 0x4C, 0, 0x30)


class Memory:
    def __init__(self, base, data):
        self.base = base
        self.data = bytearray(data)

    def read(self, addr, size):
        off = addr - self.base
        return self.data[off:off + size]

    def write(self, addr, data, *, except_on_relocation):
        off = addr - self.base
        if off + len(data) > len(self.data):
            return 0
        self.data[off:off + len(data)] = data
        return len(data)


class RelocationTests(unittest.TestCase):
    def test_aarch64_reports_only_applied_linkage_slots(self):
        memory = Memory(0x1000, bytes(24))
        bundle = RelocationBundle(
            [Relocation(0, R_AARCH64_ABS64, 1, 16)],
            [
                Relocation(8, R_AARCH64_JUMP_SLOT, 1, 0),
                Relocation(16, R_AARCH64_JUMP_SLOT, 2, 0),
                Relocation(24, R_AARCH64_JUMP_SLOT, 1, 0),
            ],
            [],
        )
        slots = apply_relocations(memory, bundle, {1: 0x3000}.get, 0x1000, False)
        self.assertEqual(slots, {0x1008: 1})
        self.assertEqual(struct.unpack("<QQQ", memory.data), (0x3010, 0x3000, 0))

    def test_arm32_applies_relative_word_and_reports_import_slot(self):
        memory = Memory(0x1000, struct.pack("<II", 0x18, 0))
        bundle = RelocationBundle(
            [Relocation(0, R_ARM_RELATIVE, 0, 0), Relocation(4, R_ARM_GLOB_DAT, 1, 0)],
            [],
            [],
        )
        slots = apply_relocations(memory, bundle, {1: 0x3000}.get, 0x1000, True)
        self.assertEqual(slots, {0x1004: 1})
        self.assertEqual(struct.unpack("<II", memory.data), (0x1018, 0x3000))
