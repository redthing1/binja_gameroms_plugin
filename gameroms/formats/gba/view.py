from __future__ import annotations

from binaryninja import MetadataStoreFlag, Settings, Symbol, SymbolType, Type, log_error

from ...core.platform import select_platform
from ...core.tags import add_tag
from ...core.view_base import BaseRomView
from .layout import gba_regions
from .mmio import gba_mmio_registers
from .parse import GBA_HEADER_MIN_SIZE, is_valid_gba, parse_header

GBA_BIOS_IF_FLAGS = 0x03007FF8
GBA_IRQ_HANDLER = 0x03007FFC


class GbaView(BaseRomView):
    name = "GBA"
    long_name = "GBA ROM"

    @classmethod
    def is_valid_for_data(cls, data) -> bool:
        return is_valid_gba(data)

    def init(self) -> bool:
        try:
            self.arch, self.platform, is_native = select_platform("gba-arm", "armv7")
            header = parse_header(self.raw)
            regions = gba_regions(header)
            self.map_regions(regions)
            for region in regions:
                add_tag(self, region.vaddr, "Region", region.name)
                if region.section_type == "MMIO":
                    add_tag(self, region.vaddr, "MMIO", region.name)
            self.define_mmio_registers(gba_mmio_registers())

            # Hardware BIOS IWRAM vector/flag words (GBATEK).
            self.define_data_var(GBA_BIOS_IF_FLAGS, Type.int(2, sign=False), "BIOS_IF_FLAGS")
            fn_ptr = Type.pointer(
                self.arch, Type.function(Type.void(), [])
            )
            self.define_data_var(GBA_IRQ_HANDLER, fn_ptr, "IRQ_HANDLER")

            if not self.file.has_database:
                settings = Settings()
                settings.set_bool("analysis.rtti.rttiAnalysis", False, self)
                settings.set_bool("analysis.rtti.vftAnalysis", False, self)
                settings.set_bool("analysis.pointerSweep.autorun", False, self)

            if is_native and header.rom_size > GBA_HEADER_MIN_SIZE:
                self.store_metadata(
                    "armgame.context",
                    {
                        "version": 1,
                        "console": "gba",
                        "code_ranges": [[0x08000000 + GBA_HEADER_MIN_SIZE, 0x08000000 + header.rom_size]],
                        "irq_vectors": [GBA_IRQ_HANDLER],
                    },
                    MetadataStoreFlag.MetadataStorePersistent,
                )

            self._entry_point = 0x08000000
            self.add_entry_point(self._entry_point, self.platform)
            self.define_auto_symbol_and_var_or_function(
                Symbol(SymbolType.FunctionSymbol, self._entry_point, "gba_entry"),
                plat=self.platform,
            )
            add_tag(self, self._entry_point, "Entry", "gba_entry")
            return True
        except Exception as exc:
            log_error(f"[GBA] init failed: {exc}")
            return False


GbaView.register()
