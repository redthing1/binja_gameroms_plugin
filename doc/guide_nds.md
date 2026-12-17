
# guide: nds

install [binja-armgame-platform](https://github.com/redthing1/binja-armgame-platform) for native NDS and DSi (`nds-arm9` / `nds-arm7`) loading and analysis.

open `.nds` ROMs directly in Binary Ninja and select `NDS ARM9` or `NDS ARM7`.
the loader parses Nitro/TWL headers and `BuildInfo`, decompresses BLZ binaries and overlays, maps ITCM/DTCM autoloads, DSi `arm9i`/`arm7i` and `MBK1..9` NWRAM banks, overlays, and typed MMIO registers. use `loader.nds.overlay` (`auto`, `none`, `auto+N`, or comma-separated IDs/ranges such as `0,2-5`) to choose which overlays to map.
