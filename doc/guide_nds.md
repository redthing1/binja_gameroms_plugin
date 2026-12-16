
# guide: nds

recommended: install [binja-armgame-platform](https://github.com/redthing1/binja-armgame-platform) for `nds-arm9` / `nds-arm7` support.

open `.nds` ROMs directly and select `NDS ARM9` or `NDS ARM7`.
the loader decompresses BLZ binaries and overlays, maps ITCM/DTCM autoloads and non-overlapping overlays, and annotates MMIO and BIOS SWI stubs.
