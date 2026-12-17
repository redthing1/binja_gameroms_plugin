
# guide: gba

install [binja-armgame-platform](https://github.com/redthing1/binja-armgame-platform) for native GBA (`gba-arm` / `gba-thumb`) loading and analysis.

open `.gba` or `.mb` ROMs directly in Binary Ninja using the `GBA` view.
the loader maps cartridge ROM or Multiboot EWRAM, `IWRAM` (and its mirror), `EWRAM`, VRAM/OAM/PRAM, and typed hardware MMIO registers. use `loader.gba.mode` (`auto`, `cart`, `multiboot`) to override cartridge vs. multiboot detection.
