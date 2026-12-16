
# Game ROM Loader

Binary Ninja loader for some game ROMs.
Supports a lot of major consoles now.

## features

+ [x] GBA (GameBoy Advance) ROMs ([guide](doc/guide_gba.md)) (`gba-arm` / `armv4`)
+ [x] NDS (Nintendo DS) ROMs ([guide](doc/guide_nds.md)) (`nds-arm9` / `nds-arm7`)
+ [x] PSP (PlayStation Portable) helpers ([guide](doc/guide_psp.md)) (`psp-allegrex` via `binja-ps2psp-platform`)
+ [x] PS2 (PlayStation 2) helpers ([guide](doc/guide_ps2.md)) (`ps2-ee` / `ps2-iop` / `ps2-vu0` / `ps2-vu1` via `binja-ps2psp-platform`)
+ [x] PS3 (PlayStation 3) ELF ([guide](doc/guide_ps3.md)) (`ps3-ppu` / `ps3-spu`)
+ [x] 3DS (Nintendo 3DS) CXI / CRO0 ([guide](doc/guide_3ds.md)) (`ctr-arm11`)
+ [x] Switch (Nintendo Switch) NSO0 ([guide](doc/guide_switch.md)) (`nx-aarch64` / `nx-aarch32`)
+ [x] GameCube / Wii helpers ([guide](doc/guide_wii.md)) (`gamecube` / `wii` / `gc-dsp` / `wii-starlet` via `binja-wii-platform`)

## platform plugins

for much better architecture, ABI, syscall, and analysis support, install the companion native plugins:
+ [binja-armgame-platform](https://github.com/redthing1/binja-armgame-platform) for GBA, NDS, 3DS, and Switch (optional; falls back to stock BN platforms)
+ [binja-ps2psp-platform](https://github.com/redthing1/binja-ps2psp-platform) for PS2 EE, IOP, VU0/VU1, and PSP Allegrex/VFPU (required for PS2/PSP loading)
+ [binja-ps3-platform](https://github.com/redthing1/binja-ps3-platform) for PS3 PPU and SPU
+ [binja-wii-platform](https://github.com/redthing1/binja-wii-platform) for GameCube and Wii Gekko/Broadway, DSP, and Starlet (required for GC/Wii loading)

## usage

see [guides](./doc) for platform-specific instructions.

for some consoles, the raw cartridge data can be quite huge.
to avoid importing the full cartridge, which can be many GBs, we instead use scripts to pack custom containers (see guides), then write loaders for those containers.
at the cost of having a slightly nonstandard format, we now are very space efficient, as we load only the executable data and still map it neatly into virtual address space.

## references

- [binja-armgame-platform](https://github.com/redthing1/binja-armgame-platform)
- [binja-ps2psp-platform](https://github.com/redthing1/binja-ps2psp-platform)
- [binja-ps3-platform](https://github.com/redthing1/binja-ps3-platform)
- [binja-wii-platform](https://github.com/redthing1/binja-wii-platform)
- [Dolphin](https://github.com/dolphin-emu/dolphin)
- [Project_CTR](https://github.com/3DSGuy/Project_CTR)
- [nstool](https://github.com/jakcron/nstool)
- [pspdecrypt](https://github.com/redthing1/pspdecrypt)
- [PPSSPP](https://github.com/hrydgard/ppsspp)
- [wiimms-iso-tools](https://github.com/Wiimm/wiimms-iso-tools)
- [RPCS3](https://github.com/RPCS3/rpcs3)
- [bninja-ps3](https://github.com/valters-tomsons/bninja-ps3)
- [ida_console_py_ps3](https://github.com/zecoxao/ida_console_py_ps3)
