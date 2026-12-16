
# guide: psp

install [binja-ps2psp-platform](https://github.com/redthing1/binja-ps2psp-platform) for native PSP Allegrex/VFPU loading, PRX relocation, and NID resolution.

extract executables from a PSP ISO (or extracted UMD directory) without unpacking the whole disc:

```sh
python3 tools/psp_prep.py game.iso -o out/          # BOOT.BIN / EBOOT.BIN
python3 tools/psp_prep.py game.iso -o out/ --all    # also .prx modules (unwraps ~SCE headers)
```

if `BOOT.BIN` is present and marked `[ready]`, open it directly in Binary Ninja. otherwise decrypt encrypted `~PSP` files using [pspdecrypt](https://github.com/redthing1/pspdecrypt) (or pass `--pspdecrypt /path/to/pspdecrypt` to `tools/psp_prep.py`):

```sh
./pspdecrypt out/EBOOT.BIN
```

or dump using PPSSPP:
+ load the game
+ `Settings > Tools > Developer tools > Dump files > Dump EBOOT...`
+ close and reopen the game

open the decrypted ELF or PRX directly in Binary Ninja.
