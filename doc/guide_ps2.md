
# guide: ps2

install [binja-ps2psp-platform](https://github.com/redthing1/binja-ps2psp-platform) for native PS2 EE (`ps2-ee`), IOP (`ps2-iop`), and VU0/VU1 (`ps2-vu0`/`ps2-vu1`) loading and analysis.

extract only the executables from a PS2 ISO (or extracted disc directory) without unpacking the whole disc:

```sh
python3 tools/ps2_prep.py game.iso -o out/          # main EE ELF (via SYSTEM.CNF)
python3 tools/ps2_prep.py game.iso -o out/ --all    # EE ELF + .irx + unpacked IOPRP*.IMG + .ps2vu VU overlays
```

`tools/ps2_prep.py` also accepts a standalone EE ELF (extracts VU overlays to `.ps2vu`) or a standalone `IOPRP*.IMG` (unpacks embedded `.irx` modules).

open the extracted EE ELF, `.irx`, or `.ps2vu` directly in Binary Ninja.
