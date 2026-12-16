
# guide: gamecube / wii

install [binja-wii-platform](https://github.com/redthing1/binja-wii-platform) for native GameCube and Wii (`gamecube`, `wii`, `gc-dsp`, `wii-starlet`) loading and analysis.

extract only the executables, relocatable modules, and DSP microcode from a disc image (`.iso`, `.gcm`, `.rvz`, `.wia`, `.wbfs`, `.ciso`, `.gcz`, `.nkit.iso`, `.tgc`), `.wad`, or extracted directory without unpacking the full disc:

```sh
python3 tools/gcwii_prep.py --info game.rvz
python3 tools/gcwii_prep.py game.rvz -o out/
python3 tools/gcwii_prep.py game.wbfs -o out/ --keys keys.bin
python3 tools/gcwii_prep.py game.rvz -o out/ --map symbols.map
```

RVZ and WIA images read decrypted Wii partitions directly with no key file. encrypted Wii ISO/WBFS/WAD inputs accept `--keys <keys.bin|keys.txt>`, `--common-key <hex>`, `--title-key <hex>`, or `WII_COMMON_KEY` / `WII_TITLE_KEY`.

open `main.dol`, `apploader.img`, `dsp/*.gcdsp`, `ios/*.elf`, or the multi-module `game.gcwii` bundle directly in Binary Ninja (pass `--extract-only` to write standalone `modules/*.rel`/`.rso`/`.sel` files instead of bundling).
