
# guide: 3ds

install [binja-armgame-platform](https://github.com/redthing1/binja-armgame-platform) for native 3DS (`ctr-arm11` / `ctr-arm11-thumb`) loading and analysis.

standalone `.cro`/`.crs` (`3DS CRO0`) and `.3dsx` (`3DSX`) binaries open directly in Binary Ninja.

for retail `.cia`, `.3ds`/`.cci`, `.cxi`, or extracted directories, pack the main code binary, ExHeader, and optional `.crs`/`.cro` modules into a `.cxiexe` bundle without unpacking the full RomFS:

```sh
python3 tools/ctr_prep.py --info game.cia --keys aes_keys.txt
python3 tools/ctr_prep.py game.cia -o out/ --keys aes_keys.txt
python3 tools/ctr_prep.py game.3ds -o out/ --keys aes_keys.txt --seeddb seeddb.bin
python3 tools/ctr_prep.py game.cxi -o out/ --map symbols.map
```

encrypted inputs accept `--keys <aes_keys.txt>` (or `CTR_AES_KEYS`) and `--seeddb <seeddb.bin>` (or `CTR_SEEDDB`) for seed-crypto titles. pass `--no-romfs` to skip scanning RomFS for `.crs`/`.cro` modules, or `--extract-only` to write standalone `code.bin`, `exheader.bin`, and `.crs`/`.cro` files instead of bundling.

open the resulting `.cxiexe` bundle directly in Binary Ninja (`3DS CXIEXE`).
