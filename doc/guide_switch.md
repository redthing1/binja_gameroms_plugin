
# guide: switch

install [binja-armgame-platform](https://github.com/redthing1/binja-armgame-platform) for native Switch (`nx-aarch64` / `nx-aarch32`) loading and analysis.

standalone `NSO0` (`main`, `sdk`, `subsdk*`, `rtld`), `NRO0`, and `KIP1` binaries open directly in Binary Ninja.

for multi-NSO titles (ExeFS directory, `PFS0`, or `.nca`), pack modules into a single `.nxexe` bundle with cross-module `rtld` dynamic linking:

```sh
python3 tools/nx_prep.py --info exefs/
python3 tools/nx_prep.py exefs/ -o game.nxexe
python3 tools/nx_prep.py exefs/ -o game.nxexe -m main -m sdk --map symbols.map
```

for `.nsp`, `.nsz`, or `.xci` containers, extract the program `.nca` ExeFS with [nstool](https://github.com/redthing1/nstool):

```sh
nstool -k prod.keys -t nsp -x out/ game.nsp          # -t nsz for .nsz, -t xci for .xci (under out/secure/)
nstool -k prod.keys -t nca -x /0/ exefs/ out/<program>.nca
python3 tools/nx_prep.py exefs/ -o game.nxexe
```

you can also pass a `.nca` directly to `tools/nx_prep.py --nstool nstool --keys prod.keys`. open the resulting `.nxexe` directly in Binary Ninja (`Switch NXEXE`).
