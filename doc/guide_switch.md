
# guide: switch

recommended: install [binja-armgame-platform](https://github.com/redthing1/binja-armgame-platform) for `nx-aarch64` / `nx-aarch32` support.

you need [nstool](https://github.com/jakcron/nstool/)

extract NSP:
```sh
./nstool -x extract_dir <file.nsp>
```

extract NCA containing game files:
```sh
./nstool -x extract_dir <file.nca>
```

look for executables: `main`, `sdk`, `subsdk*`, `rtld`

create NXEXE (`.nxexe`) for analysis (`-m` selects another module):
```sh
python3 ./tools/exefs_to_nxexe.py -i /path/to/exefs
python3 ./tools/exefs_to_nxexe.py -i /path/to/exefs -m sdk
```
