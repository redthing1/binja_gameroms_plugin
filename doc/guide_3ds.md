
# guide: 3ds

recommended: install [binja-armgame-platform](https://github.com/redthing1/binja-armgame-platform) for `ctr-arm11` support.

you need [ctrtool](https://github.com/3DSGuy/Project_CTR)

extract NCCH (CXI):
```sh
./ctrtool --contents=content_dir <rom>
```

create CXIEXE (`.cxiexe`) for analysis:
```sh
python3 ./tools/cxi_to_cxiexe.py -v -i <file.cxi>
```

(optional) extract `code.bin`:
```sh
./ctrtool --exefsdir=exefs_dir --decompresscode <content_file>
```

standalone `.cro` (`CRO0`) dynamic modules can be opened directly.
