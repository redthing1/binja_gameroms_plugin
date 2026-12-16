"""Pure-Python GameCube / Wii container, archive, DSP extraction, and GCWIIEXE bundling helpers."""

from .archives import (
    SymbolEntry,
    pack_gcdsp,
    parse_rarc,
    parse_symbol_map,
    parse_u8,
    scan_dsp_ucodes_in_dol,
    unpack_archive_if_known,
)
from .bundle import (
    MOD_APPLOADER,
    MOD_DOL,
    MOD_REL,
    MOD_RSO,
    MOD_SEL,
    BundleModule,
    build_gcwiiexe,
)
from .compress import (
    decompress_lz77,
    decompress_yay0,
    decompress_yaz0,
    decompress_zstd,
    maybe_decompress,
)
from .crypto import WiiKeySet, load_wii_keys
from .disc import (
    DiscStream,
    DiscSummary,
    GameCubePartitionView,
    WiiPartitionView,
    inspect_disc,
    list_wii_partitions,
    open_disc_stream,
    parse_wad,
)

__all__ = [
    "BundleModule",
    "DiscStream",
    "DiscSummary",
    "GameCubePartitionView",
    "MOD_APPLOADER",
    "MOD_DOL",
    "MOD_REL",
    "MOD_RSO",
    "MOD_SEL",
    "SymbolEntry",
    "WiiKeySet",
    "WiiPartitionView",
    "build_gcwiiexe",
    "decompress_lz77",
    "decompress_yay0",
    "decompress_yaz0",
    "decompress_zstd",
    "inspect_disc",
    "list_wii_partitions",
    "load_wii_keys",
    "maybe_decompress",
    "open_disc_stream",
    "pack_gcdsp",
    "parse_rarc",
    "parse_symbol_map",
    "parse_u8",
    "parse_wad",
    "scan_dsp_ucodes_in_dol",
    "unpack_archive_if_known",
]
