from __future__ import annotations

from dataclasses import dataclass, field
import logging
import struct
from typing import Optional

from .decompress import mii_uncompress_backward
from .model import NdsBinary, NdsImage, NdsOverlayInfo
from .parse import (
    ModuleParamsInfo,
    find_arm7_module_params,
    find_arm9_module_params,
    parse_autoload_entries,
    read_bytes,
    source_length,
)

_LOG = logging.getLogger(__name__)


@dataclass(frozen=True)
class LoadedAutoload:
    index: int
    vma: int
    data: bytes
    bss_size: int
    static_init: int = 0

    @property
    def size(self) -> int:
        return len(self.data)

    @property
    def end(self) -> int:
        return self.vma + len(self.data)

    @property
    def bss_start(self) -> int:
        return self.vma + len(self.data)

    @property
    def total_end(self) -> int:
        return self.vma + len(self.data) + max(0, self.bss_size)


@dataclass(frozen=True)
class LoadedBinary:
    data: bytes
    rom_offset: int
    rom_size: int
    load_addr: int
    entry: int
    decompressed: bool
    bss_start: Optional[int]
    bss_size: Optional[int]
    module_params: Optional[ModuleParamsInfo]
    autoloads: list[LoadedAutoload] = field(default_factory=list)
    autoload_hook: int = 0

    @property
    def effective_size(self) -> int:
        return len(self.data)


def _extract_autoloads(
    image_data: bytes, ram_address: int, params: ModuleParamsInfo
) -> tuple[bytes, list[LoadedAutoload]]:
    entries = parse_autoload_entries(image_data, ram_address, params)
    if entries is None:
        return image_data, []

    src_cur = params.autoload_start - ram_address
    autoloads: list[LoadedAutoload] = []
    for idx, entry in enumerate(entries):
        block = image_data[src_cur : src_cur + entry.size]
        src_cur += entry.size
        autoloads.append(
            LoadedAutoload(
                index=idx,
                vma=entry.vma,
                data=block,
                bss_size=entry.bss_size,
                static_init=entry.static_init,
            )
        )
    # Trim the static RAM image at autoload_start: CRT0 copies the autoload payload
    # out of this tail and then zero-initializes static BSS over it.
    static_len = params.autoload_start - ram_address
    return image_data[:static_len], autoloads


def load_main_binary(image: NdsImage, cpu: str) -> Optional[LoadedBinary]:
    cpu_lower = cpu.lower()
    if cpu_lower == "arm9":
        info: NdsBinary = image.arm9
    elif cpu_lower == "arm7":
        info = image.arm7
    else:
        return None

    if info.rom_size <= 0:
        return None

    raw_data = read_bytes(image.raw, info.rom_offset, info.rom_size)
    if len(raw_data) != info.rom_size:
        return None

    decompressed = False
    working_data = raw_data
    module_params: Optional[ModuleParamsInfo] = None
    autoloads: list[LoadedAutoload] = []
    bss_start: Optional[int] = None
    bss_size: Optional[int] = None

    if cpu_lower == "arm9":
        footer_off = info.rom_offset + info.rom_size
        footer_bytes = (
            read_bytes(image.raw, footer_off, 12)
            if footer_off + 12 <= source_length(image.raw)
            else b""
        )
        module_params = find_arm9_module_params(raw_data, footer_bytes)
        if module_params is not None:
            comp_end = module_params.compressed_static_end
            if comp_end != 0 and info.ram_address < comp_end <= info.ram_address + len(raw_data):
                comp_len = comp_end - info.ram_address
                try:
                    prefix = mii_uncompress_backward(raw_data[:comp_len])
                    working_data = prefix + raw_data[comp_len:]
                    decompressed = True
                except (ValueError, EOFError, IndexError) as exc:
                    _LOG.warning("ARM9 BLZ decompression failed: %s", exc)
                    working_data = raw_data
                    decompressed = False
    else:
        module_params = find_arm7_module_params(
            raw_data, info.ram_address, info.autoload_hook
        )

    if module_params is not None:
        working_data, autoloads = _extract_autoloads(
            working_data, info.ram_address, module_params
        )
        if module_params.bss_end > module_params.bss_start:
            candidate = module_params.bss_end - module_params.bss_start
            if module_params.bss_start >= info.ram_address and candidate < 0x10000000:
                bss_start = module_params.bss_start
                bss_size = candidate

    return LoadedBinary(
        data=working_data,
        rom_offset=info.rom_offset,
        rom_size=info.rom_size,
        load_addr=info.ram_address,
        entry=info.entry_address,
        decompressed=decompressed,
        bss_start=bss_start,
        bss_size=bss_size,
        module_params=module_params,
        autoloads=autoloads,
        autoload_hook=info.autoload_hook,
    )


def load_overlay_bytes(image: NdsImage, overlay: NdsOverlayInfo) -> bytes:
    size = overlay.file_size
    if size <= 0:
        return b""
    raw_data = read_bytes(image.raw, overlay.file_start, size)
    if len(raw_data) != size:
        return raw_data
    if overlay.is_compressed and raw_data:
        comp_data = raw_data
        if 0 < overlay.compressed_size <= len(raw_data):
            comp_data = raw_data[: overlay.compressed_size]
        try:
            return mii_uncompress_backward(comp_data)
        except (ValueError, EOFError, IndexError) as exc:
            _LOG.warning(
                "Overlay %d BLZ decompression failed: %s", overlay.overlay_id, exc
            )
            return raw_data
    return raw_data


def overlay_effective_size(overlay: NdsOverlayInfo, data: bytes) -> int:
    if overlay.ram_size > 0:
        return overlay.ram_size
    if data:
        return len(data)
    return overlay.file_size


def pad_overlay_data(data: bytes, effective_size: int) -> bytes:
    if len(data) >= effective_size:
        return data[:effective_size]
    return data + (b"\x00" * (effective_size - len(data)))


def parse_overlay_sinit_table(
    overlay: NdsOverlayInfo, data: bytes
) -> list[int]:
    """Read function pointers from an overlay's static initializer pointer table."""
    start = overlay.static_initializer_start_address
    end = overlay.static_initializer_end_address
    if start == 0 or end <= start:
        return []
    base = overlay.ram_address
    if start < base or end > base + len(data) or (end - start) % 4 != 0:
        return []
    ptrs: list[int] = []
    for off in range(start - base, end - base, 4):
        ptr = struct.unpack_from("<I", data, off)[0]
        if ptr == 0:
            continue
        ptrs.append(ptr)
    return ptrs


def ranges_overlap(a: tuple[int, int], b: tuple[int, int]) -> bool:
    return a[0] < b[1] and b[0] < a[1]


def subtract_ranges(
    base: int, length: int, occupied: list[tuple[int, int]]
) -> list[tuple[int, int]]:
    """Return sub-ranges (start, size) of [base, base + length) not covered by occupied."""
    if length <= 0:
        return []
    segments = [(base, base + length)]
    for hole_start, hole_end in sorted(occupied):
        if hole_end <= hole_start:
            continue
        next_segments: list[tuple[int, int]] = []
        for seg_start, seg_end in segments:
            if hole_end <= seg_start or hole_start >= seg_end:
                next_segments.append((seg_start, seg_end))
                continue
            if hole_start > seg_start:
                next_segments.append((seg_start, hole_start))
            if hole_end < seg_end:
                next_segments.append((hole_end, seg_end))
        segments = next_segments
        if not segments:
            break
    return [(s, e - s) for s, e in segments if e > s]


def select_non_overlapping_overlays(
    overlays: list[NdsOverlayInfo], occupied: list[tuple[int, int]]
) -> list[NdsOverlayInfo]:
    """Return overlays whose RAM+BSS footprint does not overlap any other overlay or occupied range."""
    spans = [
        (ovl.ram_address, ovl.ram_address + ovl.total_ram_size)
        for ovl in overlays
    ]
    selected: list[NdsOverlayInfo] = []
    for i, ovl in enumerate(overlays):
        span = spans[i]
        if span[1] <= span[0]:
            continue
        if any(ranges_overlap(span, occ) for occ in occupied):
            continue
        if any(i != j and ranges_overlap(span, spans[j]) for j in range(len(overlays))):
            continue
        selected.append(ovl)
    return selected
