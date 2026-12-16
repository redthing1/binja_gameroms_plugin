"""Thin PSP container preparation helpers for binja-ps2psp-platform."""

from __future__ import annotations

SCE_WRAPPER_SIZE = 0x40


def classify_psp_executable(data: bytes) -> str:
    """Classify PSP executable bytes as 'elf', '~psp', '~sce', or 'unknown'."""
    if len(data) < 4:
        return "unknown"
    magic = data[:4]
    if magic == b"\x7fELF":
        return "elf"
    if magic == b"~PSP":
        return "~psp"
    if magic == b"~SCE":
        return "~sce"
    return "unknown"


def strip_sce_header(data: bytes) -> bytes:
    """Strip a 64-byte ~SCE wrapper preceding an encrypted ~PSP PRX payload."""
    if len(data) >= SCE_WRAPPER_SIZE + 4 and data[:4] == b"~SCE" and data[SCE_WRAPPER_SIZE : SCE_WRAPPER_SIZE + 4] == b"~PSP":
        return data[SCE_WRAPPER_SIZE:]
    return data
