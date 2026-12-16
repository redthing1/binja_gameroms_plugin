"""External Wii key loading and AES-128-CBC decryption (ZERO hardcoded retail keys)."""

from __future__ import annotations

import ctypes
import ctypes.util
import os
import re
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path


@dataclass
class WiiKeySet:
    """User-supplied Wii cryptographic keys (never embedded in source)."""

    common_key: bytes | None = None
    korean_key: bytes | None = None
    vwii_key: bytes | None = None
    title_key: bytes | None = None

    def common_key_for_index(self, idx: int) -> bytes | None:
        if idx == 0:
            return self.common_key
        if idx == 1:
            return self.korean_key
        if idx == 2:
            return self.vwii_key
        return None


def _parse_hex_key(raw: str) -> bytes:
    s = raw.strip()
    if s.startswith(("0x", "0X")):
        s = s[2:]
    cleaned = re.sub(r"[^0-9A-Fa-f]", "", s)
    if len(cleaned) != 32:
        raise ValueError(f"expected 32 hex chars (16-byte AES-128 key), got {len(cleaned)}")
    return bytes.fromhex(cleaned)


def _looks_like_bootmii_keys_bin(raw: bytes) -> bool:
    """Detect BootMii 1024-byte keys.bin without misdetecting a 1024-byte ASCII text keyfile."""
    if len(raw) != 1024:
        return False
    if b"BackupMii" in raw[:64]:
        return True
    # Raw BootMii OTP (0x100..0x17F) + SEEPROM (0x200..0x2FF) layout leaves 0x180..0x1FF and 0x300..0x3FF zeroed.
    return raw[0x180:0x200] == b"\x00" * 0x80 and raw[0x300:0x400] == b"\x00" * 0x100 and any(raw[0x114:0x124])


def load_wii_keys(
    *,
    keys_path: Path | None = None,
    common_key_hex: str | None = None,
    korean_key_hex: str | None = None,
    vwii_key_hex: str | None = None,
    title_key_hex: str | None = None,
) -> WiiKeySet:
    """Load Wii keys from explicit CLI arguments, BootMii keys.bin / text keyfile, or env vars."""
    ks = WiiKeySet()

    # Environment variables (lowest precedence)
    for env_name, attr in (
        ("WII_COMMON_KEY", "common_key"),
        ("WII_KOREAN_KEY", "korean_key"),
        ("WII_VWII_KEY", "vwii_key"),
        ("WII_TITLE_KEY", "title_key"),
    ):
        val = os.environ.get(env_name)
        if val:
            setattr(ks, attr, _parse_hex_key(val))

    if keys_path is not None:
        raw = keys_path.read_bytes()
        # BootMii keys.bin: 1024 bytes; OTP common_key @ 0x114, SEEPROM korean_key @ 0x274
        if _looks_like_bootmii_keys_bin(raw):
            ck = raw[0x114:0x124]
            if any(ck):
                ks.common_key = ck
            kk = raw[0x274:0x284]
            if any(kk):
                ks.korean_key = kk
        elif len(raw) == 16:
            # Raw 16-byte common-key.bin
            ks.common_key = raw
        else:
            # Text key file: `common_key = <32 hex>`, `common_key: <32 hex>`, or bare 32-hex common key.
            for line in raw.decode("utf-8", errors="ignore").splitlines():
                line = line.split("#", 1)[0].strip()
                if not line:
                    continue
                if "=" in line or ":" in line:
                    sep = "=" if "=" in line else ":"
                    k, v = [p.strip() for p in line.split(sep, 1)]
                    kl = k.lower().replace("-", "_")
                    try:
                        kb = _parse_hex_key(v)
                    except ValueError:
                        continue
                    if kl in ("common", "common_key", "wii_common_key", "key0"):
                        ks.common_key = kb
                    elif kl in ("korean", "korean_key", "wii_korean_key", "key1"):
                        ks.korean_key = kb
                    elif kl in ("vwii", "vwii_key", "wii_vwii_key", "key2"):
                        ks.vwii_key = kb
                    elif kl in ("title", "title_key", "wii_title_key"):
                        ks.title_key = kb
                elif ks.common_key is None:
                    try:
                        ks.common_key = _parse_hex_key(line)
                    except ValueError:
                        continue

    # Explicit CLI overrides (highest precedence)
    if common_key_hex:
        ks.common_key = _parse_hex_key(common_key_hex)
    if korean_key_hex:
        ks.korean_key = _parse_hex_key(korean_key_hex)
    if vwii_key_hex:
        ks.vwii_key = _parse_hex_key(vwii_key_hex)
    if title_key_hex:
        ks.title_key = _parse_hex_key(title_key_hex)

    return ks


@lru_cache(maxsize=1)
def _load_libcrypto():
    for name in (ctypes.util.find_library("crypto"), "libcrypto.so.3", "libcrypto.so.1.1", "libcrypto.dylib"):
        if not name:
            continue
        try:
            lib = ctypes.CDLL(name)
            lib.EVP_CIPHER_CTX_new.restype = ctypes.c_void_p
            lib.EVP_CIPHER_CTX_free.argtypes = [ctypes.c_void_p]
            lib.EVP_aes_128_cbc.restype = ctypes.c_void_p
            lib.EVP_DecryptInit_ex.argtypes = [
                ctypes.c_void_p,
                ctypes.c_void_p,
                ctypes.c_void_p,
                ctypes.c_char_p,
                ctypes.c_char_p,
            ]
            lib.EVP_CIPHER_CTX_set_padding.argtypes = [ctypes.c_void_p, ctypes.c_int]
            lib.EVP_DecryptUpdate.argtypes = [
                ctypes.c_void_p,
                ctypes.c_void_p,
                ctypes.POINTER(ctypes.c_int),
                ctypes.c_char_p,
                ctypes.c_int,
            ]
            lib.EVP_DecryptFinal_ex.argtypes = [
                ctypes.c_void_p,
                ctypes.c_void_p,
                ctypes.POINTER(ctypes.c_int),
            ]
            return lib
        except (OSError, AttributeError):
            continue
    return None


def aes_cbc_decrypt(key: bytes | bytearray | memoryview, iv: bytes | bytearray | memoryview, data: bytes | bytearray | memoryview) -> bytes:
    """AES-128-CBC decrypt without padding using cryptography or OpenSSL libcrypto."""
    key_b = bytes(key)
    iv_b = bytes(iv)
    data_b = bytes(data)
    if len(key_b) != 16 or len(iv_b) != 16:
        raise ValueError("AES-128-CBC requires 16-byte key and 16-byte IV")
    if len(data_b) % 16 != 0:
        raise ValueError("AES-128-CBC input length must be a multiple of 16")
    if len(data_b) == 0:
        return b""

    try:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

        dec = Cipher(algorithms.AES(key_b), modes.CBC(iv_b)).decryptor()
        return dec.update(data_b) + dec.finalize()
    except ImportError:
        pass

    if len(data_b) > 0x7FFFFFFF:
        raise ValueError("AES-128-CBC input exceeds 2 GiB libcrypto limit")

    lib = _load_libcrypto()
    if lib is None:
        raise RuntimeError("AES-128-CBC decryption requires Python 'cryptography' or OpenSSL libcrypto")

    ctx = lib.EVP_CIPHER_CTX_new()
    if not ctx:
        raise RuntimeError("EVP_CIPHER_CTX_new failed")
    try:
        if lib.EVP_DecryptInit_ex(ctx, lib.EVP_aes_128_cbc(), None, key_b, iv_b) != 1:
            raise RuntimeError("EVP_DecryptInit_ex failed")
        lib.EVP_CIPHER_CTX_set_padding(ctx, 0)
        out = ctypes.create_string_buffer(len(data_b) + 16)
        out_len = ctypes.c_int(0)
        if lib.EVP_DecryptUpdate(ctx, out, ctypes.byref(out_len), data_b, len(data_b)) != 1:
            raise RuntimeError("EVP_DecryptUpdate failed")
        fin_len = ctypes.c_int(0)
        if lib.EVP_DecryptFinal_ex(ctx, ctypes.byref(out, out_len.value), ctypes.byref(fin_len)) != 1:
            raise RuntimeError("EVP_DecryptFinal_ex failed")
        return out.raw[: out_len.value + fin_len.value]
    finally:
        lib.EVP_CIPHER_CTX_free(ctx)


def decrypt_wii_title_key(ticket: bytes, keys: WiiKeySet) -> bytes:
    """Decrypt a Wii partition/WAD title key from a 0x2A4-byte Ticket."""
    if keys.title_key is not None:
        return keys.title_key
    if len(ticket) < 0x200:
        raise ValueError("truncated Wii ticket")
    enc_tkey = ticket[0x1BF:0x1CF]
    title_id = ticket[0x1DC:0x1E4]
    common_idx = ticket[0x1F1]
    ckey = keys.common_key_for_index(common_idx)
    if ckey is None:
        key_label = {0: "common", 1: "Korean", 2: "vWii"}.get(common_idx, f"index {common_idx}")
        raise ValueError(
            f"Wii encrypted partition/WAD requires {key_label} key "
            "(supply --common-key, --keys <keys.bin|keys.txt>, --title-key, or use an RVZ/WIA image)"
        )
    return aes_cbc_decrypt(ckey, title_id + b"\x00" * 8, enc_tkey)
