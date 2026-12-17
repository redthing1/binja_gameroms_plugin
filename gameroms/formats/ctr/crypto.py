"""3DS key derivation, external aes_keys.txt/seeddb.bin loading, and AES-128-CBC/CTR.

Zero retail keys are embedded in source. Keys are supplied by the user via
CLI flags, key files (Citra/Azahar/GodMode9 aes_keys.txt, seeddb.bin), or
environment variables (CTR_AES_KEYS, CTR_SEEDDB).
"""

from __future__ import annotations

import ctypes
import ctypes.util
from dataclasses import dataclass, field
from functools import lru_cache
import hashlib
import os
from pathlib import Path
import re
import struct

MASK128 = (1 << 128) - 1


def _rol128(value: int, bits: int) -> int:
    bits &= 0x7F
    return ((value << bits) | (value >> (128 - bits))) & MASK128


def _ror128(value: int, bits: int) -> int:
    bits &= 0x7F
    return ((value >> bits) | (value << (128 - bits))) & MASK128


def derive_normal_key(key_x: bytes, key_y: bytes, generator: bytes) -> bytes:
    """3DS hardware AES key scrambler: ROR128((ROL128(KeyX, 2) ^ KeyY) + C, 41)."""
    if len(key_x) != 16 or len(key_y) != 16 or len(generator) != 16:
        raise ValueError("3DS AES keys and generator constant must be 16 bytes")
    x_int = int.from_bytes(key_x, "big")
    y_int = int.from_bytes(key_y, "big")
    g_int = int.from_bytes(generator, "big")
    mixed = ((_rol128(x_int, 2) ^ y_int) + g_int) & MASK128
    return _ror128(mixed, 41).to_bytes(16, "big")


def increment_counter(counter: bytes, blocks: int) -> bytes:
    if len(counter) != 16:
        raise ValueError("AES-CTR counter must be 16 bytes")
    val = (int.from_bytes(counter, "big") + blocks) & MASK128
    return val.to_bytes(16, "big")


def _parse_hex16(raw: str) -> bytes:
    s = raw.strip()
    if s.startswith(("0x", "0X")):
        s = s[2:]
    cleaned = re.sub(r"[^0-9A-Fa-f]", "", s)
    if len(cleaned) != 32:
        raise ValueError(f"expected 32 hex chars (16 bytes), got {len(cleaned)}")
    return bytes.fromhex(cleaned)


@lru_cache(maxsize=1)
def _load_libcrypto():
    for name in (
        ctypes.util.find_library("crypto"),
        "libcrypto.so.3",
        "libcrypto.so.1.1",
        "libcrypto.dylib",
        "libcrypto-3-x64.dll",
        "libcrypto-1_1-x64.dll",
    ):
        if not name:
            continue
        try:
            lib = ctypes.CDLL(name)
            lib.EVP_CIPHER_CTX_new.restype = ctypes.c_void_p
            lib.EVP_CIPHER_CTX_free.argtypes = [ctypes.c_void_p]
            lib.EVP_aes_128_cbc.restype = ctypes.c_void_p
            lib.EVP_aes_128_ctr.restype = ctypes.c_void_p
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


def _evp_decrypt(mode_name: str, key: bytes, iv: bytes, data: bytes) -> bytes:
    if len(key) != 16 or len(iv) != 16:
        raise ValueError(f"AES-128-{mode_name.upper()} requires 16-byte key and IV/counter")
    if not data:
        return b""
    if mode_name == "cbc" and (len(data) % 16) != 0:
        raise ValueError("AES-128-CBC input length must be a multiple of 16")

    try:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

        m = modes.CBC(iv) if mode_name == "cbc" else modes.CTR(iv)
        dec = Cipher(algorithms.AES(key), m).decryptor()
        return dec.update(data) + dec.finalize()
    except ImportError:
        pass

    lib = _load_libcrypto()
    if lib is None:
        raise RuntimeError(
            f"AES-128-{mode_name.upper()} requires Python 'cryptography' or OpenSSL libcrypto"
        )

    cipher_fn = lib.EVP_aes_128_cbc if mode_name == "cbc" else lib.EVP_aes_128_ctr
    ctx = lib.EVP_CIPHER_CTX_new()
    if not ctx:
        raise RuntimeError("EVP_CIPHER_CTX_new failed")
    try:
        if lib.EVP_DecryptInit_ex(ctx, cipher_fn(), None, key, iv) != 1:
            raise RuntimeError("EVP_DecryptInit_ex failed")
        lib.EVP_CIPHER_CTX_set_padding(ctx, 0)
        # Chunk large inputs to stay within signed 32-bit int length limits.
        chunks: list[bytes] = []
        chunk_sz = 32 * 1024 * 1024
        mv = memoryview(data)
        for off in range(0, len(data), chunk_sz):
            piece = bytes(mv[off : off + chunk_sz])
            out = ctypes.create_string_buffer(len(piece) + 16)
            out_len = ctypes.c_int(0)
            if lib.EVP_DecryptUpdate(ctx, out, ctypes.byref(out_len), piece, len(piece)) != 1:
                raise RuntimeError("EVP_DecryptUpdate failed")
            chunks.append(out.raw[: out_len.value])
        fin_buf = ctypes.create_string_buffer(16)
        fin_len = ctypes.c_int(0)
        if lib.EVP_DecryptFinal_ex(ctx, fin_buf, ctypes.byref(fin_len)) != 1:
            raise RuntimeError("EVP_DecryptFinal_ex failed")
        if fin_len.value:
            chunks.append(fin_buf.raw[: fin_len.value])
        return b"".join(chunks)
    finally:
        lib.EVP_CIPHER_CTX_free(ctx)


def aes_cbc_decrypt(key: bytes, iv: bytes, data: bytes) -> bytes:
    return _evp_decrypt("cbc", key, iv, data)


def aes_ctr_crypt(key: bytes, counter: bytes, data: bytes) -> bytes:
    return _evp_decrypt("ctr", key, counter, data)


@dataclass
class CtrKeySet:
    """User-supplied 3DS key slots, common keys, and seeddb entries."""

    generator: bytes | None = None
    slot_keyx: dict[int, bytes] = field(default_factory=dict)
    slot_keyy: dict[int, bytes] = field(default_factory=dict)
    slot_keyn: dict[int, bytes] = field(default_factory=dict)
    common_keyy: dict[int, bytes] = field(default_factory=dict)
    common_keyn: dict[int, bytes] = field(default_factory=dict)
    fixed_system_key: bytes | None = None
    title_key: bytes | None = None
    explicit_common_key: bytes | None = None
    explicit_seed: bytes | None = None
    seeds: dict[int, bytes] = field(default_factory=dict)  # program_id -> 16B seed

    def get_common_key(self, idx: int) -> bytes | None:
        if self.explicit_common_key is not None:
            return self.explicit_common_key
        if idx in self.common_keyn:
            return self.common_keyn[idx]
        if idx in self.common_keyy and 0x3D in self.slot_keyx and self.generator is not None:
            return derive_normal_key(self.slot_keyx[0x3D], self.common_keyy[idx], self.generator)
        return None

    def get_slot_normal_key(self, slot: int, key_y: bytes | None = None) -> bytes | None:
        if key_y is None:
            if slot in self.slot_keyn:
                return self.slot_keyn[slot]
            key_y = self.slot_keyy.get(slot)
        if key_y is not None and slot in self.slot_keyx and self.generator is not None:
            return derive_normal_key(self.slot_keyx[slot], key_y, self.generator)
        return None

    def get_seed(self, program_id: int) -> bytes | None:
        if self.explicit_seed is not None:
            return self.explicit_seed
        return self.seeds.get(program_id)


_SLOT_RE = re.compile(r"^slot0x([0-9a-fA-F]{1,2})key([xyn])$", re.IGNORECASE)
_COMMON_RE = re.compile(r"^common(?:key)?([0-5])(?:(?:key)?([yn]))?$", re.IGNORECASE)


def parse_aes_keys_txt(text: str, ks: CtrKeySet) -> None:
    """Parse Citra / Azahar / GodMode9 aes_keys.txt format."""
    for raw_line in text.splitlines():
        line = raw_line.split("#", 1)[0].split(";", 1)[0].strip()
        if not line or line.startswith("[") or line.startswith(":"):
            continue
        if "=" not in line:
            continue
        k, v = [p.strip() for p in line.split("=", 1)]
        if not v:
            continue
        kl = k.lower().replace("_", "")
        try:
            kb = _parse_hex16(v)
        except ValueError:
            continue

        if kl in ("generator", "generatorconstant"):
            ks.generator = kb
            continue
        if kl in ("fixedsystemkey", "fixedkey", "ncchfixedsystemkey"):
            ks.fixed_system_key = kb
            continue
        m = _SLOT_RE.match(kl)
        if m:
            slot = int(m.group(1), 16)
            kind = m.group(2).lower()
            if kind == "x":
                ks.slot_keyx[slot] = kb
            elif kind == "y":
                ks.slot_keyy[slot] = kb
            else:
                ks.slot_keyn[slot] = kb
            continue
        mc = _COMMON_RE.match(kl)
        if mc:
            idx = int(mc.group(1))
            kind = (mc.group(2) or "y").lower()
            if kind == "n":
                ks.common_keyn[idx] = kb
            else:
                ks.common_keyy[idx] = kb


def load_seeddb(path: Path, ks: CtrKeySet) -> int:
    """Load 3DS seeddb.bin (16B header + count * 32B {u64 title_id, 16B seed, 8B pad})."""
    raw = path.read_bytes()
    if len(raw) < 16:
        raise ValueError(f"seeddb too small: {path}")
    count = struct.unpack_from("<I", raw, 0)[0]
    loaded = 0
    for i in range(count):
        off = 16 + i * 32
        if off + 24 > len(raw):
            break
        tid = struct.unpack_from("<Q", raw, off)[0]
        seed = raw[off + 8 : off + 24]
        if tid != 0 and any(seed):
            ks.seeds[tid] = seed
            loaded += 1
    return loaded


def load_ctr_keys(
    *,
    keys_path: Path | None = None,
    seeddb_path: Path | None = None,
    seed_hex: str | None = None,
    title_key_hex: str | None = None,
    common_key_hex: str | None = None,
    fixed_key_hex: str | None = None,
) -> CtrKeySet:
    ks = CtrKeySet()

    env_keys = os.environ.get("CTR_AES_KEYS")
    if env_keys and Path(env_keys).is_file():
        parse_aes_keys_txt(Path(env_keys).read_text(encoding="utf-8", errors="ignore"), ks)

    env_seeddb = os.environ.get("CTR_SEEDDB")
    if env_seeddb and Path(env_seeddb).is_file():
        load_seeddb(Path(env_seeddb), ks)

    if keys_path is not None:
        parse_aes_keys_txt(keys_path.read_text(encoding="utf-8", errors="ignore"), ks)
    if seeddb_path is not None:
        load_seeddb(seeddb_path, ks)

    if seed_hex:
        ks.explicit_seed = _parse_hex16(seed_hex)
    if title_key_hex:
        ks.title_key = _parse_hex16(title_key_hex)
    if common_key_hex:
        ks.explicit_common_key = _parse_hex16(common_key_hex)
    if fixed_key_hex:
        ks.fixed_system_key = _parse_hex16(fixed_key_hex)

    return ks


def derive_ncch_keys(
    *,
    ncch_sig_prefix16: bytes,
    program_id: int,
    flags: bytes,
    seed_checksum: bytes,
    keys: CtrKeySet,
) -> tuple[bytes, bytes] | None:
    """Derive (key0, key1) for an NCCH partition, or None if NoCrypto (plaintext)."""
    other_flags = flags[7]
    if other_flags & 0x04:  # NoCrypto
        return None

    if other_flags & 0x01:  # FixedCryptoKey
        is_system = bool((program_id >> 32) & 0x10)
        if is_system:
            if keys.fixed_system_key is None:
                raise ValueError(
                    "NCCH uses FixedSystemKey; supply fixedSystemKey in --keys or --fixed-key"
                )
            return (keys.fixed_system_key, keys.fixed_system_key)
        zero = b"\x00" * 16
        return (zero, zero)

    key0 = keys.get_slot_normal_key(0x2C, ncch_sig_prefix16)
    if key0 is None:
        raise ValueError(
            "NCCH requires slot0x2CKeyX and generatorConstant in --keys <aes_keys.txt>"
        )

    sec_flag = flags[3]
    slot1_map = {0x00: 0x2C, 0x01: 0x25, 0x0A: 0x18, 0x0B: 0x1B}
    slot1 = slot1_map.get(sec_flag)
    if slot1 is None:
        raise ValueError(f"unsupported NCCH secondary key slot flag 0x{sec_flag:02X}")

    key_y1 = ncch_sig_prefix16
    if other_flags & 0x20:  # SeedCrypto (9.6+)
        seed = keys.get_seed(program_id)
        if seed is None:
            raise ValueError(
                f"NCCH uses SeedCrypto for ProgramID {program_id:016X}; supply --seeddb or --seed"
            )
        chk = hashlib.sha256(seed + program_id.to_bytes(8, "little")).digest()[:4]
        if any(seed_checksum) and chk != seed_checksum:
            raise ValueError(
                f"NCCH seed checksum mismatch for ProgramID {program_id:016X}"
            )
        key_y1 = hashlib.sha256(ncch_sig_prefix16 + seed).digest()[:16]

    key1 = keys.get_slot_normal_key(slot1, key_y1)
    if key1 is None:
        raise ValueError(
            f"NCCH requires slot0x{slot1:02X}KeyX and generatorConstant in --keys <aes_keys.txt>"
        )
    return (key0, key1)


def ncch_counter(format_version: int, partition_id: int, region_type: int, region_byte_off: int) -> bytes:
    """Compute initial 128-bit AES-CTR counter for an NCCH region (ExHeader=1, ExeFS=2, RomFS=3)."""
    if format_version == 1:
        return partition_id.to_bytes(8, "little") + region_byte_off.to_bytes(8, "big")
    return partition_id.to_bytes(8, "big") + bytes([region_type]) + (b"\x00" * 7)
