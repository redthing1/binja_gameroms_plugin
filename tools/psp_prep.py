#!/usr/bin/env python3
"""Selectively extract and classify PSP executables and PRX modules from an ISO, directory, or file."""

from __future__ import annotations

import argparse
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from gameroms.formats.ps3.iso import IsoImage
from gameroms.formats.psp.prepare import classify_psp_executable, strip_sce_header


def _write_file(path: Path, data: bytes, force: bool, protected: set[Path]) -> None:
    if path.resolve() in protected:
        raise ValueError(f"refusing to overwrite input: {path}")
    if path.exists() and not force:
        raise ValueError(f"output already exists (use --force to overwrite): {path}")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)


def _process_payload(
    raw: bytes, dest: Path, *, force: bool, protected: set[Path], decryptor: Path | None
) -> tuple[Path, str]:
    kind = classify_psp_executable(raw)
    data = strip_sce_header(raw) if kind == "~sce" else raw
    final_kind = classify_psp_executable(data)
    _write_file(dest, data, force, protected)

    if final_kind == "~psp" and decryptor is not None:
        # pspdecrypt writes <file>.dec or accepts <in> <out>; handle both safely via explicit output arg.
        dec_path = dest.with_name(dest.name + ".dec")
        if dec_path.exists() and not force:
            raise ValueError(f"output already exists (use --force to overwrite): {dec_path}")
        proc = subprocess.run([str(decryptor), str(dest), str(dec_path)], capture_output=True, text=True)
        if proc.returncode != 0 or not dec_path.is_file():
            # Fallback for pspdecrypt builds that only take a single path and write <path>.dec in place.
            proc2 = subprocess.run([str(decryptor), str(dest)], capture_output=True, text=True)
            if proc2.returncode != 0 or not dec_path.is_file():
                msg = (proc.stderr or proc.stdout or proc2.stderr or proc2.stdout).strip()
                raise ValueError(f"pspdecrypt failed for {dest.name}: {msg or 'non-zero exit'}")
        if classify_psp_executable(dec_path.read_bytes()) == "elf":
            return dec_path, "decrypted-elf"
        return dec_path, classify_psp_executable(dec_path.read_bytes())

    label = "unwrapped ~sce -> ~psp" if (kind == "~sce" and final_kind == "~psp") else final_kind
    return dest, label


def _collect_iso(iso_path: Path, want_modules: bool) -> list[tuple[str, bytes]]:
    picked: list[tuple[str, bytes]] = []
    with iso_path.open("rb") as fh:
        img = IsoImage(fh)
        for rel in ("psp_game/sysdir/boot.bin", "psp_game/sysdir/eboot.bin"):
            entry = img.entries.get(rel)
            if entry is not None:
                picked.append((Path(entry.path).name, img.read_file(entry)))
        if want_modules:
            seen_mods: set[str] = set()
            for key in sorted(img.entries):
                if key.startswith("psp_game/sysdir/update/"):
                    continue
                if key.endswith(".prx"):
                    entry = img.entries[key]
                    rel = Path(entry.path)
                    mod_key = rel.name.casefold()
                    rel_out = f"modules/{rel.name}" if mod_key not in seen_mods else f"modules/{entry.path}"
                    seen_mods.add(mod_key)
                    picked.append((rel_out, img.read_file(entry)))
    return picked


def _collect_dir(root: Path, want_modules: bool) -> tuple[list[tuple[str, bytes]], set[Path]]:
    files = {p.relative_to(root).as_posix().casefold(): p for p in root.rglob("*") if p.is_file()}
    protected = {p.resolve() for p in files.values()}
    picked: list[tuple[str, bytes]] = []
    for rel in ("psp_game/sysdir/boot.bin", "psp_game/sysdir/eboot.bin", "boot.bin", "eboot.bin"):
        path = files.get(rel)
        if path is not None and not any(name.casefold() == path.name.casefold() for name, _ in picked):
            picked.append((path.name, path.read_bytes()))
    if want_modules:
        seen_mods: set[str] = set()
        for key in sorted(files):
            if "sysdir/update/" in key:
                continue
            if key.endswith(".prx"):
                path = files[key]
                mod_key = path.name.casefold()
                rel_out = (
                    f"modules/{path.name}"
                    if mod_key not in seen_mods
                    else f"modules/{path.relative_to(root).as_posix()}"
                )
                seen_mods.add(mod_key)
                picked.append((rel_out, path.read_bytes()))
    return picked, protected


def prepare_psp(
    input_path: Path,
    out_dir: Path,
    *,
    want_modules: bool = False,
    decryptor: Path | None = None,
    force: bool = False,
) -> list[tuple[Path, str]]:
    if decryptor is not None:
        resolved = Path(shutil.which(str(decryptor)) or decryptor)
        if not resolved.is_file():
            raise ValueError(f"pspdecrypt executable not found: {decryptor}")
        decryptor = resolved

    if input_path.is_dir():
        picked, protected = _collect_dir(input_path, want_modules)
    elif input_path.is_file():
        protected = {input_path.resolve()}
        if input_path.suffix.casefold() == ".iso":
            picked = _collect_iso(input_path, want_modules)
        else:
            picked = [(input_path.name, input_path.read_bytes())]
    else:
        raise ValueError(f"input not found: {input_path}")

    if not picked:
        raise ValueError(f"no PSP executables found in {input_path}")

    results: list[tuple[Path, str]] = []
    for rel_out, raw in picked:
        results.append(
            _process_payload(raw, out_dir / rel_out, force=force, protected=protected, decryptor=decryptor)
        )
    return results


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path, help="PSP ISO, extracted UMD directory, or standalone EBOOT/PRX file")
    parser.add_argument("-o", "--output", type=Path, required=True, help="output directory")
    parser.add_argument("--modules", "--all", dest="modules", action="store_true", help="also extract .prx modules")
    parser.add_argument("--pspdecrypt", type=Path, help="optional path to pspdecrypt binary for ~PSP files")
    parser.add_argument("-f", "--force", action="store_true", help="overwrite existing files in output directory")
    args = parser.parse_args(argv)

    try:
        results = prepare_psp(
            args.input,
            args.output,
            want_modules=args.modules,
            decryptor=args.pspdecrypt,
            force=args.force,
        )
    except (OSError, ValueError) as error:
        parser.exit(1, f"psp_prep: {error}\n")

    needs_decrypt = False
    for path, status in results:
        tag = "ready" if status in ("elf", "decrypted-elf") else status
        if "~psp" in status:
            needs_decrypt = True
        print(f"[{tag}] {path} ({path.stat().st_size:,} bytes)")
    if needs_decrypt and args.pspdecrypt is None:
        print("hint: decrypt ~psp files with pspdecrypt before opening in Binary Ninja")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
