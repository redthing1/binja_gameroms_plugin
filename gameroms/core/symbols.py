from __future__ import annotations

from binaryninja import Symbol, SymbolType
from binaryninja.demangle import DemanglerConfig, demangle_any, demangle_llvm


class SymbolDemangler:
    """Demangles C++ symbol names into BN short/full/raw Symbol objects without forcing guessed types."""

    def __init__(self, view) -> None:
        self._config = DemanglerConfig.for_binary_view(view)
        self._cache: dict[str, tuple[str, str]] = {}

    def make_symbol(
        self,
        sym_type: SymbolType,
        addr: int,
        raw_name: str,
        **kwargs,
    ) -> Symbol:
        if not raw_name.startswith(("_Z", "?")):
            return Symbol(sym_type, addr, raw_name, **kwargs)

        cached = self._cache.get(raw_name)
        if cached is None:
            short_name = raw_name
            full_name = raw_name

            generic = demangle_any(raw_name, self._config)
            if generic is not None and generic.name:
                short_name = str(generic.name)
                suffix = generic.type.get_string_after_name() if generic.type is not None else ""
                full_name = f"{short_name}{suffix}"

            # Prefer LLVM's full signature for Itanium C++ so free functions in namespaces
            # don't display a synthesized `this` pointer in full_name.
            if raw_name.startswith("_Z"):
                llvm = demangle_llvm(raw_name, self._config)
                if llvm is not None and llvm.name:
                    full_name = str(llvm.name)
                    if short_name == raw_name:
                        short_name = full_name

            cached = (short_name, full_name)
            self._cache[raw_name] = cached

        short_name, full_name = cached
        return Symbol(sym_type, addr, short_name, full_name, raw_name, **kwargs)
