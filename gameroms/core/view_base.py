from __future__ import annotations

from binaryninja import BinaryView


class BaseRomView(BinaryView):
    def __init__(self, data: BinaryView):
        root = data
        while root.parent_view is not None:
            root = root.parent_view
        BinaryView.__init__(self, parent_view=root, file_metadata=root.file)
        self.raw = root
        self._entry_point = 0

    def perform_is_executable(self) -> bool:
        return True

    def perform_get_entry_point(self) -> int:
        return self._entry_point

    def perform_get_address_size(self) -> int:
        return self.arch.address_size if self.arch is not None else 4
