"""Independent Program exchange snapshot."""

from dataclasses import dataclass
from hashlib import sha256

from contracts.wire import Binding, Frame


@dataclass(frozen=True)
class ProgramSnapshot:
    publication: Binding
    frame: Frame
    exchange: tuple[int, int]
    files: tuple[tuple[str, bytes], ...]

    def digests(self):
        return {name: sha256(data).hexdigest() for name, data in self.files}
