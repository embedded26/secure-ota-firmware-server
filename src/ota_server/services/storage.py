"""Content-addressed firmware blob storage on the local filesystem (or a mounted volume)."""

import contextlib
import hashlib
import os
import tempfile
import time
from pathlib import Path
from typing import BinaryIO

CHUNK = 1024 * 1024
ABANDONED_S = 24 * 3600


class BlobTooLargeError(ValueError):
    pass


class StagedBlob:
    """An image that is on the volume but not visible yet: `keep` it, or it is removed."""

    def __init__(self, store: "BlobStore", tmp: Path, sha256: str, size: int) -> None:
        self._store = store
        self._tmp = tmp
        self.sha256 = sha256
        self.size = size

    def __enter__(self) -> "StagedBlob":
        return self

    def __exit__(self, *_: object) -> None:
        self._tmp.unlink(missing_ok=True)

    def keep(self) -> Path:
        path = self._store.path_for(self.sha256)
        path.parent.mkdir(parents=True, exist_ok=True)
        # Atomic on the same filesystem. Also repairs a stored copy that was damaged.
        self._tmp.replace(path)
        for directory in (path.parent, self._store.root):
            _sync_directory(directory)
        return path


class BlobStore:
    def __init__(self, root: str) -> None:
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)

    def path_for(self, sha256: str) -> Path:
        if len(sha256) != 64 or any(c not in "0123456789abcdef" for c in sha256):
            raise ValueError("invalid digest")
        return self.root / sha256[:2] / f"{sha256}.bin"

    def stage(self, source: BinaryIO, max_bytes: int) -> StagedBlob:
        """Copy `source` to the volume in small pieces, so memory use does not grow with it."""
        self._remove_abandoned()
        digest = hashlib.sha256()
        size = 0
        # A name of its own per upload: two uploads of one image must not share a file.
        fd, name = tempfile.mkstemp(prefix="upload-", suffix=".tmp", dir=self.root)
        tmp = Path(name)
        try:
            with os.fdopen(fd, "wb") as out:
                while chunk := source.read(CHUNK):
                    size += len(chunk)
                    if size > max_bytes:
                        raise BlobTooLargeError(f"larger than {max_bytes} bytes")
                    digest.update(chunk)
                    out.write(chunk)
                out.flush()
                os.fsync(out.fileno())  # the database must not list an image that was lost
        except BaseException:
            tmp.unlink(missing_ok=True)
            raise
        return StagedBlob(self, tmp, digest.hexdigest(), size)

    def _remove_abandoned(self) -> None:
        """Delete what is left of uploads during which the server was killed."""
        limit = time.time() - ABANDONED_S
        for tmp in self.root.glob("upload-*.tmp"):
            with contextlib.suppress(FileNotFoundError):  # another process was faster
                if tmp.stat().st_mtime < limit:
                    tmp.unlink()

    def exists(self, sha256: str) -> bool:
        return self.path_for(sha256).exists()


def _sync_directory(path: Path) -> None:
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
