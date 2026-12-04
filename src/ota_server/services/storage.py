"""Content-addressed firmware blob storage on the local filesystem (or a mounted volume)."""

from pathlib import Path


class BlobStore:
    def __init__(self, root: str) -> None:
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)

    def path_for(self, sha256: str) -> Path:
        if len(sha256) != 64 or any(c not in "0123456789abcdef" for c in sha256):
            raise ValueError("invalid digest")
        return self.root / sha256[:2] / f"{sha256}.bin"

    def put(self, sha256: str, data: bytes) -> Path:
        path = self.path_for(sha256)
        path.parent.mkdir(parents=True, exist_ok=True)
        if not path.exists():
            tmp = path.with_suffix(".tmp")
            tmp.write_bytes(data)
            tmp.replace(path)  # atomic on the same filesystem
        return path

    def exists(self, sha256: str) -> bool:
        return self.path_for(sha256).exists()
