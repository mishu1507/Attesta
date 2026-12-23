from pathlib import Path
import zipfile
from hashlib import sha256

ROOT = Path(__file__).resolve().parents[1]
DIST = ROOT / "dist"
DIST.mkdir(exist_ok=True)
OUT_ZIP = DIST / "attesta-bundle.zip"

INCLUDE_FILES = [
    ".dockerignore",
    "pyproject.toml",
    "README.md",
    "docker-compose.yml",
    "Dockerfile.backend",
    "Dockerfile.frontend",
    "nginx.frontend.conf",
]

INCLUDE_DIRS = ["backend", "rules", "frontend", "scripts"]
EXCLUDE_PARTS = {".attesta-quarantine", "node_modules", "__pycache__", ".pytest_cache", ".git", "attesta.egg-info", "dist"}


def build_zip() -> Path:
    with zipfile.ZipFile(OUT_ZIP, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for rel in INCLUDE_FILES:
            p = ROOT / rel
            zf.write(p, arcname=f"attesta/{rel}")
        for d in INCLUDE_DIRS:
            base = ROOT / d
            if not base.is_dir():
                raise FileNotFoundError(base)
            for p in base.rglob("*"):
                if p.is_symlink() or p.is_dir() or (p.parent / "manifest.json").is_file() and (p.parent / "content.bin").is_file():
                    continue
                if p.name.lower().startswith(".env") or p.name.lower().endswith((".key", ".db", ".pem", ".sqlite", ".sqlite3", "-wal", "-shm", ".pfx", ".p12")) or any(part in EXCLUDE_PARTS for part in p.relative_to(ROOT).parts):
                    continue
                zf.write(p, arcname=f"attesta/{p.relative_to(ROOT).as_posix()}")
    checksum = sha256(OUT_ZIP.read_bytes()).hexdigest()
    OUT_ZIP.with_suffix(".zip.sha256").write_text(f"{checksum}  {OUT_ZIP.name}\n", encoding="ascii")
    return OUT_ZIP


if __name__ == "__main__":
    out = build_zip()
    print(f"Built {out} ({out.stat().st_size // 1024} KB)")
