from pathlib import Path
import zipfile
from hashlib import sha256
if __package__:
    from .check_secrets import unsafe
else:
    from check_secrets import unsafe

ROOT = Path(__file__).resolve().parents[1]
DIST = ROOT / "dist"
DIST.mkdir(exist_ok=True)
OUT_ZIP = DIST / "attesta-bundle.zip"

INCLUDE_FILES = [
    ".dockerignore",
    "pyproject.toml",
    "README.md",
    "LICENSE",
    "SECURITY.md",
    "CONTRIBUTING.md",
    "CHANGELOG.md",
    "ROADMAP.md",
    "CODE_OF_CONDUCT.md",
    "docs/dashboard.png",
    "docs/hardening.png",
    "docs/protection.png",
    "docs/fleet.png",
    "docs/fleet.md",
    "docs/operations.md",
    "docs/manual.md",
    "docs/tour.md",
    "docs/attesta-tour.mp4",
    "docs/server-demo.mp4",
    "docker-compose.yml",
    "Dockerfile.backend",
    "Dockerfile.frontend",
    "nginx.frontend.conf",
]

INCLUDE_DIRS = ["backend", "rules", "frontend", "scripts"]
EXCLUDE_PARTS = {".attesta-quarantine", "node_modules", "__pycache__", ".pytest_cache", ".git", "attesta.egg-info", "dist"}


def write_source(zf, path):
    name = path.relative_to(ROOT).as_posix()
    if path.is_symlink() or not path.resolve().is_relative_to(ROOT.resolve()):
        raise ValueError(f"Refusing external release input: {name}")
    data = path.read_bytes()
    if unsafe(name, data):
        raise ValueError(f"Refusing sensitive release input: {name}")
    entry = zipfile.ZipInfo("attesta/" + name, (2020, 1, 1, 0, 0, 0))
    entry.create_system = 3
    entry.external_attr = (0o100755 if name.endswith(".sh") else 0o100644) << 16
    zf.writestr(entry, data, compress_type=zipfile.ZIP_DEFLATED)


def build_zip() -> Path:
    from tempfile import TemporaryDirectory
    with TemporaryDirectory(dir=OUT_ZIP.parent) as work:
        candidate = Path(work) / "bundle.zip"
        assemble(candidate)
        candidate.replace(OUT_ZIP)
    checksum = sha256(OUT_ZIP.read_bytes()).hexdigest()
    OUT_ZIP.with_suffix(".zip.sha256").write_text(f"{checksum}  {OUT_ZIP.name}\n", encoding="ascii")
    return OUT_ZIP


def assemble(candidate):
    with zipfile.ZipFile(candidate, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for rel in INCLUDE_FILES:
            p = ROOT / rel
            write_source(zf, p)
        for d in INCLUDE_DIRS:
            base = ROOT / d
            if not base.is_dir():
                raise FileNotFoundError(base)
            for p in sorted(base.rglob("*"), key=lambda path: path.as_posix()):
                if p.is_symlink() or p.is_dir() or (p.parent / "manifest.json").is_file() and (p.parent / "content.bin").is_file():
                    continue
                if p.name.lower().startswith(".env") or p.name.lower().endswith((".key", ".db", ".pem", ".sqlite", ".sqlite3", "-wal", "-shm", ".pfx", ".p12")) or any(part in EXCLUDE_PARTS for part in p.relative_to(ROOT).parts):
                    continue
                write_source(zf, p)


if __name__ == "__main__":
    out = build_zip()
    print(f"Built {out} ({out.stat().st_size // 1024} KB)")
