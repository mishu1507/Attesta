from pathlib import Path
import zipfile

ROOT = Path(__file__).resolve().parents[1]
DIST = ROOT / "dist"
DIST.mkdir(exist_ok=True)
OUT_ZIP = DIST / "attesta-bundle.zip"

INCLUDE_FILES = [
    "pyproject.toml",
    "Idea.md",
    "docker-compose.yml",
    "Dockerfile.backend",
    "Dockerfile.frontend",
    "nginx.frontend.conf",
]

INCLUDE_DIRS = ["backend", "rules", "frontend", "scripts"]
EXCLUDE_PARTS = {"node_modules", "__pycache__", ".pytest_cache", ".git", "attesta.egg-info", "dist"}


def build_zip() -> Path:
    with zipfile.ZipFile(OUT_ZIP, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for rel in INCLUDE_FILES:
            p = ROOT / rel
            if p.exists():
                zf.write(p, arcname=f"attesta/{rel}")
        for d in INCLUDE_DIRS:
            base = ROOT / d
            if not base.exists():
                continue
            for p in base.rglob("*"):
                if p.is_dir() or any(part in EXCLUDE_PARTS for part in p.parts):
                    continue
                zf.write(p, arcname=f"attesta/{p.relative_to(ROOT).as_posix()}")
    return OUT_ZIP


if __name__ == "__main__":
    out = build_zip()
    print(f"Built {out} ({out.stat().st_size // 1024} KB)")
