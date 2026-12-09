"""Build or verify the standalone skill offered by the project website."""
import argparse
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SKILL = ROOT / "skills/pq-transition"
ARCHIVE = ROOT / "docs/pq-transition-skill.zip"


def sources():
    files = {}
    for path in sorted(SKILL.rglob("*")):
        relative = path.relative_to(SKILL.parent)
        if any(part.startswith(".") or part == "__pycache__" for part in relative.parts):
            continue
        if path.is_symlink():
            raise ValueError(f"Unerwarteter symbolischer Link: {relative}")
        if path.is_file() and path.suffix != ".pyc":
            files[relative.as_posix()] = path
    return files


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="Nur Dateiliste und Inhalte vergleichen")
    args = parser.parse_args()
    files = sources()
    if args.check:
        with zipfile.ZipFile(ARCHIVE) as archive:
            if sorted(archive.namelist()) == sorted(files) and all(
                    archive.read(name) == path.read_bytes() for name, path in files.items()):
                return 0
        print("Das Download-Paket weicht vom Skill-Ordner ab.", file=sys.stderr)
        return 1
    with zipfile.ZipFile(ARCHIVE, "w") as archive:
        for name, path in files.items():
            entry = zipfile.ZipInfo(name)
            entry.create_system = 3
            entry.external_attr = (0o100755 if path.stat().st_mode & 0o111 else 0o100644) << 16
            archive.writestr(entry, path.read_bytes(), compress_type=zipfile.ZIP_DEFLATED)
    return 0


if __name__ == "__main__":
    sys.exit(main())
