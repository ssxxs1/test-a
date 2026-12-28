from __future__ import annotations

import json
import os
import shutil
import tempfile
from pathlib import Path


class StorageError(RuntimeError):
    pass


def load_baseline(output_dir: Path) -> dict | None:
    path = output_dir / "rule_baseline.json"
    if not path.exists():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise StorageError(f"Invalid existing baseline: {exc}") from exc


def publish(staging: Path, output_dir: Path, allow_unmanaged: bool = False) -> None:
    manifest = json.loads((staging / "manifest.json").read_text(encoding="utf-8"))
    if set(manifest["managed_files"]) != {p.name for p in staging.iterdir() if p.is_file()}:
        raise StorageError("Incomplete staging directory")
    if output_dir.exists():
        existing = {path.name for path in output_dir.iterdir()}
        existing_manifest = output_dir / "manifest.json"
        if existing and existing_manifest.exists():
            prior = json.loads(existing_manifest.read_text(encoding="utf-8"))
            allowed_existing = set(prior.get("managed_files", []))
            unknown = existing - allowed_existing
            if unknown:
                raise StorageError("dist contains unmanaged files: " + ", ".join(sorted(unknown)))
        elif existing and not allow_unmanaged:
            raise StorageError("dist exists without a managed manifest; initialize from a preview first")
    # Use a unique sibling so failed restores cannot be erased by the next run.
    backup = None
    if output_dir.exists():
        backup = Path(tempfile.mkdtemp(dir=output_dir.parent, prefix=".rules-backup-"))
        os.replace(output_dir, backup / "previous")
    try:
        os.replace(staging, output_dir)
    except OSError:
        if backup:
            os.replace(backup / "previous", output_dir)
            backup.rmdir()
        raise
    if backup:
        shutil.rmtree(backup)
