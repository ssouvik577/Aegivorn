"""Download the classifier described in model_configs, once, on request.

    python scripts/fetch_model.py --revision <40-character commit>

Nothing else in this project downloads a model. The revision is required so that
the files cannot change later without anyone noticing: take it from the "Files"
tab of the model's page after reading its model card and license. The hashes
written to the manifest are checked each time the model is loaded.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
import sys
import urllib.request
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
BLOCK = 1024 * 1024


def download(url: str, target: Path) -> str:
    """Stream to a temporary name, then rename, so a broken download is never used."""
    partial = target.with_suffix(target.suffix + ".part")
    digest = hashlib.sha256()
    with urllib.request.urlopen(url, timeout=60) as response, partial.open("wb") as file:  # noqa: S310  # nosec B310
        while block := response.read(BLOCK):
            digest.update(block)
            file.write(block)
    partial.replace(target)
    return digest.hexdigest()


def main() -> None:
    parser = argparse.ArgumentParser(description="Download a pinned classifier.")
    parser.add_argument("--revision", required=True)
    parser.add_argument(
        "--config", type=Path, default=ROOT / "model_configs" / "prompt-injection.yaml"
    )
    parser.add_argument("--models-dir", type=Path, default=ROOT / "models")
    options = parser.parse_args()
    if not re.fullmatch(r"[0-9a-f]{40}", options.revision):
        sys.exit("--revision must be a full commit hash, not a branch or tag")

    source = yaml.safe_load(options.config.read_text("utf-8"))["source"]
    if not re.fullmatch(r"[\w.-]+/[\w.-]+", source["repository"]):
        sys.exit("source.repository must look like owner/name")
    directory = options.models_dir / options.config.stem
    directory.mkdir(parents=True, exist_ok=True)
    free = shutil.disk_usage(directory).free / 1024**3
    print(f"License to confirm: {source['expected_license']}. Free disk space: {free:.1f} GB.")  # noqa: T201

    hashes = {}
    for name, remote in source["files"].items():
        print(f"Fetching {remote}")  # noqa: T201
        url = f"https://huggingface.co/{source['repository']}/resolve/{options.revision}/{remote}"
        hashes[name] = download(url, directory / name)
    manifest = {
        "repository": source["repository"],
        "revision": options.revision,
        "sha256": hashes,
    }
    (directory / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", "utf-8")
    print(f"Saved to {directory}")  # noqa: T201


if __name__ == "__main__":
    main()
