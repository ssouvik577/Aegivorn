"""Fetch pinned front-end assets and compile the stylesheet. Needs no Node.js.

    python scripts/build_assets.py vendor   # refresh static/vendor and the icon sprite
    python scripts/build_assets.py css      # compile static/css/app.css
    python scripts/build_assets.py sdk      # package the Python SDK and its examples
    python scripts/build_assets.py css --watch

The outputs are committed, so running the application needs neither command.
Every download is checked against a hash recorded here.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import io
import platform
import re
import stat
import subprocess  # nosec B404
import sys
import tarfile
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOOLS = ROOT / ".tools"

HTMX = (
    "https://registry.npmjs.org/htmx.org/-/htmx.org-2.0.11.tgz",
    "sha512-Thx/WtpeOQqSrqBCw/A1cwGJGg4UrVa3+sW0GmrM3p4gJgO89ecH4qtbnyzDDWFvBTqjnIMCgELTNt636dtamA==",
)
LUCIDE = (
    "https://registry.npmjs.org/lucide-static/-/lucide-static-1.91.0.tgz",
    "sha512-yAqxh8H5ZiXzJunysLy+DlCrzblmbtZEd/B2dGhgE//LKKpv1DO7FmyOdypiDYoNQjlqao1fY781tFzZsiBIzg==",
)
CHART_JS = (
    "https://registry.npmjs.org/chart.js/-/chart.js-4.6.3.tgz",
    "sha512-KbF9XJ3USE/eqhh5yNJh5fNIu/yDtVabYaNk2SueG86wpmN4XPAp+EAiOsTMQWdvnhUEDfvqd3RJuM37cWEKXg==",
)
ICONS = (
    "book-open",
    "building-2",
    "chart-column",
    "chevron-left",
    "chevron-right",
    "circle-alert",
    "circle-check",
    "code-xml",
    "copy",
    "download",
    "external-link",
    "file-text",
    "folder",
    "info",
    "key-round",
    "layout-dashboard",
    "lightbulb",
    "list-checks",
    "log-out",
    "menu",
    "plus",
    "search",
    "settings",
    "shield-check",
    "siren",
    "trash-2",
    "triangle-alert",
    "user",
    "users",
    "x",
)

TAILWIND_VERSION = "v4.3.5"
TAILWIND = {
    ("Windows", "AMD64"): (
        "tailwindcss-windows-x64.exe",
        "2803583268c53f4713e89943e211081fddb186c0a4a7d07b5c342c6ae853ec95",
    ),
    ("Linux", "x86_64"): (
        "tailwindcss-linux-x64",
        "e47695cee3f0d90623a91f3939b08bdee610eb5ad99340adff9d4145b284d6cc",
    ),
    ("Linux", "aarch64"): (
        "tailwindcss-linux-arm64",
        "ffcd0d21dbd7c605dc12743ff0c0b47debc963c86b399674084c1c8f2c96ecad",
    ),
    ("Darwin", "arm64"): (
        "tailwindcss-macos-arm64",
        "f3f4f5d1727e2b693b8f1c9a1492b5dd87008c86ea286bee1589cb458e6235fc",
    ),
    ("Darwin", "x86_64"): (
        "tailwindcss-macos-x64",
        "a63702686a3ed048b3135d84a73be49ea9d47f880c9b20e54b3ef60934ad8cdf",
    ),
}


def download(url: str) -> bytes:
    with urllib.request.urlopen(url, timeout=300) as response:  # noqa: S310  # nosec B310 - constant URLs
        return bytes(response.read())


def npm_package(source: tuple[str, str]) -> tarfile.TarFile:
    url, integrity = source
    data = download(url)
    algorithm, _, expected = integrity.partition("-")
    actual = base64.b64encode(hashlib.new(algorithm, data).digest()).decode()
    if actual != expected:
        sys.exit(f"Integrity check failed for {url}")
    return tarfile.open(fileobj=io.BytesIO(data), mode="r:gz")


def read(package: tarfile.TarFile, name: str) -> bytes:
    member = package.extractfile(f"package/{name}")
    if member is None:
        sys.exit(f"{name} is missing from the package")
    return member.read()


def vendor() -> None:
    target = ROOT / "static" / "vendor"
    with npm_package(HTMX) as package:
        (target / "htmx.min.js").write_bytes(read(package, "dist/htmx.min.js"))
        (target / "htmx.LICENSE").write_bytes(read(package, "LICENSE"))
    with npm_package(CHART_JS) as package:
        (target / "chart.umd.min.js").write_bytes(read(package, "dist/chart.umd.min.js"))
        (target / "chart.LICENSE").write_bytes(read(package, "LICENSE.md"))
    symbols = []
    with npm_package(LUCIDE) as package:
        (target / "lucide.LICENSE").write_bytes(read(package, "LICENSE"))
        for icon in ICONS:
            svg = read(package, f"icons/{icon}.svg").decode()
            body = re.search(r"<svg[^>]*>(.*)</svg>", svg, re.DOTALL)
            if body is None:
                sys.exit(f"Unexpected icon format: {icon}")
            content = " ".join(body[1].split())
            symbols.append(f'<symbol id="{icon}" viewBox="0 0 24 24">{content}</symbol>')
    sprite = '<svg xmlns="http://www.w3.org/2000/svg">\n' + "\n".join(symbols) + "\n</svg>\n"
    (ROOT / "static" / "images" / "icons.svg").write_text(sprite, "utf-8", newline="\n")


def tailwind() -> Path:
    try:
        asset, expected = TAILWIND[platform.system(), platform.machine()]
    except KeyError:
        sys.exit(f"No pinned Tailwind build for {platform.system()} {platform.machine()}")
    binary = TOOLS / f"{TAILWIND_VERSION}-{asset}"
    if not binary.exists():
        data = download(
            "https://github.com/tailwindlabs/tailwindcss/releases/download/"
            f"{TAILWIND_VERSION}/{asset}"
        )
        if hashlib.sha256(data).hexdigest() != expected:
            sys.exit("Checksum mismatch for the Tailwind CLI")
        TOOLS.mkdir(exist_ok=True)
        binary.write_bytes(data)
        binary.chmod(binary.stat().st_mode | stat.S_IXUSR)
    return binary


def css(*, watch: bool) -> None:
    command = [
        str(tailwind()),
        "--input",
        "assets/app.css",
        "--output",
        "static/css/app.css",
        "--minify",
    ]
    subprocess.run([*command, "--watch"] if watch else command, cwd=ROOT, check=True)  # noqa: S603  # nosec B603


def sdk() -> None:
    """Offered for download by the application, so that it fits the installation."""
    target = ROOT / "static" / "sdk"
    (target / "examples").mkdir(parents=True, exist_ok=True)
    for old in [*target.glob("*.whl"), *target.glob("examples/*.py")]:
        old.unlink()
    command = ["uv", "build", "--quiet", "--wheel", "--out-dir", str(target), "sdk/python"]
    subprocess.run(command, cwd=ROOT, check=True)  # noqa: S603  # nosec B603
    (target / ".gitignore").unlink(missing_ok=True)
    for example in (ROOT / "examples").glob("*.py"):
        (target / "examples" / example.name).write_bytes(example.read_bytes())


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0] if __doc__ else None)
    parser.add_argument("command", choices=("vendor", "css", "sdk"))
    parser.add_argument("--watch", action="store_true")
    options = parser.parse_args()
    if options.command == "vendor":
        vendor()
    elif options.command == "sdk":
        sdk()
    else:
        css(watch=options.watch)


if __name__ == "__main__":
    main()
