"""Run the dashboard's bounded, static upload inspection."""

import json
import sys
from pathlib import Path

from model_dispatcher import sniff_format
from vigilant import DEFAULTS, _sha256, scan_file


def inspect_upload(path: Path) -> dict:
    # Check the small header first so compressed archives never enter an extraction path.
    with path.open("rb") as source:
        header = source.read(264)
    if header.startswith((b"\x1f\x8b", b"BZh", b"\xfd7zXZ\x00", b"7z\xbc\xaf\x27\x1c", b"PK")):
        detected = "ARCHIVE"
    elif header[257:262] == b"ustar":
        detected = "ARCHIVE"
    else:
        detected = sniff_format(str(path))

    if detected in {"PICKLE", "SAFETENSORS"}:
        return scan_file(str(path), DEFAULTS, static_only=True)

    return {
        "sha256": _sha256(str(path)),
        "format": detected,
        "verdict": "SUSPICIOUS",
        "summary": "Dashboard inspection supports plain Pickle and SafeTensors. Use the CLI for other formats.",
    }


if __name__ == "__main__":
    print(json.dumps(inspect_upload(Path(sys.argv[1])), default=str))
