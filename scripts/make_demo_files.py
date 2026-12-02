"""Create three tiny, harmless files for the offline Vigilant demo."""

import argparse
import json
import pickle
import struct
from pathlib import Path


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    target = parser.parse_args().directory
    target.mkdir(parents=True, exist_ok=True)

    header = json.dumps({
        "weight": {"dtype": "F32", "shape": [1], "data_offsets": [0, 4]},
    }).encode("utf-8")
    samples = {
        "01-weights.safetensors": struct.pack("<Q", len(header)) + header + struct.pack("<f", 1.0),
        "02-checkpoint.pkl": pickle.dumps({"weights": [1.0, 2.0]}, protocol=4),
        "03-unknown.bin": b"Vigilant demo: this text is not a model file.\n",
    }
    for name, contents in samples.items():
        path = target / name
        if path.exists():
            if path.read_bytes() != contents:
                parser.error(f"refusing to overwrite {path}; choose a new directory")
        else:
            path.write_bytes(contents)
        print(path)


if __name__ == "__main__":
    main()
