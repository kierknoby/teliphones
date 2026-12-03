"""Validate staged cert/key and configured hostname for certificate renewal."""
from __future__ import annotations
from pathlib import Path
import sys
from transport.server import validate_config_data

def main() -> int:
    cfg_path, cert, key = map(Path, sys.argv[1:4])
    validate_config_data(cfg_path.read_bytes(), certificate=cert, private_key=key)
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
