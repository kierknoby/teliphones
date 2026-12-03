"""Console-script entry point kept separate from the hardened server CLI."""
from .admin import main

if __name__ == "__main__":
    raise SystemExit(main())
