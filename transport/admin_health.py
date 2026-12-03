"""Perform TLS health check without exposing identity details."""
from .admin import cmd_health
from .operations import Layout
from argparse import Namespace
import sys

if __name__ == "__main__":
    try:
        raise SystemExit(cmd_health(Namespace(), Layout()))
    except Exception:
        print("unhealthy", file=sys.stdout)
        raise SystemExit(1)
