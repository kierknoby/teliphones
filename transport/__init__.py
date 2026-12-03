"""TELIPHONES provider-neutral rendezvous and relay reference service."""

from importlib.metadata import PackageNotFoundError, version

try:
	__version__ = version("teliphones-rendezvous")
except PackageNotFoundError:
	__version__ = "0.1.0"
