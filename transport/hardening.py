"""Bounded ingress controls and local aggregate telemetry."""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
import json
import os
from pathlib import Path
import tempfile
import time

from . import protocol as p

MAX_TRACKED_SOURCES = 4096
SOURCE_IDLE_SECONDS = 120


class Bucket:
    def __init__(self, rate: float, burst: float) -> None:
        self.rate, self.burst = rate, burst
        self.remaining = burst
        self.last = time.monotonic()

    def take(self, amount: int = 1) -> bool:
        now = time.monotonic()
        self.remaining = min(self.burst, self.remaining + (now - self.last) * self.rate)
        self.last = now
        if self.remaining < amount:
            return False
        self.remaining -= amount
        return True


@dataclass(frozen=True)
class Limits:
    """Finite configurable source limits for offices and carrier-grade NAT."""
    source_connections: int = 64
    source_pending: int = 8
    source_auth_rate: int = 8
    source_auth_burst: int = 24

    def __post_init__(self) -> None:
        p.integer(self.source_connections, 1, 192)
        p.integer(self.source_pending, 1, min(32, self.source_connections))
        p.integer(self.source_auth_rate, 1, 40)
        p.integer(self.source_auth_burst, 1, 80)


@dataclass
class Source:
    rate: Bucket
    touched: float = field(default_factory=time.monotonic)
    active: int = 0
    pending: int = 0


class SourceGuard:
    """Track actual socket sources; no proxy headers or fresh-state eviction."""
    def __init__(self, limits: Limits, max_active: int = 256, max_pending: int = 48,
                 max_sources: int = MAX_TRACKED_SOURCES) -> None:
        self.limits = limits
        self.max_active = max_active
        self.max_pending = max_pending
        self.max_sources = max_sources
        self.sources: dict[str, Source] = {}
        self.active = 0
        self.pending = 0

    def prune(self) -> None:
        cutoff = time.monotonic() - SOURCE_IDLE_SECONDS
        for ip, state in list(self.sources.items()):
            if not state.active and state.touched < cutoff:
                self.sources.pop(ip, None)

    def begin(self, ip: str) -> "ConnectionLease | None":
        if self.active >= self.max_active or self.pending >= self.max_pending:
            return None
        state = self.sources.get(ip)
        if state is None:
            if len(self.sources) >= self.max_sources:
                return None
            state = Source(Bucket(self.limits.source_auth_rate, self.limits.source_auth_burst))
            self.sources[ip] = state
        state.touched = time.monotonic()
        if (state.active >= self.limits.source_connections
                or state.pending >= self.limits.source_pending
                or not state.rate.take()):
            return None
        self.active += 1
        self.pending += 1
        state.active += 1
        state.pending += 1
        return ConnectionLease(self, state)


@dataclass
class ConnectionLease:
    guard: SourceGuard
    state: Source
    pending: bool = True
    closed: bool = False

    def authenticated(self) -> None:
        if self.pending and not self.closed:
            self.pending = False
            self.guard.pending -= 1
            self.state.pending -= 1

    def close(self) -> None:
        if self.closed:
            return
        self.authenticated()
        self.closed = True
        self.guard.active -= 1
        self.state.active -= 1
        self.state.touched = time.monotonic()


class UdpGuard:
    """Independent bounded table; spoofed UDP cannot occupy TCP source state."""
    def __init__(self, max_sources: int = MAX_TRACKED_SOURCES) -> None:
        self.sources: dict[str, Source] = {}
        self.max_sources = max_sources

    def allow(self, ip: str) -> bool:
        state = self.sources.get(ip)
        if state is None:
            if len(self.sources) >= self.max_sources:
                return False
            state = Source(Bucket(8, 16))
            self.sources[ip] = state
        state.touched = time.monotonic()
        return state.rate.take()

    def prune(self) -> None:
        cutoff = time.monotonic() - SOURCE_IDLE_SECONDS
        for ip, state in list(self.sources.items()):
            if state.touched < cutoff:
                self.sources.pop(ip, None)


class Telemetry:
    """Fixed internal event names only, no identities, IPs or payloads."""
    def __init__(self) -> None:
        self.started = time.monotonic()
        self.counts: Counter[str] = Counter()

    def count(self, event: str, amount: int = 1) -> None:
        self.counts[event] += amount

    def snapshot(self, **gauges: int) -> dict:
        return {"uptime_seconds": int(time.monotonic() - self.started),
                "gauges": gauges, "counters": dict(sorted(self.counts.items()))}


def validate_metrics_path(path: str) -> None:
    if not isinstance(path, str):
        raise p.ProtocolError("invalid metrics path")
    if not path:
        return
    target = Path(path)
    if not target.is_absolute() or target.name in ("", ".", ".."):
        raise p.ProtocolError("metrics path must be absolute")
    directory = target.parent
    if not directory.is_dir() or directory.stat().st_mode & 0o022:
        raise p.ProtocolError("metrics directory must not be group/world writable")
    if os.name == "posix" and directory.stat().st_uid not in (0, os.geteuid()):
        raise p.ProtocolError("metrics directory owner is not trusted")
    if target.is_symlink() or (target.exists() and not target.is_file()):
        raise p.ProtocolError("invalid metrics target")


def write_metrics(path: str, snapshot: dict) -> None:
    """Atomic private snapshot; collectors never read partial JSON."""
    validate_metrics_path(path)
    target = Path(path)
    temp_name: str | None = None
    try:
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8",
                                         dir=target.parent, prefix=".rendezvous-metrics-",
                                         delete=False) as handle:
            temp_name = handle.name
            os.fchmod(handle.fileno(), 0o600)
            json.dump(snapshot, handle, sort_keys=True, separators=(",", ":"))
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp_name, target)
        temp_name = None
    finally:
        if temp_name is not None:
            Path(temp_name).unlink(missing_ok=True)
