"""Self-hostable TELIPHONES rendezvous, candidate observer and opaque relay.

This service grants transport only. The PBX must independently approve and
enforce the real WireGuard peer and management lease. No deployment is included.
"""
from __future__ import annotations

import argparse
import asyncio
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import ipaddress
import json
import logging
import os
from pathlib import Path
import secrets
import signal
import socket
import ssl
import time
from typing import Callable

from aiohttp import WSMsgType, web
from cryptography import x509

from . import protocol as p
from .hardening import (Bucket, ConnectionLease, Limits, SourceGuard, Telemetry,
                        UdpGuard, validate_metrics_path, write_metrics)

LOG = logging.getLogger("teliphones-rendezvous")
ROLE_PBX = "pbx"
ROLE_WORKSTATION = "workstation"
AUTH_TIMEOUT = 10.0
PENDING_TIMEOUT = 10.0
CANDIDATE_TTL = 15
MAX_CONNECTIONS = 256
MAX_ATTEMPTS = 128
MAX_ATTEMPTS_PER_PBX = 16
MAX_PENDING_PER_PBX = 4
MAX_REGISTERED_BINDINGS = 2048
MAX_BINDINGS_PER_PBX = 128
GLOBAL_RELAY_BYTES_PER_SECOND = 8 * 1024 * 1024
GLOBAL_RELAY_PACKETS_PER_SECOND = 8192
PBX_RELAY_BYTES_PER_SECOND = 1024 * 1024
PBX_RELAY_PACKETS_PER_SECOND = 2048
MAX_RECENT_ATTEMPTS = 4096
RECENT_ATTEMPT_TTL = 120
MAX_QUEUE = 32
MAX_DISCOVERY_NONCES = 64
RELAY_BYTES_PER_SECOND = 128 * 1024
RELAY_PACKETS_PER_SECOND = 256
MAX_REPLAY_CLOCK_SKEW = 5


@dataclass(frozen=True)
class Config:
    provider_id: str
    enrolled_pbxs: dict[str, str]
    tcp_host: str = "127.0.0.1"
    tcp_port: int = 8443
    udp_host: str = "127.0.0.1"
    udp_port: int = 51822
    allow_loopback_candidates: bool = False
    tls_cert: str = ""
    tls_key: str = ""
    limits: Limits = field(default_factory=Limits)
    metrics_path: str = ""
    metrics_interval: int = 30
    public_hostname: str = ""

    def __post_init__(self) -> None:
        p.identity(self.provider_id)
        if not isinstance(self.enrolled_pbxs, dict) or len(self.enrolled_pbxs) > 256:
            raise p.ProtocolError("invalid PBX enrolment list")
        if any(not isinstance(value, str) for value in self.enrolled_pbxs.values()):
            raise p.ProtocolError("invalid PBX public key")
        if len(set(self.enrolled_pbxs.values())) != len(self.enrolled_pbxs):
            raise p.ProtocolError("duplicate PBX public key")
        for ident, key in self.enrolled_pbxs.items():
            p.identity(ident)
            p.public_key(key)
        for host in (self.tcp_host, self.udp_host):
            if not isinstance(host, str):
                raise p.ProtocolError("bind address must be IPv4")
            try:
                ipaddress.IPv4Address(host)
            except ValueError as exc:
                raise p.ProtocolError("bind address must be IPv4") from exc
        p.integer(self.tcp_port, 1, 65535)
        p.integer(self.udp_port, 1, 65535)
        if type(self.allow_loopback_candidates) is not bool:
            raise p.ProtocolError("invalid candidate policy")
        if self.allow_loopback_candidates and not all(
            ipaddress.IPv4Address(host).is_loopback for host in (self.tcp_host, self.udp_host)
        ):
            raise p.ProtocolError("loopback candidates require loopback-only listeners")
        if not isinstance(self.limits, Limits):
            raise p.ProtocolError("invalid source limits")
        p.integer(self.metrics_interval, 5, 300)
        validate_metrics_path(self.metrics_path)
        if not isinstance(self.tls_cert, str) or not isinstance(self.tls_key, str):
            raise p.ProtocolError("invalid TLS paths")
        if self.public_hostname:
            from .operations import validate_hostname
            try:
                validate_hostname(self.public_hostname)
            except ValueError as exc:
                raise p.ProtocolError("invalid public hostname") from exc


def load_config(path: Path) -> Config:
    if path.is_symlink() or not path.is_file():
        raise p.ProtocolError("invalid configuration file")
    with path.open("rb") as handle:
        if os.name == "posix" and os.fstat(handle.fileno()).st_mode & 0o022:
            raise p.ProtocolError("configuration must not be group/world writable")
        data = handle.read(65537)
    return load_config_data(data)


def load_config_data(data: bytes, *, base_dir: Path | None = None,
                     certificate: Path | None = None,
                     private_key: Path | None = None) -> Config:
    """Parse and validate configuration bytes through the daemon's canonical path.

    Optional TLS overrides support validation of staged identity files without
    rewriting the persisted configuration.
    """
    obj = p.parse_object(data, 65536)
    required = {"provider_id", "enrolled_pbxs", "tcp_host", "tcp_port",
                "udp_host", "udp_port", "allow_loopback_candidates", "tls_cert", "tls_key"}
    optional = {"limits", "metrics_path", "metrics_interval", "public_hostname"}
    if not required <= set(obj) or set(obj) - required - optional:
        raise p.ProtocolError("unexpected configuration fields")
    if "limits" in obj:
        limits = obj["limits"]
        if not isinstance(limits, dict) or set(limits) - {
                "source_connections", "source_pending", "source_auth_rate", "source_auth_burst"}:
            raise p.ProtocolError("invalid source limits")
        try:
            obj["limits"] = Limits(**limits)
        except TypeError as exc:
            raise p.ProtocolError("invalid source limits") from exc
    if base_dir is not None:
        for field in ("tls_cert", "tls_key"):
            candidate = Path(obj[field])
            if not candidate.is_absolute():
                obj[field] = str(base_dir / candidate)
    if certificate is not None:
        obj["tls_cert"] = str(certificate)
    if private_key is not None:
        obj["tls_key"] = str(private_key)
    cfg = Config(**obj)
    for path in (Path(cfg.tls_cert), Path(cfg.tls_key)):
        if not path.is_absolute() or path.is_symlink() or not path.is_file():
            raise p.ProtocolError("TLS identity paths must be regular files at absolute paths")
    if os.name == "posix" and Path(cfg.tls_key).stat().st_mode & 0o027:
        raise p.ProtocolError("TLS private key permissions are unsafe")
    return cfg


def validate_config_data(data: bytes, *, base_dir: Path | None = None,
                         certificate: Path | None = None,
                         private_key: Path | None = None) -> Config:
    """Canonical structural and TLS validation for persisted or staged config."""
    cfg = load_config_data(data, base_dir=base_dir, certificate=certificate,
                           private_key=private_key)
    tls_context(cfg)
    return cfg


def tls_context(cfg: Config) -> ssl.SSLContext:
    with Path(cfg.tls_cert).open("rb") as certificate:
        encoded = certificate.read(1024 * 1024 + 1)
    if len(encoded) > 1024 * 1024:
        raise p.ProtocolError("TLS certificate chain too large")
    try:
        leaf = x509.load_pem_x509_certificates(encoded)[0]
        current = datetime.now(timezone.utc)
        before = getattr(leaf, "not_valid_before_utc", None)
        after = getattr(leaf, "not_valid_after_utc", None)
        if before is None:
            before = leaf.not_valid_before.replace(tzinfo=timezone.utc)
        if after is None:
            after = leaf.not_valid_after.replace(tzinfo=timezone.utc)
        if not before <= current < after:
            raise p.ProtocolError("TLS leaf certificate is not currently valid")
        if cfg.public_hostname:
            from cryptography.x509.oid import ExtensionOID
            try:
                names = leaf.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME).value.get_values_for_type(x509.DNSName)
            except x509.ExtensionNotFound as exc:
                raise p.ProtocolError("TLS certificate has no DNS subjectAltName") from exc
            host = cfg.public_hostname.lower().rstrip(".")
            if not any((name.lower() == host or
                        (name.startswith("*.") and host.endswith(name[1:].lower())
                         and host.count(".") == name.count("."))) for name in names):
                raise p.ProtocolError("TLS certificate does not cover configured hostname")
    except (ValueError, IndexError) as exc:
        raise p.ProtocolError("invalid TLS certificate chain") from exc
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.options |= getattr(ssl, "OP_NO_RENEGOTIATION", 0) | ssl.OP_NO_TICKET
    if hasattr(context, "num_tickets"):
        context.num_tickets = 0
    context.load_cert_chain(cfg.tls_cert, cfg.tls_key)
    return context


def config_generation(cfg: Config) -> str:
    """Fingerprint effective config and certificate bytes for reload acknowledgements."""
    canonical = {
        "provider_id": cfg.provider_id, "enrolled_pbxs": cfg.enrolled_pbxs,
        "tcp_host": cfg.tcp_host, "tcp_port": cfg.tcp_port,
        "udp_host": cfg.udp_host, "udp_port": cfg.udp_port,
        "allow_loopback_candidates": cfg.allow_loopback_candidates,
        "tls_cert": cfg.tls_cert, "tls_key": cfg.tls_key,
        "limits": cfg.limits.__dict__, "metrics_path": cfg.metrics_path,
        "metrics_interval": cfg.metrics_interval, "public_hostname": cfg.public_hostname,
    }
    digest = hashlib.sha256(json.dumps(canonical, sort_keys=True, separators=(",", ":")).encode())
    with Path(cfg.tls_cert).open("rb") as certificate:
        for chunk in iter(lambda: certificate.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()



class ReloadableTLS:
    """New handshakes select a fully validated replacement TLS context."""
    def __init__(self, initial: ssl.SSLContext) -> None:
        self.listener = initial
        self.current = initial
        initial.sni_callback = self._select

    def _select(self, ssl_object, _server_name, _initial_context) -> None:
        ssl_object.context = self.current

    def replace(self, candidate: ssl.SSLContext) -> None:
        self.current = candidate


@dataclass(eq=False)
class Channel:
    ws: web.WebSocketResponse
    queue: asyncio.Queue = field(default_factory=lambda: asyncio.Queue(MAX_QUEUE))
    closed: bool = False
    writer: asyncio.Task | None = None
    valid: Callable[[], bool] | None = None
    close_task: asyncio.Task | None = None
    challenge: str = ""

    def start(self) -> None:
        self.writer = asyncio.create_task(self._write())

    def offer(self, message: dict | bytes) -> bool:
        if self.closed or self.ws.closed:
            return False
        try:
            self.queue.put_nowait(message)
            return True
        except asyncio.QueueFull:
            return False

    async def _write(self) -> None:
        try:
            while not self.closed:
                message = await self.queue.get()
                if self.valid is not None and not self.valid():
                    self.close()
                    break
                if (isinstance(message, dict) and message.get("type") == "candidate"
                        and time.time() >= message["expires_at"]):
                    continue
                if isinstance(message, bytes):
                    await asyncio.wait_for(self.ws.send_bytes(message), 5)
                else:
                    await asyncio.wait_for(self.ws.send_json(message), 5)
        except (TimeoutError, ConnectionError, RuntimeError, OSError):
            self.close()
        except asyncio.CancelledError:
            raise

    def close(self) -> None:
        if self.closed:
            return
        self.closed = True
        if self.writer and self.writer is not asyncio.current_task():
            self.writer.cancel()
        # Do not retain or attempt to deliver queued data after fencing.
        while not self.queue.empty():
            try:
                self.queue.get_nowait()
            except asyncio.QueueEmpty:
                break
        self.close_task = asyncio.create_task(self.ws.close(code=1008, message=b"transport closed"))

    async def finish(self) -> None:
        self.close()
        tasks = [t for t in (self.writer, self.close_task) if t and t is not asyncio.current_task()]
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)


@dataclass(eq=False)
class RegisteredBinding:
    message: dict
    deadline: float
    revoked: bool = False
    retire_at: float = 0.0
    attempts: Bucket = field(default_factory=lambda: Bucket(1, 3))

    def live(self) -> bool:
        return not self.revoked and time.monotonic() < self.deadline


@dataclass(eq=False)
class Attempt:
    pbx_id: str
    binding_id: str
    attempt_id: str
    workstation_key: str
    request: dict
    requested_modes: tuple[str, ...]
    workstation: Channel
    pbx: Channel
    deadline: float
    registration: RegisteredBinding
    grant: dict | None = None
    data: dict[str, Channel] = field(default_factory=dict)
    byte_limits: dict[str, Bucket] = field(default_factory=lambda: {
        role: Bucket(RELAY_BYTES_PER_SECOND, RELAY_BYTES_PER_SECOND)
        for role in (ROLE_PBX, ROLE_WORKSTATION)})
    packet_limits: dict[str, Bucket] = field(default_factory=lambda: {
        role: Bucket(RELAY_PACKETS_PER_SECOND, RELAY_PACKETS_PER_SECOND)
        for role in (ROLE_PBX, ROLE_WORKSTATION)})
    discovery_limits: dict[str, Bucket] = field(default_factory=lambda: {
        role: Bucket(2, 4) for role in (ROLE_PBX, ROLE_WORKSTATION)})
    nonces: dict[str, deque] = field(default_factory=lambda: {
        role: deque(maxlen=MAX_DISCOVERY_NONCES) for role in (ROLE_PBX, ROLE_WORKSTATION)})
    candidates: dict[str, tuple[str, int, float]] = field(default_factory=dict)
    ended: bool = False
    strikes: dict[str, int] = field(default_factory=lambda: {ROLE_PBX: 0, ROLE_WORKSTATION: 0})


class Observer(asyncio.DatagramProtocol):
    def __init__(self, service: "Rendezvous") -> None:
        self.service = service

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        # No UDP replies: no reflection or amplification to spoofed sources.
        self.service.observe(data, addr)

    def error_received(self, _exc: Exception) -> None:
        self.service.telemetry.count("udp_socket_errors")


class Rendezvous:
    def __init__(self, config: Config) -> None:
        self.cfg = config
        self.active_generation = config_generation(config)
        self.keys = {name: p.public_key(key) for name, key in config.enrolled_pbxs.items()}
        self.pbx: dict[str, Channel] = {}
        self.attempts: dict[tuple[str, str], Attempt] = {}
        self.bindings: dict[tuple[str, str], Attempt] = {}
        self.registrations: dict[tuple[str, str], RegisteredBinding] = {}
        self.pbx_request_rates: dict[str, Bucket] = {}
        self.pbx_relay_rates: dict[str, tuple[Bucket, Bucket]] = {}
        self.recent: dict[tuple[str, str], float] = {}
        self.channels: set[Channel] = set()
        self.sources = SourceGuard(config.limits, max_active=MAX_CONNECTIONS)
        self.leases: dict[web.WebSocketResponse, ConnectionLease] = {}
        self.udp_sources = UdpGuard()
        self.telemetry = Telemetry()
        self.metrics_task: asyncio.Task | None = None
        self.global_relay_bytes = Bucket(GLOBAL_RELAY_BYTES_PER_SECOND, GLOBAL_RELAY_BYTES_PER_SECOND)
        self.global_relay_packets = Bucket(GLOBAL_RELAY_PACKETS_PER_SECOND, GLOBAL_RELAY_PACKETS_PER_SECOND)
        self.auth_rate = Bucket(40, 80)
        self.control_rate = Bucket(400, 800)
        self.udp_rate = Bucket(200, 400)
        self.sweeper: asyncio.Task | None = None
        self.udp_transport: asyncio.DatagramTransport | None = None

    @property
    def open_connections(self) -> int:
        return self.sources.active

    def snapshot(self) -> dict:
        return self.telemetry.snapshot(
            connections=self.open_connections, unauthenticated=self.sources.pending,
            registered_pbxs=len(self.pbx),
            registered_bindings=sum(r.live() for r in self.registrations.values()),
            pending_attempts=sum(a.grant is None for a in self.attempts.values()),
            active_attempts=sum(a.grant is not None for a in self.attempts.values()),
            relays=sum(len(a.data) == 2 for a in self.attempts.values()),
            tracked_tcp_sources=len(self.sources.sources),
            tracked_udp_sources=len(self.udp_sources.sources),
        )

    async def _metrics(self) -> None:
        while True:
            snapshot = self.snapshot()
            LOG.info("aggregate operational metrics %s", json.dumps(snapshot, separators=(",", ":")))
            if self.cfg.metrics_path:
                try:
                    await asyncio.to_thread(write_metrics, self.cfg.metrics_path, snapshot)
                except (OSError, p.ProtocolError):
                    self.telemetry.count("metrics_write_failed")
                    LOG.warning("Local metrics write failed.")
            await asyncio.sleep(self.cfg.metrics_interval)

    def app(self) -> web.Application:
        app = web.Application(client_max_size=p.MAX_CONTROL_BYTES)
        app.router.add_get("/healthz", self.health)
        app.router.add_get("/v1/control", self.control)
        app.router.add_get("/v1/data", self.data)
        app.on_startup.append(self.start)
        app.on_shutdown.append(self.shutdown)
        app.on_cleanup.append(self.stop)
        return app

    async def start(self, _app: web.Application) -> None:
        transport, _ = await asyncio.get_running_loop().create_datagram_endpoint(
            lambda: Observer(self), local_addr=(self.cfg.udp_host, self.cfg.udp_port),
            family=socket.AF_INET,
        )
        self.udp_transport = transport
        self.sweeper = asyncio.create_task(self._sweep())
        self.metrics_task = asyncio.create_task(self._metrics())

    async def shutdown(self, _app: web.Application) -> None:
        for attempt in list(self.attempts.values()):
            self.end(attempt, "server-stopping")
        authenticated = {c.ws for c in self.channels}
        await asyncio.gather(*(c.finish() for c in list(self.channels)),
                             *(ws.close(code=1001, message=b"service stopping")
                               for ws in list(self.leases) if ws not in authenticated),
                             return_exceptions=True)

    async def stop(self, _app: web.Application) -> None:
        if self.udp_transport:
            self.udp_transport.close()
        if self.sweeper:
            self.sweeper.cancel()
            await asyncio.gather(self.sweeper, return_exceptions=True)
        if self.metrics_task:
            self.metrics_task.cancel()
            await asyncio.gather(self.metrics_task, return_exceptions=True)
        await self.shutdown(_app)

    async def health(self, request: web.Request) -> web.Response:
        if not request.secure:
            raise web.HTTPForbidden(text="TLS required")
        healthy = (self.udp_transport is not None and not self.udp_transport.is_closing()
                   and self.sweeper is not None and not self.sweeper.done())
        return web.json_response({"status": "ok" if healthy else "unavailable",
                                  "protocol": p.PROTOCOL,
                                  "generation": self.active_generation},
                                 status=200 if healthy else 503)

    async def _sweep(self) -> None:
        while True:
            await asyncio.sleep(0.25)
            self.prune()

    def prune(self) -> None:
        now = time.monotonic()
        self.sources.prune()
        self.udp_sources.prune()
        for key, registration in list(self.registrations.items()):
            if not registration.live():
                active = self.bindings.get(key)
                if active is not None:
                    self.end(active, "binding-expired")
                if registration.retire_at <= now:
                    self.registrations.pop(key, None)
        for key, deadline in list(self.recent.items()):
            if deadline <= now and key not in self.attempts:
                self.recent.pop(key, None)
        for attempt in list(self.attempts.values()):
            if not self.live(attempt):
                self.end(attempt, "expired")
            else:
                for role, (_, _, deadline) in list(attempt.candidates.items()):
                    if deadline <= now:
                        attempt.candidates.pop(role, None)

    def live(self, attempt: Attempt, authorised: bool = False) -> bool:
        return (not attempt.ended and time.monotonic() < attempt.deadline
                and not attempt.pbx.closed and not attempt.workstation.closed
                and self.pbx.get(attempt.pbx_id) is attempt.pbx
                and self.registrations.get((attempt.pbx_id, attempt.binding_id)) is attempt.registration
                and attempt.registration.live()
                and (not authorised or attempt.grant is not None))

    def end(self, attempt: Attempt, reason: str) -> None:
        if attempt.ended:
            return
        attempt.ended = True
        self.telemetry.count("ended_" + reason.replace("-", "_"))
        key = (attempt.pbx_id, attempt.attempt_id)
        self.attempts.pop(key, None)
        self.recent[key] = time.monotonic() + RECENT_ATTEMPT_TTL
        if self.bindings.get((attempt.pbx_id, attempt.binding_id)) is attempt:
            self.bindings.pop((attempt.pbx_id, attempt.binding_id), None)
        for channel in list(attempt.data.values()):
            channel.close()
        attempt.data.clear()
        attempt.candidates.clear()
        if not attempt.pbx.offer({"type": "ended", "attempt_id": attempt.attempt_id, "reason": reason}):
            attempt.pbx.close()
        # Closing the workstation control channel fences the attempt even if the
        # terminal notification cannot be delivered. PBX authority is separate.
        attempt.workstation.close()

    def _fresh(self, value: object) -> int:
        issued = p.integer(value, 1)
        if abs(int(time.time()) - issued) > MAX_REPLAY_CLOCK_SKEW:
            raise p.ProtocolError("message timestamp outside freshness window")
        return issued

    async def _websocket(self, request: web.Request, max_size: int) -> web.WebSocketResponse:
        if not request.secure:
            raise web.HTTPForbidden(text="TLS required")
        peer = request.transport.get_extra_info("peername") if request.transport else None
        try:
            ip = str(ipaddress.IPv4Address(peer[0])) if peer else None
        except (ValueError, IndexError):
            ip = None
        lease = self.sources.begin(ip) if ip else None
        if lease is not None and not self.auth_rate.take():
            lease.close()
            lease = None
        if lease is None:
            self.telemetry.count("ingress_rejected")
            raise web.HTTPServiceUnavailable(text="transport busy")
        ws = web.WebSocketResponse(heartbeat=15, timeout=3, max_msg_size=max_size, compress=False, autoping=True)
        try:
            await ws.prepare(request)
            self.leases[ws] = lease
            self.telemetry.count("websocket_upgraded")
            return ws
        except BaseException:
            lease.close()
            raise

    async def _challenge(self, ws: web.WebSocketResponse) -> tuple[str, dict]:
        challenge = p.b64_encode(secrets.token_bytes(16))
        await asyncio.wait_for(ws.send_json({"type": "challenge", "protocol": p.PROTOCOL,
                                             "provider_id": self.cfg.provider_id,
                                             "challenge": challenge, "expires_in": int(AUTH_TIMEOUT)}),
                               AUTH_TIMEOUT)
        message = await ws.receive(timeout=AUTH_TIMEOUT)
        if message.type != WSMsgType.TEXT:
            raise p.ProtocolError("authentication required")
        return challenge, p.parse_object(message.data)

    async def _reject(self, ws: web.WebSocketResponse) -> None:
        try:
            if not ws.closed:
                await asyncio.wait_for(ws.send_json({"type": "error", "reason": "denied"}), 1)
        except (TimeoutError, ConnectionError, RuntimeError, OSError):
            pass
        finally:
            await ws.close(code=1008, message=b"denied")

    def _channel(self, ws: web.WebSocketResponse) -> Channel:
        self.leases[ws].authenticated()
        chan = Channel(ws)
        self.channels.add(chan)
        chan.start()
        return chan

    async def _finish(self, ws: web.WebSocketResponse, chan: Channel | None) -> None:
        try:
            if chan:
                await chan.finish()
                self.channels.discard(chan)
            else:
                await ws.close()
        finally:
            lease = self.leases.pop(ws, None)
            if lease:
                lease.close()

    def _authenticate_control(self, auth: dict, challenge: str) -> tuple[str, str]:
        p.common(auth, self.cfg.provider_id, "auth")
        role = auth.get("role")
        if role not in (ROLE_PBX, ROLE_WORKSTATION):
            raise p.ProtocolError("invalid role")
        p.exact(auth, p.AUTH_PBX if role == ROLE_PBX else p.AUTH_WORKSTATION)
        pbx_id = p.identity(auth["pbx_id"])
        if pbx_id not in self.keys or auth["challenge"] != challenge:
            raise p.ProtocolError("unknown PBX or stale challenge")
        self._fresh(auth["issued_at"])
        if role == ROLE_PBX:
            p.verify(auth, self.keys[pbx_id])
        else:
            p.random_id(auth["binding_id"])
            p.random_id(auth["attempt_id"])
            requested = p.modes(auth["modes"])
            registration = self.registrations.get((pbx_id, auth["binding_id"]))
            if (registration is None or not registration.live()
                    or p.integer(auth["generation"], 1) != registration.message["generation"]
                    or auth["workstation_key"] != registration.message["workstation_key"]
                    or not set(requested) <= set(registration.message["modes"])):
                raise p.ProtocolError("unknown or ineligible binding")
            p.verify(auth, p.public_key(registration.message["workstation_key"]))
        return role, pbx_id

    async def control(self, request: web.Request) -> web.WebSocketResponse:
        ws = await self._websocket(request, p.MAX_CONTROL_BYTES)
        chan = None
        role = pbx_id = None
        attempt = None
        try:
            challenge, auth = await self._challenge(ws)
            role, pbx_id = self._authenticate_control(auth, challenge)
            if role == ROLE_PBX:
                if pbx_id in self.pbx:
                    raise p.ProtocolError("duplicate PBX control")
                chan = self._channel(ws)
                chan.challenge = challenge
                self.pbx[pbx_id] = chan
                self.pbx_request_rates[pbx_id] = Bucket(2, 8)
                self.pbx_relay_rates[pbx_id] = (Bucket(PBX_RELAY_BYTES_PER_SECOND, PBX_RELAY_BYTES_PER_SECOND),
                                                Bucket(PBX_RELAY_PACKETS_PER_SECOND, PBX_RELAY_PACKETS_PER_SECOND))
                self.telemetry.count("pbx_registered")
                if not chan.offer({"type": "registered", "protocol": p.PROTOCOL}):
                    raise p.ProtocolError("control unavailable")
            else:
                self.prune()
                pbx = self.pbx.get(pbx_id)
                key = (pbx_id, auth["attempt_id"])
                binding = (pbx_id, auth["binding_id"])
                registration = self.registrations.get(binding)
                if (registration is None or not registration.live()
                        or pbx is None or pbx.closed or key in self.attempts or key in self.recent
                        or binding in self.bindings or len(self.attempts) >= MAX_ATTEMPTS
                        or len(self.recent) >= MAX_RECENT_ATTEMPTS
                        or sum(a.pbx_id == pbx_id for a in self.attempts.values()) >= MAX_ATTEMPTS_PER_PBX
                        or sum(a.pbx_id == pbx_id and a.grant is None for a in self.attempts.values()) >= MAX_PENDING_PER_PBX
                        or not registration.attempts.take()
                        or not self.pbx_request_rates[pbx_id].take()):
                    raise p.ProtocolError("attempt unavailable")
                chan = self._channel(ws)
                attempt = Attempt(pbx_id, auth["binding_id"], auth["attempt_id"],
                                  auth["workstation_key"], auth, p.modes(auth["modes"]),
                                  chan, pbx, time.monotonic() + PENDING_TIMEOUT, registration)
                self.telemetry.count("attempt_created")
                self.attempts[key] = attempt
                self.bindings[binding] = attempt
                self.recent[key] = time.monotonic() + RECENT_ATTEMPT_TTL
                if not (pbx.offer({"type": "attempt", "request": auth})
                        and chan.offer({"type": "pending", "attempt_id": attempt.attempt_id})):
                    self.end(attempt, "control-unavailable")
                    raise p.ProtocolError("attempt unavailable")

            rate = Bucket(20, 40)
            async for message in ws:
                if message.type != WSMsgType.TEXT or chan.closed:
                    break
                if not rate.take() or not self.control_rate.take():
                    self.telemetry.count("control_rate_limited")
                    break
                obj = p.parse_object(message.data)
                if role == ROLE_PBX:
                    self._pbx_message(pbx_id, chan, obj)
                else:
                    if obj != {"type": "cancel", "attempt_id": attempt.attempt_id}:
                        raise p.ProtocolError("unexpected workstation control")
                    self.end(attempt, "cancelled")
                    break
        except (p.ProtocolError, TimeoutError, ConnectionError, RuntimeError, OSError):
            self.telemetry.count("control_denied")
            if chan is None:
                await self._reject(ws)
        finally:
            if role == ROLE_PBX and chan is not None and self.pbx.get(pbx_id) is chan:
                self._drop_pbx(pbx_id, "pbx-disconnected")
            elif attempt is not None:
                self.end(attempt, "workstation-disconnected")
            await self._finish(ws, chan)
        return ws

    def _drop_pbx(self, pbx_id: str, reason: str) -> None:
        channel = self.pbx.pop(pbx_id, None)
        for attempt in list(self.attempts.values()):
            if attempt.pbx_id == pbx_id:
                self.end(attempt, reason)
        for key in list(self.registrations):
            if key[0] == pbx_id:
                self.registrations.pop(key, None)
        self.pbx_request_rates.pop(pbx_id, None)
        self.pbx_relay_rates.pop(pbx_id, None)
        if channel is not None:
            channel.close()

    def _binding_message(self, pbx_id: str, channel: Channel, obj: dict) -> None:
        kind = obj.get("type")
        p.exact(obj, p.BINDING if kind == "binding" else p.UNBIND)
        p.common(obj, self.cfg.provider_id, kind)
        if obj["pbx_id"] != pbx_id or obj["challenge"] != channel.challenge:
            raise p.ProtocolError("registration control binding mismatch")
        binding_id = p.random_id(obj["binding_id"])
        generation = p.integer(obj["generation"], 1)
        issued = self._fresh(obj["issued_at"])
        p.verify(obj, self.keys[pbx_id])
        self.prune()
        key = (pbx_id, binding_id)
        existing = self.registrations.get(key)
        if existing is None and (
                len(self.registrations) >= MAX_REGISTERED_BINDINGS
                or sum(k[0] == pbx_id for k in self.registrations) >= MAX_BINDINGS_PER_PBX):
            self.telemetry.count("binding_capacity_rejected")
            if not channel.offer({"type": "binding-denied", "binding_id": binding_id, "reason": "capacity"}):
                channel.close()
            return
        if existing is not None and generation < existing.message["generation"]:
            raise p.ProtocolError("registration generation rollback")
        mono = time.monotonic()
        if kind == "unbind":
            # An authenticated revoke always fences transport, even if the
            # registration expired or was never delivered.
            if existing is not None and issued < existing.message["issued_at"]:
                raise p.ProtocolError("stale unbind")
            active = self.bindings.get(key)
            if active is not None:
                self.end(active, "binding-revoked")
            self.registrations[key] = RegisteredBinding(
                obj, mono, revoked=True, retire_at=mono + p.MAX_BINDING_SECONDS)
            self.telemetry.count("binding_revoked")
            if not channel.offer({"type": "binding-removed", "binding_id": binding_id,
                                  "generation": generation}):
                channel.close()
            return
        p.public_key(obj["workstation_key"])
        if obj["workstation_key"] in self.cfg.enrolled_pbxs.values():
            raise p.ProtocolError("workstation cannot reuse a PBX signing key")
        p.modes(obj["modes"])
        expires = p.integer(obj["expires_at"], 1)
        now = time.time()
        if (not issued < expires <= issued + p.MAX_BINDING_SECONDS
                or not now < expires <= now + p.MAX_BINDING_SECONDS):
            raise p.ProtocolError("invalid binding lifetime")
        deadline = mono + (expires - now)
        if existing is not None and generation == existing.message["generation"]:
            if (existing.revoked
                    or obj["workstation_key"] != existing.message["workstation_key"]
                    or obj["modes"] != existing.message["modes"]):
                raise p.ProtocolError("revoked or changed registration requires a new generation")
            if obj != existing.message:
                if issued <= existing.message["issued_at"] or expires <= existing.message["expires_at"]:
                    raise p.ProtocolError("stale registration renewal")
                existing.message = obj
                existing.deadline = deadline
                existing.retire_at = deadline + p.MAX_BINDING_SECONDS
                self.telemetry.count("binding_renewed")
            # Identical fresh registration is idempotent and cannot extend expiry.
        else:
            if existing is not None and issued < existing.message["issued_at"]:
                raise p.ProtocolError("stale registration generation")
            active = self.bindings.get(key)
            if active is not None:
                self.end(active, "binding-generation-changed")
            self.registrations[key] = RegisteredBinding(
                obj, deadline, retire_at=deadline + p.MAX_BINDING_SECONDS)
            self.telemetry.count("binding_registered")
        if not channel.offer({"type": "binding-registered", "binding_id": binding_id,
                              "generation": generation}):
            channel.close()

    def apply_config(self, candidate: Config, tls: ReloadableTLS, context: ssl.SSLContext) -> None:
        """Apply only validated TLS/enrolment changes, with exact identity fencing."""
        immutable = ("provider_id", "tcp_host", "tcp_port", "udp_host", "udp_port",
                     "allow_loopback_candidates", "limits", "metrics_path", "metrics_interval",
                     "public_hostname")
        if any(getattr(candidate, field) != getattr(self.cfg, field) for field in immutable):
            raise p.ProtocolError("listener, policy or limits changes require restart")
        replacement_keys = {name: p.public_key(key) for name, key in candidate.enrolled_pbxs.items()}
        changed = {name for name, key in self.cfg.enrolled_pbxs.items()
                   if candidate.enrolled_pbxs.get(name) != key}
        new_values = set(candidate.enrolled_pbxs.values())
        if any(reg.live() and name not in changed and reg.message.get("workstation_key") in new_values
               for (name, _), reg in self.registrations.items()):
            raise p.ProtocolError("enrolment would reuse a workstation signing key")
        # No awaits during mutation: existing connection handlers cannot race
        # the removal of changed keys, registrations and transport attempts.
        self.cfg = candidate
        self.active_generation = config_generation(candidate)
        self.keys = replacement_keys
        tls.replace(context)
        for name in changed:
            self._drop_pbx(name, "pbx-enrolment-changed")
        self.telemetry.count("reload_succeeded")

    def _pbx_message(self, pbx_id: str, chan: Channel, obj: dict) -> None:
        if self.pbx.get(pbx_id) is not chan or chan.closed:
            return
        if obj.get("type") in ("binding", "unbind"):
            self._binding_message(pbx_id, chan, obj)
            return
        attempt_id = p.random_id(obj.get("attempt_id"))
        attempt = self.attempts.get((pbx_id, attempt_id))
        if attempt is None or attempt.pbx is not chan or not self.live(attempt):
            # A late broker response cannot revive an expired/cancelled attempt.
            return
        if obj.get("type") in ("deny", "cancel"):
            p.exact(obj, {"type", "attempt_id"})
            self.end(attempt, "pbx-denied" if obj["type"] == "deny" else "pbx-cancelled")
            return
        p.exact(obj, p.GRANT)
        p.common(obj, self.cfg.provider_id, "grant")
        if (obj["pbx_id"] != pbx_id or obj["binding_id"] != attempt.binding_id
                or obj["workstation_key"] != attempt.workstation_key
                or obj["request_challenge"] != attempt.request["challenge"]):
            raise p.ProtocolError("grant binding mismatch")
        selected = p.modes(obj["modes"])
        if (len(selected) != 1 or not set(selected) <= set(attempt.requested_modes)
                or not set(selected) <= set(attempt.registration.message["modes"])):
            raise p.ProtocolError("grant must select one requested transport")
        generation = p.integer(obj["generation"], 1)
        issued = self._fresh(obj["issued_at"])
        expires = p.integer(obj["expires_at"], 1)
        now = time.time()
        if (generation != attempt.registration.message["generation"]
                or expires > attempt.registration.message["expires_at"]
                or not issued < expires <= issued + p.MAX_GRANT_SECONDS
                or not now < expires <= now + p.MAX_GRANT_SECONDS):
            raise p.ProtocolError("invalid grant lifetime")
        p.verify(obj, self.keys[pbx_id])
        if attempt.grant and (
            generation != attempt.grant["generation"] or obj["modes"] != attempt.grant["modes"]
            or issued <= attempt.grant["issued_at"] or expires <= attempt.grant["expires_at"]
        ):
            raise p.ProtocolError("stale or changed renewal")
        self.telemetry.count("grant_renewed" if attempt.grant else "grant_issued")
        attempt.grant = obj
        attempt.deadline = time.monotonic() + (expires - now)
        if not attempt.workstation.offer({"type": "authorised", "grant": obj}):
            self.end(attempt, "control-unavailable")

    def _bound(self, obj: dict, role: str, mode: str) -> Attempt:
        pbx_id = p.identity(obj.get("pbx_id"))
        attempt_id = p.random_id(obj.get("attempt_id"))
        attempt = self.attempts.get((pbx_id, attempt_id))
        if (attempt is None or not self.live(attempt, authorised=True)
                or obj.get("binding_id") != attempt.binding_id
                or p.integer(obj.get("generation"), 1) != attempt.grant["generation"]
                or mode not in attempt.grant["modes"]):
            raise p.ProtocolError("invalid or expired transport binding")
        if role not in (ROLE_PBX, ROLE_WORKSTATION):
            raise p.ProtocolError("invalid role")
        p.verify(obj, self.keys[pbx_id] if role == ROLE_PBX else p.public_key(attempt.workstation_key))
        return attempt

    async def data(self, request: web.Request) -> web.WebSocketResponse:
        ws = await self._websocket(request, p.MAX_CONTROL_BYTES)
        chan = None
        attempt = None
        role = None
        try:
            challenge, auth = await self._challenge(ws)
            p.exact(auth, p.DATA_AUTH)
            p.common(auth, self.cfg.provider_id, "data-auth")
            self._fresh(auth["issued_at"])
            if auth["challenge"] != challenge:
                raise p.ProtocolError("stale data challenge")
            role = auth["role"]
            candidate = self._bound(auth, role, "relay")
            if role in candidate.data:
                raise p.ProtocolError("duplicate data channel")
            attempt = candidate
            chan = self._channel(ws)
            attempt.data[role] = chan
            chan.valid = lambda: self.live(attempt, authorised=True)
            if not chan.offer({"type": "data-ready", "attempt_id": attempt.attempt_id}):
                raise p.ProtocolError("channel unavailable")
            if len(attempt.data) == 2:
                self.telemetry.count("relay_established")
                for peer in attempt.data.values():
                    if not peer.offer({"type": "relay-ready", "attempt_id": attempt.attempt_id}):
                        self.end(attempt, "data-unavailable")
                        break
            opposite = ROLE_WORKSTATION if role == ROLE_PBX else ROLE_PBX
            async for message in ws:
                if not self.live(attempt, authorised=True) or chan.closed:
                    break
                if message.type != WSMsgType.BINARY:
                    break
                payload = message.data
                if not 1 <= len(payload) <= p.MAX_DATAGRAM_BYTES:
                    self.telemetry.count("relay_invalid_frame")
                    break
                if not (attempt.packet_limits[role].take() and attempt.byte_limits[role].take(len(payload))):
                    self.telemetry.count("relay_sender_rate_dropped")
                    attempt.strikes[role] += 1
                    if attempt.strikes[role] >= 128:
                        self.end(attempt, "relay-abuse")
                        break
                    await asyncio.sleep(0)
                    continue
                attempt.strikes[role] = 0
                pbx_bytes, pbx_packets = self.pbx_relay_rates[attempt.pbx_id]
                if not (pbx_packets.take() and pbx_bytes.take(len(payload))
                        and self.global_relay_packets.take() and self.global_relay_bytes.take(len(payload))):
                    self.telemetry.count("relay_aggregate_rate_dropped")
                    await asyncio.sleep(0)
                    continue
                peer = attempt.data.get(opposite)
                if peer is not None and peer.offer(payload):
                    self.telemetry.count("relay_datagrams_enqueued")
                    self.telemetry.count("relay_bytes_enqueued", len(payload))
                else:
                    self.telemetry.count("relay_buffer_dropped")
                await asyncio.sleep(0)
        except (p.ProtocolError, TimeoutError, ConnectionError, RuntimeError, OSError):
            self.telemetry.count("data_denied")
            if chan is None:
                await self._reject(ws)
        finally:
            if attempt is not None and chan is not None:
                self.end(attempt, "data-disconnected")
            await self._finish(ws, chan)
        return ws

    def observe(self, data: bytes, addr: tuple[str, int]) -> None:
        if len(data) > 2048:
            self.telemetry.count("udp_rate_or_size_dropped")
            return
        try:
            source = ipaddress.IPv4Address(addr[0])
            if (source.is_multicast or source.is_unspecified or source.is_reserved
                    or (not source.is_global and not (
                        self.cfg.allow_loopback_candidates and source.is_loopback))):
                self.telemetry.count("udp_invalid_source")
                return
            if not self.udp_sources.allow(str(source)):
                self.telemetry.count("udp_source_rate_dropped")
                return
            if not self.udp_rate.take():
                self.telemetry.count("udp_rate_or_size_dropped")
                return
            p.integer(addr[1], 1, 65535)
            obj = p.parse_object(data, 2048)
            p.exact(obj, p.DISCOVER)
            p.common(obj, self.cfg.provider_id, "discover")
            self._fresh(obj["issued_at"])
            role = obj["role"]
            nonce = p.random_id(obj["nonce"])
            attempt = self._bound(obj, role, "direct")
            if not attempt.discovery_limits[role].take() or nonce in attempt.nonces[role]:
                self.telemetry.count("udp_replay_or_rate_dropped")
                return
            self.telemetry.count("candidate_observed")
            attempt.nonces[role].append(nonce)
            attempt.candidates[role] = (str(source), addr[1], time.monotonic() + CANDIDATE_TTL)
            observed = int(time.time())
            event = {"type": "candidate", "attempt_id": attempt.attempt_id,
                     "generation": attempt.grant["generation"], "role": role,
                     "address": str(source), "port": addr[1],
                     "observed_at": observed,
                     "expires_at": min(observed + CANDIDATE_TTL, attempt.grant["expires_at"])}
            if not (attempt.pbx.offer(event) and attempt.workstation.offer(event)):
                self.end(attempt, "control-unavailable")
        except (p.ProtocolError, ValueError, TypeError, KeyError):
            self.telemetry.count("udp_denied")
            # Unauthenticated UDP is silently discarded; never log addresses
            # or payloads, and never emit a UDP response.
            return


async def run_service(config_path: Path, cfg: Config, context: ssl.SSLContext) -> None:
    service = Rendezvous(cfg)
    tls = ReloadableTLS(context)
    runner = web.AppRunner(service.app(), access_log=None, shutdown_timeout=5,
                           keepalive_timeout=10, max_line_size=4096, max_field_size=4096,
                           max_headers=32, auto_decompress=False)
    loop = asyncio.get_running_loop()
    stop = asyncio.Event()
    reload_requested = asyncio.Event()
    signal_handlers = []

    async def reload_loop() -> None:
        while not stop.is_set():
            await reload_requested.wait()
            reload_requested.clear()
            try:
                def validate():
                    candidate = load_config(config_path)
                    return candidate, tls_context(candidate)
                candidate, replacement = await asyncio.to_thread(validate)
                if stop.is_set():
                    return
                service.apply_config(candidate, tls, replacement)
                LOG.info("TLS and enrolment reload accepted.")
            except (OSError, p.ProtocolError, ssl.SSLError):
                service.telemetry.count("reload_failed")
                LOG.warning("TLS and enrolment reload rejected; previous configuration retained.")

    task = None
    listener = None
    try:
        await runner.setup()
        assert runner.server is not None
        listener = await loop.create_server(runner.server, cfg.tcp_host, cfg.tcp_port,
                                            ssl=tls.listener, ssl_handshake_timeout=10,
                                            ssl_shutdown_timeout=3, backlog=128)
        for sig, action in ((signal.SIGTERM, stop.set), (signal.SIGINT, stop.set),
                            (signal.SIGHUP, reload_requested.set)):
            loop.add_signal_handler(sig, action)
            signal_handlers.append(sig)
        task = asyncio.create_task(reload_loop())
        LOG.info("Reference rendezvous service listening.")
        await stop.wait()
    finally:
        stop.set()
        for sig in signal_handlers:
            loop.remove_signal_handler(sig)
        if listener is not None:
            listener.close()
        if task:
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
        await runner.cleanup()
        if listener is not None:
            try:
                await asyncio.wait_for(listener.wait_closed(), 3)
            except TimeoutError:
                LOG.warning("Listener shutdown deadline reached.")


def main() -> None:
    parser = argparse.ArgumentParser(description="TELIPHONES rendezvous and opaque relay reference service")
    parser.add_argument("--config", required=True, type=Path)
    parser.add_argument("--check-config", action="store_true")
    args = parser.parse_args()
    try:
        cfg = load_config(args.config)
        context = tls_context(cfg)
    except (OSError, p.ProtocolError, ssl.SSLError):
        parser.exit(2, "Invalid configuration or TLS material. Check configuration and file permissions.\n")
    if args.check_config:
        print("Configuration and TLS material validated.")
        return
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    LOG.info("Starting reference rendezvous and relay service.")
    try:
        asyncio.run(run_service(args.config, cfg, context))
    except (OSError, p.ProtocolError, ssl.SSLError):
        parser.exit(1, "Unable to start rendezvous listeners. Check host configuration.\n")


if __name__ == "__main__":
    main()
