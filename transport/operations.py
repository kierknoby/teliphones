"""Secure local state, enrolment and lifecycle primitives for the operator CLI."""
from __future__ import annotations

from dataclasses import dataclass
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import stat
import tempfile
import threading
import time
from typing import Callable

_credential_threads = threading.RLock()


class StateLock:
    """Cross-process lock for the one-time credential ledger."""
    def __init__(self, path: Path):
        self.path = path.with_suffix(path.suffix + ".lock")
        self.fd: int | None = None

    def __enter__(self):
        import fcntl
        _credential_threads.acquire()
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.fd = os.open(self.path, os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0), 0o600)
        fcntl.flock(self.fd, fcntl.LOCK_EX)
        return self

    def __exit__(self, *_):
        import fcntl
        if self.fd is not None:
            fcntl.flock(self.fd, fcntl.LOCK_UN)
            os.close(self.fd)
        _credential_threads.release()

@dataclass(frozen=True)
class Layout:
    """Filesystem layout; root is injectable for isolated tests only."""
    root: Path = Path("/")

    def path(self, absolute: str) -> Path:
        return self.root / absolute.lstrip("/")

    @property
    def config(self) -> Path:
        return self.path("/etc/teliphones-rendezvous/config.json")

    @property
    def credentials(self) -> Path:
        return self.path("/var/lib/teliphones-rendezvous/admin.json")

    @property
    def backup_dir(self) -> Path:
        return self.path("/var/backups/teliphones-rendezvous")

    @property
    def releases(self) -> Path:
        return self.path("/opt/teliphones-rendezvous/releases")

    @property
    def ownership_manifest(self) -> Path:
        return self.path("/opt/teliphones-rendezvous/ownership.json")

    @property
    def current(self) -> Path:
        return self.release / "transport"

    @property
    def release(self) -> Path:
        return self.path("/opt/teliphones-rendezvous/current")

    @property
    def venv(self) -> Path:
        return self.release / "venv"

    @property
    def unit(self) -> Path:
        return self.path("/etc/systemd/system/teliphones-rendezvous.service")

    @property
    def bin(self) -> Path:
        return self.path("/usr/local/bin/teliphones-rendezvous")

    @property
    def cert_dir(self) -> Path:
        return self.path("/etc/teliphones-rendezvous/tls")


def atomic_write(path: Path, data: bytes, mode: int = 0o600) -> None:
    if path.is_symlink():
        raise ValueError(f"refusing to replace symlink: {path}")
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix="." + path.name + ".", dir=path.parent)
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, path)
        dirfd = os.open(path.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(dirfd)
        finally:
            os.close(dirfd)
    finally:
        try:
            os.unlink(tmp)
        except FileNotFoundError:
            pass


def load_json(path: Path, default: dict | None = None) -> dict:
    if not path.exists():
        if default is None:
            raise FileNotFoundError(path)
        return default.copy()
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"unsafe state file: {path}")
    info = path.stat()
    if info.st_mode & 0o077:
        raise PermissionError(f"state file permissions must be 0600 or stricter: {path}")
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError("state file must contain an object")
    return value


def load_service_config(path: Path) -> dict:
    """Load root-owned service config, allowing group-read but no unsafe access."""
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"unsafe service configuration file: {path}")
    info = path.stat()
    if info.st_mode & 0o027:
        raise PermissionError(f"service config must not be group-writable or accessible to others: {path}")
    # Administrative tools can be invoked with system Python even though
    # application dependencies exist only in the managed venv. Keep their
    # lightweight config reads independent from aiohttp/cryptography; commands
    # that activate or mutate config invoke the canonical venv validator.
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError("service configuration must contain an object")
    return value


def save_json(path: Path, value: dict) -> None:
    atomic_write(path, (json.dumps(value, sort_keys=True, indent=2) + "\n").encode(), 0o600)


def merge_credential_ledgers(current: dict, restored: dict) -> dict:
    """Merge backup state without rolling back token consumption or revocation."""
    if any(item.get("schema") != 1 or not isinstance(item.get("credentials"), dict)
           for item in (current, restored)):
        raise ValueError("unsupported enrolment ledger")
    merged = {"schema": 1, "credentials": {}, "revoked": {}}
    for source in (restored, current):
        for digest, credential in source["credentials"].items():
            if not isinstance(digest, str) or not isinstance(credential, dict):
                raise ValueError("invalid credential ledger entry")
            prior = merged["credentials"].get(digest)
            item = dict(prior or {})
            item.update(credential)
            item["used"] = bool(item.get("used")) or bool(credential.get("used"))
            if item["used"]:
                consumed_at = [entry.get("consumed_at") for entry in (prior, credential)
                               if isinstance(entry, dict) and type(entry.get("consumed_at")) is int]
                if consumed_at:
                    item["consumed_at"] = min(consumed_at)
            merged["credentials"][digest] = item
        revoked = source.get("revoked", {})
        if not isinstance(revoked, dict):
            raise ValueError("invalid revocation ledger")
        for pbx_id, keys in revoked.items():
            if not isinstance(pbx_id, str) or not isinstance(keys, list) or any(not isinstance(key, str) for key in keys):
                raise ValueError("invalid revocation ledger entry")
            merged["revoked"].setdefault(pbx_id, set()).update(keys)
    merged["revoked"] = {pbx_id: sorted(keys) for pbx_id, keys in merged["revoked"].items()}
    return merged


def filter_revoked_enrolments(config: dict, ledger: dict) -> dict:
    """Drop restored PBX keys whose revocation is newer than the backup."""
    result = dict(config)
    enrollments = dict(result.get("enrolled_pbxs", {}))
    revoked = ledger.get("revoked", {})
    for pbx_id, public_key in list(enrollments.items()):
        if public_key in revoked.get(pbx_id, []):
            del enrollments[pbx_id]
    result["enrolled_pbxs"] = enrollments
    return result


def save_service_config(path: Path, value: dict) -> None:
    try:
        import grp
        group_id = grp.getgrnam("teliphones-rendezvous").gr_gid
    except KeyError:
        raise RuntimeError("teliphones-rendezvous service group is missing")
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix="." + path.name + ".", dir=path.parent)
    try:
        os.fchown(fd, 0, group_id)
        os.fchmod(fd, 0o640)
        with os.fdopen(fd, "wb") as handle:
            handle.write((json.dumps(value, sort_keys=True, indent=2) + "\n").encode())
            handle.flush()
            os.fsync(handle.fileno())
        if path.is_symlink():
            raise ValueError(f"refusing to replace symlink: {path}")
        os.replace(temporary, path)
    finally:
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass


def with_config_lock(path: Path):
    """Use a per-config advisory lock across administrative state mutations."""
    import fcntl
    lock = path.with_suffix(path.suffix + ".lock")
    lock.parent.mkdir(parents=True, exist_ok=True, mode=0o750)
    descriptor = os.open(lock, os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0), 0o600)
    class Lock:
        def __enter__(self):
            fcntl.flock(descriptor, fcntl.LOCK_EX)
            return self
        def __exit__(self, *_):
            fcntl.flock(descriptor, fcntl.LOCK_UN)
            os.close(descriptor)
    return Lock()


def validate_hostname(hostname: str) -> str:
    if not isinstance(hostname, str):
        raise ValueError("hostname is required")
    value = hostname.rstrip(".").lower()
    if len(value) > 253 or not value or ":" in value:
        raise ValueError("invalid public DNS hostname")
    labels = value.split(".")
    if len(labels) < 2 or any(not re.fullmatch(r"(?=.{1,63}$)[a-z0-9](?:[a-z0-9-]*[a-z0-9])?", x) for x in labels):
        raise ValueError("hostname must be a fully qualified DNS name")
    return value


def resolve_public(hostname: str, resolver: Callable = socket.getaddrinfo) -> set[str]:
    host = validate_hostname(hostname)
    addresses = set()
    for result in resolver(host, None, type=socket.SOCK_STREAM):
        address = result[4][0].split("%", 1)[0]
        ip = __import__("ipaddress").ip_address(address)
        if not ip.is_global:
            raise ValueError("public hostname resolves to a non-public address")
        addresses.add(str(ip))
    if not addresses:
        raise ValueError("public hostname has no A or AAAA records")
    return addresses


def issue_credential(state_path: Path, pbx_id: str, public_key: str, ttl: int = 600,
                     now: int | None = None, *, authorize_reenrolment: bool = False) -> tuple[str, int]:
    from . import protocol as p
    p.identity(pbx_id)
    p.public_key(public_key)
    if type(ttl) is not int or not 60 <= ttl <= 3600:
        raise ValueError("credential lifetime must be between 60 and 3600 seconds")
    issued = int(time.time()) if now is None else now
    token = secrets.token_urlsafe(32)
    digest = hashlib.sha256(token.encode("ascii")).hexdigest()
    with StateLock(state_path):
        state = load_json(state_path, {"schema": 1, "credentials": {}, "revoked": {}})
        state_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(state_path.parent, 0o700)
        if not state_path.exists():
            save_json(state_path, state)
        if (state.get("schema") != 1 or not isinstance(state.get("credentials"), dict)
                or not isinstance(state.get("revoked", {}), dict)):
            raise ValueError("unsupported enrolment state")
        revoked = state.setdefault("revoked", {})
        revoked_keys = revoked.get(pbx_id, [])
        if not isinstance(revoked_keys, list):
            raise ValueError("invalid revocation ledger entry")
        if public_key in revoked_keys:
            raise ValueError("PBX key is permanently revoked; re-enrol with a new public key")
        if revoked_keys and not authorize_reenrolment:
            raise ValueError("PBX has revocation history; explicitly authorized re-enrolment is required")
        if authorize_reenrolment and not revoked_keys:
            raise ValueError("re-enrolment authorization is only valid for a previously revoked PBX")
        if authorize_reenrolment:
            # Old unused credentials must not become usable when the revocation
            # workflow authorizes a fresh key for a previously revoked PBX.
            for item in state["credentials"].values():
                if isinstance(item, dict) and item.get("pbx_id") == pbx_id:
                    item["used"] = True
                    item.setdefault("consumed_at", issued)
            state.setdefault("reenrolment_authorizations", {})[pbx_id] = {
                "public_key": public_key,
                "revoked_keys": list(revoked_keys),
            }
        state["credentials"][digest] = {
            "pbx_id": pbx_id, "public_key": public_key, "purpose": "pbx-enrolment", "issued_at": issued,
            "expires_at": issued + ttl, "used": False,
            "reenrolment_authorized": bool(authorize_reenrolment),
        }
        state["credentials"] = {key: item for key, item in state["credentials"].items()
                                 if isinstance(item, dict) and item.get("expires_at", 0) > issued}
        if len(state["credentials"]) > 1024:
            raise ValueError("pending enrolment credential limit reached")
        save_json(state_path, state)
    return token, issued + ttl


def consume_credential(state_path: Path, token: str, pbx_id: str,
                       public_key: str, proof: str, now: int | None = None) -> None:
    from . import protocol as p
    p.identity(pbx_id)
    if not isinstance(token, str) or len(token) != 43:
        raise ValueError("invalid enrolment credential")
    digest = hashlib.sha256(token.encode("ascii", errors="ignore")).hexdigest()
    with StateLock(state_path):
        state = load_json(state_path, {"schema": 1, "credentials": {}})
        item = state.get("credentials", {}).get(digest)
        current = int(time.time()) if now is None else now
        if (not isinstance(item, dict) or item.get("used") is not False
                or item.get("purpose") != "pbx-enrolment" or item.get("pbx_id") != pbx_id
                or item.get("public_key") != public_key
                or type(item.get("expires_at")) is not int or item["expires_at"] <= current):
            raise ValueError("credential invalid, expired, used or bound to another PBX")
        if item.get("public_key") in state.get("revoked", {}).get(pbx_id, []):
            authorization = state.get("reenrolment_authorizations", {}).get(pbx_id)
            if (item.get("reenrolment_authorized") is not True
                    or not isinstance(authorization, dict)
                    or authorization.get("public_key") != public_key):
                raise ValueError("credential is invalid because the PBX key is revoked")
        key = p.public_key(public_key)
        try:
            if not isinstance(proof, str):
                raise ValueError("invalid proof")
            signature = base64.b64decode(
                proof + "=" * (-len(proof) % 4), altchars=b"-_", validate=True)
            message = (b"TELIPHONES-RENDEZVOUS-ENROLMENT/1\x00"
                       + pbx_id.encode("ascii") + b"\x00" + token.encode("ascii"))
            key.verify(signature, message)
        except Exception as exc:
            raise ValueError("PBX enrolment proof of possession failed") from exc
        item["used"] = True
        item["consumed_at"] = current
        if item.get("reenrolment_authorized") is True:
            authorization = state.get("reenrolment_authorizations", {}).get(pbx_id)
            if (isinstance(authorization, dict)
                    and authorization.get("public_key") == public_key):
                revoked = state.get("revoked", {}).get(pbx_id, [])
                state["revoked"][pbx_id] = [
                    key for key in revoked
                    if key not in authorization.get("revoked_keys", [])]
                if not state["revoked"][pbx_id]:
                    del state["revoked"][pbx_id]
                state.get("reenrolment_authorizations", {}).pop(pbx_id, None)
        save_json(state_path, state)


def redact_config(config: dict) -> dict:
    safe = {}
    for key, value in config.items():
        if key == "enrolled_pbxs":
            safe[key] = {"count": len(value) if isinstance(value, dict) else 0, "entries": "[REDACTED]"}
        elif key in {"tls_key", "tls_cert", "provider_id", "public_hostname", "tcp_host", "udp_host"}:
            safe[key] = "[REDACTED]" if value else "[UNSET]"
        else:
            safe[key] = value
    return safe


def atomic_symlink(target: Path, link: Path) -> None:
    link.parent.mkdir(parents=True, exist_ok=True)
    temp = link.with_name("." + link.name + "." + secrets.token_hex(6))
    os.symlink(target, temp)
    os.replace(temp, link)
    fd = os.open(link.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def copy_tree_checked(source: Path, destination: Path) -> None:
    """Install source without copying symlinks, VCS state or generated artefacts."""
    forbidden = {".git", "__pycache__", ".pytest_cache", "build", "dist", "node_modules"}
    destination.mkdir(parents=True, exist_ok=False, mode=0o750)
    for base, directories, files in os.walk(source, followlinks=False):
        base_path = Path(base)
        relative = base_path.relative_to(source)
        directories[:] = sorted(d for d in directories if d not in forbidden
                                and not (base_path / d).is_symlink())
        target_dir = destination / relative
        target_dir.mkdir(parents=True, exist_ok=True, mode=0o750)
        for name in files:
            src = base_path / name
            if src.is_symlink() or not src.is_file():
                continue
            if name.endswith((".pyc", ".pyo", ".sqlite", ".sqlite3", ".log")):
                continue
            target = target_dir / name
            shutil.copyfile(src, target)
            os.chmod(target, stat.S_IMODE(src.stat().st_mode) & 0o750 or 0o640)


def validate_venv_symlink(path: Path, venv_root: Path | None = None, *, expected_uid: int,
                          expected_device: int, require_target: bool = True) -> str:
    """Validate the narrowly defined symlinks emitted by supported Linux venvs.

    The link itself must be owned on the managed filesystem. Only lib64 -> lib
    and Python interpreter aliases in venv/bin are accepted; links are never
    traversed during cleanup or ownership changes.
    """
    import stat

    path = Path(path)
    if venv_root is None:
        if path.parent.name == "bin" and path.parent.parent.name == "venv":
            venv_root = path.parent.parent
        elif path.parent.name == "venv":
            venv_root = path.parent
        else:
            raise ValueError(f"unsafe managed virtual environment symlink: {path}")
    venv_root = Path(venv_root)
    info = path.lstat()
    if not stat.S_ISLNK(info.st_mode) or info.st_uid != expected_uid or info.st_dev != expected_device:
        raise ValueError(f"unsafe managed virtual environment symlink: {path}")
    root_info = venv_root.lstat()
    if (not stat.S_ISDIR(root_info.st_mode) or root_info.st_uid != expected_uid
            or root_info.st_dev != expected_device):
        raise ValueError(f"unsafe managed virtual environment symlink: {path}")
    relative = path.relative_to(venv_root)
    target = os.readlink(path)
    if relative == Path("lib64"):
        if target != "lib":
            raise ValueError(f"unsafe managed virtual environment symlink: {path}")
        library = venv_root / "lib"
        try:
            library_info = library.lstat()
        except FileNotFoundError:
            if require_target:
                raise ValueError(f"unsafe managed virtual environment symlink: {path}") from None
            return target
        if (not stat.S_ISDIR(library_info.st_mode) or library_info.st_uid != expected_uid
                or library_info.st_dev != expected_device):
            raise ValueError(f"unsafe managed virtual environment symlink: {path}")
        return target

    if relative.parent != Path("bin") or not re.fullmatch(r"python(?:3(?:\.\d+)?)?", relative.name):
        raise ValueError(f"unsafe managed virtual environment symlink: {path}")
    if not (re.fullmatch(r"python(?:3(?:\.1[123])?)?", target)
            or re.fullmatch(r"/usr/bin/python3(?:\.1[123])?", target)):
        raise ValueError(f"unsafe managed virtual environment symlink: {path}")
    try:
        resolved = path.resolve(strict=True)
        resolved_info = resolved.stat()
    except FileNotFoundError as exc:
        if not require_target:
            return target
        raise ValueError(f"unsafe managed virtual environment symlink: {path}") from exc
    except OSError as exc:
        raise ValueError(f"unsafe managed virtual environment symlink: {path}") from exc
    internal_bin = (venv_root / "bin").resolve(strict=True)
    if resolved.parent == internal_bin:
        if not re.fullmatch(r"python(?:3(?:\.\d+)?)?", resolved.name):
            raise ValueError(f"unsafe managed virtual environment symlink: {path}")
    elif (resolved.parent != Path("/usr/bin")
          or not re.fullmatch(r"python3\.1[123]", resolved.name)):
        raise ValueError(f"unsafe managed virtual environment symlink: {path}")
    expected_target_uid = 0 if resolved.parent == Path("/usr/bin") else expected_uid
    expected_target_device = expected_device if resolved.parent == internal_bin else resolved_info.st_dev
    if (not stat.S_ISREG(resolved_info.st_mode) or resolved_info.st_uid != expected_target_uid
            or resolved_info.st_dev != expected_target_device or not os.access(resolved, os.X_OK)):
        raise ValueError(f"unsafe managed virtual environment symlink: {path}")
    return target


def check_owned_path(path: Path, expected_parent: Path) -> None:
    resolved_parent = path.parent.resolve()
    expected = expected_parent.resolve()
    if resolved_parent != expected or path.name != "teliphones-rendezvous":
        raise ValueError("refusing to alter a path outside the TELIPHONES Rendezvous ownership boundary")
