#!/usr/bin/env python3
"""Certbot deploy hook: stage renewed TLS identity, validate and reload safely."""
from __future__ import annotations

import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import fcntl
import json
import ssl
import time
import urllib.request

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

try:
    sys.path.insert(0, "/opt/teliphones-rendezvous/current")
    from transport.operations import Layout
except ModuleNotFoundError:
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent.parent.parent))
    from transport.operations import Layout


def restore_identity(backup: Path, destination: Path) -> None:
    restore_files: list[tuple[Path, Path]] = []
    try:
        for name in ("fullchain.pem", "privkey.pem"):
            previous = backup / name
            if not previous.is_file():
                continue
            fd, temporary_name = tempfile.mkstemp(
                prefix=f".{name}.restore-", dir=destination
            )
            os.close(fd)
            temporary = Path(temporary_name)
            restore_files.append((temporary, destination / name))
            shutil.copy2(previous, temporary)
        for temporary, target in restore_files:
            os.replace(temporary, target)
    finally:
        for temporary, _ in restore_files:
            temporary.unlink(missing_ok=True)


def renew(layout: Layout, *, environ: dict[str, str] | None = None,
          command=None, health_probe=None, require_root: bool = True) -> int:
    command = subprocess.run if command is None else command
    environ = os.environ if environ is None else environ
    if require_root and os.geteuid() != 0:
        print("must run as root", file=sys.stderr); return 2
    lock_path = layout.path("/run/lock/teliphones-rendezvous-cert-renew.lock")
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    lock = open(lock_path, "a+")
    try:
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        lock.close()
        print("another certificate renewal is active", file=sys.stderr)
        return 2
    try:
        return _renew_locked(layout, environ, command, health_probe, lock)
    finally:
        if not lock.closed:
            lock.close()


def _renew_locked(layout: Layout, environ: dict[str, str], command,
                  health_probe, lock) -> int:
    host = environ.get("RENEWED_DOMAINS", "").split()
    config = layout.config
    if not config.is_file() or config.is_symlink():
        lock.close()
        print("rendezvous config unavailable", file=sys.stderr); return 2
    obj = json.loads(config.read_text())
    configured_cert = Path(obj.get("tls_cert", ""))
    configured_key = Path(obj.get("tls_key", ""))
    if configured_cert != layout.cert_dir / "fullchain.pem" or configured_key != layout.cert_dir / "privkey.pem":
        lock.close()
        print("configured TLS identity is not the managed renewal destination", file=sys.stderr)
        return 2
    domain = obj.get("public_hostname")
    if domain not in host:
        lock.close()
        return 0
    cert = Path(environ.get("RENEWED_LINEAGE", ""))
    if not (cert / "fullchain.pem").is_file() or not (cert / "privkey.pem").is_file():
        lock.close()
        print("renewed certificate files unavailable", file=sys.stderr); return 2
    try:
        (cert / "fullchain.pem").resolve().relative_to(layout.path("/etc/letsencrypt/live").resolve())
        (cert / "privkey.pem").resolve().relative_to(layout.path("/etc/letsencrypt/live").resolve())
    except (OSError, ValueError):
        lock.close()
        print("renewal source is outside the managed Certbot live directory", file=sys.stderr)
        return 2
    destination = layout.cert_dir
    destination.mkdir(parents=True, exist_ok=True, mode=0o750)
    config_dir = destination.parent
    previous_config = config_dir / ".config-renewal-backup"
    if previous_config.exists() or previous_config.is_symlink():
        lock.close()
        print("pending certificate recovery exists; refusing overlapping renewal", file=sys.stderr)
        return 2
    fd, previous_config_temp = tempfile.mkstemp(prefix=".config-renewal-", dir=config_dir)
    os.close(fd)
    previous_config_temp = Path(previous_config_temp)
    try:
        shutil.copyfile(config, previous_config_temp)
        os.chmod(previous_config_temp, 0o600)
        os.replace(previous_config_temp, previous_config)
    finally:
        previous_config_temp.unlink(missing_ok=True)
    temporary = tempfile.mkdtemp(dir=destination.parent, prefix=".renew-")
    os.chmod(temporary, 0o700)
    stage = Path(temporary) / "staged"
    backup = Path(temporary) / "previous"
    stage.mkdir(mode=0o700)
    completed = False
    rotation_started = False
    backup_ready = False
    try:
        shutil.copyfile(cert / "fullchain.pem", stage / "fullchain.pem")
        shutil.copyfile(cert / "privkey.pem", stage / "privkey.pem")
        os.chmod(stage / "fullchain.pem", 0o640)
        os.chmod(stage / "privkey.pem", 0o640)
        _validate_with_application(layout, config, stage / "fullchain.pem",
                                   stage / "privkey.pem", command=command)
        if destination.is_symlink():
            raise RuntimeError("refusing to update a symlinked certificate directory")
        backup.mkdir(mode=0o700)
        for name in ("fullchain.pem", "privkey.pem"):
            current = destination / name
            if not current.is_file() or current.is_symlink():
                raise RuntimeError(f"existing TLS identity is incomplete or unsafe: {current}")
            shutil.copyfile(current, backup / name)
            os.chmod(backup / name, 0o600)
        backup_ready = True
        rotation_started = True
        for name in ("fullchain.pem", "privkey.pem"):
            os.replace(stage / name, destination / name)
        command(["chown", "root:teliphones-rendezvous", str(destination / "fullchain.pem"),
                        str(destination / "privkey.pem")], check=True)
        command(["chmod", "0640", str(destination / "fullchain.pem"),
                        str(destination / "privkey.pem")], check=True)
        command(["systemctl", "reload-or-restart", "teliphones-rendezvous.service"], check=True)
        active = _application_result(layout, command, "--generation")
        expected = active["generation"]
        accepted = (health_probe(active, expected, 8) if health_probe
                else probe_generation(active, expected, 8))
        if not accepted:
            raise RuntimeError("service did not confirm renewed TLS configuration generation")
        completed = True
        print("Renewed certificate validated and reload accepted.")
        return 0
    finally:
        if not completed and rotation_started and backup_ready:
            recovered = False
            try:
                restore_identity(backup, destination)
                os.replace(previous_config, config)
                command(["systemctl", "reload-or-restart", "teliphones-rendezvous.service"], check=False,
                    capture_output=True, text=True)
                restored = _application_result(layout, command, "--generation")
                recovered = (health_probe(restored, restored["generation"], 8)
                             if health_probe else probe_generation(restored, restored["generation"], 8))
            except Exception:
                recovered = False
            if recovered:
                previous_config.unlink(missing_ok=True)
            else:
                print(f"Certificate renewal rollback is unconfirmed; preserve recovery state at {temporary} and {previous_config}",
                      file=sys.stderr)
        if completed or not rotation_started or (backup_ready and recovered):
            previous_config.unlink(missing_ok=True)
        else:
            print(f"Certificate renewal requires recovery; preserved recovery config: {previous_config}", file=sys.stderr)
        if completed or not rotation_started or (backup_ready and recovered):
            shutil.rmtree(temporary, ignore_errors=True)
    return 0


def probe_generation(config, expected: str, timeout: float) -> bool:
    deadline = time.monotonic() + timeout
    request = urllib.request.Request(
        f"https://{config['public_hostname']}:{config['tcp_port']}/healthz", method="GET")
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(request, context=ssl.create_default_context(), timeout=1) as response:
                payload = json.load(response)
            if payload.get("status") == "ok" and payload.get("generation") == expected:
                return True
        except (OSError, ValueError, ssl.SSLError):
            pass
        time.sleep(0.1)
    return False


def _application_result(layout: Layout, command, *arguments: str) -> dict:
    result = command(
        [str(layout.venv / "bin/python"), "-B", "-m", "transport.admin_validate",
         str(layout.config), *arguments],
        check=True, capture_output=True, text=True,
        env=os.environ | {"PYTHONPATH": str(layout.release)})
    payload = json.loads(result.stdout)
    if not isinstance(payload, dict) or not isinstance(payload.get("generation"), str):
        raise ValueError("managed application validator returned invalid generation data")
    return payload


def _validate_with_application(layout: Layout, config: Path, certificate: Path,
                               private_key: Path, *, command) -> None:
    command(
        [str(layout.venv / "bin/python"), "-B", "-m", "transport.admin_validate",
         str(config), str(certificate), str(private_key)],
        check=True, capture_output=True, text=True,
        env=os.environ | {"PYTHONPATH": str(layout.release)})


def main() -> int:
    return renew(Layout())

if __name__ == "__main__":
    raise SystemExit(main())
