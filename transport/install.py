#!/usr/bin/env python3
"""Interactive Debian 12/13 or Ubuntu 24.04 installer; use a reviewed checkout."""
from __future__ import annotations

import argparse
import getpass
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import platform
import re
import shutil
import socket
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from transport.operations import (Layout, atomic_write, copy_tree_checked,
                                  resolve_public, validate_hostname)

UNIT = """[Unit]
Description=TELIPHONES Rendezvous optional reference service
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=teliphones-rendezvous
Group=teliphones-rendezvous
WorkingDirectory=/opt/teliphones-rendezvous/current
Environment=PYTHONPATH=/opt/teliphones-rendezvous/current
ExecStart=/opt/teliphones-rendezvous/current/venv/bin/python -B -m transport.server --config /etc/teliphones-rendezvous/config.json
ExecReload=/bin/kill -HUP $MAINPID
RuntimeDirectory=teliphones-rendezvous
RuntimeDirectoryMode=0700
Restart=on-failure
RestartSec=5
TimeoutStopSec=15
UMask=0077
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
PrivateDevices=true
RestrictSUIDSGID=true
LockPersonality=true
SystemCallArchitectures=native
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
AmbientCapabilities=CAP_NET_BIND_SERVICE
LimitNOFILE=1024
TasksMax=64
MemoryMax=768M

[Install]
WantedBy=multi-user.target
"""


def os_release(path: Path = Path("/etc/os-release")) -> tuple[str, str]:
    fields = {}
    for line in path.read_text().splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            fields[key] = value.strip().strip('"')
    return fields.get("ID", ""), fields.get("VERSION_ID", "")


def check_os(release: tuple[str, str] | None = None, *, machine: str | None = None,
             python_version: tuple[int, ...] | None = None) -> None:
    ident, version = release or os_release()
    minimum_python = {
        ("debian", "12"): (3, 11),
        ("debian", "13"): (3, 11),
        ("ubuntu", "24.04"): (3, 12),
    }.get((ident, version))
    if minimum_python is None:
            raise RuntimeError("Supported operating systems are Debian 12, Debian 13 and Ubuntu 24.04 LTS")
    if (machine or platform.machine()) not in {"x86_64", "aarch64", "arm64"}:
        raise RuntimeError("Unsupported processor architecture")
    actual_python = tuple(python_version or sys.version_info[:3])
    actual_python = (actual_python + (0, 0, 0))[:3]
    if actual_python < minimum_python:
        required = ".".join(map(str, minimum_python))
        raise RuntimeError(f"Python {required} or newer is required on {ident} {version}")


def check_resources(root: Path = Path("/")) -> tuple[int, int]:
    cpus = os.cpu_count() or 0
    memory_kib = 0
    try:
        for line in Path("/proc/meminfo").read_text().splitlines():
            if line.startswith("MemTotal:"):
                memory_kib = int(line.split()[1])
                break
    except OSError:
        memory_kib = 0
    disk = shutil.disk_usage(root)
    if cpus < 1 or memory_kib < 512 * 1024 or disk.free < 2 * 1024**3:
        raise RuntimeError("Host must have at least 1 CPU, 512 MiB RAM and 2 GiB free disk; 1 GiB/10 GiB is recommended")
    return cpus, memory_kib


def check_dependencies(*, use_letsencrypt: bool = True) -> list[str]:
    required = {"python3": "python3", "systemctl": "systemd", "ss": "iproute2",
                "groupadd": "passwd", "useradd": "passwd",
                "getent": "libc-bin", "apt-get": "apt", "dpkg-query": "dpkg"}
    if use_letsencrypt:
        required["certbot"] = "certbot"
    available = {exe: shutil.which(exe) for exe in required}
    missing = [pkg for exe, pkg in required.items() if available[exe] is None]
    if shutil.which("python3") is not None:
        versioned_venv_package = f"python{sys.version_info.major}.{sys.version_info.minor}-venv"
        venv_package = (versioned_venv_package if sys.version_info[:2] in {(3, 11), (3, 12), (3, 13)}
                        else "python3-venv")
        if available["dpkg-query"] is None:
            missing.append(venv_package)
        else:
            package_state = subprocess.run(
                ["dpkg-query", "-W", "-f=${db:Status-Status}", venv_package],
                check=False, capture_output=True, text=True)
            if (package_state.returncode != 0 and venv_package != "python3-venv"
                    and sys.version_info[:2] not in {(3, 11), (3, 12), (3, 13)}):
                package_state = subprocess.run(
                    ["dpkg-query", "-W", "-f=${db:Status-Status}", "python3-venv"],
                    check=False, capture_output=True, text=True)
                if package_state.returncode == 0 and package_state.stdout.strip() == "installed":
                    venv_package = "python3-venv"
            if package_state.returncode != 0 or package_state.stdout.strip() != "installed":
                missing.append(venv_package)
        if importlib.util.find_spec("pip") is None:
            missing.append("python3-pip")
    return list(dict.fromkeys(missing))


def check_ports(ports: list[int], command=subprocess.run) -> list[int]:
    if any(type(port) is not int or port < 1 or port > 65535 for port in ports):
        raise ValueError("port must be between 1 and 65535")
    output = command(["ss", "-H", "-lntu"], check=True, text=True, capture_output=True).stdout
    busy = set()
    for line in output.splitlines():
        fields = line.split()
        if len(fields) < 5:
            continue
        local_address = fields[4]
        match = re.search(r":(\d+)$", local_address)
        if match:
            occupied = int(match.group(1))
            if occupied in ports:
                busy.add(occupied)
    return sorted(busy)


def run(command: list[str], check=True, **kwargs):
    return subprocess.run(command, check=check, **kwargs)


def ask(prompt: str, default: str = "") -> str:
    suffix = f" [{default}]" if default else ""
    value = input(prompt + suffix + ": ").strip()
    return value or default


def confirm(prompt: str) -> bool:
    return input(prompt + " [y/N]: ").strip().lower() == "y"


def owner(path: Path, user: str, group: str, mode: int, recursive=False) -> None:
    import grp

    if recursive:
        for base, dirs, files in os.walk(path):
            os.chown(base, -1, grp.getgrnam(group).gr_gid)
            os.chmod(base, 0o750)
            for name in files:
                item = Path(base) / name
                if item.is_symlink():
                    continue
                original_mode = item.stat().st_mode
                os.chown(item, -1, grp.getgrnam(group).gr_gid)
                os.chmod(item, 0o750 if original_mode & 0o111 else mode)
    else:
        os.chown(path, -1, grp.getgrnam(group).gr_gid)
        os.chmod(path, mode)


def write_ownership_manifest(layout: Layout, release: Path, *, expected_uid: int = 0,
                              expected_gid: int = 0) -> None:
    import stat
    from transport.operations import validate_venv_symlink

    releases = []
    if layout.releases.exists():
        for item in sorted(layout.releases.iterdir()):
            if item.is_symlink() or not item.is_dir():
                continue
            item_info = item.lstat()
            if item_info.st_uid != expected_uid:
                raise RuntimeError(f"unowned managed release blocks inventory: {item}")
            device = item_info.st_dev
            files = {}
            for base, directories, names in os.walk(item, followlinks=False):
                base_path = Path(base)
                base_info = base_path.lstat()
                if (not stat.S_ISDIR(base_info.st_mode) or base_info.st_uid != expected_uid
                        or base_info.st_dev != device):
                    raise RuntimeError(f"unsafe managed release directory blocks inventory: {base_path}")
                for name in list(directories):
                    path = base_path / name
                    info = path.lstat()
                    if stat.S_ISLNK(info.st_mode):
                        target = validate_venv_symlink(path, item / "venv", expected_uid=expected_uid,
                                                       expected_device=device)
                        files[str(path.relative_to(item))] = {"symlink": target}
                        directories.remove(name)
                    elif (not stat.S_ISDIR(info.st_mode) or info.st_uid != expected_uid
                          or info.st_dev != device):
                        raise RuntimeError(f"unsafe managed release directory blocks inventory: {path}")
                for name in names:
                    path = base_path / name
                    info = path.lstat()
                    if stat.S_ISLNK(info.st_mode):
                        target = validate_venv_symlink(path, item / "venv", expected_uid=expected_uid,
                                                       expected_device=device)
                        files[str(path.relative_to(item))] = {"symlink": target}
                        continue
                    if not stat.S_ISREG(info.st_mode) or info.st_uid != expected_uid or info.st_dev != device:
                        raise RuntimeError(f"unsafe managed release file blocks inventory: {path}")
                    digest = hashlib.sha256(path.read_bytes()).hexdigest()
                    files[str(path.relative_to(item))] = {"sha256": digest, "mode": stat.S_IMODE(info.st_mode)}
            releases.append({"path": str(item), "files": files})
    manifest = {
        "schema": 1,
        "managed_paths": [
            str(layout.release), str(layout.releases), str(layout.unit), str(layout.bin),
            str(layout.config.parent), str(layout.credentials.parent), str(layout.backup_dir),
        ],
        "release": str(release),
        "releases": releases,
    }
    payload = (json.dumps(manifest, sort_keys=True, indent=2) + "\n").encode()
    atomic_write(layout.ownership_manifest, payload, 0o600)
    os.chown(layout.ownership_manifest, expected_uid, expected_gid)


def remove_owned_staging_tree(path: Path, *, expected_uid: int = 0,
                              expected_device: int | None = None) -> None:
    """Remove only a fully verified installer staging tree."""
    import stat
    from transport.operations import validate_venv_symlink

    root = path.lstat()
    device = root.st_dev if expected_device is None else expected_device
    if not stat.S_ISDIR(root.st_mode) or root.st_uid != expected_uid or root.st_dev != device:
        raise RuntimeError(f"unsafe installer staging root: {path}")
    for base, directories, files in os.walk(path, topdown=True, followlinks=False):
        for name in directories + files:
            item = Path(base) / name
            info = item.lstat()
            if info.st_uid != expected_uid or info.st_dev != device:
                raise RuntimeError(f"unsafe installer staging entry: {item}")
            if stat.S_ISLNK(info.st_mode):
                try:
                    validate_venv_symlink(item, expected_uid=expected_uid,
                                          expected_device=device, require_target=False)
                except (OSError, ValueError) as exc:
                    raise RuntimeError(f"unsafe installer staging entry: {item}") from exc
                directories[:] = [directory for directory in directories if directory != name]
            elif not (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode)):
                raise RuntimeError(f"unsafe installer staging entry: {item}")
    shutil.rmtree(path)


def recover_abandoned_install_staging(releases: Path, *, expected_uid: int = 0,
                                      expected_device: int | None = None) -> None:
    """Remove only verified, same-filesystem staging trees left by an interrupted install."""
    import stat

    releases = Path(releases)
    info = releases.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != expected_uid:
        raise RuntimeError(f"unsafe managed releases directory: {releases}")
    device = info.st_dev if expected_device is None else expected_device
    if device != info.st_dev:
        raise RuntimeError(f"unsafe managed releases filesystem: {releases}")
    for abandoned in releases.glob(".installing-*"):
        if abandoned.is_symlink() or not abandoned.is_dir() or abandoned.lstat().st_uid != expected_uid:
            raise RuntimeError(f"unsafe abandoned install staging path: {abandoned}")
        remove_owned_staging_tree(abandoned, expected_uid=expected_uid, expected_device=device)


def validate_application_certificate(python: Path, app_root: Path, cert: Path, key: Path,
                                     host: str, *, command=run) -> None:
    env = os.environ | {"PYTHONPATH": str(app_root)}
    command([str(python), "-B", "-m", "transport.admin_validate",
             "--certificate", str(cert), "--private-key", str(key),
             "--hostname", host], check=True, env=env)


def validate_application_config(python: Path, app_root: Path, config: Path, *,
                                command=run) -> None:
    env = os.environ | {"PYTHONPATH": str(app_root)}
    command([str(python), "-B", "-m", "transport.admin_validate",
             str(config)], check=True, env=env)


def import_certificate(cert: Path, key: Path, host: str, cert_dir: Path, *,
                       application_python: Path, application_root: Path,
                       command=run) -> tuple[Path, Path]:
    cert_dir.mkdir(parents=True, exist_ok=True, mode=0o750)
    target_cert, target_key = cert_dir / "fullchain.pem", cert_dir / "privkey.pem"
    if target_cert.exists() or target_key.exists():
        raise FileExistsError("TLS identity already exists; refusing to overwrite it")
    if not cert.is_file() or not key.is_file() or cert.is_symlink() or key.is_symlink():
        raise ValueError("certificate and key must be existing regular files")
    with tempfile.TemporaryDirectory(dir=cert_dir, prefix=".import-") as temporary:
        stage_cert, stage_key = Path(temporary) / "fullchain.pem", Path(temporary) / "privkey.pem"
        atomic_write(stage_cert, cert.read_bytes(), 0o640)
        atomic_write(stage_key, key.read_bytes(), 0o640)
        validate_application_certificate(application_python, application_root,
                         stage_cert, stage_key, host, command=command)
        os.replace(stage_cert, target_cert)
        os.replace(stage_key, target_key)
    os.chmod(target_cert, 0o640); os.chmod(target_key, 0o640)
    return target_cert, target_key


def provision_letsencrypt_certificate(host: str, cert_dir: Path, *,
                                      command=run,
                                      validation_command=run,
                                      config_root: Path = Path("/etc/letsencrypt"),
                                      email: str | None = None,
                                      application_python: Path,
                                      application_root: Path) -> tuple[Path, Path]:
    """Issue, validate and atomically install the initial Let's Encrypt identity."""

    host = validate_hostname(host)
    config_root = config_root.resolve()
    live_root = config_root / "live"
    archive_root = config_root / "archive"
    if email is not None and ("@" not in email or any(ch.isspace() for ch in email)):
        raise ValueError("a valid contact email is required for Let's Encrypt issuance")
    certbot_args = ["certbot", "certonly", "--standalone", "--non-interactive",
             "--agree-tos"]
    if email:
        certbot_args.extend(["--email", email])
    certbot_args.extend([
             "--preferred-challenges", "http", "--http-01-port", "80",
             "--config-dir", str(config_root), "--work-dir", str(config_root / "work"),
             "--logs-dir", str(config_root / "logs"),
             "--cert-name", host, "-d", host])
    command(certbot_args, check=True)
    lineage = live_root / host
    source_cert, source_key = lineage / "fullchain.pem", lineage / "privkey.pem"
    if source_cert.is_symlink():
        source_cert = source_cert.resolve(strict=True)
    if source_key.is_symlink():
        source_key = source_key.resolve(strict=True)
    for source in (source_cert, source_key):
        resolved = source.resolve(strict=True)
        allowed_roots = (live_root / host, archive_root / host)
        if not any(resolved == root or root in resolved.parents for root in allowed_roots):
            raise RuntimeError("Certbot identity resolves outside the expected hostname lineage")
        if not source.is_file() or source.is_symlink():
            raise RuntimeError("Certbot did not produce regular certificate and key files")

    cert_dir.mkdir(parents=True, exist_ok=True, mode=0o750)
    if cert_dir.is_symlink():
        raise ValueError("refusing to install TLS identity into a symlinked directory")
    target_cert, target_key = cert_dir / "fullchain.pem", cert_dir / "privkey.pem"
    if target_cert.exists() or target_key.exists() or target_cert.is_symlink() or target_key.is_symlink():
        raise FileExistsError("TLS identity already exists; refusing to overwrite it")
    with tempfile.TemporaryDirectory(dir=cert_dir, prefix=".letsencrypt-") as temporary:
        stage_cert, stage_key = Path(temporary) / "fullchain.pem", Path(temporary) / "privkey.pem"
        atomic_write(stage_cert, source_cert.read_bytes(), 0o640)
        atomic_write(stage_key, source_key.read_bytes(), 0o640)
        validate_application_certificate(application_python, application_root,
                         stage_cert, stage_key, host, command=validation_command)
        os.replace(stage_cert, target_cert)
        try:
            os.replace(stage_key, target_key)
        except Exception:
            target_cert.unlink(missing_ok=True)
            raise
    os.chmod(target_cert, 0o640)
    os.chmod(target_key, 0o640)
    return target_cert, target_key


def install(*, source: Path, layout: Layout, hostname: str, tcp_port: int,
            udp_port: int, cert: Path | None, key: Path | None, use_letsencrypt: bool,
            dns_lookup=resolve_public, command=run, allow_firewall=False) -> None:
    """Install reviewed source; separate function is safe to exercise with temporary layouts."""
    import grp

    if tcp_port == udp_port:
        raise ValueError("TCP HTTPS and UDP discovery ports must differ")
    host = validate_hostname(hostname)
    if use_letsencrypt and not layout.config.exists() and cert is None:
        email = input("Email for Let's Encrypt expiry and security notices: ").strip()
        if "@" not in email or any(ch.isspace() for ch in email):
            raise ValueError("a valid contact email is required for Let's Encrypt issuance")
    else:
        email = None
    dns_lookup(host)
    if not confirm("Required on this server only: inbound TCP HTTPS and UDP discovery; HTTP TCP 80 is also needed temporarily for ACME renewal. No rules will be changed. Confirm host/network firewall policy is arranged?"):
        raise RuntimeError("administrator did not confirm required network access")
    existing_install_config = layout.config.exists()
    if not existing_install_config and (cert is None and not use_letsencrypt or key is None and cert is not None):
        raise ValueError("provide both imported certificate and key, or choose Let's Encrypt")
    busy = check_ports([tcp_port, udp_port] + ([80] if use_letsencrypt and not existing_install_config else []), command)
    if busy:
        raise RuntimeError("conflicting listening ports: " + ", ".join(map(str, busy)))
    if os.geteuid() != 0:
        raise PermissionError("installer requires root")
    if not confirm(f"Install TELIPHONES Rendezvous on {host} with TCP {tcp_port} and UDP {udp_port}? Existing config and identities will be preserved."):
        raise RuntimeError("installation cancelled")
    if layout.config.is_symlink() or (layout.config.exists() and not layout.config.is_file()):
        raise ValueError("existing config is not a regular file")
    missing = check_dependencies(use_letsencrypt=use_letsencrypt and not existing_install_config)
    if missing:
        print("Missing packages:", ", ".join(missing))
        if not confirm("Install only these required packages using apt-get? No existing service will be disabled."):
            raise RuntimeError("dependencies not installed")
        command(["apt-get", "update"], check=True)
        command(["apt-get", "install", "--no-install-recommends", "-y", *missing], check=True)
    command(["getent", "group", "teliphones-rendezvous"], check=False)
    try:
        service_group = grp.getgrnam("teliphones-rendezvous")
    except KeyError:
        command(["groupadd", "--system", "teliphones-rendezvous"], check=True)
        service_group = grp.getgrnam("teliphones-rendezvous")
    try:
        import pwd
        account = pwd.getpwnam("teliphones-rendezvous")
    except KeyError:
        command(["useradd", "--system", "--gid", "teliphones-rendezvous",
                 "--home-dir", "/var/lib/teliphones-rendezvous", "--create-home",
                 "--shell", "/usr/sbin/nologin", "--comment", "TELIPHONES Rendezvous service", "teliphones-rendezvous"], check=True)
    else:
        if account.pw_gid != service_group.gr_gid:
            raise RuntimeError("existing teliphones-rendezvous account has an unexpected primary group")
    account = pwd.getpwnam("teliphones-rendezvous")
    if account.pw_uid == 0:
        raise RuntimeError("refusing to run the service as root")
    state_dir = layout.config.parent
    state_dir.mkdir(parents=True, exist_ok=True, mode=0o750)
    os.chown(state_dir, 0, service_group.gr_gid)
    os.chmod(state_dir, 0o750)
    credentials_dir = layout.credentials.parent
    credentials_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chown(credentials_dir, 0, 0)
    os.chmod(credentials_dir, 0o700)
    identity_previous = {}
    for identity in (layout.cert_dir / "fullchain.pem", layout.cert_dir / "privkey.pem"):
        if identity.is_file() and not identity.is_symlink():
            info = identity.stat(follow_symlinks=False)
            identity_previous[identity] = (identity.read_bytes(), info.st_uid, info.st_gid,
                                           info.st_mode & 0o777)
    active_release = None
    if layout.release.exists():
        if not confirm("Existing installation detected. Preserve its config, credentials, TLS identity and enrolments; reuse installed application source? [type y]"):
            raise RuntimeError("reinstall cancelled")
    layout.releases.mkdir(parents=True, exist_ok=True, mode=0o750)
    if layout.releases.is_symlink():
        raise RuntimeError("managed releases directory must be a root-owned regular directory")
    releases_info = layout.releases.lstat()
    if layout.releases.is_symlink() or not layout.releases.is_dir() or releases_info.st_uid != 0:
        raise RuntimeError("managed releases directory must be a root-owned regular directory")
    os.chmod(layout.releases, 0o750)
    os.chown(layout.releases, 0, service_group.gr_gid)
    # Recovery and exception cleanup share the same ownership, filesystem and
    # Python-generated-symlink validation.
    recover_abandoned_install_staging(layout.releases, expected_uid=0,
                                      expected_device=releases_info.st_dev)
    if layout.release.is_symlink():
        active_release = layout.release.resolve()
        if active_release.parent != layout.releases.resolve():
            raise RuntimeError("active release link points outside the managed releases directory")
        if not active_release.exists():
            raise RuntimeError("active release symlink is broken; refusing fresh install")
    if layout.release.is_symlink() and not layout.release.resolve().is_dir():
        raise RuntimeError("active release link is broken; inspect before proceeding")
    if layout.release.exists() and not layout.release.is_symlink():
        raise RuntimeError("active release path is not a symlink; inspect before proceeding")
    if active_release is not None:
        if not (active_release / "transport" / "server.py").is_file() or not (active_release / "venv" / "bin" / "python").is_file():
            raise RuntimeError("active release is incomplete; refusing to replace the working release")
        release = active_release
        source = release / "transport"
        venv = release / "venv"
    else:
        version_file = source / "VERSION"
        version = version_file.read_text(encoding="ascii").strip() if version_file.is_file() else "unknown"
        source_digest = hashlib.sha256((source / "server.py").read_bytes()).hexdigest()[:12]
        release = layout.releases / f"source-{version}-{source_digest}"
        venv = release / "venv"
    created_release = False
    if release.exists():
        if active_release is None:
            if not (release / "transport" / "server.py").is_file() or not (release / "venv" / "bin" / "python").is_file():
                remove_owned_staging_tree(release, expected_uid=0,
                                          expected_device=layout.releases.stat().st_dev)
            else:
                print("Existing valid release detected; preserving source, virtual environment and all state.")
        else:
            print("Existing valid release detected; preserving source, virtual environment and all state.")
    if not release.exists():
        release.mkdir(parents=True, mode=0o750)
        try:
            copy_tree_checked(source, release / "transport")
            venv = release / "venv"
            command(["python3", "-m", "venv", "--copies", str(venv)], check=True)
            command([str(venv / "bin/pip"), "install", "--require-hashes", "-r", str(release / "transport/requirements.lock")], check=True)
            os.chown(release, 0, service_group.gr_gid)
            owner(release, "root", "teliphones-rendezvous", 0o640, recursive=True)
            for base, dirs, files in os.walk(release):
                os.chmod(base, 0o750)
                for name in files:
                    path = Path(base) / name
                    if path.is_symlink():
                        continue
                    if path.name.startswith("python") or path.parent.name == "bin":
                        os.chmod(path, 0o750 if os.access(path, os.X_OK) else 0o640)
            # Create the environment at its permanent release path. Venv
            # scripts embed absolute interpreter paths and are not relocatable.
            created_release = True
        except Exception:
            if release.exists():
                remove_owned_staging_tree(release, expected_uid=0,
                                          expected_device=layout.releases.stat().st_dev)
            raise
    if not existing_install_config and use_letsencrypt:
        try:
            provision_letsencrypt_certificate(
                host, layout.cert_dir, command=command,
                config_root=layout.path("/etc/letsencrypt"), email=email,
                application_python=venv / "bin/python", application_root=release)
            command(["chown", "root:teliphones-rendezvous", str(layout.cert_dir),
                     str(layout.cert_dir / "fullchain.pem"),
                     str(layout.cert_dir / "privkey.pem")], check=True)
        except Exception:
            for identity in (layout.cert_dir / "fullchain.pem", layout.cert_dir / "privkey.pem"):
                previous = identity_previous.get(identity)
                if previous is None:
                    identity.unlink(missing_ok=True)
                else:
                    data, uid, gid, mode = previous
                    atomic_write(identity, data, mode)
                    os.chown(identity, uid, gid)
                    os.chmod(identity, mode)
            if created_release and release.exists() and not release.is_symlink():
                remove_owned_staging_tree(release, expected_uid=os.geteuid(),
                                          expected_device=layout.releases.stat().st_dev)
            raise
    elif not existing_install_config and not use_letsencrypt:
        import_certificate(cert, key, host, layout.cert_dir,
                   application_python=venv / "bin/python",
                   application_root=release, command=command)
        command(["chown", "root:teliphones-rendezvous", str(layout.cert_dir)], check=True)
        command(["chmod", "0750", str(layout.cert_dir)], check=True)
        command(["chown", "root:teliphones-rendezvous", str(layout.cert_dir / "fullchain.pem"), str(layout.cert_dir / "privkey.pem")], check=True)
    if layout.cert_dir.is_symlink():
        raise ValueError(f"unsafe TLS identity path: {layout.cert_dir}")
    os.chmod(layout.cert_dir, 0o750)
    for identity_file in (layout.cert_dir / "fullchain.pem", layout.cert_dir / "privkey.pem"):
        if identity_file.is_symlink():
            raise ValueError(f"unsafe TLS identity path: {identity_file}")
        if identity_file.exists():
            if not identity_file.is_file():
                raise ValueError(f"unsafe TLS identity path: {identity_file}")
            os.chmod(identity_file, 0o640)
    current_config_for_tls = json.loads(layout.config.read_text()) if layout.config.exists() else {}
    cert_path = current_config_for_tls.get("tls_cert", str(layout.cert_dir / "fullchain.pem"))
    key_path = current_config_for_tls.get("tls_key", str(layout.cert_dir / "privkey.pem"))
    for identity_path in (Path(cert_path), Path(key_path)):
        if identity_path.is_symlink() or (identity_path.exists() and not identity_path.is_file()):
            raise ValueError(f"unsafe TLS identity path: {identity_path}")
    if layout.config.exists():
        validate_application_config(venv / "bin/python", release, layout.config,
                                   command=command)
    else:
        validate_application_certificate(venv / "bin/python", release,
                                         Path(cert_path), Path(key_path), host,
                                         command=command)
    config = layout.config
    if config.is_symlink():
        raise ValueError("existing config is not a regular file")
    if layout.unit.is_symlink() or layout.bin.is_symlink():
        raise ValueError("refusing to replace symlinked service unit or command shim")
    original_config_bytes = config.read_bytes() if config.exists() else None
    original_config_owner = (config.stat().st_uid, config.stat().st_gid, config.stat().st_mode & 0o777) if config.exists() else None
    credentials_previous = layout.credentials.read_bytes() if layout.credentials.is_file() and not layout.credentials.is_symlink() else None
    credentials_owner = ((layout.credentials.stat().st_uid, layout.credentials.stat().st_gid,
                          layout.credentials.stat().st_mode & 0o777)
                         if credentials_previous is not None else None)
    unit_previous = layout.unit.read_bytes() if layout.unit.exists() and not layout.unit.is_symlink() else None
    shim_previous = layout.bin.read_bytes() if layout.bin.exists() and not layout.bin.is_symlink() else None
    unit_owner = (layout.unit.stat().st_uid, layout.unit.stat().st_gid, layout.unit.stat().st_mode & 0o777) if layout.unit.exists() else None
    shim_owner = (layout.bin.stat().st_uid, layout.bin.stat().st_gid, layout.bin.stat().st_mode & 0o777) if layout.bin.exists() else None
    if not config.exists():
        obj = {"provider_id": "teliphones-" + os.urandom(8).hex(), "enrolled_pbxs": {},
               "public_hostname": host, "tcp_host": "0.0.0.0", "tcp_port": tcp_port,
               "udp_host": "0.0.0.0", "udp_port": udp_port,
               "allow_loopback_candidates": False,
               "tls_cert": str(layout.cert_dir / "fullchain.pem"),
               "tls_key": str(layout.cert_dir / "privkey.pem"),
               "limits": {"source_connections": 64, "source_pending": 8,
                          "source_auth_rate": 8, "source_auth_burst": 24},
               "metrics_path": "", "metrics_interval": 30}
        atomic_write(config, (json.dumps(obj, indent=2, sort_keys=True) + "\n").encode(), 0o640)
        os.chown(config, 0, grp.getgrnam("teliphones-rendezvous").gr_gid)
    else:
        # Preserve provider identity, PBX enrolments, credentials and certificate
        # paths. Only update explicit listener endpoints after the installer has
        # requested and received confirmation above.
        existing = json.loads(config.read_text(encoding="utf-8"))
        original_existing = dict(existing)
        if existing.get("public_hostname") != host or existing.get("tcp_port") != tcp_port or existing.get("udp_port") != udp_port:
            if not confirm("Requested hostname/ports differ from existing configuration. Update only these network settings and preserve identities/enrolments?"):
                raise RuntimeError("existing network configuration preserved")
            existing["public_hostname"] = host
            existing["tcp_host"], existing["tcp_port"] = "0.0.0.0", tcp_port
            existing["udp_host"], existing["udp_port"] = "0.0.0.0", udp_port
        if not existing.get("tls_cert") or not existing.get("tls_key"):
            raise RuntimeError("existing config lacks TLS paths; refusing to replace identity")
        # A certificate selection is mandatory on first install only. On rerun,
        # explicitly use the already configured cert paths.
        cert, key = Path(existing["tls_cert"]), Path(existing["tls_key"])
        use_letsencrypt = cert.parent.as_posix().startswith("/etc/letsencrypt/")
        # Installer never overwrites an existing cert/key. Its configured
        # identity remains under the operator's control.
        if existing != original_existing:
            atomic_write(config, (json.dumps(existing, indent=2, sort_keys=True) + "\n").encode(), 0o640)
            os.chown(config, 0, grp.getgrnam("teliphones-rendezvous").gr_gid)
    # Validate complete effective config before changing the unit or activation state.
    try:
        validate_application_config(venv / "bin/python", release, config,
                        command=command)
    except Exception:
        if original_config_bytes is None:
            config.unlink(missing_ok=True)
        else:
            atomic_write(config, original_config_bytes, 0o640)
            if original_config_owner is not None:
                os.chown(config, original_config_owner[0], original_config_owner[1])
                os.chmod(config, original_config_owner[2])
        if credentials_previous is not None:
            atomic_write(layout.credentials, credentials_previous, credentials_owner[2])
            os.chown(layout.credentials, credentials_owner[0], credentials_owner[1])
        for identity in (layout.cert_dir / "fullchain.pem", layout.cert_dir / "privkey.pem"):
            previous = identity_previous.get(identity)
            if previous is not None:
                data, uid, gid, mode = previous
                atomic_write(identity, data, mode)
                os.chown(identity, uid, gid)
                os.chmod(identity, mode)
            else:
                identity.unlink(missing_ok=True)
        raise
    atomic_write(layout.unit, UNIT.encode(), 0o644)
    atomic_write(layout.bin,
                 (f"#!/bin/sh\nexport PYTHONPATH={layout.current.parent}\nexec {layout.venv}/bin/python -B -m transport.admin \"$@\"\n").encode(), 0o755)
    if use_letsencrypt:
        hook_dir = layout.path("/etc/letsencrypt/renewal-hooks/deploy")
        hook_dir.mkdir(parents=True, exist_ok=True, mode=0o755)
        hook = hook_dir / "teliphones-rendezvous"
        if hook.exists() and not hook.is_file():
            raise RuntimeError("refusing to replace non-file Certbot deploy hook")
        shutil.copy2(source / "post_renew.py", hook)
        os.chmod(hook, 0o750)
        command(["systemctl", "enable", "--now", "certbot.timer"], check=False)
    from transport.operations import atomic_symlink
    prior_release = layout.release.resolve() if layout.release.exists() else None
    prior_manifest = layout.ownership_manifest.read_bytes() if layout.ownership_manifest.exists() else None
    write_ownership_manifest(layout, release)
    atomic_symlink(release, layout.release)
    try:
        command(["systemctl", "daemon-reload"], check=True)
        command(["systemctl", "enable", "--now", "teliphones-rendezvous.service"], check=True)
    except Exception:
        if prior_release is not None:
            atomic_symlink(prior_release, layout.release)
        else:
            layout.release.unlink(missing_ok=True)
        if unit_previous is None:
            layout.unit.unlink(missing_ok=True)
        else:
            atomic_write(layout.unit, unit_previous, 0o644)
        if shim_previous is None:
            layout.bin.unlink(missing_ok=True)
        else:
            atomic_write(layout.bin, shim_previous, 0o755)
            if shim_owner:
                os.chown(layout.bin, shim_owner[0], shim_owner[1]); os.chmod(layout.bin, shim_owner[2])
        if unit_previous is not None and unit_owner:
            os.chown(layout.unit, unit_owner[0], unit_owner[1]); os.chmod(layout.unit, unit_owner[2])
        if original_config_bytes is None:
            config.unlink(missing_ok=True)
        else:
            atomic_write(config, original_config_bytes, original_config_owner[2] if original_config_owner else 0o640)
            if original_config_owner:
                os.chown(config, original_config_owner[0], original_config_owner[1])
        if prior_manifest is None:
            layout.ownership_manifest.unlink(missing_ok=True)
        else:
            atomic_write(layout.ownership_manifest, prior_manifest, 0o600)
            os.chown(layout.ownership_manifest, 0, 0)
        if credentials_previous is not None:
            atomic_write(layout.credentials, credentials_previous, credentials_owner[2])
            os.chown(layout.credentials, credentials_owner[0], credentials_owner[1])
        for identity in (layout.cert_dir / "fullchain.pem", layout.cert_dir / "privkey.pem"):
            previous = identity_previous.get(identity)
            if previous is not None:
                data, uid, gid, mode = previous
                atomic_write(identity, data, mode)
                os.chown(identity, uid, gid)
                os.chmod(identity, mode)
            else:
                identity.unlink(missing_ok=True)
        if created_release and release.exists() and release != prior_release:
            if release.is_dir() and not release.is_symlink():
                remove_owned_staging_tree(release, expected_uid=0,
                                          expected_device=layout.releases.stat().st_dev)
        raise
    # Wait boundedly for startup and then perform an actual TLS health probe.
    import time
    healthy = False
    for _ in range(10):
        probe = command([str(venv / "bin/python"), "-B", "-m", "transport.admin_health"],
                        check=False, capture_output=True, text=True,
                        env=os.environ | {"PYTHONPATH": str(layout.current.parent)})
        if probe.returncode == 0:
            healthy = True
            break
        time.sleep(1)
    if not healthy:
        if prior_release is not None:
            atomic_symlink(prior_release, layout.release)
            command(["systemctl", "restart", "teliphones-rendezvous.service"], check=False)
        else:
            layout.release.unlink(missing_ok=True)
            command(["systemctl", "disable", "--now", "teliphones-rendezvous.service"], check=False)
        if original_config_bytes is None:
            config.unlink(missing_ok=True)
        else:
            atomic_write(config, original_config_bytes, original_config_owner[2] if original_config_owner else 0o640)
            if original_config_owner:
                os.chown(config, original_config_owner[0], original_config_owner[1])
        if unit_previous is None:
            layout.unit.unlink(missing_ok=True)
        else:
            atomic_write(layout.unit, unit_previous, unit_owner[2] if unit_owner else 0o644)
            if unit_owner:
                os.chown(layout.unit, unit_owner[0], unit_owner[1])
        if shim_previous is None:
            layout.bin.unlink(missing_ok=True)
        else:
            atomic_write(layout.bin, shim_previous, shim_owner[2] if shim_owner else 0o755)
            if shim_owner:
                os.chown(layout.bin, shim_owner[0], shim_owner[1])
        if prior_manifest is None:
            layout.ownership_manifest.unlink(missing_ok=True)
        else:
            atomic_write(layout.ownership_manifest, prior_manifest, 0o600)
            os.chown(layout.ownership_manifest, 0, 0)
        if credentials_previous is not None:
            atomic_write(layout.credentials, credentials_previous, credentials_owner[2])
            os.chown(layout.credentials, credentials_owner[0], credentials_owner[1])
        for identity in (layout.cert_dir / "fullchain.pem", layout.cert_dir / "privkey.pem"):
            previous = identity_previous.get(identity)
            if previous is not None:
                data, uid, gid, mode = previous
                atomic_write(identity, data, mode)
                os.chown(identity, uid, gid)
                os.chmod(identity, mode)
            else:
                identity.unlink(missing_ok=True)
        if created_release and release.exists() and not release.is_symlink():
            remove_owned_staging_tree(release, expected_uid=0,
                                      expected_device=layout.releases.stat().st_dev)
        raise RuntimeError("post-install HTTPS health check failed; previous release restored or incomplete install disabled")
    command([str(release / "venv/bin/python"), "-B", "-m", "transport.server",
             "--config", str(layout.config), "--check-config"], check=True,
            env=os.environ | {"PYTHONPATH": str(release)})
    print("Installation complete. Verify: systemctl --no-pager status teliphones-rendezvous")
    print("Enroll PBXs with: sudo teliphones-rendezvous enrol issue <pbx-id>")
    print(f"Public endpoint: {host}, TCP {tcp_port}/TLS and UDP {udp_port} discovery.")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, default=Path(__file__).resolve().parent)
    parser.add_argument("--tcp-port", type=int)
    parser.add_argument("--udp-port", type=int)
    args = parser.parse_args()
    try:
        check_os(); check_resources()
        if os.geteuid() != 0:
            raise PermissionError("Run with sudo: sudo python3 transport/install.py")
        host = validate_hostname(ask("Public rendezvous hostname"))
        tcp = int(ask("HTTPS/TLS TCP port", str(args.tcp_port or 443)))
        udp = int(ask("UDP discovery port", str(args.udp_port or 51822)))
        if tcp == udp or not all(1 <= port <= 65535 for port in (tcp, udp)):
            raise ValueError("invalid or duplicate ports")
        print("Resolving public DNS records...")
        resolve_public(host)
        cert_mode = ask("TLS certificate: enter 'import' or 'letsencrypt'")
        if cert_mode == "import":
            cert = Path(getpass.getpass("Certificate chain path: ")).expanduser()
            key = Path(getpass.getpass("Private key path: ")).expanduser()
            letsencrypt = False
        elif cert_mode == "letsencrypt":
            cert = key = None; letsencrypt = True
        else:
            raise ValueError("certificate mode must be import or letsencrypt")
        install(source=args.source.resolve(), layout=Layout(), hostname=host, tcp_port=tcp,
                udp_port=udp, cert=cert, key=key, use_letsencrypt=letsencrypt,
                allow_firewall=True)
        return 0
    except (OSError, ValueError, RuntimeError, PermissionError, subprocess.CalledProcessError) as exc:
        print(f"installer: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
