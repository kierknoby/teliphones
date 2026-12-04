"""TELIPHONES Rendezvous operator command, v1. All mutations require root."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import grp
from pathlib import Path
import shutil
import subprocess
import stat
import sys
import tarfile
import tempfile
import time
import urllib.request

from . import __version__
from .operations import (Layout, atomic_symlink, atomic_write, consume_credential,
                         issue_credential, load_service_config, redact_config, save_service_config,
                         validate_hostname, with_config_lock)


def require_root() -> None:
    if os.geteuid() != 0:
        raise PermissionError("this command requires root (run with sudo)")


def run(args: list[str], *, check=True, capture=False, env=None) -> subprocess.CompletedProcess:
    return subprocess.run(args, check=check, text=True,
                          stdout=subprocess.PIPE if capture else None,
                          stderr=subprocess.PIPE if capture else None, env=env)


def installed_source(layout: Layout) -> Path:
    path = layout.release
    if path.is_symlink():
        resolved = path.resolve()
        if resolved.parent != layout.releases.resolve():
            raise RuntimeError("active release link points outside managed releases")
    elif path.exists():
        raise RuntimeError("active release path is not a managed symlink")
    if not path.exists():
        raise RuntimeError("TELIPHONES Rendezvous is not installed")
    return path.resolve()


def config_object(layout: Layout) -> dict:
    return load_service_config(layout.config)


def config_snapshot(path: Path) -> tuple[bytes, int, int, int]:
    info = path.stat(follow_symlinks=False)
    if path.is_symlink() or not path.is_file():
        raise ValueError("unsafe service configuration path")
    return path.read_bytes(), info.st_uid, info.st_gid, info.st_mode & 0o777


def restore_config_snapshot(path: Path, snapshot: tuple[bytes, int, int, int]) -> None:
    data, uid, gid, mode = snapshot
    atomic_write(path, data, mode)
    os.chown(path, uid, gid)
    os.chmod(path, mode)


def wait_config_generation(layout: Layout, expected: str, *, timeout: float = 5.0) -> bool:
    validation = run([str(layout.venv / "bin/python"), "-B", "-m",
                      "transport.admin_validate", str(layout.config), "--generation"],
                     capture=True, env=os.environ | {"PYTHONPATH": str(layout.release)})
    details = json.loads(validation.stdout)
    expected = expected or details["generation"]
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            request = urllib.request.Request(
                f"https://{details['hostname']}:{details['tcp_port']}/healthz", method="GET")
            with urllib.request.urlopen(request, context=ssl.create_default_context(), timeout=1) as response:
                payload = json.load(response)
            if payload.get("status") == "ok" and payload.get("generation") == expected:
                return True
        except (OSError, ValueError, ssl.SSLError):
            pass
        time.sleep(0.1)
    return False


def reload_and_confirm(layout: Layout, expected_generation: str) -> None:
    run(["systemctl", "reload", "teliphones-rendezvous.service"])
    if not wait_config_generation(layout, expected_generation):
        raise RuntimeError("daemon did not confirm the requested configuration generation")


def commit_config_change(layout: Layout, config: dict, description: str) -> None:
    previous = config_snapshot(layout.config)
    save_service_config(layout.config, config)
    try:
        candidate = run([str(layout.venv / "bin/python"), "-B", "-m",
                         "transport.admin_validate", str(layout.config), "--generation"],
                        capture=True, env=os.environ | {"PYTHONPATH": str(layout.release)})
        reload_and_confirm(layout, json.loads(candidate.stdout)["generation"])
    except Exception as failure:
        restore_config_snapshot(layout.config, previous)
        try:
            old_config = run([str(layout.venv / "bin/python"), "-B", "-m",
                              "transport.admin_validate", str(layout.config), "--generation"],
                             capture=True, env=os.environ | {"PYTHONPATH": str(layout.release)})
            reload_and_confirm(layout, json.loads(old_config.stdout)["generation"])
        except Exception as rollback_failure:
            raise RuntimeError(
                f"{description} failed and rollback reload is unconfirmed; prior file was restored: {rollback_failure}"
            ) from failure
        raise RuntimeError(f"{description} failed; prior config and daemon generation restored") from failure


def commit_enrolment(layout: Layout, config: dict, token: str, pbx_id: str,
                     public_key: str, proof: str) -> None:
    """Consume a credential and update enrolment as one recoverable operation.

    Consumption is durable before configuration becomes visible. If activation
    cannot be confirmed, the prior config is restored and the token is returned
    to its still-live, unused state under the ledger lock.
    """
    from .operations import load_json, save_json, StateLock
    previous_ledger = layout.credentials.read_bytes() if layout.credentials.exists() else None
    previous_ledger_info = (layout.credentials.stat(follow_symlinks=False)
                            if previous_ledger is not None else None)
    digest = hashlib.sha256(token.encode("ascii", errors="ignore")).hexdigest()
    try:
        consume_credential(layout.credentials, token, pbx_id, public_key, proof)
        config["enrolled_pbxs"][pbx_id] = public_key
        commit_config_change(layout, config, "enrolment")
    except Exception:
        if previous_ledger is not None:
            with StateLock(layout.credentials):
                atomic_write(layout.credentials, previous_ledger,
                             previous_ledger_info.st_mode & 0o777)
                os.chown(layout.credentials, previous_ledger_info.st_uid,
                         previous_ledger_info.st_gid)
                os.chmod(layout.credentials, previous_ledger_info.st_mode & 0o777)
        raise


def cmd_status(args, layout: Layout) -> int:
    try:
        source = installed_source(layout)
        state = "installed"
    except (RuntimeError, OSError):
        source, state = None, "not-installed"
    print(f"TELIPHONES Rendezvous {__version__}: {state}")
    if source:
        result = run(["systemctl", "is-active", "teliphones-rendezvous.service"], check=False, capture=True)
        print("service:", result.stdout.strip() or "unknown")
        health = run([str(layout.venv / "bin/python"), "-B", "-m", "transport.admin_health"],
                 check=False, capture=True,
                     env=os.environ | {"PYTHONPATH": str(layout.current.parent)})
        print("health:", (health.stdout or "unavailable").strip())
        try:
            config = config_object(layout)
            print("configured:", json.dumps({k: config[k] for k in ("public_hostname", "tcp_port", "udp_port") if k in config}))
        except Exception as exc:
            print("configuration: unavailable (details withheld)", file=sys.stderr)
        return 0
    return 3


def cmd_health(args, layout: Layout) -> int:
    from . import protocol as p
    config = config_object(layout)
    host = validate_hostname(config["public_hostname"])
    port = int(config["tcp_port"])
    context = ssl.create_default_context()
    request = urllib.request.Request(f"https://{host}:{port}/healthz", method="GET")
    with urllib.request.urlopen(request, context=context, timeout=5) as response:
        result = json.load(response)
    if result.get("status") != "ok" or result.get("protocol") != p.PROTOCOL:
        print("Health check failed", file=sys.stderr)
        return 1
    print(f"healthy: {p.PROTOCOL}")
    return 0


def cmd_version(args, layout: Layout) -> int:
    from . import protocol as p
    print(f"TELIPHONES Rendezvous {__version__} ({p.PROTOCOL})")
    return 0


def cmd_enrol(args, layout: Layout) -> int:
    require_root()
    state_path = layout.credentials
    if args.action == "issue":
        with with_config_lock(layout.config):
            if args.authorize_reenrolment:
                expected = f"REENROL {args.pbx_id}"
                if input(f"Type {expected!r} to authorize re-enrolment of this revoked identity: ").strip() != expected:
                    raise ValueError("re-enrolment authorization did not match")
            token, expiry = issue_credential(
                state_path, args.pbx_id, args.public_key, args.ttl,
                authorize_reenrolment=args.authorize_reenrolment)
        print(f"PBX ID: {args.pbx_id}\nExpires (UTC epoch): {expiry}\nSingle-use enrolment credential (copy now):\n{token}")
        return 0
    from . import protocol as p
    import getpass
    token = getpass.getpass("Single-use enrolment credential: ")
    if args.proof_file:
        proof_path = Path(args.proof_file)
        if proof_path.is_symlink() or not proof_path.is_file() or proof_path.stat().st_mode & 0o077:
            raise ValueError("proof file must be a regular file with mode 0600 or stricter")
        proof = proof_path.read_text(encoding="ascii").strip()
    else:
        proof = input("PBX proof-of-possession signature (base64url): ").strip()
    key = args.public_key
    p.public_key(key)
    with with_config_lock(layout.config):
        config = config_object(layout)
        if not isinstance(config.get("enrolled_pbxs"), dict):
            raise ValueError("configuration enrolment list is invalid")
        if args.pbx_id in config["enrolled_pbxs"]:
            raise ValueError("PBX ID already enrolled; use revoke before re-enrolment")
        commit_enrolment(layout, config, token, args.pbx_id, key, proof)
    print(f"Enrolled {args.pbx_id}; verify reload with 'teliphones-rendezvous diagnostics'.")
    return 0


def cmd_list(args, layout: Layout) -> int:
    config = config_object(layout)
    print("PBX ID\tEd25519 public key")
    for ident, key in sorted(config["enrolled_pbxs"].items()):
        print(f"{ident}\t{key}")
    return 0


def cmd_revoke(args, layout: Layout) -> int:
    require_root()
    from .operations import StateLock, load_json, save_json
    with with_config_lock(layout.config):
        config = config_object(layout)
        if not isinstance(config.get("enrolled_pbxs"), dict):
            raise ValueError("configuration enrolment list is invalid")
        if args.pbx_id not in config["enrolled_pbxs"]:
            raise ValueError("PBX ID is not enrolled")
        public_key = config["enrolled_pbxs"][args.pbx_id]
        ledger_existed = layout.credentials.exists()
        ledger_snapshot = layout.credentials.read_bytes() if ledger_existed else None
        ledger_info = layout.credentials.stat(follow_symlinks=False) if ledger_existed else None
        with StateLock(layout.credentials):
            ledger = load_json(layout.credentials, {"schema": 1, "credentials": {}, "revoked": {}})
            if ledger.get("schema") != 1 or not isinstance(ledger.get("credentials"), dict):
                raise ValueError("unsupported enrolment ledger")
            revoked = ledger.setdefault("revoked", {})
            if not isinstance(revoked, dict):
                raise ValueError("invalid revocation ledger")
            keys = revoked.setdefault(args.pbx_id, [])
            if not isinstance(keys, list):
                raise ValueError("invalid revocation entry")
            if public_key not in keys:
                keys.append(public_key)
                keys.sort()
            now = int(time.time())
            for credential in ledger["credentials"].values():
                if (isinstance(credential, dict) and credential.get("pbx_id") == args.pbx_id
                        and credential.get("public_key") == public_key
                        and credential.get("used") is False):
                    credential["used"] = True
                    credential["consumed_at"] = now
            save_json(layout.credentials, ledger)
            del config["enrolled_pbxs"][args.pbx_id]
            try:
                commit_config_change(layout, config, "revocation")
            except Exception:
                if ledger_snapshot is None:
                    layout.credentials.unlink(missing_ok=True)
                else:
                    atomic_write(layout.credentials, ledger_snapshot,
                                 ledger_info.st_mode & 0o777)
                    os.chown(layout.credentials, ledger_info.st_uid, ledger_info.st_gid)
                    os.chmod(layout.credentials, ledger_info.st_mode & 0o777)
                raise
    print(f"Revoked {args.pbx_id}; control channels and its transport attempts are fenced on accepted reload.")
    return 0


def cmd_diagnostics(args, layout: Layout) -> int:
    config = config_object(layout)
    print("Version:", __version__)
    print("Configuration (redacted):")
    print(json.dumps(redact_config(config), indent=2, sort_keys=True))
    result = run(["systemctl", "show", "teliphones-rendezvous.service",
                  "--property=LoadState,ActiveState,SubState,MainPID,FragmentPath"], check=False, capture=True)
    print("Service:")
    print(result.stdout.strip() or "unavailable")
    journal = run(["journalctl", "-u", "teliphones-rendezvous.service", "-n", "30", "--no-pager"], check=False, capture=True)
    print("Recent service journal (filtered):")
    for line in (journal.stdout or "").splitlines():
        if any(secret in line.lower() for secret in ("token", "credential", "private key", "signature", "authorization", "bearer")):
            print("[REDACTED SENSITIVE JOURNAL LINE]")
        else:
            print(line[:500])
    print("Sensitive configuration values and logs are omitted.")
    return 0


def cmd_reload(args, layout: Layout) -> int:
    require_root()
    run([str(layout.venv / "bin/python"), "-B", "-m", "transport.admin_validate",
         str(layout.config), "--check-config"],
        env=os.environ | {"PYTHONPATH": str(layout.release)})
    details = run([str(layout.venv / "bin/python"), "-B", "-m",
                   "transport.admin_validate", str(layout.config), "--generation"],
                  capture=True, env=os.environ | {"PYTHONPATH": str(layout.release)})
    reload_and_confirm(layout, json.loads(details.stdout)["generation"])
    print("Reload accepted by the daemon.")
    return 0


def safe_extract(archive: Path, destination: Path) -> None:
    with tarfile.open(archive, "r:gz") as tar:
        members = tar.getmembers()
        if not members or len(members) > 5000 or sum(member.size for member in members) > 128 * 1024 * 1024:
            raise ValueError("upgrade archive has invalid member count")
        seen: set[Path] = set()
        for member in members:
            name = Path(member.name)
            if (name.is_absolute() or ".." in name.parts or not name.parts
                    or name.parts[0] != "transport" or name in seen):
                raise ValueError("upgrade archive contains paths outside transport/")
            seen.add(name)
            if not (member.isdir() or member.isreg()):
                raise ValueError("upgrade archive contains an unsafe file type")
            if member.size > 32 * 1024 * 1024:
                raise ValueError("upgrade archive member is too large")
        for member in members:
            target = destination.joinpath(*Path(member.name).parts)
            if member.isdir():
                target.mkdir(parents=True, exist_ok=True, mode=0o750)
                continue
            target.parent.mkdir(parents=True, exist_ok=True, mode=0o750)
            source = tar.extractfile(member)
            if source is None:
                raise ValueError("upgrade archive member could not be read")
            with source, target.open("xb") as output:
                shutil.copyfileobj(source, output, length=1024 * 1024)
            os.chmod(target, 0o750 if member.mode & 0o111 else 0o640)


def verify_archive(path: Path, expected: str) -> str:
    if not path.is_file() or path.is_symlink():
        raise ValueError("upgrade archive must be a regular local file")
    actual = hashlib.sha256(path.read_bytes()).hexdigest()
    if not expected or actual.lower() != expected.lower():
        raise ValueError("upgrade archive SHA-256 does not match the explicitly supplied digest")
    return actual


def verify_release_compatibility(source: Path, layout: Layout) -> None:
    import tomllib
    from packaging.specifiers import SpecifierSet
    from packaging.version import Version

    version_path = source / "VERSION"
    pyproject = source / "pyproject.toml"
    lockfile = source / "requirements.lock"
    if not version_path.is_file() or not pyproject.is_file() or not lockfile.is_file():
        raise ValueError("release must include VERSION, pyproject.toml and requirements.lock")
    version = version_path.read_text(encoding="ascii").strip()
    if not version or len(version) > 64:
        raise ValueError("release version metadata is invalid")
    try:
        metadata = tomllib.loads(pyproject.read_text(encoding="utf-8"))
        project = metadata["project"]
        declared_version = Version(project["version"])
        package_version = Version(version)
        specifier = SpecifierSet(project["requires-python"])
    except (KeyError, TypeError, ValueError, tomllib.TOMLDecodeError) as exc:
        raise ValueError("release compatibility metadata is malformed") from exc
    if declared_version != package_version:
        raise ValueError("VERSION and pyproject package version do not match")
    if Version("3.11") not in specifier:
        raise ValueError("release does not support the minimum Python baseline")
    current = Version(".".join(map(str, sys.version_info[:3])))
    if current not in specifier:
        raise ValueError("current interpreter is incompatible with the release")


def safe_extract_backup(archive: Path, destination: Path, allowed_roots: set[str]) -> None:
    with tarfile.open(archive, "r:gz") as tar:
        members = tar.getmembers()
        if not members or len(members) > 1024 or sum(item.size for item in members) > 64 * 1024 * 1024:
            raise ValueError("backup has invalid member count or total size")
        seen: set[Path] = set()
        for member in members:
            name = Path(member.name)
            if (name.is_absolute() or ".." in name.parts or not name.parts
                    or not any(member.name == root or member.name.startswith(root + "/") for root in allowed_roots)
                    or name in seen or not (member.isdir() or member.isreg())):
                raise ValueError("backup contains unsafe paths or file types")
            seen.add(name)
            allowed_modes = {0o700, 0o750} if member.isdir() else {0o600, 0o640}
            if (member.uid != 0 or member.gid != 0 or member.mode not in allowed_modes):
                raise ValueError("backup contains invalid ownership or permissions")
            if member.size > 32 * 1024 * 1024:
                raise ValueError("backup member is too large")
        for member in members:
            target = destination.joinpath(*Path(member.name).parts)
            if member.isdir():
                target.mkdir(parents=True, exist_ok=True, mode=0o700)
                continue
            target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            source = tar.extractfile(member)
            if source is None:
                raise ValueError("backup member could not be read")
            with source, target.open("xb") as output:
                shutil.copyfileobj(source, output, length=1024 * 1024)
            os.chmod(target, 0o600)


def load_ownership_manifest(layout: Layout, *, expected_uid: int = 0) -> dict:
    from .operations import validate_venv_symlink

    path = layout.ownership_manifest
    if path.is_symlink() or not path.is_file():
        raise ValueError("installation ownership manifest is missing or unsafe; refusing removal")
    info = path.stat(follow_symlinks=False)
    if info.st_uid != expected_uid or info.st_mode & 0o077:
        raise ValueError("ownership manifest must be root-owned and mode 0600")
    manifest = json.loads(path.read_text(encoding="utf-8"))
    expected = {str(layout.release), str(layout.releases), str(layout.unit), str(layout.bin),
                str(layout.config.parent), str(layout.credentials.parent), str(layout.backup_dir)}
    if manifest.get("schema") != 1 or set(manifest.get("managed_paths", [])) != expected:
        raise ValueError("ownership manifest does not match expected TELIPHONES paths")
    releases = manifest.get("releases")
    if not isinstance(releases, list):
        raise ValueError("ownership manifest has no verified release inventory")
    releases_info = layout.releases.lstat()
    if not stat.S_ISDIR(releases_info.st_mode) or releases_info.st_uid != expected_uid:
        raise ValueError("managed releases directory is unsafe or not root-owned")
    inventoried_releases = set()
    for release_entry in releases:
        base = Path(release_entry.get("path", ""))
        if base.parent != layout.releases or base.is_symlink() or not base.is_dir():
            raise ValueError("release inventory contains an unsafe path")
        if base.stat().st_uid != expected_uid:
            raise ValueError("release inventory is not root-owned")
        if base in inventoried_releases:
            raise ValueError("release inventory contains a duplicate path")
        inventoried_releases.add(base)
        files = release_entry.get("files")
        if not isinstance(files, dict):
            raise ValueError("release inventory is malformed")
        actual = set()
        for root, directories, filenames in os.walk(base, followlinks=False):
            root_path = Path(root)
            root_info = root_path.lstat()
            if (not stat.S_ISDIR(root_info.st_mode) or root_info.st_uid != expected_uid
                    or root_info.st_dev != releases_info.st_dev):
                raise ValueError(f"unsafe or unowned directory in managed release: {root_path}")
            for name in list(directories):
                candidate = Path(root) / name
                info = candidate.lstat()
                if stat.S_ISLNK(info.st_mode):
                    try:
                        target = validate_venv_symlink(candidate,
                                                       expected_uid=expected_uid,
                                                       expected_device=base.stat().st_dev)
                    except (OSError, ValueError) as exc:
                        raise ValueError(f"symlink in managed release blocks removal: {candidate}") from exc
                    relative = str(candidate.relative_to(base))
                    recorded = files.get(relative)
                    if recorded not in (None, {"symlink": target}):
                        raise ValueError(f"unrecorded or modified release symlink blocks removal: {candidate}")
                    if recorded is not None:
                        actual.add(relative)
                    directories.remove(name)
                elif not stat.S_ISDIR(info.st_mode) or info.st_uid != expected_uid or info.st_dev != releases_info.st_dev:
                    raise ValueError(f"unsafe or unowned directory in managed release: {candidate}")
            for name in filenames:
                candidate = Path(root) / name
                info = candidate.lstat()
                if stat.S_ISLNK(info.st_mode):
                    try:
                        target = validate_venv_symlink(candidate,
                                                       expected_uid=expected_uid,
                                                       expected_device=base.stat().st_dev)
                    except (OSError, ValueError) as exc:
                        raise ValueError(f"symlink in managed release blocks removal: {candidate}") from exc
                    relative = str(candidate.relative_to(base))
                    recorded = files.get(relative)
                    if recorded not in (None, {"symlink": target}):
                        raise ValueError(f"unrecorded or modified release symlink blocks removal: {candidate}")
                    if recorded is not None:
                        actual.add(relative)
                    continue
                if not stat.S_ISREG(info.st_mode) or info.st_uid != expected_uid or info.st_dev != releases_info.st_dev:
                    raise ValueError("unexpected object in managed release blocks removal")
                relative = str(candidate.relative_to(base))
                actual.add(relative)
                recorded = files.get(relative)
                if (not isinstance(recorded, dict)
                        or hashlib.sha256(candidate.read_bytes()).hexdigest() != recorded.get("sha256")
                    or stat.S_IMODE(info.st_mode) != recorded.get("mode")):
                    raise ValueError(f"unrecorded or modified release file blocks removal: {candidate}")
        if actual != set(files):
            raise ValueError(f"release inventory mismatch blocks removal: {base}")
    if {entry for entry in layout.releases.iterdir()} != inventoried_releases:
        raise ValueError("managed releases contain paths absent from the ownership inventory")
    return manifest


def verified_tree_targets(path: Path, *, expected_uid: int = 0) -> list[Path]:
    """Enumerate a managed tree without crossing symlinks or mount boundaries."""
    if path.is_symlink():
        raise ValueError(f"refusing symlink target: {path}")
    if not path.exists():
        return []
    root_info = path.lstat()
    if not path.is_dir() or root_info.st_uid != expected_uid:
        raise ValueError(f"refusing unowned or non-directory target: {path}")
    device = root_info.st_dev
    targets = []
    from .operations import validate_venv_symlink

    for base, directories, files in os.walk(path, topdown=True, followlinks=False):
        base_path = Path(base)
        for name in list(directories):
            item = base_path / name
            info = item.lstat()
            if stat.S_ISLNK(info.st_mode):
                try:
                    validate_venv_symlink(item, expected_uid=expected_uid,
                                          expected_device=device)
                except (OSError, ValueError) as exc:
                    raise ValueError(f"unsafe symlink blocks removal: {item}") from exc
                directories.remove(name)
                targets.append(item)
                continue
            if info.st_dev != device or info.st_uid != expected_uid:
                raise ValueError(f"unsafe, mounted or unowned child blocks removal: {item}")
            targets.append(item)
        for name in files:
            item = base_path / name
            info = item.lstat()
            if stat.S_ISLNK(info.st_mode):
                try:
                    validate_venv_symlink(item, expected_uid=expected_uid,
                                          expected_device=device)
                except (OSError, ValueError) as exc:
                    raise ValueError(f"unsafe symlink blocks removal: {item}") from exc
                targets.append(item)
                continue
            if not stat.S_ISREG(info.st_mode) or info.st_dev != device or info.st_uid != expected_uid:
                raise ValueError(f"unsafe or unowned child blocks removal: {item}")
            targets.append(item)
    return sorted(targets, key=lambda item: len(item.parts), reverse=True) + [path]


def cmd_upgrade(args, layout: Layout) -> int:
    require_root()
    installed_source(layout)
    raw_archive = Path(args.archive)
    if raw_archive.is_symlink():
        raise ValueError("upgrade archive must not be a symlink")
    archive = raw_archive.resolve(strict=True)
    digest = verify_archive(archive, args.sha256)
    prior = layout.release.resolve(strict=True)
    if prior.parent != layout.releases.resolve():
        raise ValueError("active release is outside the managed releases directory")
    stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime()) + "-" + digest[:12]
    release = layout.releases / stamp
    if release.exists() or release.is_symlink():
        raise FileExistsError(f"release already exists: {release}")
    backup = make_backup(layout, label="pre-upgrade-" + stamp)
    if layout.releases.is_symlink():
        raise ValueError("managed releases directory must be a root-owned regular directory")
    layout.releases.mkdir(parents=True, exist_ok=True, mode=0o750)
    releases_info = layout.releases.lstat()
    if not layout.releases.is_dir() or layout.releases.is_symlink() or releases_info.st_uid != 0:
        raise ValueError("managed releases directory must be a root-owned regular directory")
    os.chmod(layout.releases, 0o750)
    release.mkdir(parents=True, mode=0o750)
    try:
        extracted = release / "payload"
        extracted.mkdir(mode=0o750)
        safe_extract(archive, extracted)
        source = extracted / "transport"
        if not (source / "server.py").is_file() or not (source / "requirements.lock").is_file():
            raise ValueError("archive is missing required server or dependency lock files")
        verify_release_compatibility(source, layout)
        app_dir = release / "transport"
        shutil.move(str(source), app_dir)
        shutil.rmtree(extracted)
        source = release
        venv = release / "venv"
        run([sys.executable, "-m", "venv", "--copies", str(venv)])
        run([str(venv / "bin/pip"), "install", "--require-hashes", "-r", str(source / "transport/requirements.lock")])
        # Import source through the release path to avoid any installed package fallback.
        env = os.environ | {"PYTHONPATH": str(release)}
        run([str(venv / "bin/python"), "-B", "-m", "transport.server", "--config",
             str(layout.config), "--check-config"], env=env)
        prior_manifest = layout.ownership_manifest.read_bytes()
        run(["chown", "root:teliphones-rendezvous", str(release)])
        for root, dirs, files in os.walk(release):
            if Path(root).is_symlink():
                dirs[:] = []
                continue
            os.chmod(root, 0o750)
            for filename in files:
                path = Path(root) / filename
                if path.is_symlink():
                    continue
                run(["chown", "root:teliphones-rendezvous", str(path)])
                if path.is_file():
                    os.chmod(path, 0o750 if path.parent.name == "bin" and os.access(path, os.X_OK) else 0o640)
        # Service import path is a stable directory below the active release.
        atomic_symlink(release, layout.release)
        run(["systemctl", "restart", "teliphones-rendezvous.service"])
        try:
            expected = json.loads(run(
                [str(venv / "bin/python"), "-B", "-m", "transport.admin_validate",
                 str(layout.config), "--generation"], capture=True,
                env=os.environ | {"PYTHONPATH": str(release)}).stdout)["generation"]
            if not wait_config_generation(layout, expected, timeout=12):
                raise RuntimeError("new release did not become healthy with the expected config generation")
            from .install import write_ownership_manifest
            write_ownership_manifest(layout, release)
        except Exception:
            atomic_symlink(prior, layout.release)
            atomic_write(layout.ownership_manifest, prior_manifest, 0o600)
            os.chown(layout.ownership_manifest, 0, 0)
            run(["systemctl", "restart", "teliphones-rendezvous.service"], check=False)
            prior_generation = json.loads(run(
                [str(prior / "venv/bin/python"), "-B", "-m", "transport.admin_validate",
                 str(layout.config), "--generation"], capture=True,
                env=os.environ | {"PYTHONPATH": str(prior)}).stdout)["generation"]
            if not wait_config_generation(layout, prior_generation, timeout=12):
                raise RuntimeError(f"upgrade failed and previous release did not recover; backup: {backup}")
            raise RuntimeError(f"upgrade health check failed; prior release restored; backup: {backup}")
        print(f"Upgrade installed from verified SHA-256 {digest}; backup: {backup}")
        return 0
    except Exception:
        if layout.release.resolve() == release.resolve():
            atomic_symlink(prior, layout.release)
            if 'prior_manifest' in locals():
                atomic_write(layout.ownership_manifest, prior_manifest, 0o600)
                os.chown(layout.ownership_manifest, 0, 0)
            run(["systemctl", "restart", "teliphones-rendezvous.service"], check=False)
            try:
                generation = json.loads(run(
                    [str(prior / "venv/bin/python"), "-B", "-m", "transport.admin_validate",
                     str(layout.config), "--generation"], capture=True,
                    env=os.environ | {"PYTHONPATH": str(prior)}).stdout)["generation"]
                operational = wait_config_generation(layout, generation, timeout=12)
            except Exception:
                operational = False
            if not operational:
                raise RuntimeError(f"upgrade failed; prior release pointer restored but service health is unconfirmed: {backup}")
        # Retain the inactive failed release for forensics; do not perform
        # recursive privileged deletion of content not in an ownership manifest.
        raise


def make_backup(layout: Layout, label: str | None = None, *, expected_uid: int = 0) -> Path:
    require_root()
    layout.backup_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    backup_dir_info = layout.backup_dir.lstat()
    if (stat.S_ISLNK(backup_dir_info.st_mode) or not stat.S_ISDIR(backup_dir_info.st_mode)
            or backup_dir_info.st_uid != expected_uid):
        raise ValueError("backup directory must be a root-owned regular directory")
    os.chmod(layout.backup_dir, 0o700)
    path = layout.backup_dir / ((label or time.strftime("backup-%Y%m%dT%H%M%SZ", time.gmtime())) + ".tar.gz")
    with tempfile.NamedTemporaryFile(dir=layout.backup_dir, prefix=".backup-", delete=False) as tmp:
        temporary = Path(tmp.name)
    try:
        with tarfile.open(temporary, "w:gz") as tar:
            for item in (layout.config, layout.credentials, layout.cert_dir):
                if item.exists() and not item.is_symlink():
                    if item.is_dir():
                        info = tar.gettarinfo(str(item), arcname=str(item).lstrip("/"))
                        info.uid = info.gid = 0
                        info.uname = info.gname = "root"
                        info.mode = 0o700 if item == layout.credentials.parent else 0o750
                        tar.addfile(info)
                    if item.is_file():
                        candidates = [item]
                    else:
                        candidates = []
                        for base, directories, files in os.walk(item, followlinks=False):
                            directories[:] = [name for name in directories if not (Path(base) / name).is_symlink()]
                            for name in directories:
                                directory = Path(base) / name
                                info = tar.gettarinfo(str(directory), arcname=str(directory).lstrip("/"))
                                info.uid = info.gid = 0
                                info.uname = info.gname = "root"
                                info.mode = 0o700 if directory == layout.credentials.parent else 0o750
                                tar.addfile(info)
                            candidates.extend(Path(base) / name for name in files)
                    for path in candidates:
                        if path.is_symlink() or not path.is_file():
                            continue
                        info = tar.gettarinfo(str(path), arcname=str(path).lstrip("/"))
                        info.uid = info.gid = 0
                        info.uname = info.gname = "root"
                        info.mode = 0o600 if "privkey" in path.name or path == layout.credentials else 0o640
                        with path.open("rb") as handle:
                            tar.addfile(info, handle)
        os.chmod(temporary, 0o600)
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)
    return path


def cmd_backup(args, layout: Layout) -> int:
    path = make_backup(layout)
    print(f"Protected backup created: {path} (mode 0600; contains sensitive TLS identity material)")
    return 0


def cmd_restore(args, layout: Layout) -> int:
    require_root()
    installed_source(layout)
    archive = Path(args.archive)
    if not archive.is_file() or archive.is_symlink():
        raise ValueError("backup must be a regular file")
    archive_info = archive.stat(follow_symlinks=False)
    if archive_info.st_uid != 0 or archive_info.st_mode & 0o077:
        raise ValueError("backup must be root-owned and inaccessible to group or other users")
    if not args.sha256:
        raise ValueError("restore requires --sha256 to verify the backup integrity")
    if hashlib.sha256(archive.read_bytes()).hexdigest() != args.sha256.lower():
        raise ValueError("backup checksum mismatch")
    pre_restore = make_backup(layout, label="pre-restore-" + time.strftime("%Y%m%dT%H%M%SZ", time.gmtime()))
    with tempfile.TemporaryDirectory(prefix="teliphones-restore-") as temp:
        root = Path(temp)
        root.chmod(0o700)
        allowed_roots = {str(layout.config).lstrip("/"),
                         str(layout.credentials).lstrip("/"),
                         str(layout.cert_dir).lstrip("/")}
        safe_extract_backup(archive, root, allowed_roots)
        staged_config = root / str(layout.config).lstrip("/")
        if not staged_config.is_file():
            raise ValueError("backup does not contain service configuration")
        cert_root = root / str(layout.cert_dir).lstrip("/")
        staged_cert, staged_key = cert_root / "fullchain.pem", cert_root / "privkey.pem"
        if not staged_cert.is_file() or not staged_key.is_file():
            raise ValueError("backup does not contain a complete TLS identity")
        from .operations import filter_revoked_enrolments, load_json, merge_credential_ledgers
        staged_object = json.loads(staged_config.read_text(encoding="utf-8"))
        current_ledger = load_json(
            layout.credentials, {"schema": 1, "credentials": {}, "revoked": {}})
        backup_ledger = load_json(
            root / str(layout.credentials).lstrip("/"),
            {"schema": 1, "credentials": {}, "revoked": {}})
        merged_ledger = merge_credential_ledgers(current_ledger, backup_ledger)
        restored_config = filter_revoked_enrolments(staged_object, merged_ledger)
        backup_enrollments = staged_object.get("enrolled_pbxs", {})
        if not isinstance(backup_enrollments, dict):
            raise ValueError("backup enrolment state is invalid")
        revoked = merged_ledger.setdefault("revoked", {})
        current_enrollments = config_object(layout).get("enrolled_pbxs", {})
        for pbx_id, backup_key in backup_enrollments.items():
            if (current_enrollments.get(pbx_id) != backup_key
                    and backup_key not in revoked.get(pbx_id, [])):
                revoked.setdefault(pbx_id, [])
                revoked[pbx_id].append(backup_key)
        merged_ledger["revoked"] = {pbx_id: sorted(set(keys)) for pbx_id, keys in revoked.items()}
        restored_config = filter_revoked_enrolments(restored_config, merged_ledger)
        # Preserve current enrollments unless explicitly revoked in the merged
        # ledger; a backup must not discard newer administrative state.
        for pbx_id, public_key in config_object(layout).get("enrolled_pbxs", {}).items():
            if public_key not in merged_ledger.get("revoked", {}).get(pbx_id, []):
                restored_config.setdefault("enrolled_pbxs", {})[pbx_id] = public_key
        restored_bytes = (json.dumps(restored_config, sort_keys=True, indent=2) + "\n").encode()
        candidate_config = root / "restored-config.json"
        candidate_config.write_bytes(restored_bytes)
        candidate_config.chmod(0o600)
        validation = run([str(layout.venv / "bin/python"), "-B", "-m",
                  "transport.admin_validate", "--config-json", str(candidate_config),
                  "--certificate", str(staged_cert), "--private-key", str(staged_key),
                  "--json-generation"], capture=True,
                 env=os.environ | {"PYTHONPATH": str(layout.release)})
        restored_generation = json.loads(validation.stdout)["generation"]

        if layout.cert_dir.is_symlink():
            raise ValueError("refusing to restore over symlinked certificate directory")
        previous_files: dict[Path, tuple[bytes, int, int, int]] = {}
        for target in (layout.config, layout.credentials,
                       layout.cert_dir / "fullchain.pem", layout.cert_dir / "privkey.pem"):
            if target.is_symlink():
                raise ValueError(f"refusing restore over symlink: {target}")
            if target.is_file():
                info = target.stat(follow_symlinks=False)
                previous_files[target] = (
                    target.read_bytes(), info.st_uid, info.st_gid, info.st_mode & 0o777)
        try:
            atomic_write(layout.config, restored_bytes, 0o640)
            layout.cert_dir.mkdir(parents=True, exist_ok=True, mode=0o750)
            for root, dirs, files in os.walk(layout.cert_dir, followlinks=False):
                for name in dirs:
                    if (Path(root) / name).is_symlink():
                        raise ValueError("refusing to restore into a symlinked TLS directory")
                for name in files:
                    if (Path(root) / name).is_symlink():
                        raise ValueError("refusing to restore over a symlinked TLS identity")
            atomic_write(layout.cert_dir / "fullchain.pem", staged_cert.read_bytes(), 0o640)
            atomic_write(layout.cert_dir / "privkey.pem", staged_key.read_bytes(), 0o640)
            atomic_write(
                layout.credentials,
                (json.dumps(merged_ledger, sort_keys=True, indent=2) + "\n").encode(),
                0o600)
            run(["chown", "root:teliphones-rendezvous", str(layout.config)])
            run(["chown", "root:root", str(layout.credentials)])
            os.chmod(layout.credentials, 0o600)
            gid = __import__("grp").getgrnam("teliphones-rendezvous").gr_gid
            for root, dirs, files in os.walk(layout.cert_dir, followlinks=False):
                if Path(root).is_symlink():
                    dirs[:] = []
                    continue
                os.chown(root, 0, gid)
                os.chmod(root, 0o750)
                for name in files:
                    item = Path(root) / name
                    if item.is_symlink():
                        raise ValueError("refusing to apply protected modes to a symlinked TLS identity")
                    os.chown(item, 0, gid)
                    os.chmod(item, 0o640)
            run(["systemctl", "restart", "teliphones-rendezvous.service"])
            if not wait_config_generation(layout, restored_generation, timeout=12):
                raise RuntimeError("daemon did not confirm restored configuration generation")
        except Exception:
            for target in (layout.config, layout.credentials,
                           layout.cert_dir / "fullchain.pem", layout.cert_dir / "privkey.pem"):
                snapshot = previous_files.get(target)
                if snapshot is not None:
                    data, uid, gid, mode = snapshot
                    atomic_write(target, data, mode)
                    os.chown(target, uid, gid)
                    os.chmod(target, mode)
                else:
                    target.unlink(missing_ok=True)
            run(["systemctl", "restart", "teliphones-rendezvous.service"], check=False)
            raise RuntimeError(f"restore failed; prior state restored where present; recovery backup: {pre_restore}")
    print("Restored configuration and identity data. Confirm service health and review the system journal.")
    return 0


def cmd_uninstall(args, layout: Layout) -> int:
    require_root()
    manifest = load_ownership_manifest(layout)
    # Validate that the active pointer resolves to the manifest's release.
    source = installed_source(layout)
    recorded_release = Path(manifest.get("release", ""))
    if source != recorded_release.resolve() or recorded_release.parent != layout.releases:
        raise ValueError("active release does not match the root-owned installation manifest")
    protected_metadata = {layout.ownership_manifest}
    for metadata_path in protected_metadata:
        info = metadata_path.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o077:
            raise ValueError(f"unsafe ownership metadata blocks uninstall: {metadata_path}")
    release_targets = verified_tree_targets(layout.releases)
    managed_files = [layout.unit, layout.bin, layout.release]
    for file_path in managed_files:
        if file_path.is_symlink():
            if file_path != layout.release:
                raise ValueError(f"unexpected symlink blocks uninstall: {file_path}")
        elif file_path.exists():
            info = file_path.lstat()
            if not stat.S_ISREG(info.st_mode) or info.st_uid != 0:
                raise ValueError(f"unowned or unsafe file blocks uninstall: {file_path}")
    persistent_targets = []
    if args.purge_data:
        for path in (layout.config.parent, layout.credentials.parent, layout.backup_dir):
            persistent_targets.extend(verified_tree_targets(path))
    # Unit/shim content must still bear the TELIPHONES identity before removal.
    for owned_file in (layout.unit, layout.bin):
        if owned_file.is_file():
            content = owned_file.read_text(errors="replace")
            if "teliphones-rendezvous" not in content.lower():
                raise ValueError(f"unrecognized administrator content blocks removal: {owned_file}")
    targets = (managed_files + release_targets
               + (persistent_targets if args.purge_data else [])
               + [layout.ownership_manifest])
    print("Dry-run removal plan (no changes yet):")
    for path in targets:
        if path.exists() or path.is_symlink():
            print(" -", path)
    if args.dry_run:
        print("Dry run complete; nothing was changed.")
        return 0
    print("Preserved by default: configuration, PBX identities, credentials, TLS certificate/key and backups.")
    if args.purge_data:
        if args.confirm != "PERMANENTLY-REMOVE-TELIPHONES-RENDEZVOUS-DATA":
            raise ValueError("purge requires --confirm PERMANENTLY-REMOVE-TELIPHONES-RENDEZVOUS-DATA")
        if input("Type the exact server hostname to confirm permanent data removal: ").strip() != config_object(layout).get("public_hostname"):
            raise ValueError("hostname confirmation did not match; no data was removed")
    else:
        answer = input("Uninstall service and application only; preserve data? [y/N] ").strip().lower()
        if answer != "y":
            print("Cancelled")
            return 1
    if layout.release.exists() or layout.release.is_symlink():
        backup = make_backup(layout, label="pre-uninstall-" + time.strftime("%Y%m%dT%H%M%SZ", time.gmtime()))
        print("Pre-uninstall backup:", backup)
    run(["systemctl", "disable", "--now", "teliphones-rendezvous.service"], check=False)
    run(["systemctl", "daemon-reload"], check=False)
    for item in (layout.release, *release_targets):
        if item.is_symlink():
            item.unlink()
        elif item.is_dir():
            item.rmdir()
        elif item.exists():
            item.unlink()
    for item in (layout.bin, layout.unit):
        if item.exists():
            item.unlink()
    if args.purge_data:
        for item in (layout.config.parent, layout.credentials.parent, layout.backup_dir):
            for target in verified_tree_targets(item):
                if target.is_dir():
                    target.rmdir()
                else:
                    target.unlink()
    layout.ownership_manifest.unlink(missing_ok=True)
    print("Uninstalled owned service/application resources. Shared dependencies, firewall rules and unrelated certificates were not removed.")
    return 0


def cmd_reconcile_releases(args, layout: Layout, *, expected_uid: int = 0,
                           expected_gid: int = 0) -> int:
    """Inventory verified root-owned inactive releases for safe future removal."""
    require_root()
    installed_source(layout)
    active = layout.release.resolve(strict=True)
    if active.parent != layout.releases.resolve():
        raise ValueError("active release is outside the managed releases directory")
    manifest = load_ownership_manifest(layout, expected_uid=expected_uid)
    from .install import write_ownership_manifest
    write_ownership_manifest(layout, active, expected_uid=expected_uid,
                             expected_gid=expected_gid)
    refreshed = load_ownership_manifest(layout, expected_uid=expected_uid)
    inventoried = {Path(item["path"]) for item in refreshed["releases"]}
    actual = set(layout.releases.iterdir())
    if inventoried != actual:
        raise RuntimeError("release inventory reconciliation is incomplete; no release was deleted")
    print("Verified managed release inventory refreshed. Inactive releases remain preserved; review before any separate removal.")
    return 0


def parser_for(layout: Layout = Layout()):
    parser = argparse.ArgumentParser(prog="teliphones-rendezvous")
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("status", "health", "version", "list", "diagnostics", "reload", "backup", "uninstall"):
        command = sub.add_parser(name)
        command.set_defaults(handler={"status": cmd_status, "health": cmd_health,
            "version": cmd_version, "list": cmd_list, "diagnostics": cmd_diagnostics,
            "reload": cmd_reload, "backup": cmd_backup, "uninstall": cmd_uninstall}[name])
    enrol = sub.add_parser("enrol")
    enrol_sub = enrol.add_subparsers(dest="action", required=True)
    issue = enrol_sub.add_parser("issue")
    issue.add_argument("pbx_id"); issue.add_argument("public_key"); issue.add_argument("--ttl", type=int, default=600)
    issue.add_argument("--authorize-reenrolment", action="store_true",
                       help="explicitly authorize a fresh credential for a revoked PBX key")
    issue.set_defaults(handler=cmd_enrol)
    complete = enrol_sub.add_parser("complete")
    complete.add_argument("pbx_id"); complete.add_argument("public_key")
    complete.add_argument("--proof-file", help="protected 0600 file containing the proof signature")
    complete.set_defaults(handler=cmd_enrol)
    revoke = sub.add_parser("revoke"); revoke.add_argument("pbx_id"); revoke.set_defaults(handler=cmd_revoke)
    upgrade = sub.add_parser("upgrade"); upgrade.add_argument("archive"); upgrade.add_argument("--sha256", required=True); upgrade.set_defaults(handler=cmd_upgrade)
    restore = sub.add_parser("restore"); restore.add_argument("archive"); restore.add_argument("--sha256", required=True); restore.set_defaults(handler=cmd_restore)
    uninstall = sub.choices["uninstall"]
    uninstall.add_argument("--purge-data", action="store_true"); uninstall.add_argument("--confirm", default="")
    uninstall.add_argument("--dry-run", action="store_true", help="show validated removal targets without changing the host")
    reconcile = sub.add_parser("reconcile-releases")
    reconcile.set_defaults(handler=cmd_reconcile_releases)
    return parser


def main(argv: list[str] | None = None, *, layout: Layout = Layout()) -> int:
    parser = parser_for(layout)
    args = parser.parse_args(argv)
    try:
        return args.handler(args, layout)
    except (OSError, ValueError, RuntimeError, subprocess.CalledProcessError) as exc:
        print(f"teliphones-rendezvous: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
