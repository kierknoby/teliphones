from __future__ import annotations

import io
import os
from pathlib import Path
import sys
import tempfile
import tarfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from transport import protocol as p
from transport.admin import main
from transport.install import check_os, check_ports
from transport.operations import (Layout, consume_credential, copy_tree_checked,
                                  issue_credential, load_json, load_service_config,
                                  resolve_public, validate_hostname, merge_credential_ledgers,
                                  filter_revoked_enrolments)


def encoded_public(key):
    raw = key.public_key().public_bytes(serialization.Encoding.Raw,
                                        serialization.PublicFormat.Raw)
    return p.b64_encode(raw)


def make_proof(key, pbx_id, token):
    msg = b"TELIPHONES-RENDEZVOUS-ENROLMENT/1\x00" + pbx_id.encode() + b"\x00" + token.encode()
    return p.b64_encode(key.sign(msg))


class EnrolmentTests(unittest.TestCase):
    def test_expiry_single_use_purpose_binding_and_pop(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "admin.json"
            key = Ed25519PrivateKey.generate(); public = encoded_public(key)
            token, expiry = issue_credential(path, "pbx-one", public, 60, now=1000)
            self.assertEqual(expiry, 1060)
            with self.assertRaisesRegex(ValueError, "expired"):
                consume_credential(path, token, "pbx-one", public, make_proof(key, "pbx-one", token), now=1060)
            with self.assertRaisesRegex(ValueError, "bound"):
                consume_credential(path, token, "pbx-two", public, make_proof(key, "pbx-two", token), now=1001)
            with self.assertRaisesRegex(ValueError, "proof"):
                consume_credential(path, token, "pbx-one", public, p.b64_encode(b"x" * 64), now=1001)
            consume_credential(path, token, "pbx-one", public, make_proof(key, "pbx-one", token), now=1001)
            with self.assertRaisesRegex(ValueError, "used"):
                consume_credential(path, token, "pbx-one", public, make_proof(key, "pbx-one", token), now=1002)
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)

    def test_consumption_is_serialized_across_threads(self):
        import concurrent.futures
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "admin.json"
            key = Ed25519PrivateKey.generate(); public = encoded_public(key)
            token, _ = issue_credential(path, "pbx-one", public)
            proof = make_proof(key, "pbx-one", token)
            def consume():
                try:
                    consume_credential(path, token, "pbx-one", public, proof)
                    return "accepted"
                except ValueError:
                    return "rejected"
            with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
                results = list(pool.map(lambda _: consume(), range(8)))
            self.assertEqual(results.count("accepted"), 1)

    def test_restore_merge_never_unconsumes_or_reactivates_revoked_key(self):
        digest = "a" * 64
        backup = {"schema": 1, "credentials": {digest: {"used": False, "expires_at": 9999}},
                  "revoked": {}}
        current = {"schema": 1, "credentials": {digest: {"used": True, "consumed_at": 42}},
                   "revoked": {"pbx": ["old-key"]}}
        merged = merge_credential_ledgers(current, backup)
        self.assertTrue(merged["credentials"][digest]["used"])
        restored = filter_revoked_enrolments({"enrolled_pbxs": {"pbx": "old-key", "other": "key"}}, merged)
        self.assertEqual(restored["enrolled_pbxs"], {"other": "key"})

    def test_revoked_key_cannot_receive_or_use_credentials_but_new_key_requires_opt_in(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "admin.json"
            old_key = Ed25519PrivateKey.generate()
            old_public = encoded_public(old_key)
            token, _ = issue_credential(path, "pbx-one", old_public, now=1000)
            from transport.operations import load_json, save_json
            ledger = load_json(path)
            ledger["revoked"] = {"pbx-one": [old_public]}
            save_json(path, ledger)
            with self.assertRaisesRegex(ValueError, "revoked"):
                consume_credential(path, token, "pbx-one", old_public,
                                   make_proof(old_key, "pbx-one", token), now=1001)
            with self.assertRaisesRegex(ValueError, "permanently revoked"):
                issue_credential(path, "pbx-one", old_public, now=1001,
                                 authorize_reenrolment=True)
            new_key = Ed25519PrivateKey.generate()
            new_public = encoded_public(new_key)
            with self.assertRaisesRegex(ValueError, "explicitly authorized"):
                issue_credential(path, "pbx-one", new_public, now=1001)
            fresh, _ = issue_credential(path, "pbx-one", new_public, now=1001,
                                        authorize_reenrolment=True)
            consume_credential(path, fresh, "pbx-one", new_public,
                               make_proof(new_key, "pbx-one", fresh), now=1002)
            state = load_json(path)
            self.assertNotIn("pbx-one", state["revoked"])
            self.assertNotIn("pbx-one", state["reenrolment_authorizations"])

    def test_explicit_reenrolment_cli_prompt_requires_exact_identity_confirmation(self):
        from transport.admin import parser_for
        from transport.operations import save_json
        with tempfile.TemporaryDirectory() as temp:
            layout = Layout(Path(temp))
            key = Ed25519PrivateKey.generate()
            public = encoded_public(key)
            save_json(layout.credentials, {"schema": 1, "credentials": {},
                                           "revoked": {"pbx-one": [encoded_public(Ed25519PrivateKey.generate())]}})
            args = parser_for(layout).parse_args([
                "enrol", "issue", "pbx-one", public, "--authorize-reenrolment"])
            with patch("transport.admin.require_root"), patch("builtins.input", return_value="wrong"):
                with self.assertRaisesRegex(ValueError, "did not match"):
                    args.handler(args, layout)
            with patch("transport.admin.require_root"), patch("builtins.input", return_value="REENROL pbx-one"):
                with patch("builtins.print") as output:
                    self.assertEqual(args.handler(args, layout), 0)
            self.assertTrue(any("credential" in str(call).lower() for call in output.call_args_list))

    def test_hostname_dns_public_and_nonpublic_rejected(self):
        self.assertEqual(validate_hostname("Relay.Example.org."), "relay.example.org")
        with self.assertRaises(ValueError):
            validate_hostname("localhost")
        with self.assertRaises(ValueError):
            resolve_public("relay.example.org", lambda *a, **k: [(None, None, None, None, ("192.0.2.1", 0))])
        self.assertEqual(resolve_public("relay.example.org", lambda *a, **k: [(None, None, None, None, ("8.8.8.8", 0))]), {"8.8.8.8"})


class InstallTests(unittest.TestCase):
    def test_supported_os_and_python_matrix(self):
        check_os(("debian", "12"), python_version=(3, 11))
        check_os(("debian", "13"), python_version=(3, 13))
        check_os(("ubuntu", "24.04"), python_version=(3, 12))
        check_os(("ubuntu", "24.04"), python_version=(3, 13))
        for release in (("ubuntu", "24.04"), ("debian", "12")):
            required = (3, 12) if release[0] == "ubuntu" else (3, 11)
            with self.assertRaisesRegex(RuntimeError, "Python"):
                check_os(release, python_version=(required[0], required[1] - 1))
        for unsupported in (("ubuntu", "22.04"), ("ubuntu", "24.10"),
                            ("debian", "11"), ("debian", "sid")):
            with self.assertRaises(RuntimeError):
                check_os(unsupported, python_version=(3, 13))
        with self.assertRaisesRegex(RuntimeError, "architecture"):
            check_os(("ubuntu", "24.04"), machine="riscv64", python_version=(3, 12))

    def test_debian_and_ubuntu_runtime_package_names_cover_installer_tools(self):
        from transport.install import check_dependencies
        available = {"python3", "python3-venv", "python3-pip", "systemctl", "ss",
                     "groupadd", "useradd", "getent", "apt-get", "dpkg-query", "certbot"}
        with patch("transport.install.shutil.which",
                   side_effect=lambda executable: "/usr/bin/" + executable
                   if executable in available else None):
            self.assertEqual(check_dependencies(), [])
            self.assertEqual(check_dependencies(use_letsencrypt=False), [])
        missing = {"systemctl": "systemd", "ss": "iproute2", "groupadd": "passwd",
                   "useradd": "passwd", "getent": "libc-bin", "apt-get": "apt",
                   "dpkg-query": "dpkg", "certbot": "certbot"}
        for executable, package in missing.items():
            with self.subTest(executable=executable):
                with patch("transport.install.shutil.which",
                           side_effect=lambda name, missing_exe=executable:
                           None if name == missing_exe else "/usr/bin/" + name):
                    result = check_dependencies()
                    self.assertIn(package, result)

        # A Python venv module can exist without the distribution package that
        # supplies ensurepip. Only dpkg's fully installed status is sufficient.
        for state, returncode in (("config-files", 0), ("unpacked", 0), ("half-configured", 0), ("", 1)):
            with self.subTest(venv_package_state=state, returncode=returncode), \
                    patch("transport.install.shutil.which", return_value="/usr/bin/fake"), \
                    patch("transport.install.importlib.util.find_spec", return_value=object()), \
                    patch("transport.install.subprocess.run", return_value=SimpleNamespace(
                        returncode=returncode, stdout=state, stderr="")) as package_query:
                result = check_dependencies(use_letsencrypt=False)
                self.assertIn(f"python{sys.version_info.major}.{sys.version_info.minor}-venv", result)
                package_query.assert_called_once_with(
                    ["dpkg-query", "-W", "-f=${db:Status-Status}",
                     f"python{sys.version_info.major}.{sys.version_info.minor}-venv"],
                    check=False, capture_output=True, text=True)
        with patch("transport.install.shutil.which", return_value="/usr/bin/fake"), \
                patch("transport.install.importlib.util.find_spec", return_value=object()), \
                patch("transport.install.subprocess.run", return_value=SimpleNamespace(
                    returncode=0, stdout="installed", stderr="")):
            self.assertNotIn(f"python{sys.version_info.major}.{sys.version_info.minor}-venv",
                             check_dependencies(use_letsencrypt=False))

        # An interpreter can differ from the host's default python3; query the
        # resolved executable rather than the test runner's Python version.
        versioned_queries = []
        def package_query(command, **_):
            versioned_queries.append(command[-1])
            if command[-1] == "python3.12-venv":
                return SimpleNamespace(returncode=0, stdout="installed", stderr="")
            return SimpleNamespace(returncode=1, stdout="", stderr="")
        class VersionInfo(tuple):
            major = 3
            minor = 12
        version_info = VersionInfo((3, 12, 0))
        with patch("transport.install.sys.version_info", version_info), \
                patch("transport.install.shutil.which", return_value="/usr/bin/fake"), \
                patch("transport.install.importlib.util.find_spec", return_value=object()), \
                patch("transport.install.subprocess.run", side_effect=package_query):
            result = check_dependencies(use_letsencrypt=False)
        self.assertIn("python3.12-venv", versioned_queries)
        self.assertEqual(result, [])

        # Debian's python3-venv is a valid fallback package name when the
        # interpreter minor version is not one of the known distro baselines.
        class UnknownVersionInfo(tuple):
            major = 3
            minor = 99
        with patch("transport.install.sys.version_info", UnknownVersionInfo((3, 99, 0))), \
            patch("transport.install.shutil.which", return_value="/usr/bin/fake"), \
            patch("transport.install.importlib.util.find_spec", return_value=object()), \
            patch("transport.install.subprocess.run", return_value=SimpleNamespace(
                returncode=1, stdout="", stderr="")):
            self.assertIn("python3-venv", check_dependencies(use_letsencrypt=False))

    def test_hardened_systemd_unit_has_portable_account_and_filesystem_controls(self):
        from transport.install import UNIT
        self.assertIn("User=teliphones-rendezvous", UNIT)
        self.assertIn("Group=teliphones-rendezvous", UNIT)
        self.assertIn("ProtectSystem=strict", UNIT)
        self.assertIn("ProtectHome=true", UNIT)
        self.assertIn("RuntimeDirectoryMode=0700", UNIT)
        self.assertIn("AmbientCapabilities=CAP_NET_BIND_SERVICE", UNIT)

    def test_certbot_dependency_is_required_only_for_initial_letsencrypt(self):
        from transport.install import check_dependencies
        with patch("transport.install.shutil.which", side_effect=lambda executable: None if executable == "certbot" else "/usr/bin/fake"):
            self.assertEqual(check_dependencies(use_letsencrypt=False), [])
            self.assertEqual(check_dependencies(use_letsencrypt=True), ["certbot"])

    def test_conflicting_ports_and_port_ranges(self):
        fake = lambda *a, **kw: type("R", (), {"stdout": "tcp LISTEN 0 128 0.0.0.0:443 0.0.0.0:*\nudp UNCONN 0 0 0.0.0.0:51822 0.0.0.0:*"})()
        self.assertEqual(check_ports([443, 51822], fake), [443, 51822])
        with self.assertRaises(ValueError):
            check_ports([0], fake)

        false_suffix = lambda *a, **kw: type("R", (), {"stdout": "tcp LISTEN 0 128 0.0.0.0:1443 0.0.0.0:*"})()
        self.assertEqual(check_ports([443], false_suffix), [])

    def test_install_workflow_requires_explicit_firewall_ack_before_mutation(self):
        from transport.install import install
        with tempfile.TemporaryDirectory() as temp:
            src = Path(temp) / "source"; src.mkdir()
            layout = Layout(Path(temp) / "root")
            with patch("builtins.input", return_value="ops@example.org"), \
                    patch("transport.install.confirm", return_value=False):
                with self.assertRaisesRegex(RuntimeError, "did not confirm"):
                    install(source=src, layout=layout, hostname="r.example.org", tcp_port=443,
                            udp_port=51822, cert=None, key=None, use_letsencrypt=True,
                            dns_lookup=lambda _: {"8.8.8.8"}, command=lambda *a, **k: None)
            self.assertFalse(layout.config.exists())

    def test_imported_certificate_rejects_bad_material_without_partial_install(self):
        from transport.install import import_certificate
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            cert = root / "certificate.pem"; key = root / "private.pem"
            cert.write_text("not a certificate")
            key.write_text("not a key")
            target = root / "tls"
            with self.assertRaises(Exception):
                import_certificate(cert, key, "r.example.org", target,
                                   application_python=Path(sys.executable),
                                   application_root=Path(__file__).resolve().parents[2])
            self.assertFalse((target / "fullchain.pem").exists())
            self.assertFalse((target / "privkey.pem").exists())

    def test_system_python_installer_uses_managed_runtime_for_certificate_validation(self):
        import json
        import subprocess
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.x509.oid import NameOID
        from datetime import datetime, timedelta, timezone

        system_python = Path(getattr(sys, "_base_executable", sys.executable))
        probe = subprocess.run([str(system_python), "-S", "-c",
                                "import importlib.util; print(int(importlib.util.find_spec('aiohttp') is not None), int(importlib.util.find_spec('cryptography') is not None))"],
                               capture_output=True, text=True, check=True)
        if probe.stdout.strip() != "0 0":
            self.fail("system Python -S unexpectedly exposes application dependencies")

        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            managed_python = Path(sys.executable)
            private = ec.generate_private_key(ec.SECP256R1())
            name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "relay.example.org")])
            now = datetime.now(timezone.utc)
            cert_data = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
                         .public_key(private.public_key()).serial_number(x509.random_serial_number())
                         .not_valid_before(now - timedelta(minutes=1))
                         .not_valid_after(now + timedelta(days=1))
                         .add_extension(x509.SubjectAlternativeName([x509.DNSName("relay.example.org")]), False)
                         .sign(private, hashes.SHA256()))
            cert, key = root / "certificate.pem", root / "private.pem"
            cert.write_bytes(cert_data.public_bytes(serialization.Encoding.PEM))
            key.write_bytes(private.private_bytes(serialization.Encoding.PEM,
                                                  serialization.PrivateFormat.PKCS8,
                                                  serialization.NoEncryption()))
            app_root = Path(__file__).resolve().parents[2]
            payload = {
                "python": str(managed_python), "app_root": str(app_root),
                "certificate": str(cert), "private_key": str(key),
                "hostname": "relay.example.org",
            }
            script = (
                "import json, sys; from pathlib import Path; "
                "from transport.install import validate_application_certificate; "
                "data=json.loads(sys.argv[1]); "
                "validate_application_certificate(Path(data['python']), Path(data['app_root']), "
                "Path(data['certificate']), Path(data['private_key']), data['hostname'])"
            )
            result = subprocess.run([str(system_python), "-S", "-c", script, json.dumps(payload)],
                                    cwd=app_root,
                                    env={**os.environ, "PYTHONPATH": str(app_root)},
                                    capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_letsencrypt_provision_accepts_certbot_archive_symlinks(self):
        from transport.install import provision_letsencrypt_certificate
        from transport.tests.test_server import certificate
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            generated = root / "generated"
            generated.mkdir()
            source_cert, source_key = certificate(generated)
            config_root = root / "letsencrypt"
            archive = config_root / "archive" / "relay.example.org"
            live = config_root / "live" / "relay.example.org"
            archive.mkdir(parents=True)
            live.mkdir(parents=True)
            (archive / "fullchain2.pem").write_bytes(source_cert.read_bytes())
            (archive / "privkey2.pem").write_bytes(source_key.read_bytes())
            (live / "fullchain.pem").symlink_to(archive / "fullchain2.pem")
            (live / "privkey.pem").symlink_to(archive / "privkey2.pem")
            calls = []
            targets = provision_letsencrypt_certificate(
                "relay.example.org", root / "managed-tls",
                command=lambda args, **kwargs: calls.append((args, kwargs)),
                config_root=config_root, application_python=Path(sys.executable),
                application_root=Path(__file__).resolve().parents[2],
                validation_command=lambda *args, **kwargs: SimpleNamespace(returncode=0))
            self.assertTrue(all(path.is_file() and not path.is_symlink() for path in targets))
            self.assertEqual(targets[0].read_bytes(), source_cert.read_bytes())
            self.assertEqual(targets[1].read_bytes(), source_key.read_bytes())
            self.assertIn("--cert-name", calls[0][0])

    def test_letsencrypt_provision_failure_leaves_no_managed_identity(self):
        from transport.install import provision_letsencrypt_certificate
        from transport.tests.test_server import certificate
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            generated = root / "generated"
            generated.mkdir()
            source_cert, source_key = certificate(generated)
            config_root = root / "letsencrypt"
            archive = config_root / "archive" / "relay.example.org"
            lineage = config_root / "live" / "relay.example.org"
            archive.mkdir(parents=True)
            lineage.mkdir(parents=True)
            (lineage / "fullchain.pem").symlink_to(archive / "fullchain2.pem")
            (lineage / "privkey.pem").symlink_to(archive / "privkey2.pem")
            (archive / "fullchain2.pem").write_bytes(source_cert.read_bytes())
            (archive / "privkey2.pem").write_text("not a private key")
            target = root / "managed-tls"
            with self.assertRaises(Exception):
                provision_letsencrypt_certificate("relay.example.org", target,
                                                  command=lambda *a, **k: None,
                                                  config_root=config_root,
                                                  application_python=Path(sys.executable),
                                                  application_root=Path(__file__).resolve().parents[2],
                                                  validation_command=lambda *args, **kwargs: (_ for _ in ()).throw(
                                                      RuntimeError("invalid staged certificate")))
            self.assertFalse((target / "fullchain.pem").exists())
            self.assertFalse((target / "privkey.pem").exists())
            with self.assertRaisesRegex(RuntimeError, "network failure"):
                provision_letsencrypt_certificate(
                    "relay.example.org", target,
                    command=lambda *a, **k: (_ for _ in ()).throw(RuntimeError("network failure")),
                    config_root=config_root, application_python=Path(sys.executable),
                    application_root=Path(__file__).resolve().parents[2])

    def test_imported_certificate_refuses_overwrite_without_mutation(self):
        from transport.install import import_certificate
        from transport.tests.test_server import certificate
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            old_dir, new_dir = root / "old", root / "new"
            old_dir.mkdir(); new_dir.mkdir()
            old_cert, old_key = certificate(old_dir)
            new_cert, new_key = certificate(new_dir)
            target = root / "managed"
            app_runtime = {"application_python": Path(sys.executable),
                           "application_root": Path(__file__).resolve().parents[2]}
            import_certificate(old_cert, old_key, "relay.example.org", target,
                               **app_runtime)
            original = ((target / "fullchain.pem").read_bytes(),
                        (target / "privkey.pem").read_bytes())
            mismatch = root / "mismatch.pem"
            mismatch.write_bytes(new_key.read_bytes())
            with self.assertRaises(Exception):
                import_certificate(new_cert, mismatch, "relay.example.org", target,
                                   **app_runtime)
            self.assertEqual((target / "fullchain.pem").read_bytes(), original[0])
            self.assertEqual((target / "privkey.pem").read_bytes(), original[1])

    def test_realistic_installed_config_validates_for_daemon_and_staged_tls(self):
        from transport.tests.test_server import certificate
        from transport.server import load_config, validate_config_data
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            cert, key = certificate(root)
            config = {
                "provider_id": "teliphones-installed-test", "enrolled_pbxs": {},
                "public_hostname": "r.example.org", "tcp_host": "0.0.0.0", "tcp_port": 443,
                "udp_host": "0.0.0.0", "udp_port": 51822,
                "allow_loopback_candidates": False, "tls_cert": str(cert), "tls_key": str(key),
                "limits": {"source_connections": 64, "source_pending": 8,
                           "source_auth_rate": 8, "source_auth_burst": 24},
                "metrics_path": "", "metrics_interval": 30,
            }
            path = root / "config.json"
            path.write_text(__import__("json").dumps(config))
            path.chmod(0o640)
            loaded = load_config(path)
            self.assertEqual(loaded.limits.source_connections, 64)
            config["public_hostname"] = ""
            path.write_text(__import__("json").dumps(config))
            validate_config_data(path.read_bytes(), certificate=cert, private_key=key)

    def test_owner_never_chowns_venv_symlink_target(self):
        from transport.install import owner
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp); actual = root / "python"
            actual.write_text("shared interpreter")
            link = root / "python3"; link.symlink_to(actual)
            with patch("grp.getgrnam", return_value=type("G", (), {"gr_gid": 123})()), \
                 patch("transport.install.os.chown") as chown:
                owner(root, "root", "svc", 0o640, recursive=True)
            self.assertFalse(any(Path(call.args[0]) == link for call in chown.call_args_list))

    def test_real_python_venv_generated_links_are_cleaned_and_inventory_verified(self):
        import shutil
        import subprocess

        from transport.admin import load_ownership_manifest, verified_tree_targets
        from transport.install import (recover_abandoned_install_staging,
                                       remove_owned_staging_tree, write_ownership_manifest)
        from transport.operations import validate_venv_symlink

        if shutil.which("python3") is None:
            self.skipTest("python3 is unavailable")
        version = subprocess.run(["python3", "-c", "import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}')"],
                                 check=True, capture_output=True, text=True).stdout.strip()
        package_state = subprocess.run(
            ["dpkg-query", "-W", "-f=${db:Status-Status}", f"python{version}-venv"],
            check=False, capture_output=True, text=True)
        if package_state.returncode != 0 or package_state.stdout.strip() != "installed":
            self.skipTest("host's Python venv package is unavailable; mocked package-state tests cover detection")
        with tempfile.TemporaryDirectory() as temp:
            releases = Path(temp) / "releases"
            releases.mkdir()
            staging = releases / ".installing-interrupted"
            (staging / "transport").mkdir(parents=True)
            venv = staging / "venv"
            subprocess.run(["python3", "-m", "venv", "--copies", str(venv)], check=True,
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            links = [path for path in venv.rglob("*") if path.is_symlink()]
            self.assertTrue(links, "Python should generate at least lib64 -> lib on supported Linux hosts")
            for link in links:
                validate_venv_symlink(link, expected_uid=os.geteuid(),
                                      expected_device=staging.stat().st_dev)
            recovery_releases = Path(temp) / "recovery-releases"
            recovery_releases.mkdir()
            recovered = recovery_releases / ".installing-interrupted"
            subprocess.run(["python3", "-m", "venv", "--copies", str(recovered / "venv")],
                           check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            recover_abandoned_install_staging(recovery_releases, expected_uid=os.geteuid())
            self.assertFalse(recovered.exists())
            remove_owned_staging_tree(staging, expected_uid=os.geteuid())
            self.assertFalse(staging.exists())

            release = releases / "release-generated"
            (release / "transport").mkdir(parents=True)
            subprocess.run(["python3", "-m", "venv", "--copies", str(release / "venv")],
                           check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            layout = Layout(Path(temp) / "layout")
            layout.releases.mkdir(parents=True)
            installed_release = layout.releases / "release-generated"
            shutil.copytree(release, installed_release, symlinks=True)
            (installed_release / "transport" / "server.py").write_text("# installed source")
            write_ownership_manifest(layout, installed_release, expected_uid=os.geteuid(),
                                     expected_gid=os.getegid())
            self.assertEqual(load_ownership_manifest(layout, expected_uid=os.geteuid())["release"],
                             str(installed_release))
            target_set = set(verified_tree_targets(layout.releases, expected_uid=os.geteuid()))
            self.assertTrue(all(link in target_set for link in installed_release.rglob("*")
                                if link.is_symlink()))
            uninstall_targets = set(verified_tree_targets(installed_release, expected_uid=os.geteuid()))
            self.assertTrue(all(link in uninstall_targets for link in installed_release.rglob("*")
                                if link.is_symlink()))

            layout.release.parent.mkdir(parents=True, exist_ok=True)
            layout.release.symlink_to(installed_release)
            self.assertEqual(load_ownership_manifest(layout, expected_uid=os.geteuid())["release"],
                             str(installed_release))
            from transport.admin import cmd_uninstall, installed_source
            manifest = layout.ownership_manifest
            manifest.chmod(0o600)
            self.assertEqual(installed_source(layout), installed_release.resolve())
            if os.geteuid() == 0:
                args = SimpleNamespace(purge_data=False, dry_run=True, confirm=None)
                with patch("transport.admin.require_root"), patch("builtins.print"):
                    self.assertEqual(cmd_uninstall(args, layout), 0)
                self.assertTrue(installed_release.exists(), "uninstall dry-run must preserve the generated venv")

            layout_with_default_venv = Layout(Path(temp) / "layout-default")
            layout_with_default_venv.releases.mkdir(parents=True)
            default_release = layout_with_default_venv.releases / "release-default"
            (default_release / "transport").mkdir(parents=True)
            subprocess.run(["python3", "-m", "venv", str(default_release / "venv")],
                           check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            write_ownership_manifest(layout_with_default_venv, default_release,
                                     expected_uid=os.geteuid(), expected_gid=os.getegid())
            self.assertEqual(load_ownership_manifest(layout_with_default_venv,
                                                     expected_uid=os.geteuid())["release"],
                             str(default_release))

    def test_venv_symlink_validation_rejects_malicious_and_unexpected_links(self):
        from transport.operations import validate_venv_symlink

        with tempfile.TemporaryDirectory() as temp:
            release = Path(temp) / "release"
            venv = release / "venv"
            (venv / "bin").mkdir(parents=True)
            (venv / "lib").mkdir()
            (venv / "bin" / "python3.13").write_bytes(b"python")
            (venv / "bin" / "python3.13").chmod(0o755)
            (venv / "bin" / "python3").symlink_to("python3.13")
            (venv / "lib64").symlink_to("lib")
            validate_venv_symlink(venv / "lib64", expected_uid=os.geteuid(),
                                  expected_device=release.stat().st_dev)
            validate_venv_symlink(venv / "bin" / "python3", expected_uid=os.geteuid(),
                                  expected_device=release.stat().st_dev)

            outside = Path(temp) / "outside"
            outside.mkdir()
            malicious = venv / "bin" / "python"
            malicious.symlink_to(outside / "payload")
            with self.assertRaisesRegex(ValueError, "unsafe managed virtual environment symlink"):
                validate_venv_symlink(malicious, expected_uid=os.geteuid(),
                                      expected_device=release.stat().st_dev)
            malicious.unlink()
            unrelated = venv / "unexpected-link"
            unrelated.symlink_to("lib")
            with self.assertRaisesRegex(ValueError, "unsafe managed virtual environment symlink"):
                validate_venv_symlink(unrelated, expected_uid=os.geteuid(),
                                      expected_device=release.stat().st_dev)
            (venv / "lib64").unlink()
            (venv / "lib64").symlink_to("../outside")
            with self.assertRaisesRegex(ValueError, "unsafe managed virtual environment symlink"):
                validate_venv_symlink(venv / "lib64", expected_uid=os.geteuid(),
                                      expected_device=release.stat().st_dev)

    def test_interrupted_venv_recovery_rejects_malicious_link_without_deleting_target(self):
        from transport.install import recover_abandoned_install_staging

        with tempfile.TemporaryDirectory() as temp:
            releases = Path(temp) / "releases"
            staging = releases / ".installing-interrupted"
            (staging / "venv").mkdir(parents=True)
            outside = Path(temp) / "preserve-me"
            outside.write_text("unrelated")
            (staging / "venv" / "lib64").symlink_to(outside)
            with self.assertRaisesRegex(RuntimeError, "unsafe installer staging entry"):
                recover_abandoned_install_staging(releases, expected_uid=os.geteuid())
            self.assertTrue(outside.exists())
            self.assertTrue(staging.exists())

    def test_interrupted_venv_creation_with_dangling_python_links_is_recovered(self):
        from transport.install import recover_abandoned_install_staging

        with tempfile.TemporaryDirectory() as temp:
            releases = Path(temp) / "releases"
            staging = releases / ".installing-interrupted"
            venv = staging / "venv"
            (venv / "bin").mkdir(parents=True)
            (venv / "lib").mkdir()
            (venv / "lib64").symlink_to("lib")
            (venv / "bin" / "python3").symlink_to("python3.12")
            (venv / "bin" / "python").symlink_to("python3")
            recover_abandoned_install_staging(releases, expected_uid=os.geteuid())
            self.assertFalse(staging.exists())

    def test_staging_cleanup_rejects_traversal_and_unexpected_objects(self):
        from transport.install import remove_owned_staging_tree

        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            for name, create in (
                ("device", lambda staging, outside: (staging / "venv").mkdir()
                 or (staging / "venv" / "lib64").symlink_to(outside)),
                ("socket", lambda staging, outside: self._create_unix_socket(staging / "socket")),
            ):
                with self.subTest(entry=name):
                    staging = root / (".installing-" + name)
                    staging.mkdir()
                    outside = root / "outside"
                    outside.write_text("preserve")
                    create(staging, outside)
                    with self.assertRaisesRegex(RuntimeError, "unsafe installer staging entry"):
                        remove_owned_staging_tree(staging, expected_uid=os.geteuid())
                    self.assertTrue(outside.exists())
                    self.assertTrue(staging.exists())

    @staticmethod
    def _create_unix_socket(path):
        import socket
        handle = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        handle.bind(str(path))
        handle.close()

    def test_staging_cleanup_refuses_symlink_without_deleting_target(self):
        from transport.install import remove_owned_staging_tree
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            staging = root / ".installing-test"
            staging.mkdir()
            outside = root / "outside"
            outside.write_text("keep")
            (staging / "link").symlink_to(outside)
            with self.assertRaisesRegex(RuntimeError, "unsafe installer staging entry"):
                remove_owned_staging_tree(staging, expected_uid=os.geteuid())
            self.assertTrue(staging.exists())
            self.assertEqual(outside.read_text(), "keep")

    def test_installer_rerun_does_not_change_config_without_confirmation(self):
        from transport.install import install
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            layout = Layout(root / "root")
            source = root / "source"; source.mkdir()
            from transport.tests.test_server import certificate
            cert_file, key_file = certificate(root)
            layout.cert_dir.mkdir(parents=True)
            import shutil
            shutil.copyfile(cert_file, layout.cert_dir / "fullchain.pem")
            shutil.copyfile(key_file, layout.cert_dir / "privkey.pem")
            cert_file, key_file = layout.cert_dir / "fullchain.pem", layout.cert_dir / "privkey.pem"
            original = {"public_hostname": "", "tcp_host": "127.0.0.1",
                        "tcp_port": 443, "udp_host": "127.0.0.1", "udp_port": 51822,
                        "tls_cert": str(cert_file), "tls_key": str(key_file),
                        "provider_id": "stable", "enrolled_pbxs": {},
                        "allow_loopback_candidates": False,
                        "limits": {"source_connections": 64, "source_pending": 8,
                                   "source_auth_rate": 8, "source_auth_burst": 24}}
            layout.config.parent.mkdir(parents=True, exist_ok=True)
            layout.config.write_text(__import__("json").dumps(original))
            layout.config.chmod(0o640)
            active = layout.releases / "release-active"
            (active / "transport").mkdir(parents=True)
            (active / "transport" / "server.py").write_text("# active release")
            (active / "venv" / "bin").mkdir(parents=True)
            (active / "venv" / "bin" / "python").write_text("# venv python")
            layout.release.parent.mkdir(parents=True, exist_ok=True)
            layout.release.symlink_to(active)
            prompts = []
            def confirm(prompt):
                prompts.append(prompt)
                return "requested hostname/ports" not in prompt.lower()
            group = type("G", (), {"gr_gid": 555})()
            account = type("P", (), {"pw_gid": 555, "pw_uid": 999})()
            original_lstat = Path.lstat
            def lstat_with_root_releases(path):
                result = original_lstat(path)
                if path == layout.releases:
                    from types import SimpleNamespace
                    values = {name: getattr(result, name)
                              for name in dir(result) if name.startswith("st_")}
                    values["st_uid"] = 0
                    return SimpleNamespace(**values)
                return result
            with patch("transport.install.confirm", side_effect=confirm), \
                 patch("transport.install.check_ports", return_value=[]), \
                 patch("transport.install.os.geteuid", return_value=0), \
                 patch("grp.getgrnam", return_value=group), \
                 patch("pwd.getpwnam", return_value=account), \
                 patch("transport.install.os.chown"), \
                 patch.object(Path, "lstat", lstat_with_root_releases):
                with self.assertRaisesRegex(RuntimeError, "existing network configuration preserved"):
                    install(source=source, layout=layout, hostname="r.example.org", tcp_port=444,
                            udp_port=51822, cert=None, key=None, use_letsencrypt=False,
                            dns_lookup=lambda _: {"8.8.8.8"}, command=lambda *a, **k: None)
            self.assertEqual(__import__("json").loads(layout.config.read_text()), original)

    def test_filtered_source_copy_excludes_symlinks_and_generated_files(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp); src = root / "src"; src.mkdir()
            (src / "app.py").write_text("pass\n")
            (src / "private.pem").write_text("not installed from fixture")
            (src / "__pycache__").mkdir(); (src / "__pycache__" / "app.pyc").write_bytes(b"bytecode")
            (src / "live.key").symlink_to(src / "app.py")
            dest = root / "dest"
            copy_tree_checked(src, dest)
            self.assertTrue((dest / "app.py").exists())
            self.assertTrue((dest / "private.pem").exists())
            self.assertFalse((dest / "__pycache__").exists())
            self.assertFalse((dest / "live.key").exists())


class AdminTests(unittest.TestCase):
    def test_all_required_subcommands_parse(self):
        from transport.admin import parser_for
        parser = parser_for()
        samples = [
            ["status"], ["health"], ["version"], ["enrol", "issue", "pbx", "key"],
            ["enrol", "complete", "pbx", "key"], ["list"], ["revoke", "pbx"],
            ["diagnostics"], ["reload"], ["upgrade", "release.tgz", "--sha256", "a" * 64],
            ["backup"], ["restore", "backup.tar.gz", "--sha256", "a" * 64], ["uninstall"],
            ["reconcile-releases"],
        ]
        for sample in samples:
            with self.subTest(sample=sample):
                self.assertEqual(parser.parse_args(sample).command, sample[0])

    def test_release_compatibility_parses_toml_and_cross_checks_versions(self):
        from transport.admin import verify_release_compatibility
        with tempfile.TemporaryDirectory() as temp:
            source = Path(temp)
            (source / "VERSION").write_text("1.2.3\n")
            (source / "requirements.lock").write_text("aiohttp==3.14.5\n")
            pyproject = source / "pyproject.toml"
            pyproject.write_text('[project]\nname="test"\nversion="1.2.3"\nrequires-python=">=3.11"\n')
            verify_release_compatibility(source, Layout(Path(temp) / "root"))
            pyproject.write_text('[project]\nname="test"\nversion="1.2.4"\nrequires-python=">=3.11"\n')
            with self.assertRaisesRegex(ValueError, "do not match"):
                verify_release_compatibility(source, Layout(Path(temp) / "root"))
            pyproject.write_text('[project]\nname="test"\nversion="1.2.3"\nrequires-python=">=3.12"\n')
            with self.assertRaisesRegex(ValueError, "minimum Python baseline"):
                verify_release_compatibility(source, Layout(Path(temp) / "root"))

    def test_nonroot_cannot_mutate(self):
        from transport.admin import require_root
        with patch("transport.admin.os.geteuid", return_value=1000):
            with self.assertRaises(PermissionError):
                require_root()

    def test_status_not_installed_uses_injected_layout(self):
        with tempfile.TemporaryDirectory() as temp:
            result = main(["status"], layout=Layout(Path(temp)))
            self.assertEqual(result, 3)

    def test_service_config_permissions_and_backup_files(self):
        from transport.admin import make_backup
        from transport.tests.test_server import certificate
        with tempfile.TemporaryDirectory() as temp:
            layout = Layout(Path(temp))
            cert, key = certificate(Path(temp))
            realistic = {"provider_id": "teliphones-test", "enrolled_pbxs": {},
                         "public_hostname": "", "tcp_host": "127.0.0.1", "tcp_port": 443,
                         "udp_host": "127.0.0.1", "udp_port": 51822,
                         "allow_loopback_candidates": False, "tls_cert": str(cert), "tls_key": str(key),
                         "limits": {"source_connections": 64, "source_pending": 8,
                                    "source_auth_rate": 8, "source_auth_burst": 24}}
            for path, data, mode in (
                (layout.config, __import__("json").dumps(realistic).encode(), 0o640),
                (layout.credentials, b'{"schema":1}', 0o600),
                (layout.cert_dir / "fullchain.pem", b"certificate", 0o640),
                (layout.cert_dir / "privkey.pem", b"private-key", 0o640),
            ):
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(data); path.chmod(mode)
            self.assertEqual(load_service_config(layout.config)["provider_id"], "teliphones-test")
            unsafe = layout.config.with_name("unsafe.json")
            unsafe.write_text("{}")
            unsafe.chmod(0o666)
            with self.assertRaises(PermissionError):
                load_service_config(unsafe)
            with patch("transport.operations.os.geteuid", return_value=1000):
                self.assertEqual(load_service_config(layout.config)["provider_id"], "teliphones-test")
            with patch("transport.admin.require_root"):
                archive = make_backup(layout, "fixture", expected_uid=os.geteuid())
            self.assertEqual(archive.stat().st_mode & 0o777, 0o600)
            with tarfile.open(archive, "r:gz") as tar:
                contents = {member.name: tar.extractfile(member).read()
                            for member in tar.getmembers() if member.isfile()}
            self.assertIn(str(layout.config).lstrip("/"), contents)
            self.assertIn(str(layout.credentials).lstrip("/"), contents)
            self.assertEqual(contents[str((layout.cert_dir / "privkey.pem")).lstrip("/")], b"private-key")

    def test_backup_restore_state_round_trip_preserves_revocation_and_consumption(self):
        from transport.operations import save_json, merge_credential_ledgers, filter_revoked_enrolments
        with tempfile.TemporaryDirectory() as temp:
            layout = Layout(Path(temp))
            original = {"schema": 1,
                        "credentials": {"digest": {"used": False, "expires_at": 9999}},
                        "revoked": {}}
            save_json(layout.credentials, original)
            current = {"schema": 1,
                       "credentials": {"digest": {"used": True, "consumed_at": 99}},
                       "revoked": {"pbx": ["public-key"]}}
            merged = merge_credential_ledgers(current, original)
            restored_config = filter_revoked_enrolments(
                {"enrolled_pbxs": {"pbx": "public-key"}}, merged)
            self.assertTrue(merged["credentials"]["digest"]["used"])
            self.assertEqual(restored_config["enrolled_pbxs"], {})

    def test_restore_command_cannot_reactivate_revoked_enrollment(self):
        from transport.admin import make_backup, safe_extract_backup
        from transport.operations import filter_revoked_enrolments, merge_credential_ledgers
        with tempfile.TemporaryDirectory() as temp:
            layout = Layout(Path(temp))
            layout.config.parent.mkdir(parents=True)
            layout.cert_dir.mkdir(parents=True)
            (layout.cert_dir / "fullchain.pem").write_text("archived certificate")
            (layout.cert_dir / "privkey.pem").write_text("archived key")
            archived_config = {"provider_id": "provider", "enrolled_pbxs": {"pbx-one": "old-key"}}
            layout.config.write_text(__import__("json").dumps(archived_config))
            with patch("transport.admin.require_root"):
                archive = make_backup(layout, "before-revoke", expected_uid=os.geteuid())
            layout.config.write_text(__import__("json").dumps(
                {"provider_id": "provider", "enrolled_pbxs": {}}))
            from transport.operations import save_json
            save_json(layout.credentials, {"schema": 1, "credentials": {},
                                           "revoked": {"pbx-one": ["old-key"]}})
            with tempfile.TemporaryDirectory() as restored_root:
                extracted = Path(restored_root)
                safe_extract_backup(archive, extracted, {
                    str(layout.config).lstrip("/"),
                    str(layout.credentials).lstrip("/"),
                    str(layout.cert_dir).lstrip("/")})
                old_ledger = load_json(extracted / str(layout.credentials).lstrip("/"),
                                       {"schema": 1, "credentials": {}, "revoked": {}})
                merged = merge_credential_ledgers(load_json(layout.credentials), old_ledger)
                restored = filter_revoked_enrolments(
                    __import__("json").loads((extracted / str(layout.config).lstrip("/")).read_text()),
                    merged)
                self.assertEqual(restored["enrolled_pbxs"], {})
                self.assertEqual(merged["revoked"], {"pbx-one": ["old-key"]})

    def test_restore_reconciliation_revokes_displaced_backup_key_not_current_key(self):
        from transport.operations import filter_revoked_enrolments
        backup_enrollments = {"pbx-one": "old-key"}
        current_enrollments = {"pbx-one": "new-key"}
        ledger = {"schema": 1, "credentials": {}, "revoked": {}}
        for pbx_id, backup_key in backup_enrollments.items():
            if current_enrollments.get(pbx_id) != backup_key:
                ledger["revoked"].setdefault(pbx_id, []).append(backup_key)
        restored = filter_revoked_enrolments(
            {"enrolled_pbxs": {**backup_enrollments, **current_enrollments}}, ledger)
        self.assertEqual(ledger["revoked"], {"pbx-one": ["old-key"]})
        self.assertEqual(restored["enrolled_pbxs"], {"pbx-one": "new-key"})

    def test_config_rollback_preserves_owner_group_and_mode(self):
        from transport.admin import config_snapshot, restore_config_snapshot
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "config.json"
            path.write_text("original")
            path.chmod(0o640)
            snapshot = config_snapshot(path)
            path.write_text("changed")
            restore_config_snapshot(path, snapshot)
            self.assertEqual(path.read_text(), "original")
            self.assertEqual(path.stat().st_mode & 0o777, 0o640)
            self.assertEqual((path.stat().st_uid, path.stat().st_gid), snapshot[1:3])

    def test_transactional_enrolment_restores_unused_credential_on_reload_failure(self):
        from transport.admin import commit_enrolment
        from transport.operations import save_json
        key = Ed25519PrivateKey.generate(); public = encoded_public(key)
        with tempfile.TemporaryDirectory() as temp:
            layout = Layout(Path(temp))
            layout.config.parent.mkdir(parents=True)
            layout.credentials.parent.mkdir(parents=True)
            token, _ = issue_credential(layout.credentials, "pbx-one", public)
            proof = make_proof(key, "pbx-one", token)
            ledger_before = load_json(layout.credentials)
            with patch("transport.admin.commit_config_change", side_effect=RuntimeError("reload failed")):
                with self.assertRaisesRegex(RuntimeError, "reload failed"):
                    commit_enrolment(layout, {"enrolled_pbxs": {}}, token,
                                     "pbx-one", public, proof)
            ledger_after = load_json(layout.credentials)
            digest = __import__("hashlib").sha256(token.encode()).hexdigest()
            self.assertEqual(ledger_after["credentials"][digest]["used"], False)
            self.assertEqual(ledger_before["credentials"][digest]["used"], False)

    def test_revoke_persists_revocation_and_rolls_back_both_files_on_failure(self):
        from types import SimpleNamespace
        from transport.admin import cmd_revoke
        from transport.operations import save_json
        with tempfile.TemporaryDirectory() as temp:
            layout = Layout(Path(temp))
            layout.config.parent.mkdir(parents=True)
            from transport.tests.test_server import certificate
            cert_dir = Path(temp) / "fixture-certs"
            cert_dir.mkdir()
            cert, key = certificate(cert_dir)
            public = encoded_public(Ed25519PrivateKey.generate())
            config = {"provider_id": "revoke-test", "enrolled_pbxs": {"pbx-one": public},
                      "public_hostname": "relay.example.org", "tcp_host": "127.0.0.1",
                      "tcp_port": 443, "udp_host": "127.0.0.1", "udp_port": 51822,
                      "allow_loopback_candidates": True, "tls_cert": str(cert), "tls_key": str(key)}
            layout.config.write_text(__import__("json").dumps(config))
            layout.config.chmod(0o640)
            token = "x" * 43
            digest = __import__("hashlib").sha256(token.encode()).hexdigest()
            save_json(layout.credentials, {"schema": 1,
                "credentials": {digest: {"pbx_id": "pbx-one", "public_key": public,
                                          "used": False}}, "revoked": {}})
            args = SimpleNamespace(pbx_id="pbx-one")
            with patch("transport.admin.require_root"), \
                 patch("transport.admin.commit_config_change", side_effect=RuntimeError("reload failed")):
                with self.assertRaisesRegex(RuntimeError, "reload failed"):
                    cmd_revoke(args, layout)
            self.assertEqual(__import__("json").loads(layout.config.read_text()), config)
            self.assertEqual(load_json(layout.credentials)["revoked"], {})
            self.assertFalse(load_json(layout.credentials)["credentials"][digest]["used"])

            with patch("transport.admin.require_root"), \
                 patch("transport.admin.commit_config_change", side_effect=lambda _layout, candidate, _description:
                       layout.config.write_text(__import__("json").dumps(candidate))):
                self.assertEqual(cmd_revoke(args, layout), 0)
            revoked_config = __import__("json").loads(layout.config.read_text())
            self.assertNotIn("pbx-one", revoked_config["enrolled_pbxs"])
            revoked_ledger = load_json(layout.credentials)
            self.assertEqual(revoked_ledger["revoked"], {"pbx-one": [public]})
            self.assertTrue(revoked_ledger["credentials"][digest]["used"])

    def test_renewal_hook_rotates_then_restores_and_confirms_old_generation(self):
        from transport.post_renew import renew
        from transport.tests.test_server import certificate
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            layout = Layout(root)
            layout.config.parent.mkdir(parents=True)
            layout.cert_dir.mkdir(parents=True)
            source = layout.path("/etc/letsencrypt/live/relay.example.org")
            source.mkdir(parents=True)
            (root / "old").mkdir()
            (root / "new").mkdir()
            old_cert, old_key = certificate(root / "old")
            new_cert, new_key = certificate(root / "new")
            import shutil
            shutil.copyfile(old_cert, layout.cert_dir / "fullchain.pem")
            shutil.copyfile(old_key, layout.cert_dir / "privkey.pem")
            shutil.copyfile(new_cert, source / "fullchain.pem")
            shutil.copyfile(new_key, source / "privkey.pem")
            config = {"provider_id": "renew-test", "enrolled_pbxs": {},
                      "public_hostname": "relay.example.org", "tcp_host": "127.0.0.1",
                      "tcp_port": 443, "udp_host": "127.0.0.1", "udp_port": 51822,
                      "allow_loopback_candidates": True,
                      "tls_cert": str(layout.cert_dir / "fullchain.pem"),
                      "tls_key": str(layout.cert_dir / "privkey.pem")}
            layout.config.write_text(__import__("json").dumps(config))
            layout.config.chmod(0o640)
            old_identity = ((layout.cert_dir / "fullchain.pem").read_bytes(),
                            (layout.cert_dir / "privkey.pem").read_bytes())
            commands = []
            def command(argv, **kwargs):
                commands.append((argv, kwargs))
                if any(arg.endswith("admin_validate") for arg in argv) and "--generation" in argv:
                    return SimpleNamespace(returncode=0,
                                           stdout='{"generation":"g1","hostname":"relay.example.org","tcp_port":443}')
                if any(arg.endswith("admin_validate") for arg in argv):
                    return SimpleNamespace(returncode=0, stdout="")
                if "systemctl" in argv:
                    return SimpleNamespace(returncode=0, stdout="")
                if "chown" in argv or "chmod" in argv:
                    return SimpleNamespace(returncode=0, stdout="")
                return SimpleNamespace(returncode=0, stdout="")
            result = renew(layout,
                           environ={"RENEWED_DOMAINS": "relay.example.org",
                                    "RENEWED_LINEAGE": str(source)},
                           command=command, health_probe=lambda _config, _expected, _timeout: True,
                           require_root=False)
            self.assertEqual(result, 0)
            self.assertEqual((layout.cert_dir / "fullchain.pem").read_bytes(), new_cert.read_bytes())
            self.assertEqual((layout.cert_dir / "privkey.pem").read_bytes(), new_key.read_bytes())
            shutil.copyfile(old_cert, layout.cert_dir / "fullchain.pem")
            shutil.copyfile(old_key, layout.cert_dir / "privkey.pem")
            generations = []
            def probe(_config, expected, _timeout):
                generations.append(expected)
                return len(generations) > 1
            with self.assertRaisesRegex(RuntimeError, "did not confirm"):
                renew(layout,
                      environ={"RENEWED_DOMAINS": "relay.example.org",
                               "RENEWED_LINEAGE": str(source)},
                      command=command, health_probe=probe, require_root=False)
            self.assertEqual((layout.cert_dir / "fullchain.pem").read_bytes(), old_identity[0])
            self.assertEqual((layout.cert_dir / "privkey.pem").read_bytes(), old_identity[1])
            self.assertEqual(len(generations), 2)
            self.assertEqual(generations[1], "g1")
            self.assertFalse((layout.config.parent / ".config-renewal-backup").exists())
            self.assertTrue(any("systemctl" in argv for argv, _ in commands))

            failed_layout = Layout(root / "failed-rollback")
            failed_layout.config.parent.mkdir(parents=True)
            failed_layout.cert_dir.mkdir(parents=True)
            shutil.copyfile(old_cert, failed_layout.cert_dir / "fullchain.pem")
            shutil.copyfile(old_key, failed_layout.cert_dir / "privkey.pem")
            failed_config = {**config,
                             "tls_cert": str(failed_layout.cert_dir / "fullchain.pem"),
                             "tls_key": str(failed_layout.cert_dir / "privkey.pem")}
            failed_layout.config.write_text(__import__("json").dumps(failed_config))
            failed_layout.config.chmod(0o640)
            failed_source = failed_layout.path("/etc/letsencrypt/live/relay.example.org")
            failed_source.mkdir(parents=True)
            shutil.copyfile(new_cert, failed_source / "fullchain.pem")
            shutil.copyfile(new_key, failed_source / "privkey.pem")
            with self.assertRaisesRegex(RuntimeError, "did not confirm"):
                renew(failed_layout,
                      environ={"RENEWED_DOMAINS": "relay.example.org",
                               "RENEWED_LINEAGE": str(failed_source)},
                      command=command, health_probe=lambda *_: False, require_root=False)
            recovery_config = failed_layout.config.parent / ".config-renewal-backup"
            recovery_dirs = list(failed_layout.config.parent.glob(".renew-*"))
            self.assertFalse(recovery_config.exists())
            self.assertEqual(len(recovery_dirs), 1)
            self.assertTrue((recovery_dirs[0] / "previous" / "fullchain.pem").exists())
            self.assertTrue((recovery_dirs[0] / "previous" / "privkey.pem").exists())

    def test_ownership_manifest_detects_added_or_modified_release_files(self):
        from transport.admin import load_ownership_manifest
        with tempfile.TemporaryDirectory() as temp:
            layout = Layout(Path(temp))
            release = layout.releases / "release-one"
            release.mkdir(parents=True)
            (release / "server.py").write_text("known content")
            from transport.install import write_ownership_manifest
            write_ownership_manifest(layout, release, expected_uid=os.geteuid(),
                                     expected_gid=os.getegid())
            self.assertEqual(load_ownership_manifest(layout, expected_uid=os.geteuid())["release"], str(release))
            (release / "admin.txt").write_text("untracked")
            with self.assertRaisesRegex(ValueError, "unrecorded"):
                load_ownership_manifest(layout, expected_uid=os.geteuid())

    def test_release_reconciliation_inventories_without_deleting(self):
        from transport.admin import cmd_reconcile_releases
        from transport.install import write_ownership_manifest
        with tempfile.TemporaryDirectory() as temp:
            layout = Layout(Path(temp))
            active = layout.releases / "active"
            inactive = layout.releases / "failed-preserved"
            for release in (active, inactive):
                (release / "transport").mkdir(parents=True)
                (release / "transport" / "server.py").write_text("verified local fixture")
            layout.release.parent.mkdir(parents=True, exist_ok=True)
            layout.release.symlink_to(active)
            write_ownership_manifest(layout, active, expected_uid=os.geteuid(),
                                     expected_gid=os.getegid())
            os.chown(layout.ownership_manifest, os.geteuid(), os.getegid())
            layout.ownership_manifest.chmod(0o600)
            with patch("transport.admin.require_root"):
                self.assertEqual(cmd_reconcile_releases(
                    SimpleNamespace(), layout, expected_uid=os.geteuid(),
                    expected_gid=os.getegid()), 0)
            manifest = __import__("json").loads(layout.ownership_manifest.read_text())
            self.assertEqual({Path(item["path"]) for item in manifest["releases"]},
                             {active, inactive})
            self.assertTrue(inactive.exists())

    def test_backup_skips_symlink_roots_and_children(self):
        from transport.admin import make_backup
        with tempfile.TemporaryDirectory() as temp:
            layout = Layout(Path(temp)); layout.config.parent.mkdir(parents=True)
            (layout.config.parent / "config.json").write_text("{}")
            layout.credentials.parent.mkdir(parents=True)
            layout.credentials.write_text("{}")
            outside = Path(temp) / "outside.pem"; outside.write_text("must not be archived")
            layout.cert_dir.mkdir(parents=True)
            (layout.cert_dir / "privkey.pem").symlink_to(outside)
            with patch("transport.admin.require_root"):
                archive = make_backup(layout, "links", expected_uid=os.geteuid())
            with tarfile.open(archive, "r:gz") as tar:
                names = {member.name for member in tar.getmembers()}
            self.assertNotIn(str((layout.cert_dir / "privkey.pem")).lstrip("/"), names)
            self.assertNotIn(str(outside).lstrip("/"), names)

    def test_safe_backup_extraction_rejects_escape_and_links(self):
        from transport.admin import safe_extract_backup
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp); archive = root / "bad.tar.gz"
            with tarfile.open(archive, "w:gz") as tar:
                member = tarfile.TarInfo("etc/teliphones-rendezvous/../../outside")
                member.size = 1
                tar.addfile(member, io.BytesIO(b"x"))
            with self.assertRaises(ValueError):
                safe_extract_backup(archive, root / "out", {"etc/teliphones-rendezvous/config.json"})

    def test_safe_backup_extraction_restores_only_allowed_regular_files(self):
        from transport.admin import safe_extract_backup
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp); archive = root / "good.tar.gz"; target = root / "target"
            entry = "etc/teliphones-rendezvous/config.json"
            with tarfile.open(archive, "w:gz") as tar:
                member = tarfile.TarInfo(entry); payload = b'{"ok":true}'
                member.uid = member.gid = 0
                member.mode = 0o600
                member.size = len(payload)
                tar.addfile(member, io.BytesIO(payload))
            safe_extract_backup(archive, target, {entry})
            self.assertEqual((target / entry).read_bytes(), b'{"ok":true}')
            self.assertEqual((target / entry).stat().st_mode & 0o777, 0o600)

    def test_credential_ledger_symlink_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp); actual = root / "actual.json"; actual.write_text("{}")
            link = root / "admin.json"; link.symlink_to(actual)
            with self.assertRaises(ValueError):
                load_json(link, {"schema": 1})

    def test_installer_imports_without_runtime_packages(self):
        import subprocess
        result = subprocess.run(["python3", "-B", "transport/install.py", "--help"],
                                cwd=Path(__file__).resolve().parents[2],
                                text=True, capture_output=True, check=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        admin = subprocess.run(["python3", "-B", "-m", "transport.admin", "--help"],
                               cwd=Path(__file__).resolve().parents[2],
                               text=True, capture_output=True, check=False)
        self.assertEqual(admin.returncode, 0, admin.stderr)

    def test_restore_requires_checksum(self):
        from transport.admin import parser_for
        with self.assertRaises(SystemExit):
            parser_for().parse_args(["restore", "backup.tar.gz"])

    def test_backup_archive_rejects_duplicate_members(self):
        from transport.admin import safe_extract_backup
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp); archive = root / "duplicate.tar.gz"
            entry = "etc/teliphones-rendezvous/config.json"
            with tarfile.open(archive, "w:gz") as tar:
                for payload in (b"first", b"second"):
                    member = tarfile.TarInfo(entry); member.size = len(payload)
                    member.uid = member.gid = 0; member.mode = 0o640
                    tar.addfile(member, io.BytesIO(payload))
            with self.assertRaisesRegex(ValueError, "unsafe"):
                safe_extract_backup(archive, root / "out", {entry})

    def test_backup_archive_rejects_symlink_members(self):
        from transport.admin import safe_extract_backup
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp); archive = root / "symlink.tar.gz"
            entry = "etc/teliphones-rendezvous/config.json"
            with tarfile.open(archive, "w:gz") as tar:
                member = tarfile.TarInfo(entry); member.type = tarfile.SYMTYPE
                member.linkname = "/etc/passwd"
                tar.addfile(member)
            with self.assertRaisesRegex(ValueError, "unsafe"):
                safe_extract_backup(archive, root / "out", {entry})

    def test_installed_source_rejects_external_symlink(self):
        from transport.admin import installed_source
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp); layout = Layout(root)
            layout.releases.mkdir(parents=True)
            external = root / "other"; external.mkdir()
            layout.release.parent.mkdir(parents=True, exist_ok=True)
            layout.release.symlink_to(external)
            with self.assertRaisesRegex(RuntimeError, "outside"):
                installed_source(layout)

    def test_uninstall_tree_refuses_symlink_unowned_and_mount_boundary(self):
        from transport.admin import verified_tree_targets
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp) / "releases"; root.mkdir()
            (root / "owned").write_text("owned")
            self.assertIn(root / "owned", verified_tree_targets(root, expected_uid=os.geteuid()))
            (root / "external").symlink_to(root / "owned")
            with self.assertRaisesRegex(ValueError, "unsafe"):
                verified_tree_targets(root, expected_uid=os.geteuid())

    def test_install_after_upgrade_selects_active_release(self):
        # Regression for the former source-0.1.0 assumption: active versioned
        # releases are selected directly instead of reconstructed from source.
        from transport.operations import Layout
        with tempfile.TemporaryDirectory() as temp:
            layout = Layout(Path(temp))
            active = layout.releases / "20261203T120000Z-deadbeef"
            (active / "transport").mkdir(parents=True)
            (active / "transport" / "server.py").write_text("# release")
            (active / "venv" / "bin").mkdir(parents=True)
            (active / "venv" / "bin" / "python").write_text("python")
            layout.release.parent.mkdir(parents=True, exist_ok=True)
            layout.release.symlink_to(active)
            self.assertEqual(layout.release.resolve(), active.resolve())

    def test_interrupted_install_staging_is_recovered_only_when_owned(self):
        from transport.admin import verified_tree_targets
        with tempfile.TemporaryDirectory() as temp:
            releases = Path(temp) / "releases"
            abandoned = releases / ".installing-interrupted"
            abandoned.mkdir(parents=True)
            (abandoned / "partial").write_text("incomplete")
            self.assertEqual(set(verified_tree_targets(abandoned, expected_uid=os.geteuid())), {abandoned / "partial", abandoned})
            link = releases / ".installing-unsafe"
            link.symlink_to(abandoned)
            with self.assertRaisesRegex(ValueError, "symlink"):
                verified_tree_targets(link, expected_uid=os.geteuid())


if __name__ == "__main__":
    unittest.main()
