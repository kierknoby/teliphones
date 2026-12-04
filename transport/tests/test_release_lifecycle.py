"""Executable checks for release-local virtual environments and publication."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

from transport.operations import Layout, atomic_symlink


REPOSITORY = Path(__file__).resolve().parents[2]
TRANSPORT_SOURCE = REPOSITORY / "transport"


def copy_transport(destination: Path) -> None:
    shutil.copytree(
        TRANSPORT_SOURCE,
        destination / "transport",
        ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "*.pyo"),
    )


def create_runtime(release: Path) -> Path:
    """Create and populate a real venv at its permanent, publishable path."""
    copy_transport(release)
    venv = release / "venv"
    subprocess.run([sys.executable, "-m", "venv", "--copies", str(venv)],
                   check=True, capture_output=True, text=True)
    subprocess.run(
        [str(venv / "bin/python"), "-B", "-m", "pip", "install",
         "--require-hashes", "-r", str(release / "transport/requirements.lock")],
        check=True, capture_output=True, text=True,
    )
    return venv / "bin/python"


def pip_interpreter_paths(script_text: str) -> list[str]:
    lines = script_text.splitlines()
    shebang = lines[0]
    if shebang.startswith("#!/bin/sh"):
        # distlib shell wrappers quote the `exec` token differently across
        # versions; identify the absolute venv interpreter in the body.
        return re.findall(
            r"(?<![\w])(/\S*/bin/python(?:3(?:\.\d+)?)?)(?=[\s\"']|$)",
            "\n".join(lines[1:]),
        )
    if shebang.startswith("#!"):
        return [shebang[2:].split()[0]]
    return []


def assert_runtime_executables(testcase: unittest.TestCase, venv: Path,
                               release: Path, env: dict[str, str]) -> None:
    """Prove generated and module launchers execute from this release's venv."""
    venv = venv.resolve()
    pip_script = venv / "bin/pip"
    script_text = pip_script.read_text(encoding="utf-8")
    testcase.assertNotIn(".installing-", script_text)
    interpreter_paths = pip_interpreter_paths(script_text)
    testcase.assertTrue(interpreter_paths, f"no interpreter found in {pip_script}")
    testcase.assertTrue(
        any(Path(path).parent == venv / "bin"
            and re.fullmatch(r"python(?:3(?:\.\d+)?)?", Path(path).name)
            for path in interpreter_paths),
        f"pip launcher does not use this venv's interpreter: {interpreter_paths}",
    )
    testcase.assertTrue(any(str(venv / "bin") in path for path in interpreter_paths))

    module_pip = subprocess.run(
        [str(venv / "bin/python"), "-B", "-m", "pip", "--version"],
        check=True, capture_output=True, text=True, env=env,
    )
    executable_pip = subprocess.run(
        [str(pip_script), "--version"],
        check=True, capture_output=True, text=True, env=env,
    )
    for result in (module_pip, executable_pip):
        testcase.assertIn(str(venv), result.stdout)

    imports = subprocess.run(
        [str(venv / "bin/python"), "-B", "-c",
         "import aiohttp, cryptography, packaging, sys; "
         "print(sys.prefix); "
         "print(aiohttp.__file__); print(cryptography.__file__); print(packaging.__file__)"],
        check=True, capture_output=True, text=True, env=env,
    )
    locations = imports.stdout.splitlines()
    testcase.assertEqual(Path(locations[0]), venv)
    testcase.assertEqual(len(locations), 4)
    for location in locations[1:]:
        testcase.assertTrue(Path(location).is_relative_to(venv), location)
    testcase.assertTrue(str(release).startswith(str(venv.parent)))


def write_config(layout: Layout, cert: Path, key: Path) -> None:
    layout.config.parent.mkdir(parents=True, exist_ok=True)
    layout.config.write_text(json.dumps({
        "provider_id": "release-lifecycle-test",
        "enrolled_pbxs": {},
        "public_hostname": "relay.example.org",
        "tcp_host": "127.0.0.1",
        "tcp_port": 4443,
        "udp_host": "127.0.0.1",
        "udp_port": 51822,
        "allow_loopback_candidates": True,
        "tls_cert": str(cert),
        "tls_key": str(key),
        "metrics_path": "",
        "metrics_interval": 30,
    }), encoding="utf-8")
    layout.config.chmod(0o640)


class ReleaseLifecycleTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from transport.tests.test_server import certificate
        cls.certificate = staticmethod(certificate)

    def test_pip_launcher_parser_accepts_supported_python_names(self):
        for name in ("python", "python3", "python3.11", "python3.12", "python3.13"):
            with self.subTest(name=name):
                path = f"/releases/example/venv/bin/{name}"
                self.assertEqual(pip_interpreter_paths(f"#!{path}\n"), [path])
                wrapped = f"#!/bin/sh\n'''exec' {path} \"$0\" \"$@\"\n' '''\n"
                self.assertEqual(pip_interpreter_paths(wrapped), [path])

    def test_published_release_runs_generated_scripts_and_system_python_hook(self):
        with tempfile.TemporaryDirectory(prefix="rendezvous-release-lifecycle-") as temp:
            root = Path(temp)
            layout = Layout(root)
            release = layout.releases / "release-permanent"
            release.parent.mkdir(parents=True)
            release.mkdir()
            managed_python = create_runtime(release)

            tls = root / "fixture-tls"
            tls.mkdir()
            cert, key = self.certificate(tls)
            layout.cert_dir.mkdir(parents=True)
            shutil.copyfile(cert, layout.cert_dir / "fullchain.pem")
            shutil.copyfile(key, layout.cert_dir / "privkey.pem")
            (layout.cert_dir / "privkey.pem").chmod(0o600)
            write_config(layout, layout.cert_dir / "fullchain.pem",
                         layout.cert_dir / "privkey.pem")
            atomic_symlink(release, layout.release)
            env = os.environ | {"PYTHONPATH": str(layout.release)}

            # Direct shebangs and pip's long-path shell wrappers are both
            # generated forms; execute both entry points and prove venv locality.
            pip_script = layout.venv / "bin/pip"
            self.assertLess(len(str(managed_python)), 127)
            assert_runtime_executables(self, layout.venv, release, env)
            subprocess.run([str(managed_python), "-B", "-m", "transport.admin", "version"],
                           check=True, capture_output=True, text=True, env=env)

            # This mirrors the installed shell shim and uses the active symlink,
            # not a release staging path or a globally installed application.
            layout.bin.parent.mkdir(parents=True, exist_ok=True)
            layout.bin.write_text(
                "#!/bin/sh\n"
                f"export PYTHONPATH={layout.current.parent}\n"
                f"exec {layout.venv}/bin/python -B -m transport.admin \"$@\"\n",
                encoding="utf-8",
            )
            layout.bin.chmod(0o755)
            shim = subprocess.run([str(layout.bin), "version"], check=True,
                                  capture_output=True, text=True)
            self.assertIn("0.1.0", shim.stdout)

            validator = subprocess.run(
                [str(managed_python), "-B", "-m", "transport.admin_validate",
                 str(layout.config), "--generation"],
                check=True, capture_output=True, text=True, env=env,
            )
            self.assertEqual(json.loads(validator.stdout)["hostname"], "relay.example.org")
            staged = root / "staged-tls"
            staged.mkdir()
            staged_cert, staged_key = self.certificate(staged)
            subprocess.run(
                [str(managed_python), "-B", "-m", "transport.admin_validate",
                 "--certificate", str(staged_cert), "--private-key", str(staged_key),
                 "--hostname", "relay.example.org"],
                check=True, capture_output=True, text=True, env=env,
            )

            # Run the renewal hook's real validation and rotation logic using
            # system Python -S; only host-level chown/chmod/systemd are simulated.
            lineage = layout.path("/etc/letsencrypt/live/relay.example.org")
            lineage.mkdir(parents=True)
            renewed = root / "renewed-tls"
            renewed.mkdir()
            new_cert, new_key = self.certificate(renewed)
            shutil.copyfile(new_cert, lineage / "fullchain.pem")
            shutil.copyfile(new_key, lineage / "privkey.pem")
            system_python = Path(getattr(sys, "_base_executable", sys.executable))
            child = """
import json
import subprocess
import sys
from pathlib import Path
from transport.operations import Layout
from transport.post_renew import renew

data = json.loads(sys.argv[1])
def runner(argv, **kwargs):
    if "transport.admin_validate" in argv:
        return subprocess.run([data["python"], *argv[1:]], **kwargs)
    return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")

raise SystemExit(renew(Layout(Path(data["root"])), environ=data["environ"],
                       command=runner, health_probe=lambda *_: True,
                       require_root=False))
"""
            renewal_data = {
                "root": str(root), "python": str(managed_python),
                "environ": {"RENEWED_DOMAINS": "relay.example.org",
                            "RENEWED_LINEAGE": str(lineage)},
            }
            renewed_result = subprocess.run(
                [str(system_python), "-S", "-c", child, json.dumps(renewal_data)],
                cwd=REPOSITORY,
                env=os.environ | {"PYTHONPATH": str(REPOSITORY)},
                capture_output=True, text=True,
            )
            self.assertEqual(renewed_result.returncode, 0, renewed_result.stderr)
            self.assertEqual((layout.cert_dir / "fullchain.pem").read_bytes(), new_cert.read_bytes())

            # The ownership inventory accepts the release at its published path;
            # dry-run uninstall traverses it without deleting anything.
            from transport.admin import cmd_uninstall, load_ownership_manifest
            from transport.install import write_ownership_manifest
            write_ownership_manifest(layout, release, expected_uid=os.geteuid(),
                                     expected_gid=os.getegid())
            self.assertEqual(load_ownership_manifest(layout, expected_uid=os.geteuid())["release"],
                             str(release))
            if os.geteuid() == 0:
                args = type("Args", (), {"purge_data": False, "dry_run": True, "confirm": None})()
                with patch("transport.admin.require_root"), patch("builtins.print"):
                    self.assertEqual(cmd_uninstall(args, layout), 0)
            self.assertTrue(release.exists())
            self.assertFalse(any(".installing-" in path.read_text(errors="ignore")
                                 for path in (layout.venv / "bin").iterdir()
                                 if path.is_file() and not path.is_symlink()))

    def test_upgrade_builds_at_release_path_and_rolls_back_by_symlink(self):
        from transport import admin
        from transport.install import write_ownership_manifest
        from types import SimpleNamespace

        with tempfile.TemporaryDirectory(prefix="rendezvous-upgrade-lifecycle-") as temp:
            # Exercise pip's shell-wrapper form by making the absolute
            # interpreter path exceed the portable shebang length.
            root = Path(temp) / ("a" * 80) / ("b" * 80)
            root.mkdir(parents=True)
            layout = Layout(root)
            layout.releases.mkdir(parents=True)
            if os.geteuid() != 0:
                original_lstat = Path.lstat

                def lstat_root_releases(path):
                    result = original_lstat(path)
                    if path == layout.releases or layout.releases in path.parents:
                        values = {name: getattr(result, name)
                                  for name in dir(result) if name.startswith("st_")}
                        values["st_uid"] = 0
                        return SimpleNamespace(**values)
                    return result

                patcher = patch.object(Path, "lstat", lstat_root_releases)
                self.addCleanup(patcher.stop)
                patcher.start()
            prior = layout.releases / "prior-release"
            prior.mkdir()
            prior_python = create_runtime(prior)
            tls = root / "fixture-tls"
            tls.mkdir()
            cert, key = self.certificate(tls)
            layout.cert_dir.mkdir(parents=True)
            shutil.copyfile(cert, layout.cert_dir / "fullchain.pem")
            shutil.copyfile(key, layout.cert_dir / "privkey.pem")
            (layout.cert_dir / "privkey.pem").chmod(0o600)
            write_config(layout, layout.cert_dir / "fullchain.pem",
                         layout.cert_dir / "privkey.pem")
            atomic_symlink(prior, layout.release)
            with patch("transport.install.os.chown"):
                write_ownership_manifest(layout, prior, expected_uid=0, expected_gid=0)
            prior_manifest = layout.ownership_manifest.read_bytes()

            def make_archive(destination: Path, marker: str) -> str:
                source = destination / "payload" / "transport"
                source.parent.mkdir(parents=True)
                copy_transport(destination / "payload")
                with (source / "__init__.py").open("a", encoding="utf-8") as handle:
                    handle.write(f"\n# {marker}\n")
                archive = destination / f"{marker}.tar.gz"
                with tarfile.open(archive, "w:gz") as tar:
                    tar.add(source, arcname="transport")
                return hashlib.sha256(archive.read_bytes()).hexdigest()

            first_archive = root / "first"
            first_archive.mkdir()
            first_digest = make_archive(first_archive, "first-upgrade")
            second_archive = root / "second"
            second_archive.mkdir()
            second_digest = make_archive(second_archive, "rollback-upgrade")

            real_run = admin.run
            system_commands = []

            def simulated_host_run(argv, *, check=True, capture=False, env=None):
                if argv[0] in {"chown", "systemctl"}:
                    system_commands.append(tuple(argv))
                    return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")
                return real_run(argv, check=check, capture=capture, env=env)

            actual_write_manifest = write_ownership_manifest

            def write_current_owner_manifest(target_layout, target_release):
                return actual_write_manifest(target_layout, target_release,
                                             expected_uid=0, expected_gid=0)

            args = type("Args", (), {
                "archive": str(first_archive / "first-upgrade.tar.gz"),
                "sha256": first_digest,
            })()
            with patch("transport.admin.require_root"), \
                    patch("transport.admin.make_backup", return_value=root / "backup.tar.gz"), \
                    patch("transport.admin.run", side_effect=simulated_host_run), \
                    patch("transport.admin.wait_config_generation", return_value=True), \
                    patch("transport.install.write_ownership_manifest",
                          side_effect=write_current_owner_manifest), \
                    patch("transport.admin.os.chown"):
                self.assertEqual(admin.cmd_upgrade(args, layout), 0)
            first_release = layout.release.resolve()
            first_manifest = layout.ownership_manifest.read_bytes()
            self.assertNotEqual(first_release, prior)
            self.assertTrue((first_release / "venv/bin/python").is_file())
            first_env = os.environ | {"PYTHONPATH": str(first_release)}
            self.assertGreater(len(str(first_release / "venv/bin/python")), 127)
            pip_lines = (first_release / "venv/bin/pip").read_text(encoding="utf-8").splitlines()
            self.assertTrue(pip_lines[0].startswith("#!/bin/sh"), pip_lines[0])
            assert_runtime_executables(self, first_release / "venv", first_release, first_env)
            subprocess.run([str(first_release / "venv/bin/python"), "-B", "-m",
                            "transport.admin_validate", str(layout.config), "--generation"],
                           check=True, capture_output=True, text=True,
                           env=first_env)
            release_shim = root / "teliphones-rendezvous-first"
            release_shim.write_text(
                "#!/bin/sh\n"
                f"export PYTHONPATH={layout.current.parent}\n"
                f"exec {layout.venv}/bin/python -B -m transport.admin \"$@\"\n",
                encoding="utf-8",
            )
            release_shim.chmod(0o755)
            shim_result = subprocess.run([str(release_shim), "version"], check=True,
                                         capture_output=True, text=True)
            self.assertIn("0.1.0", shim_result.stdout)

            args.archive = str(second_archive / "rollback-upgrade.tar.gz")
            args.sha256 = second_digest
            health_results = iter((False, True))
            with patch("transport.admin.require_root"), \
                    patch("transport.admin.make_backup", return_value=root / "backup-2.tar.gz"), \
                    patch("transport.admin.run", side_effect=simulated_host_run), \
                    patch("transport.admin.wait_config_generation",
                          side_effect=lambda *a, **k: next(health_results)), \
                    patch("transport.install.write_ownership_manifest",
                          side_effect=write_current_owner_manifest), \
                    patch("transport.admin.os.chown"):
                with self.assertRaisesRegex(RuntimeError, "prior release restored"):
                    admin.cmd_upgrade(args, layout)
            self.assertEqual(layout.release.resolve(), first_release)
            self.assertEqual(layout.ownership_manifest.read_bytes(), first_manifest)
            self.assertTrue(any(command[0] == "systemctl" and command[1] == "restart"
                                for command in system_commands))
            # The old release remains fully executable after rollback.
            subprocess.run([str(first_release / "venv/bin/python"), "-B", "-m",
                            "transport.admin", "version"], check=True,
                           capture_output=True, text=True,
                           env=first_env)
            assert_runtime_executables(self, first_release / "venv", first_release, first_env)
            self.assertTrue(prior_python.is_file())


if __name__ == "__main__":
    unittest.main()
