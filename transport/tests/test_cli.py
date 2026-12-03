"""Exercise the real daemon's reload and graceful termination on loopback."""
import asyncio
import json
from pathlib import Path
import signal
import socket
import ssl
import tempfile
import time
import unittest
import sys

from aiohttp import ClientSession, WSMsgType
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from transport import protocol as p
from test_server import certificate, free_udp_port, pub, signed, rid


def free_tcp_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


class DaemonTests(unittest.IsolatedAsyncioTestCase):
    async def test_daemon_config_reload_and_shutdown(self):
        with tempfile.TemporaryDirectory() as folder:
            directory = Path(folder)
            cert, tls_key = certificate(directory)
            pbx_key = Ed25519PrivateKey.generate()
            config = {
                "provider_id":"test-provider", "enrolled_pbxs":{"test-pbx":pub(pbx_key)},
                "tcp_host":"127.0.0.1", "tcp_port":free_tcp_port(),
                "udp_host":"127.0.0.1", "udp_port":free_udp_port(),
                "allow_loopback_candidates": True,
                "tls_cert":str(cert), "tls_key":str(tls_key),
                "metrics_path":str(directory/"metrics.json"),
                "metrics_interval":5,
            }
            config_path = directory/"config.json"

            def save(obj):
                replacement = directory/"config.new"
                replacement.write_text(json.dumps(obj))
                replacement.chmod(0o600)
                replacement.replace(config_path)

            save(config)
            command = (sys.executable, "-B", "-m", "transport.server", "--config", str(config_path))
            checked = await asyncio.create_subprocess_exec(*command, "--check-config",
                                                          stdout=asyncio.subprocess.PIPE)
            stdout, _ = await asyncio.wait_for(checked.communicate(), 5)
            self.assertEqual(checked.returncode, 0, stdout)
            self.assertIn(b"validated", stdout)

            proc = await asyncio.create_subprocess_exec(*command,
                stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT)

            async def log_until(marker):
                async def read():
                    for _ in range(100):
                        line = await proc.stdout.readline()
                        if not line:
                            self.fail("daemon stopped before expected log event")
                        if marker in line:
                            return
                    self.fail("too many log lines before expected event")
                await asyncio.wait_for(read(), 6)

            try:
                await log_until(b"service listening")
                url = "https://127.0.0.1:" + str(config["tcp_port"])
                trust = ssl.create_default_context(cafile=str(cert))
                from transport.server import config_generation, load_config
                initial_generation = config_generation(load_config(config_path))
                async with ClientSession() as session:
                    ws = await session.ws_connect(url+"/v1/control", ssl=trust)
                    challenge = await ws.receive_json(timeout=3)
                    await ws.send_json(signed({
                        "type":"auth","protocol":p.PROTOCOL,"provider_id":"test-provider",
                        "role":"pbx","pbx_id":"test-pbx","challenge":challenge["challenge"],
                        "issued_at":int(time.time())}, pbx_key))
                    self.assertEqual((await ws.receive_json(timeout=3))["type"],"registered")
                    save({**config, "tcp_port":config["tcp_port"]+1})
                    proc.send_signal(signal.SIGHUP)
                    await log_until(b"reload rejected")
                    async with session.get(url+"/healthz", ssl=trust) as health:
                        self.assertEqual(health.status, 200)
                        self.assertEqual((await health.json())["generation"], initial_generation)
                    replacement_dir = directory/"rotated"
                    replacement_dir.mkdir()
                    new_cert, new_tls_key = certificate(replacement_dir)
                    updated = {**config,"tls_cert":str(new_cert),"tls_key":str(new_tls_key)}
                    save({**updated, "tls_key":str(tls_key)})
                    proc.send_signal(signal.SIGHUP)
                    await log_until(b"reload rejected")
                    async with session.get(url+"/healthz", ssl=trust) as health:
                        self.assertEqual(health.status, 200)
                    save(updated)
                    proc.send_signal(signal.SIGHUP)
                    await log_until(b"reload accepted")
                    async with session.get(url+"/healthz", ssl=ssl.create_default_context(cafile=str(new_cert))) as health:
                        self.assertEqual(health.status, 200)
                        accepted_config = load_config(config_path)
                        self.assertEqual((await health.json())["generation"], config_generation(accepted_config))
                    # Established authenticated connection remains usable.
                    now = int(time.time())
                    await ws.send_json(signed({
                        "type":"binding","protocol":p.PROTOCOL,"provider_id":"test-provider",
                        "pbx_id":"test-pbx","challenge":challenge["challenge"],
                        "binding_id":rid(),"workstation_key":pub(Ed25519PrivateKey.generate()),
                        "generation":1,"modes":["relay"],"issued_at":now,"expires_at":now+120},pbx_key))
                    self.assertEqual((await ws.receive_json(timeout=3))["type"],"binding-registered")
                    proc.send_signal(signal.SIGTERM)
                    msg = await ws.receive(timeout=5)
                    self.assertIn(msg.type,(WSMsgType.CLOSE,WSMsgType.CLOSED,WSMsgType.CLOSING))
                    await ws.close()
                    self.assertEqual(await asyncio.wait_for(proc.wait(),8),0)
                stats = json.loads((directory/"metrics.json").read_text())
                self.assertIn("gauges", stats)
                self.assertNotIn("test-pbx", json.dumps(stats))
            finally:
                if proc.returncode is None:
                    proc.terminate()
                    try:
                        await asyncio.wait_for(proc.wait(),5)
                    except TimeoutError:
                        proc.kill()  # Owned ephemeral test process only.
                        await proc.wait()
