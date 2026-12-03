"""Real local TLS WebSockets and UDP; no external connections or credentials."""
import asyncio
from dataclasses import replace
from datetime import datetime, timedelta, timezone
import ipaddress
import json
from pathlib import Path
import secrets
import socket
import ssl
import tempfile
import time
import unittest

from aiohttp import ClientSession, WSServerHandshakeError, WSMsgType, web
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from transport import protocol as p
from transport.server import Bucket, Config, Rendezvous, ReloadableTLS, tls_context
from transport.hardening import Limits


def rid():
    return p.b64_encode(secrets.token_bytes(16))


def pub(key):
    return p.b64_encode(key.public_key().public_bytes_raw())


def signed(obj, key):
    return {**obj, "signature": p.b64_encode(key.sign(p.signed_bytes(obj)))}


def free_udp_port():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def certificate(directory: Path, expired=False):
    private = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(private.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(days=2) if expired else now - timedelta(minutes=1))
            .not_valid_after(now - timedelta(days=1) if expired else now + timedelta(days=1))
            .add_extension(x509.SubjectAlternativeName([
                x509.IPAddress(ipaddress.IPv4Address("127.0.0.1")),
                x509.DNSName("relay.example.org")]), False)
            .sign(private, hashes.SHA256()))
    cert_path, key_path = directory / "test-cert.pem", directory / "test-key.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(private.private_bytes(serialization.Encoding.PEM,
                                               serialization.PrivateFormat.PKCS8,
                                               serialization.NoEncryption()))
    key_path.chmod(0o600)
    return cert_path, key_path


class ServerTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        cert, key = certificate(Path(self.tmp.name))
        self.trust = ssl.create_default_context(cafile=str(cert))
        self.pbx_key = Ed25519PrivateKey.generate()
        self.pbx2_key = Ed25519PrivateKey.generate()
        self.ws_key = Ed25519PrivateKey.generate()
        self.cfg = Config("test-provider", {"test-pbx": pub(self.pbx_key), "second-pbx": pub(self.pbx2_key)},
                          udp_port=free_udp_port(), allow_loopback_candidates=True,
                          tls_cert=str(cert), tls_key=str(key),
                          limits=Limits(source_connections=96, source_pending=16,
                                        source_auth_rate=40, source_auth_burst=80))
        self.service = Rendezvous(self.cfg)
        self.runner = web.AppRunner(self.service.app(), access_log=None, shutdown_timeout=2)
        await self.runner.setup()
        self.tls = ReloadableTLS(tls_context(self.cfg))
        self.site = web.TCPSite(self.runner, "127.0.0.1", 0, ssl_context=self.tls.listener)
        await self.site.start()
        self.url = "https://127.0.0.1:" + str(self.runner.addresses[0][1])
        self.client = ClientSession()
        self.sockets = []
        self.websockets = []
        self.pbx_challenges = {}

    async def asyncTearDown(self):
        await asyncio.gather(*(ws.close() for ws in self.websockets), return_exceptions=True)
        await self.client.close()
        await self.runner.cleanup()
        for sock in self.sockets:
            sock.close()
        self.assertEqual(self.service.open_connections, 0)
        self.assertEqual(self.service.attempts, {})
        self.assertEqual(self.service.bindings, {})
        self.assertEqual(self.service.registrations, {})
        self.assertEqual(self.service.sources.pending, 0)

    async def recv(self, ws, kind=None, timeout=3):
        msg = await ws.receive(timeout=timeout)
        self.assertEqual(msg.type, WSMsgType.TEXT, msg.type)
        data = json.loads(msg.data)
        if kind:
            self.assertEqual(data["type"], kind, data)
        return data

    async def closing(self, ws):
        msg = await ws.receive(timeout=3)
        self.assertIn(msg.type, (WSMsgType.CLOSE, WSMsgType.CLOSED, WSMsgType.CLOSING, WSMsgType.ERROR))

    async def challenge(self, path):
        ws = await self.client.ws_connect(self.url + path, ssl=self.trust, compress=0)
        self.websockets.append(ws)
        response = await self.recv(ws, "challenge")
        self.assertEqual(response["protocol"], p.PROTOCOL)
        return ws, response["challenge"]

    def base(self, kind, **extra):
        return {"type": kind, "protocol": p.PROTOCOL, "provider_id": self.cfg.provider_id, **extra}

    async def pbx(self, ident="test-pbx", key=None):
        ws, challenge = await self.challenge("/v1/control")
        auth = self.base("auth", role="pbx", pbx_id=ident, challenge=challenge, issued_at=int(time.time()))
        await ws.send_json(signed(auth, key or self.pbx_key))
        await self.recv(ws, "registered")
        self.pbx_challenges[ws] = (challenge, ident, key or self.pbx_key)
        return ws

    async def workstation(self, modes=("relay",), key=None, ident="test-pbx", binding=None, attempt=None, generation=1):
        ws, challenge = await self.challenge("/v1/control")
        auth = self.base("auth", role="workstation", pbx_id=ident, challenge=challenge,
                         binding_id=binding or rid(), attempt_id=attempt or rid(), workstation_key=pub(key or self.ws_key),
                         modes=list(modes), generation=generation, issued_at=int(time.time()))
        auth = signed(auth, key or self.ws_key)
        await ws.send_json(auth)
        return ws, auth

    def grant(self, auth, mode="relay", duration=30, generation=1, key=None, **changes):
        now = int(time.time())
        obj = self.base("grant", pbx_id=auth["pbx_id"], binding_id=auth["binding_id"],
                        attempt_id=auth["attempt_id"], workstation_key=auth["workstation_key"],
                        request_challenge=auth["challenge"], generation=generation, modes=[mode],
                        issued_at=now, expires_at=now + duration)
        return signed({**obj, **changes}, key or self.pbx_key)

    def binding_message(self, pbx, binding, modes=("relay",), key=None,
                        generation=1, duration=180, kind="binding", **changes):
        challenge, ident, pbx_key = self.pbx_challenges[pbx]
        now = int(time.time())
        obj = self.base(kind, pbx_id=ident, challenge=challenge,
                        binding_id=binding, generation=generation, issued_at=now)
        if kind == "binding":
            obj.update(workstation_key=pub(key or self.ws_key), modes=list(modes), expires_at=now + duration)
        return signed({**obj, **changes}, pbx_key)

    async def register_binding(self, pbx, binding, modes=("relay",), **kwargs):
        message = self.binding_message(pbx, binding, modes, **kwargs)
        await pbx.send_json(message)
        event = await self.recv(pbx, "binding-registered")
        self.assertEqual(event["binding_id"], binding)
        return message

    async def pending(self, pbx, modes=("relay",), **kwargs):
        binding = kwargs.get("binding") or rid()
        kwargs["binding"] = binding
        kwargs.setdefault("ident", self.pbx_challenges[pbx][1])
        await self.register_binding(pbx, binding, modes, key=kwargs.get("key"),
                                    generation=kwargs.get("generation",1))
        ws, auth = await self.workstation(modes, **kwargs)
        await self.recv(ws, "pending")
        received = await self.recv(pbx, "attempt")
        self.assertEqual(received["request"], auth)
        return ws, auth

    async def authorised(self, pbx, modes=("relay",), mode="relay", duration=30, **kwargs):
        ws, auth = await self.pending(pbx, modes, **kwargs)
        grant = self.grant(auth, mode=mode, duration=duration,
                           generation=auth["generation"], key=self.pbx_challenges[pbx][2])
        await pbx.send_json(grant)
        received = await self.recv(ws, "authorised")
        self.assertEqual(received["grant"], grant)
        p.verify(received["grant"], self.pbx_challenges[pbx][2].public_key())
        return ws, auth, grant

    def bound(self, auth, kind, role, **extra):
        return self.base(kind, role=role, pbx_id=auth["pbx_id"], binding_id=auth["binding_id"],
                         attempt_id=auth["attempt_id"], generation=auth["generation"], issued_at=int(time.time()), **extra)

    async def data(self, auth, role, key=None, **changes):
        ws, challenge = await self.challenge("/v1/data")
        proof = self.bound(auth, "data-auth", role, challenge=challenge)
        await ws.send_json(signed({**proof, **changes}, key or ((self.pbx2_key if auth["pbx_id"] == "second-pbx" else self.pbx_key) if role == "pbx" else self.ws_key)))
        return ws

    async def relay(self, auth, key=None):
        d1 = await self.data(auth, "pbx")
        await self.recv(d1, "data-ready")
        d2 = await self.data(auth, "workstation", key=key)
        await self.recv(d2, "data-ready")
        await self.recv(d1, "relay-ready")
        await self.recv(d2, "relay-ready")
        return d1, d2

    def udp_socket(self):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind(("127.0.0.1", 0))
        sock.setblocking(False)
        self.sockets.append(sock)
        return sock

    async def send_udp(self, sock, body):
        await asyncio.get_running_loop().sock_sendto(
            sock, json.dumps(body, separators=(",", ":")).encode(), ("127.0.0.1", self.cfg.udp_port))

    async def no_message(self, ws):
        with self.assertRaises(TimeoutError):
            await ws.receive(timeout=0.15)

    async def test_tls_health_and_plain_http_denied(self):
        async with self.client.get(self.url + "/healthz", ssl=self.trust) as response:
            self.assertEqual(response.status, 200)
            health = await response.json()
            self.assertEqual(health["status"], "ok")
            self.assertEqual(health["protocol"], p.PROTOCOL)
            self.assertTrue(health["generation"])
        http = web.TCPSite(self.runner, "127.0.0.1", 0)
        await http.start()
        url = "http://127.0.0.1:" + str(self.runner.addresses[-1][1])
        async with self.client.get(url + "/healthz") as response:
            self.assertEqual(response.status, 403)

    async def test_relay_exact_binary_bidirectional_and_session_isolation(self):
        pbx = await self.pbx()
        ws, auth, _ = await self.authorised(pbx)
        d1, d2 = await self.relay(auth)
        key2 = Ed25519PrivateKey.generate()
        ws2, auth2, _ = await self.authorised(pbx, key=key2)
        d3, d4 = await self.relay(auth2, key=key2)
        sample = b"\x04\x00\xff\x12" + secrets.token_bytes(1000)
        await d2.send_bytes(sample)
        msg = await d1.receive(timeout=3)
        self.assertEqual((msg.type, msg.data), (WSMsgType.BINARY, sample))
        await self.no_message(d3)
        await self.no_message(d4)
        await d1.send_bytes(sample[::-1])
        self.assertEqual((await d2.receive(timeout=3)).data, sample[::-1])
        await d4.send_bytes(b"another-session")
        self.assertEqual((await d3.receive(timeout=3)).data, b"another-session")
        await self.no_message(d1)

    async def test_pending_attempt_has_no_data_authority(self):
        pbx = await self.pbx()
        ws, auth = await self.pending(pbx)
        data = await self.data(auth, "workstation")
        await self.recv(data, "error")
        await self.closing(data)
        self.assertIsNone(self.service.attempts[(auth["pbx_id"], auth["attempt_id"])].grant)

    async def test_unregistered_or_forged_pbx_denied(self):
        for ident, key in (("unknown-pbx", self.pbx_key), ("test-pbx", self.ws_key)):
            ws, challenge = await self.challenge("/v1/control")
            auth = self.base("auth", role="pbx", pbx_id=ident, challenge=challenge, issued_at=int(time.time()))
            await ws.send_json(signed(auth, key))
            await self.recv(ws, "error")
            await self.closing(ws)
        self.assertEqual(self.service.pbx, {})

    async def test_duplicate_pbx_control_does_not_disconnect_existing(self):
        pbx = await self.pbx()
        duplicate, challenge = await self.challenge("/v1/control")
        auth = self.base("auth", role="pbx", pbx_id="test-pbx", challenge=challenge, issued_at=int(time.time()))
        await duplicate.send_json(signed(auth, self.pbx_key))
        await self.recv(duplicate, "error")
        await self.closing(duplicate)
        await self.authorised(pbx)

    async def test_replayed_challenge_and_attempt_id_denied(self):
        pbx = await self.pbx()
        ws, auth = await self.pending(pbx)
        replay, _ = await self.challenge("/v1/control")
        await replay.send_json(auth)
        await self.recv(replay, "error")
        await self.closing(replay)
        await ws.send_json({"type": "cancel", "attempt_id": auth["attempt_id"]})
        await self.recv(pbx, "ended")
        reused, _ = await self.workstation(attempt=auth["attempt_id"], binding=auth["binding_id"])
        await self.recv(reused, "error")
        await self.closing(reused)

    async def test_wrong_signature_on_grant_fences_attempt(self):
        pbx = await self.pbx()
        ws, auth = await self.pending(pbx)
        await pbx.send_json(self.grant(auth, key=self.ws_key))
        await self.closing(ws)
        await self.closing(pbx)

    async def test_grant_cannot_widen_or_select_multiple_modes(self):
        pbx = await self.pbx()
        ws, auth = await self.pending(pbx, ("direct",))
        await pbx.send_json(self.grant(auth, mode="relay"))
        await self.closing(ws)
        await self.closing(pbx)
        # Wait for the old PBX registration to disappear.
        for _ in range(30):
            if not self.service.pbx:
                break
            await asyncio.sleep(0.01)
        pbx = await self.pbx()
        ws, auth = await self.pending(pbx, ("direct", "relay"))
        await pbx.send_json(self.grant(auth, modes=["direct", "relay"]))
        await self.closing(ws)

    async def test_direct_mode_cannot_open_relay(self):
        pbx = await self.pbx()
        ws, auth, _ = await self.authorised(pbx, ("direct",), "direct")
        denied = await self.data(auth, "workstation")
        await self.recv(denied, "error")
        await self.closing(denied)

    async def test_wrong_key_and_generation_data_denied_without_harming_session(self):
        pbx = await self.pbx()
        ws, auth, _ = await self.authorised(pbx)
        for kwargs in ({"key": self.pbx_key}, {"generation": 2}, {"binding_id": rid()}):
            denied = await self.data(auth, "workstation", **kwargs)
            await self.recv(denied, "error")
            await self.closing(denied)
        await self.relay(auth)

    async def test_duplicate_relay_role_denied(self):
        pbx = await self.pbx()
        ws, auth, _ = await self.authorised(pbx)
        d1, d2 = await self.relay(auth)
        duplicate = await self.data(auth, "workstation")
        await self.recv(duplicate, "error")
        await self.closing(duplicate)
        await d2.send_bytes(b"still-live")
        self.assertEqual((await d1.receive(timeout=3)).data, b"still-live")

    async def test_udp_candidate_is_actual_source_port_and_no_udp_response(self):
        pbx = await self.pbx()
        ws, auth, _ = await self.authorised(pbx, ("direct",), "direct")
        for role, key in (("workstation", self.ws_key), ("pbx", self.pbx_key)):
            sock = self.udp_socket()
            body = signed(self.bound(auth, "discover", role, nonce=rid()), key)
            await self.send_udp(sock, body)
            evt = await self.recv(ws, "candidate")
            self.assertEqual(evt, await self.recv(pbx, "candidate"))
            self.assertEqual((evt["role"], evt["address"], evt["port"]), (role, "127.0.0.1", sock.getsockname()[1]))
            self.assertLessEqual(evt["expires_at"] - evt["observed_at"], 15)
            self.assertGreater(evt["expires_at"], time.time())
            with self.assertRaises(TimeoutError):
                await asyncio.wait_for(asyncio.get_running_loop().sock_recvfrom(sock, 2048), 0.1)
            await self.send_udp(sock, body)
            await self.no_message(ws)
            await self.no_message(pbx)

    async def test_udp_forged_stale_or_injected_address_not_forwarded(self):
        pbx = await self.pbx()
        ws, auth, _ = await self.authorised(pbx, ("direct",), "direct")
        sock = self.udp_socket()
        for body in (
            signed(self.bound(auth, "discover", "workstation", nonce=rid()), self.pbx_key),
            signed({**self.bound(auth, "discover", "workstation", nonce=rid()), "issued_at": 1}, self.ws_key),
            signed({**self.bound(auth, "discover", "workstation", nonce=rid()), "address": "1.2.3.4"}, self.ws_key),
        ):
            await self.send_udp(sock, body)
        await self.no_message(ws)

    async def test_relay_mode_cannot_observe_candidates(self):
        pbx = await self.pbx()
        ws, auth, _ = await self.authorised(pbx)
        sock = self.udp_socket()
        await self.send_udp(sock, signed(self.bound(auth, "discover", "workstation", nonce=rid()), self.ws_key))
        await self.no_message(ws)

    async def test_pbx_cancel_ends_relay_and_binding(self):
        pbx = await self.pbx()
        ws, auth, _ = await self.authorised(pbx)
        d1, d2 = await self.relay(auth)
        await pbx.send_json({"type": "cancel", "attempt_id": auth["attempt_id"]})
        event = await self.recv(pbx, "ended")
        self.assertEqual(event["reason"], "pbx-cancelled")
        for channel in (ws, d1, d2):
            await self.closing(channel)
        self.assertEqual(self.service.attempts, {})

    async def test_expiry_without_renewal_fences_relay(self):
        pbx = await self.pbx()
        ws, auth, _ = await self.authorised(pbx, duration=2)
        d1, d2 = await self.relay(auth)
        self.assertEqual((await self.recv(pbx, "ended", timeout=4))["reason"], "expired")
        for channel in (ws, d1, d2):
            await self.closing(channel)
        self.assertEqual(self.service.attempts, {})

    async def test_renewal_extends_only_same_attempt(self):
        pbx = await self.pbx()
        ws, auth, grant = await self.authorised(pbx, duration=5)
        d1, d2 = await self.relay(auth)
        while int(time.time()) <= grant["issued_at"]:
            await asyncio.sleep(0.05)
        renewed = self.grant(auth, duration=30)
        await pbx.send_json(renewed)
        self.assertEqual((await self.recv(ws, "authorised"))["grant"], renewed)
        await d2.send_bytes(b"renewed")
        self.assertEqual((await d1.receive(timeout=3)).data, b"renewed")
        await pbx.send_json(self.grant(auth, generation=2, duration=31))
        await self.closing(ws)
        await self.closing(d1)
        await self.closing(d2)

    async def test_large_datagram_fences_attempt(self):
        pbx = await self.pbx()
        ws, auth, _ = await self.authorised(pbx)
        d1, d2 = await self.relay(auth)
        await d2.send_bytes(b"A" * (p.MAX_DATAGRAM_BYTES + 1))
        self.assertEqual((await self.recv(pbx, "ended"))["reason"], "data-disconnected")
        await self.closing(d1)
        await self.closing(d2)

    async def test_pbx_disconnect_fences_all_associated_attempts(self):
        pbx = await self.pbx()
        ws, auth, _ = await self.authorised(pbx)
        d1, d2 = await self.relay(auth)
        await pbx.close()
        for channel in (ws, d1, d2):
            await self.closing(channel)
        self.assertEqual(self.service.attempts, {})

    async def test_binding_in_use_rejected(self):
        pbx = await self.pbx()
        ws, auth = await self.pending(pbx)
        second, _ = await self.workstation(binding=auth["binding_id"])
        await self.recv(second, "error")
        await self.closing(second)

    async def test_pbx_denial_never_authorises_relay(self):
        pbx = await self.pbx()
        ws, auth = await self.pending(pbx)
        await pbx.send_json({"type": "deny", "attempt_id": auth["attempt_id"]})
        self.assertEqual((await self.recv(pbx, "ended"))["reason"], "pbx-denied")
        await self.closing(ws)
        denied = await self.data(auth, "workstation")
        await self.recv(denied, "error")
        await self.closing(denied)

    async def test_workstation_cannot_reuse_enrolled_pbx_key(self):
        pbx = await self.pbx()
        ws, _ = await self.workstation(key=self.pbx_key)
        await self.recv(ws, "error")
        await self.closing(ws)
        await self.no_message(pbx)

    async def test_excessive_grant_lifetime_denied(self):
        pbx = await self.pbx()
        ws, auth = await self.pending(pbx)
        await pbx.send_json(self.grant(auth, duration=61))
        await self.closing(ws)

    async def test_relay_rate_limit_drops_frames_without_blocking_control(self):
        pbx = await self.pbx()
        ws, auth, _ = await self.authorised(pbx)
        d1, d2 = await self.relay(auth)
        attempt = self.service.attempts[(auth["pbx_id"], auth["attempt_id"])]
        attempt.packet_limits["workstation"] = Bucket(0, 1)
        await d2.send_bytes(b"accepted")
        await d2.send_bytes(b"over-limit")
        self.assertEqual((await d1.receive(timeout=3)).data, b"accepted")
        await self.no_message(d1)
        await pbx.send_json({"type": "cancel", "attempt_id": auth["attempt_id"]})
        self.assertEqual((await self.recv(pbx, "ended"))["reason"], "pbx-cancelled")

    async def test_second_pbx_cannot_authorise_first_pbx_attempt(self):
        pbx = await self.pbx()
        other = await self.pbx("second-pbx", self.pbx2_key)
        ws, auth = await self.pending(pbx)
        # Authenticated control from another registered PBX is not authority for
        # this attempt, even if the foreign attempt ID and binding are known.
        await other.send_json(self.grant(auth, key=self.pbx2_key, pbx_id="second-pbx"))
        await self.no_message(ws)
        await pbx.send_json(self.grant(auth))
        await self.recv(ws, "authorised")

    async def test_stale_late_grant_cannot_restore_ended_attempt(self):
        pbx = await self.pbx()
        ws, auth = await self.pending(pbx)
        await ws.send_json({"type": "cancel", "attempt_id": auth["attempt_id"]})
        await self.recv(pbx, "ended")
        await pbx.send_json(self.grant(auth))
        denied = await self.data(auth, "workstation")
        await self.recv(denied, "error")
        await self.closing(denied)
        self.assertEqual(self.service.attempts, {})

    async def test_untrusted_tls_certificate_rejected(self):
        # No client bypass of the ordinary certificate trust requirement.
        with self.assertRaises(ssl.SSLError):
            await self.client.ws_connect(self.url + "/v1/control")

    async def test_candidate_expiry_capped_to_grant(self):
        pbx = await self.pbx()
        ws, auth, grant = await self.authorised(pbx, ("direct",), "direct", duration=5)
        sock = self.udp_socket()
        await self.send_udp(sock, signed(self.bound(auth, "discover", "workstation", nonce=rid()), self.ws_key))
        event = await self.recv(ws, "candidate")
        self.assertEqual(event["expires_at"], grant["expires_at"])

    async def test_unknown_binding_wrong_key_wrong_mode_and_generation_never_reach_pbx(self):
        pbx = await self.pbx()
        binding = rid()
        await self.register_binding(pbx, binding)
        for kwargs in (
            {"binding":rid()},
            {"binding":binding, "key":Ed25519PrivateKey.generate()},
            {"binding":binding, "modes":("direct",)},
            {"binding":binding, "generation":2},
        ):
            denied, _ = await self.workstation(**kwargs)
            await self.recv(denied, "error")
            await self.closing(denied)
        await self.no_message(pbx)
        self.assertEqual(self.service.attempts, {})
        self.assertEqual(self.service.telemetry.counts["control_denied"], 4)

    async def test_registration_cannot_grant_data_by_itself(self):
        pbx = await self.pbx()
        binding = rid()
        await self.register_binding(pbx, binding)
        auth = {"pbx_id":"test-pbx", "binding_id":binding, "attempt_id":rid(), "generation":1}
        denied = await self.data(auth, "workstation")
        await self.recv(denied, "error")
        await self.closing(denied)

    async def test_unbind_fences_live_relay_and_old_generation(self):
        pbx = await self.pbx()
        ws, auth, _ = await self.authorised(pbx)
        d1, d2 = await self.relay(auth)
        unbind = self.binding_message(pbx, auth["binding_id"], kind="unbind")
        await pbx.send_json(unbind)
        self.assertEqual((await self.recv(pbx, "ended"))["reason"], "binding-revoked")
        await self.recv(pbx, "binding-removed")
        for channel in (ws, d1, d2):
            await self.closing(channel)
        rejected, _ = await self.workstation(binding=auth["binding_id"])
        await self.recv(rejected, "error")
        await self.closing(rejected)
        await pbx.send_json(self.binding_message(pbx, auth["binding_id"]))
        await self.closing(pbx)

    async def test_binding_generation_change_fences_old_attempt_and_allows_new(self):
        pbx = await self.pbx()
        ws, auth, _ = await self.authorised(pbx)
        d1, d2 = await self.relay(auth)
        await pbx.send_json(self.binding_message(pbx, auth["binding_id"], generation=2))
        self.assertEqual((await self.recv(pbx, "ended"))["reason"], "binding-generation-changed")
        await self.recv(pbx, "binding-registered")
        for channel in (ws, d1, d2):
            await self.closing(channel)
        rejected, _ = await self.workstation(binding=auth["binding_id"], generation=1)
        await self.recv(rejected, "error")
        await self.closing(rejected)
        accepted, auth2 = await self.workstation(binding=auth["binding_id"], generation=2)
        await self.recv(accepted, "pending")
        await self.recv(pbx, "attempt")
        await pbx.send_json(self.grant(auth2, generation=2))
        await self.recv(accepted, "authorised")

    async def test_binding_expiration_fences_pending_attempt(self):
        pbx = await self.pbx()
        binding = rid()
        await self.register_binding(pbx, binding, duration=2)
        ws, auth = await self.workstation(binding=binding)
        await self.recv(ws, "pending")
        await self.recv(pbx, "attempt")
        event = await self.recv(pbx, "ended", timeout=4)
        self.assertEqual(event["reason"], "binding-expired")
        await self.closing(ws)

    async def test_grant_cannot_outlast_registration(self):
        pbx = await self.pbx()
        binding = rid()
        await self.register_binding(pbx, binding, duration=10)
        ws, auth = await self.workstation(binding=binding)
        await self.recv(ws, "pending")
        await self.recv(pbx, "attempt")
        await pbx.send_json(self.grant(auth, duration=30))
        await self.closing(ws)

    async def test_binding_renewal_does_not_extend_existing_grant(self):
        pbx = await self.pbx()
        ws, auth, grant = await self.authorised(pbx, duration=4)
        registration = self.service.registrations[(auth["pbx_id"], auth["binding_id"])]
        prior_deadline = self.service.attempts[(auth["pbx_id"], auth["attempt_id"])].deadline
        while int(time.time()) <= registration.message["issued_at"]:
            await asyncio.sleep(0.05)
        await self.register_binding(pbx, auth["binding_id"], duration=240)
        self.assertEqual(self.service.attempts[(auth["pbx_id"], auth["attempt_id"])].deadline, prior_deadline)
        await pbx.send_json(self.grant(auth, duration=30))
        await self.recv(ws, "authorised")
        self.assertGreater(self.service.attempts[(auth["pbx_id"], auth["attempt_id"])].deadline, prior_deadline)

    async def test_pending_per_pbx_limit_reserves_established_session(self):
        pbx = await self.pbx()
        active, auth, _ = await self.authorised(pbx)
        d1, d2 = await self.relay(auth)
        pending = []
        for _ in range(4):
            pending.append(await self.pending(pbx))
        binding = rid()
        await self.register_binding(pbx, binding)
        denied, _ = await self.workstation(binding=binding)
        await self.recv(denied, "error")
        await self.closing(denied)
        await d2.send_bytes(b"active-session-unaffected")
        self.assertEqual((await d1.receive(timeout=3)).data, b"active-session-unaffected")
        await self.no_message(pbx)

    async def test_source_limit_does_not_trust_forwarded_header(self):
        self.service.sources.limits = Limits(source_connections=4, source_pending=2,
                                             source_auth_rate=40, source_auth_burst=80)
        first, _ = await self.challenge("/v1/control")
        second, _ = await self.challenge("/v1/control")
        with self.assertRaises(WSServerHandshakeError) as denied:
            await self.client.ws_connect(self.url + "/v1/control", ssl=self.trust,
                                         headers={"X-Forwarded-For":"203.0.113.11"})
        self.assertEqual(denied.exception.status, 503)
        self.assertEqual(self.service.sources.pending, 2)
        await first.close()
        for _ in range(40):
            if self.service.sources.pending == 1:
                break
            await asyncio.sleep(0.01)
        await self.challenge("/v1/control")
        self.assertEqual(self.service.sources.pending, 2)

    async def test_concurrent_relays_bidirectional_without_cross_session_data(self):
        pbx = await self.pbx()
        other = await self.pbx("second-pbx", self.pbx2_key)
        connections = []
        # Sixteen bindings across two PBXs sharing an IP, 50 TLS WebSockets.
        for n in range(16):
            key = Ed25519PrivateKey.generate()
            ws, auth, _ = await self.authorised(pbx if n < 8 else other, key=key)
            d1, d2 = await self.relay(auth, key=key)
            connections.append((d1, d2, auth, n))
        async def flow(d1, d2, n):
            for idx in range(32):
                sample = bytes([n, idx]) + secrets.token_bytes(256)
                await d2.send_bytes(sample)
                self.assertEqual((await d1.receive(timeout=3)).data, sample)
                await d1.send_bytes(sample[::-1])
                self.assertEqual((await d2.receive(timeout=3)).data, sample[::-1])
        await asyncio.gather(*(flow(d1, d2, n) for d1, d2, _, n in connections))
        snapshot = self.service.snapshot()
        self.assertEqual(snapshot["gauges"]["relays"], 16)
        self.assertEqual(snapshot["counters"]["relay_datagrams_enqueued"], 1024)
        raw = json.dumps(snapshot)
        for _, _, auth, _ in connections:
            self.assertNotIn(auth["binding_id"], raw)
            self.assertNotIn(auth["workstation_key"], raw)
        self.assertNotIn("127.0.0.1", raw)
        self.assertNotIn("test-pbx", raw)

    async def test_aggregate_pbx_budget_drops_frames_and_preserves_control(self):
        pbx = await self.pbx()
        ws, auth, _ = await self.authorised(pbx)
        d1, d2 = await self.relay(auth)
        self.service.pbx_relay_rates[auth["pbx_id"]] = (Bucket(0, 10), Bucket(0, 1))
        await d2.send_bytes(b"accepted")
        await d2.send_bytes(b"dropped")
        self.assertEqual((await d1.receive(timeout=3)).data, b"accepted")
        await self.no_message(d1)
        self.assertEqual(self.service.telemetry.counts["relay_aggregate_rate_dropped"], 1)
        await pbx.send_json({"type":"cancel","attempt_id":auth["attempt_id"]})
        await self.recv(pbx, "ended")

    async def test_tls_certificate_rotation_preserves_existing_relay(self):
        pbx = await self.pbx()
        ws, auth, _ = await self.authorised(pbx)
        d1, d2 = await self.relay(auth)
        directory = Path(self.tmp.name) / "replacement"
        directory.mkdir()
        cert, key = certificate(directory)
        candidate = replace(self.cfg, tls_cert=str(cert), tls_key=str(key))
        self.service.apply_config(candidate, self.tls, tls_context(candidate))
        async with ClientSession() as other:
            trust = ssl.create_default_context(cafile=str(cert))
            async with other.get(self.url + "/healthz", ssl=trust) as response:
                self.assertEqual(response.status, 200)
            with self.assertRaises(ssl.SSLError):
                await other.ws_connect(self.url + "/v1/control", ssl=self.trust)
        await d2.send_bytes(b"old-established-session")
        self.assertEqual((await d1.receive(timeout=3)).data, b"old-established-session")

    async def test_pbx_key_rotation_fences_only_changed_identity(self):
        pbx = await self.pbx()
        ws, auth, _ = await self.authorised(pbx)
        d1, d2 = await self.relay(auth)
        other = await self.pbx("second-pbx", self.pbx2_key)
        other_ws, other_auth, _ = await self.authorised(other)
        d3, d4 = await self.relay(other_auth)
        new_key = Ed25519PrivateKey.generate()
        candidate = replace(self.cfg, enrolled_pbxs={"test-pbx":pub(new_key),
                                                       "second-pbx":pub(self.pbx2_key)})
        self.service.apply_config(candidate, self.tls, tls_context(candidate))
        for channel in (ws, d1, d2, pbx):
            await self.closing(channel)
        await d4.send_bytes(b"unrelated-session")
        self.assertEqual((await d3.receive(timeout=3)).data, b"unrelated-session")
        old, challenge = await self.challenge("/v1/control")
        proof = self.base("auth", role="pbx", pbx_id="test-pbx", challenge=challenge, issued_at=int(time.time()))
        await old.send_json(signed(proof, self.pbx_key))
        await self.recv(old, "error")
        await self.closing(old)
        await self.pbx(key=new_key)

    async def test_invalid_reload_is_non_mutating(self):
        pbx = await self.pbx()
        ws, auth, _ = await self.authorised(pbx)
        d1, d2 = await self.relay(auth)
        before = self.tls.current
        invalid = replace(self.cfg, tcp_port=9443)
        with self.assertRaises(p.ProtocolError):
            self.service.apply_config(invalid, self.tls, tls_context(invalid))
        self.assertIs(self.tls.current, before)
        self.assertEqual(self.service.cfg, self.cfg)
        await d2.send_bytes(b"unchanged")
        self.assertEqual((await d1.receive(timeout=3)).data, b"unchanged")

    async def test_registration_rejects_PBX_signing_key_reuse(self):
        pbx = await self.pbx()
        registration = self.binding_message(pbx, rid(), key=self.pbx_key)
        await pbx.send_json(registration)
        await self.closing(pbx)
        self.assertEqual(self.service.registrations, {})

    async def test_source_rejections_do_not_consume_global_auth_budget(self):
        self.service.sources.limits = Limits(source_connections=4, source_pending=1,
                                             source_auth_rate=40, source_auth_burst=80)
        self.service.auth_rate = Bucket(0, 2)
        first, _ = await self.challenge("/v1/control")
        for _ in range(3):
            with self.assertRaises(WSServerHandshakeError):
                await self.client.ws_connect(self.url + "/v1/control", ssl=self.trust)
        self.assertEqual(self.service.auth_rate.remaining, 1)
        await first.close()
        for _ in range(40):
            if self.service.sources.pending == 0:
                break
            await asyncio.sleep(0.01)
        await self.challenge("/v1/control")
        self.assertEqual(self.service.auth_rate.remaining, 0)

    async def test_sustained_abusive_sender_fences_only_its_attempt(self):
        pbx = await self.pbx()
        ws, auth, _ = await self.authorised(pbx)
        d1, d2 = await self.relay(auth)
        ws2, auth2, _ = await self.authorised(pbx)
        d3, d4 = await self.relay(auth2)
        attempt = self.service.attempts[(auth["pbx_id"], auth["attempt_id"])]
        attempt.packet_limits["workstation"] = Bucket(0, 0)
        for _ in range(128):
            await d2.send_bytes(b"blocked")
        event = await self.recv(pbx, "ended")
        self.assertEqual(event["reason"], "relay-abuse")
        self.assertEqual(event["attempt_id"], auth["attempt_id"])
        await self.closing(d1)
        await d4.send_bytes(b"not affected")
        self.assertEqual((await d3.receive(timeout=3)).data, b"not affected")

    async def test_expired_certificate_cannot_replace_live_context(self):
        directory = Path(self.tmp.name) / "expired"
        directory.mkdir()
        cert, key = certificate(directory, expired=True)
        candidate = replace(self.cfg, tls_cert=str(cert), tls_key=str(key))
        old = self.tls.current
        with self.assertRaises(p.ProtocolError):
            self.service.apply_config(candidate, self.tls, tls_context(candidate))
        self.assertIs(self.tls.current, old)
        async with self.client.get(self.url + "/healthz", ssl=self.trust) as response:
            self.assertEqual(response.status, 200)
