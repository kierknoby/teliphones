import json
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from transport import protocol as p
from transport.server import Config, Bucket


class ProtocolTests(unittest.TestCase):
    def test_duplicate_fields_and_non_finite_json_rejected(self):
        for raw in ('{"x":1,"x":2}', '{"x":NaN}', '[1]', '{"x":{"a":1,"a":2}}'):
            with self.subTest(raw=raw), self.assertRaises(p.ProtocolError):
                p.parse_object(raw)

    def test_sizes_and_canonical_base64(self):
        for value in ('A', 'A' * 22 + '=', 'A' * 21 + 'B', None):
            with self.subTest(value=value), self.assertRaises(p.ProtocolError):
                p.random_id(value)
        self.assertEqual(p.random_id(p.b64_encode(bytes(16))), p.b64_encode(bytes(16)))
        with self.assertRaises(p.ProtocolError):
            p.parse_object(b' ' * 20, 10)

    def test_canonical_signature_tamper_and_domain(self):
        private = Ed25519PrivateKey.generate()
        original = {"type": "grant", "n": 12, "role": "pbx"}
        signature = p.b64_encode(private.sign(p.signed_bytes(original)))
        signed = {**original, "signature": signature}
        p.verify(dict(reversed(list(signed.items()))), private.public_key())
        with self.assertRaises(p.ProtocolError):
            p.verify({**signed, "n": 13}, private.public_key())
        self.assertTrue(p.signed_bytes(original).startswith(p.DOMAIN))

    def test_modes_and_boolean_integer(self):
        for value in ([], ['relay', 'direct'], ['relay', 'relay'], 'relay', [7]):
            with self.subTest(value=value), self.assertRaises(p.ProtocolError):
                p.modes(value)
        with self.assertRaises(p.ProtocolError):
            p.integer(True)
        self.assertEqual(p.modes(['direct', 'relay']), p.MODES)

    def test_loopback_override_cannot_be_public(self):
        key = p.b64_encode(Ed25519PrivateKey.generate().public_key().public_bytes_raw())
        with self.assertRaises(p.ProtocolError):
            Config('prov', {'pbx': key}, tcp_host='0.0.0.0', allow_loopback_candidates=True)
        with self.assertRaises(p.ProtocolError):
            Config('prov', {'pbx': key}, udp_host='0.0.0.0', allow_loopback_candidates=True)

    def test_bucket_burst_bounded(self):
        bucket = Bucket(0, 2)
        self.assertTrue(bucket.take())
        self.assertTrue(bucket.take())
        self.assertFalse(bucket.take())
