"""Resource, configuration and local telemetry regression tests."""
import json
import os
from pathlib import Path
import tempfile
import time
import unittest

from transport import protocol as p
from transport.hardening import Limits, SourceGuard, Telemetry, UdpGuard, write_metrics
from transport.server import Config


class HardeningTests(unittest.TestCase):
    def test_source_pending_and_active_limits_and_idempotent_release(self):
        guard = SourceGuard(Limits(source_connections=2, source_pending=1), max_active=3, max_pending=2)
        first = guard.begin("192.0.2.1")
        self.assertIsNotNone(first)
        self.assertIsNone(guard.begin("192.0.2.1"))
        first.authenticated()
        second = guard.begin("192.0.2.1")
        self.assertIsNotNone(second)
        self.assertIsNone(guard.begin("192.0.2.1"))
        other = guard.begin("192.0.2.2")
        self.assertIsNotNone(other)
        self.assertIsNone(guard.begin("192.0.2.3"))
        for lease in (first, second, other):
            lease.close()
            lease.close()
            lease.authenticated()
        self.assertEqual((guard.active, guard.pending), (0, 0))

    def test_source_table_does_not_evict_active_limits(self):
        guard = SourceGuard(Limits(), max_sources=2)
        active = guard.begin("192.0.2.1")
        idle = guard.begin("192.0.2.2")
        idle.close()
        guard.sources["192.0.2.1"].touched = time.monotonic() - 200
        guard.sources["192.0.2.2"].touched = time.monotonic() - 200
        self.assertIsNone(guard.begin("192.0.2.3"))
        guard.prune()
        self.assertIn("192.0.2.1", guard.sources)
        self.assertNotIn("192.0.2.2", guard.sources)
        self.assertIsNotNone(guard.begin("192.0.2.3"))
        active.close()

    def test_udp_table_bounded_separately_and_burst(self):
        guard = UdpGuard(max_sources=1)
        for _ in range(16):
            self.assertTrue(guard.allow("192.0.2.1"))
        self.assertFalse(guard.allow("192.0.2.1"))
        self.assertFalse(guard.allow("192.0.2.2"))
        guard.sources["192.0.2.1"].touched = time.monotonic() - 200
        guard.prune()
        self.assertTrue(guard.allow("192.0.2.2"))

    def test_limit_validation(self):
        for kwargs in ({"source_connections":0}, {"source_connections":193},
                       {"source_pending":33}, {"source_auth_rate":41},
                       {"source_auth_burst":81}, {"source_pending":True}):
            with self.subTest(kwargs=kwargs), self.assertRaises(p.ProtocolError):
                Limits(**kwargs)

    def test_telemetry_private_atomic_snapshot_and_symlink_rejection(self):
        with tempfile.TemporaryDirectory() as folder:
            target = Path(folder) / "metrics.json"
            telemetry = Telemetry()
            telemetry.count("relay_datagrams_enqueued", 3)
            write_metrics(str(target), telemetry.snapshot(connections=2))
            self.assertEqual(target.stat().st_mode & 0o777, 0o600)
            self.assertEqual(json.loads(target.read_text())["counters"], {"relay_datagrams_enqueued":3})
            telemetry.count("relay_datagrams_enqueued", 1)
            write_metrics(str(target), telemetry.snapshot(connections=0))
            self.assertEqual(json.loads(target.read_text())["counters"]["relay_datagrams_enqueued"], 4)
            self.assertEqual(list(Path(folder).iterdir()), [target])
            link = Path(folder) / "link"
            link.symlink_to(target)
            with self.assertRaises(p.ProtocolError):
                write_metrics(str(link), {})
            self.assertEqual(json.loads(target.read_text())["gauges"]["connections"], 0)
            os.chmod(folder, 0o777)
            with self.assertRaises(p.ProtocolError):
                write_metrics(str(target), {})

    def test_empty_enrolment_allowed_for_emergency_revocation(self):
        self.assertEqual(Config("provider", {}).enrolled_pbxs, {})
