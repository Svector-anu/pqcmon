"""End-to-end test of the core flow, with fake probes so no network is used.

add endpoints -> scan -> store -> status -> rescan -> detect the regression.
"""

import unittest

from pqcmon import classify, db, diff, fixes, scan, web
from pqcmon.scan import ProbeOutcome


def outcome(status, group=None, offered=None, detail=None, error=None):
    return ProbeOutcome(status, group, offered, detail, error)


class FakeProbes:
    """Returns a scripted result per host, so a scan is deterministic."""

    def __init__(self, results):
        self.results = results

    def tls(self, host, port):
        return self.results[host]

    def ssh(self, host, port):
        return self.results[host]

    def as_map(self):
        return {"tls": self.tls, "ssh": self.ssh}


class CoreFlow(unittest.TestCase):
    def setUp(self):
        self.conn = db.connect(":memory:")
        db.add_endpoint(self.conn, "tls", "ready.example", 443)
        db.add_endpoint(self.conn, "tls", "legacy.example", 443)
        db.add_endpoint(self.conn, "ssh", "git.example", 22)

    def tearDown(self):
        self.conn.close()

    def test_scan_records_one_observation_per_endpoint(self):
        probes = FakeProbes({
            "ready.example": outcome(classify.PQ, "X25519MLKEM768", detail="TLSv1.3"),
            "legacy.example": outcome(classify.CLASSICAL, "X25519", detail="TLSv1.3"),
            "git.example": outcome(classify.PQ, "mlkem768x25519-sha256",
                                   offered="mlkem768x25519-sha256,curve25519-sha256"),
        }).as_map()

        scan_id = scan.run_scan(self.conn, probes=probes)
        rows = db.scan_observations(self.conn, scan_id)
        self.assertEqual(len(rows), 3)

        latest = {r["host"]: r for r in db.latest_observations(self.conn)}
        self.assertEqual(latest["ready.example"]["status"], classify.PQ)
        self.assertEqual(latest["legacy.example"]["status"], classify.CLASSICAL)

    def test_first_scan_reports_no_changes(self):
        """A first sighting must not be announced as a change."""
        probes = FakeProbes({
            "ready.example": outcome(classify.PQ, "X25519MLKEM768"),
            "legacy.example": outcome(classify.CLASSICAL, "X25519"),
            "git.example": outcome(classify.PQ, "mlkem768x25519-sha256"),
        }).as_map()
        scan_id = scan.run_scan(self.conn, probes=probes)
        self.assertEqual(diff.changes_for_scan(self.conn, scan_id), [])

    def test_regression_is_detected_on_the_second_scan(self):
        good = FakeProbes({
            "ready.example": outcome(classify.PQ, "X25519MLKEM768"),
            "legacy.example": outcome(classify.CLASSICAL, "X25519"),
            "git.example": outcome(classify.PQ, "mlkem768x25519-sha256"),
        }).as_map()
        scan.run_scan(self.conn, probes=good)

        # ready.example rolls back to a classical group.
        regressed = FakeProbes({
            "ready.example": outcome(classify.CLASSICAL, "X25519"),
            "legacy.example": outcome(classify.CLASSICAL, "X25519"),
            "git.example": outcome(classify.PQ, "mlkem768x25519-sha256"),
        }).as_map()
        scan_id = scan.run_scan(self.conn, probes=regressed)

        regs = diff.regressions(self.conn, scan_id)
        self.assertEqual(len(regs), 1)
        self.assertEqual(regs[0].host, "ready.example")
        self.assertEqual(regs[0].previous, classify.PQ)
        self.assertEqual(regs[0].current, classify.CLASSICAL)
        self.assertIn("ready.example", regs[0].describe())

    def test_improvement_is_a_change_but_not_a_regression(self):
        before = FakeProbes({
            "ready.example": outcome(classify.PQ, "X25519MLKEM768"),
            "legacy.example": outcome(classify.CLASSICAL, "X25519"),
            "git.example": outcome(classify.PQ, "mlkem768x25519-sha256"),
        }).as_map()
        scan.run_scan(self.conn, probes=before)

        after = FakeProbes({
            "ready.example": outcome(classify.PQ, "X25519MLKEM768"),
            "legacy.example": outcome(classify.PQ, "X25519MLKEM768"),
            "git.example": outcome(classify.PQ, "mlkem768x25519-sha256"),
        }).as_map()
        scan_id = scan.run_scan(self.conn, probes=after)

        changes = diff.changes_for_scan(self.conn, scan_id)
        self.assertEqual(len(changes), 1)
        self.assertTrue(changes[0].is_improvement)
        self.assertEqual(diff.regressions(self.conn, scan_id), [])

    def test_a_failing_probe_does_not_abort_the_scan(self):
        def exploding(host, port):
            raise RuntimeError("boom")

        probes = {
            "tls": exploding,
            "ssh": lambda h, p: outcome(classify.PQ, "mlkem768x25519-sha256"),
        }
        scan_id = scan.run_scan(self.conn, probes=probes)
        rows = {r["host"]: r for r in db.scan_observations(self.conn, scan_id)}
        self.assertEqual(len(rows), 3)
        self.assertEqual(rows["ready.example"]["status"], classify.ERROR)
        self.assertIn("boom", rows["ready.example"]["error"])
        self.assertEqual(rows["git.example"]["status"], classify.PQ)

    def test_history_accumulates(self):
        probes = FakeProbes({
            "ready.example": outcome(classify.PQ, "X25519MLKEM768"),
            "legacy.example": outcome(classify.CLASSICAL, "X25519"),
            "git.example": outcome(classify.PQ, "mlkem768x25519-sha256"),
        }).as_map()
        for _ in range(3):
            scan.run_scan(self.conn, probes=probes)
        ep = self.conn.execute(
            "SELECT id FROM endpoints WHERE host = 'ready.example'"
        ).fetchone()
        self.assertEqual(len(db.history(self.conn, ep["id"])), 3)

    def test_page_renders_after_a_scan(self):
        probes = FakeProbes({
            "ready.example": outcome(classify.PQ, "X25519MLKEM768"),
            "legacy.example": outcome(classify.CLASSICAL, "X25519"),
            "git.example": outcome(classify.PQ, "mlkem768x25519-sha256"),
        }).as_map()
        scan.run_scan(self.conn, probes=probes)
        html = web.render(self.conn)
        self.assertIn("legacy.example", html)
        self.assertIn("tls-no-pq-group", html)
        self.assertIn("1 classical", html)


class FixSelection(unittest.TestCase):
    def test_classical_tls_gets_the_group_fix(self):
        fix = fixes.fix_for("tls", classify.CLASSICAL, "X25519", "TLSv1.3")
        self.assertEqual(fix.code, "tls-no-pq-group")
        self.assertIn("ssl_ecdh_curve", fix.config)

    def test_tls12_gets_the_protocol_fix_not_the_group_fix(self):
        fix = fixes.fix_for(
            "tls", classify.CLASSICAL, "X25519",
            "TLSv1.2; no TLS 1.3, so no PQ key exchange is possible",
        )
        self.assertEqual(fix.code, "tls-no-tls13")

    def test_classical_ssh_gets_the_kex_fix(self):
        fix = fixes.fix_for("ssh", classify.CLASSICAL, "curve25519-sha256", None)
        self.assertEqual(fix.code, "ssh-no-pq-kex")
        self.assertIn("KexAlgorithms", fix.config)
        self.assertIn("sshd -t", fix.config)

    def test_ready_endpoint_gets_no_fix(self):
        self.assertIsNone(
            fixes.fix_for("tls", classify.PQ, "X25519MLKEM768", "TLSv1.3")
        )

    def test_client_preference_finding_has_its_own_fix(self):
        fix = fixes.fix_for(
            "ssh", classify.PQ, "ecdh-sha2-nistp256",
            "server offers PQ but this client negotiated ecdh-sha2-nistp256",
        )
        self.assertEqual(fix.code, "ssh-client-prefers-classical")

    def test_error_is_not_silently_a_pass(self):
        fix = fixes.fix_for("tls", classify.ERROR, None, None)
        self.assertEqual(fix.code, "endpoint-unreachable")


if __name__ == "__main__":
    unittest.main()
