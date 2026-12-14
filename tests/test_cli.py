"""Tests for the command surface that a cron job depends on.

The exit code is the contract: 2 means something regressed, 0 means it did not.
Anything that silently changes that number breaks unattended monitoring.

Every test here stubs the probe. A test that reaches the network would be
measuring the internet, not this code.
"""

import argparse
import io
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

from pqcmon import classify, cli, db
from pqcmon.scan import ProbeOutcome


def args(**kw):
    base = {"fixes": False, "no_alert": False}
    base.update(kw)
    return argparse.Namespace(**base)


def fake_scan(status, group):
    """A stand-in for scan.run_scan that records one fixed result."""

    def runner(conn, probes=None, workers=8):
        scan_id = db.start_scan(conn)
        for ep in db.active_endpoints(conn):
            db.record(conn, scan_id, ep["id"], status, group_name=group)
        db.finish_scan(conn, scan_id)
        return scan_id

    return runner


class ScanExitCodes(unittest.TestCase):
    def setUp(self):
        self.conn = db.connect(":memory:")
        db.add_endpoint(self.conn, "tls", "a.example", 443)
        # a stored baseline of "post-quantum" for every test to move away from
        fake_scan(classify.PQ, "X25519MLKEM768")(self.conn)

    def tearDown(self):
        self.conn.close()

    def test_steady_state_exits_zero(self):
        with mock.patch("pqcmon.scan.run_scan", fake_scan(classify.PQ, "X25519MLKEM768")):
            with redirect_stdout(io.StringIO()):
                code = cli.cmd_scan(args(no_alert=True), self.conn)
        self.assertEqual(code, 0)

    def test_regression_exits_two(self):
        with mock.patch("pqcmon.scan.run_scan", fake_scan(classify.CLASSICAL, "X25519")):
            with redirect_stdout(io.StringIO()) as out:
                code = cli.cmd_scan(args(no_alert=True), self.conn)
        self.assertEqual(code, 2)
        self.assertIn("REGRESSED", out.getvalue())

    def test_a_failing_mail_server_does_not_change_the_exit_code(self):
        """Mail is best-effort. The scan result is not."""
        with mock.patch("pqcmon.scan.run_scan", fake_scan(classify.CLASSICAL, "X25519")), \
             mock.patch("pqcmon.notify.send_regression_alert",
                        side_effect=OSError("smtp unreachable")):
            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()) as err:
                code = cli.cmd_scan(args(), self.conn)
        self.assertEqual(code, 2)
        self.assertIn("could not be sent", err.getvalue())

    def test_unconfigured_mail_says_so_and_still_exits_two(self):
        with mock.patch("pqcmon.scan.run_scan", fake_scan(classify.CLASSICAL, "X25519")), \
             mock.patch("pqcmon.notify.send_regression_alert", return_value=False):
            with redirect_stdout(io.StringIO()) as out:
                code = cli.cmd_scan(args(), self.conn)
        self.assertEqual(code, 2)
        self.assertIn("not configured", out.getvalue())

    def test_an_endpoint_going_unreachable_counts_as_a_regression(self):
        """An endpoint that cannot be probed is not a passing endpoint."""
        with mock.patch("pqcmon.scan.run_scan", fake_scan(classify.ERROR, None)):
            with redirect_stdout(io.StringIO()):
                code = cli.cmd_scan(args(no_alert=True), self.conn)
        self.assertEqual(code, 2)


class TargetParsing(unittest.TestCase):
    def test_bare_host_defaults_to_tls_443(self):
        self.assertEqual(cli.parse_target("example.com"), ("tls", "example.com", 443))

    def test_ssh_prefix_defaults_to_22(self):
        self.assertEqual(cli.parse_target("ssh:host.example"), ("ssh", "host.example", 22))

    def test_explicit_port(self):
        self.assertEqual(cli.parse_target("ssh:host.example:2222"), ("ssh", "host.example", 2222))

    def test_tls_prefix_with_port(self):
        self.assertEqual(cli.parse_target("tls:a.example:8443"), ("tls", "a.example", 8443))

    def test_non_numeric_port_is_rejected(self):
        with self.assertRaises(ValueError):
            cli.parse_target("ssh:host.example:abc")

    def test_empty_host_is_rejected(self):
        with self.assertRaises(ValueError):
            cli.parse_target("tls:")


if __name__ == "__main__":
    unittest.main()
