"""Tests for the five capabilities added after the first release.

verify-a-fix, cdn origin, client survey, signature algorithms, export.
"""

import argparse
import io
import json
import sqlite3
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

from pqcmon import classify, cli, db, export, fixes
from pqcmon.probes import sshclient
from pqcmon.scan import ProbeOutcome


class SignatureAlgorithms(unittest.TestCase):
    def test_classical_signatures(self):
        for alg in ("rsa_pss_rsae_sha256", "ecdsa_secp256r1_sha256", "ed25519"):
            self.assertEqual(classify.classify_signature(alg), classify.CLASSICAL)

    def test_pq_signatures(self):
        for alg in ("mldsa65", "ML-DSA-87", "falcon512"):
            self.assertEqual(classify.classify_signature(alg), classify.PQ)

    def test_missing_signature_is_an_error_not_a_pass(self):
        self.assertEqual(classify.classify_signature(None), classify.ERROR)

    def test_signature_never_changes_the_key_exchange_verdict(self):
        """Every endpoint has a classical signature today. If that fed the
        verdict, the whole report would be red and carry no signal."""
        fix = fixes.fix_for("tls", classify.PQ, "X25519MLKEM768", "TLSv1.3")
        self.assertIsNone(fix)


class ClientSurvey(unittest.TestCase):
    PQ_FIRST = "kexalgorithms mlkem768x25519-sha256,curve25519-sha256,ecdh-sha2-nistp256\n"
    CLASSICAL_FIRST = (
        "kexalgorithms ecdh-sha2-nistp256,mlkem768x25519-sha256,curve25519-sha256\n"
    )

    def test_parses_the_ordered_list(self):
        got = sshclient.parse_effective_kex("host example\n" + self.PQ_FIRST)
        self.assertEqual(got[0], "mlkem768x25519-sha256")
        self.assertEqual(len(got), 3)

    def test_pq_first_passes(self):
        s = sshclient.ClientSurvey(
            supported=["mlkem768x25519-sha256"],
            effective=sshclient.parse_effective_kex(self.PQ_FIRST),
        )
        self.assertEqual(s.status, classify.PQ)
        self.assertTrue(s.prefers_pq)

    def test_pq_available_but_not_first_is_a_gap(self):
        """This machine's real default: ML-KEM offered, but behind P-256."""
        s = sshclient.ClientSurvey(
            supported=["mlkem768x25519-sha256"],
            effective=sshclient.parse_effective_kex(self.CLASSICAL_FIRST),
        )
        self.assertEqual(s.status, classify.CLASSICAL)
        self.assertTrue(s.supports_pq)
        self.assertTrue(s.offers_pq)
        self.assertFalse(s.prefers_pq)
        self.assertEqual(s.first_choice, "ecdh-sha2-nistp256")

    def test_no_kex_line_is_an_error(self):
        self.assertEqual(sshclient.parse_effective_kex("host example\n"), [])


class CdnOrigin(unittest.TestCase):
    def test_cdn_without_origin_is_flagged_even_though_the_edge_passes(self):
        fix = fixes.fix_for(
            "tls", classify.PQ, "X25519MLKEM768", "TLSv1.3",
            cdn="Cloudflare", has_origin=False,
        )
        self.assertEqual(fix.code, "cdn-origin-unchecked")

    def test_cdn_with_an_origin_attached_is_clean(self):
        fix = fixes.fix_for(
            "tls", classify.PQ, "X25519MLKEM768", "TLSv1.3",
            cdn="Cloudflare", has_origin=True,
        )
        self.assertIsNone(fix)

    def test_a_classical_edge_reports_the_group_gap_not_the_cdn_one(self):
        """The key exchange problem is the one to fix first."""
        fix = fixes.fix_for(
            "tls", classify.CLASSICAL, "X25519", "TLSv1.3",
            cdn="Cloudflare", has_origin=False,
        )
        self.assertEqual(fix.code, "tls-no-pq-group")

    def test_origin_link_persists_on_an_already_tracked_endpoint(self):
        """INSERT OR IGNORE discarded origin_of when the row already existed,
        so attaching an origin reported success and did nothing."""
        conn = db.connect(":memory:")
        edge = db.add_endpoint(conn, "tls", "edge.example", 443)
        db.add_endpoint(conn, "tls", "origin.example", 443)          # already tracked
        again = db.add_endpoint(conn, "tls", "origin.example", 443, origin_of=edge)
        row = conn.execute("SELECT origin_of FROM endpoints WHERE id = ?", (again,)).fetchone()
        self.assertEqual(row["origin_of"], edge)
        self.assertEqual(len(db.origins_of(conn, edge)), 1)
        conn.close()


class Migration(unittest.TestCase):
    def test_an_old_database_gains_the_new_columns(self):
        """CREATE TABLE IF NOT EXISTS will not widen an existing table."""
        conn = sqlite3.connect(":memory:")
        conn.row_factory = sqlite3.Row
        conn.executescript(
            """
            CREATE TABLE endpoints (
                id INTEGER PRIMARY KEY, kind TEXT, host TEXT, port INTEGER,
                label TEXT, added_at TEXT, active INTEGER DEFAULT 1);
            CREATE TABLE observations (
                id INTEGER PRIMARY KEY, scan_id INTEGER, endpoint_id INTEGER,
                observed_at TEXT, status TEXT, group_name TEXT, offered TEXT,
                detail TEXT, error TEXT);
            """
        )
        db._migrate(conn)
        endpoint_cols = {r["name"] for r in conn.execute("PRAGMA table_info(endpoints)")}
        obs_cols = {r["name"] for r in conn.execute("PRAGMA table_info(observations)")}
        self.assertIn("origin_of", endpoint_cols)
        self.assertIn("sig_alg", obs_cols)
        self.assertIn("cdn", obs_cols)
        conn.close()

    def test_migration_is_idempotent(self):
        conn = db.connect(":memory:")
        db._migrate(conn)
        db._migrate(conn)
        conn.close()


class Export(unittest.TestCase):
    def setUp(self):
        self.conn = db.connect(":memory:")
        edge = db.add_endpoint(self.conn, "tls", "edge.example", 443)
        db.add_endpoint(self.conn, "tls", "origin.example", 443, origin_of=edge)
        scan_id = db.start_scan(self.conn)
        db.record(self.conn, scan_id, edge, classify.PQ,
                  group_name="X25519MLKEM768", detail="TLSv1.3",
                  sig_alg="ecdsa_secp256r1_sha256", cdn="Cloudflare")
        db.record(self.conn, scan_id, 2, classify.CLASSICAL,
                  group_name="X25519", detail="TLSv1.3",
                  sig_alg="rsa_pss_rsae_sha256")
        db.finish_scan(self.conn, scan_id)

    def tearDown(self):
        self.conn.close()

    def test_json_carries_the_evidence_not_just_a_verdict(self):
        payload = json.loads(export.to_json(self.conn))
        self.assertEqual(payload["summary"]["endpoints"], 2)
        self.assertEqual(payload["summary"]["post_quantum"], 1)
        row = next(r for r in payload["endpoints"] if r["host"] == "edge.example")
        self.assertEqual(row["key_exchange"], "X25519MLKEM768")
        self.assertEqual(row["signature_status"], "classical")
        self.assertEqual(row["cdn"], "Cloudflare")
        self.assertTrue(row["observed_at"])

    def test_json_counts_cdn_endpoints_missing_an_origin(self):
        payload = json.loads(export.to_json(self.conn))
        # edge.example has an origin attached, so nothing is outstanding.
        self.assertEqual(payload["summary"]["behind_cdn_without_origin"], 0)

    def test_csv_has_a_header_and_one_row_per_endpoint(self):
        text = export.to_csv(self.conn)
        lines = text.strip().splitlines()
        self.assertEqual(len(lines), 3)
        self.assertTrue(lines[0].startswith("kind,host,port"))
        self.assertIn("origin.example", text)

    def test_origin_rows_name_their_parent(self):
        payload = json.loads(export.to_json(self.conn))
        row = next(r for r in payload["endpoints"] if r["host"] == "origin.example")
        self.assertEqual(row["origin_of"], "edge.example:443")


class VerifyCommand(unittest.TestCase):
    def setUp(self):
        self.conn = db.connect(":memory:")
        self.ep = db.add_endpoint(self.conn, "tls", "a.example", 443)

    def tearDown(self):
        self.conn.close()

    def _seed(self, status, group):
        scan_id = db.start_scan(self.conn)
        db.record(self.conn, scan_id, self.ep, status, group_name=group)
        db.finish_scan(self.conn, scan_id)

    def _verify(self, status, group):
        probe = lambda h, p: ProbeOutcome(status, group, None, "TLSv1.3", None)
        with mock.patch.dict("pqcmon.scan.DEFAULT_PROBES", {"tls": probe}):
            with redirect_stdout(io.StringIO()) as out:
                code = cli.cmd_verify(
                    argparse.Namespace(host="a.example", kind=None), self.conn
                )
        return code, out.getvalue()

    def test_a_landed_fix_is_confirmed(self):
        self._seed(classify.CLASSICAL, "X25519")
        code, out = self._verify(classify.PQ, "X25519MLKEM768")
        self.assertEqual(code, 0)
        self.assertIn("fix confirmed", out)

    def test_an_unchanged_gap_reports_the_fix_has_not_landed(self):
        self._seed(classify.CLASSICAL, "X25519")
        code, out = self._verify(classify.CLASSICAL, "X25519")
        self.assertEqual(code, 1)
        self.assertIn("has not taken effect", out)

    def test_an_already_ready_endpoint_is_not_reported_as_a_failed_fix(self):
        """Unchanged is only a failure when the endpoint is not post-quantum."""
        self._seed(classify.PQ, "X25519MLKEM768")
        code, out = self._verify(classify.PQ, "X25519MLKEM768")
        self.assertEqual(code, 0)
        self.assertIn("already post-quantum", out)
        self.assertNotIn("has not taken effect", out)

    def test_verify_records_the_probe_so_history_stays_continuous(self):
        self._seed(classify.CLASSICAL, "X25519")
        self._verify(classify.PQ, "X25519MLKEM768")
        self.assertEqual(len(db.history(self.conn, self.ep)), 2)

    def test_an_untracked_host_is_an_error(self):
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            code = cli.cmd_verify(
                argparse.Namespace(host="nope.example", kind=None), self.conn
            )
        self.assertEqual(code, 1)


if __name__ == "__main__":
    unittest.main()
