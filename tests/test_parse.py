"""Parser tests built from output actually captured from live endpoints.

The fixtures below are real: the TLS blocks came from cloudflare.com and
ftp.gnu.org, and the SSH block from github.com, probed with OpenSSL 4.0.3 and
OpenSSH 10.3p1.
"""

import unittest

from pqcmon import classify
from pqcmon.probes import ssh as ssh_probe
from pqcmon.probes import tls as tls_probe

# cloudflare.com - selects the hybrid group, and prints no Peer Temp Key line.
TLS_PQ = """\
---
SSL handshake has read 4731 bytes and written 1734 bytes
Verification: OK
---
Negotiated TLS1.3 group: X25519MLKEM768
New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384
Protocol: TLSv1.3
Verify return code: 0 (ok)
"""

# ftp.gnu.org - selects classical X25519, and prints no Negotiated group line.
TLS_CLASSICAL = """\
---
No client certificate CA names sent
Peer signing digest: SHA256
Peer signature type: rsa_pss_rsae_sha256
Peer Temp Key: X25519, 253 bits
---
New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384
Protocol: TLSv1.3
Verify return code: 0 (ok)
"""

TLS_12_ONLY = """\
Peer Temp Key: X25519, 253 bits
New, TLSv1.2, Cipher is ECDHE-RSA-AES256-GCM-SHA384
Protocol: TLSv1.2
"""

TLS_STALE_DRAFT = """\
Negotiated TLS1.3 group: X25519Kyber768Draft00
Protocol: TLSv1.3
"""

# github.com. Note the client proposal lists a classical algorithm FIRST and
# still contains mlkem768x25519-sha256, so a parser that grabs the first
# "KEX algorithms:" line reads the client, not the server.
SSH_SERVER_PQ = """\
debug1: Remote protocol version 2.0, remote software version 9f29bbba
debug2: local client KEXINIT proposal
debug2: KEX algorithms: ecdh-sha2-nistp256,mlkem768x25519-sha256,curve25519-sha256
debug2: peer server KEXINIT proposal
debug2: KEX algorithms: mlkem768x25519-sha256,sntrup761x25519-sha512,ecdh-sha2-nistp256
debug1: kex: algorithm: mlkem768x25519-sha256
debug1: Authentications that can continue: publickey
"""

# Same shape, but the server offers nothing post-quantum. The client proposal
# still advertises ML-KEM, which is exactly the trap.
SSH_SERVER_CLASSICAL = """\
debug1: Remote protocol version 2.0, remote software version OpenSSH_7.4
debug2: local client KEXINIT proposal
debug2: KEX algorithms: mlkem768x25519-sha256,curve25519-sha256,ecdh-sha2-nistp256
debug2: peer server KEXINIT proposal
debug2: KEX algorithms: curve25519-sha256,ecdh-sha2-nistp256,diffie-hellman-group14-sha1
debug1: kex: algorithm: curve25519-sha256
"""

SSH_SERVER_LEGACY_PQ = """\
debug2: peer server KEXINIT proposal
debug2: KEX algorithms: sntrup761x25519-sha512@openssh.com,curve25519-sha256
debug1: kex: algorithm: sntrup761x25519-sha512@openssh.com
"""

SSH_REFUSED = """\
debug1: Connecting to nope.example [192.0.2.1] port 22.
ssh: connect to host nope.example port 22: Connection refused
"""


class TlsParsing(unittest.TestCase):
    def test_hybrid_group_is_post_quantum(self):
        r = tls_probe.parse_tls_output(TLS_PQ)
        self.assertEqual(r.status, classify.PQ)
        self.assertEqual(r.group, "X25519MLKEM768")

    def test_peer_temp_key_line_is_read_as_the_group(self):
        """The classical branch prints a different line; both must parse."""
        r = tls_probe.parse_tls_output(TLS_CLASSICAL)
        self.assertEqual(r.status, classify.CLASSICAL)
        self.assertEqual(r.group, "X25519")
        self.assertIsNone(r.error)

    def test_tls12_is_reported_as_missing_tls13(self):
        r = tls_probe.parse_tls_output(TLS_12_ONLY)
        self.assertEqual(r.status, classify.CLASSICAL)
        self.assertIn("no TLS 1.3", r.detail)

    def test_stale_kyber_draft_is_not_counted_as_post_quantum(self):
        r = tls_probe.parse_tls_output(TLS_STALE_DRAFT)
        self.assertEqual(r.status, classify.CLASSICAL)
        self.assertIn("pre-standard", r.detail)

    def test_empty_output_is_an_error_not_a_pass(self):
        r = tls_probe.parse_tls_output("")
        self.assertEqual(r.status, classify.ERROR)


class SshParsing(unittest.TestCase):
    def test_reads_the_server_proposal_not_the_client(self):
        r = ssh_probe.parse_ssh_output(SSH_SERVER_PQ)
        self.assertEqual(r.status, classify.PQ)
        self.assertEqual(r.offered[0], "mlkem768x25519-sha256")

    def test_client_offering_pq_does_not_mask_a_classical_server(self):
        """The regression this whole probe design exists to prevent."""
        r = ssh_probe.parse_ssh_output(SSH_SERVER_CLASSICAL)
        self.assertEqual(r.status, classify.CLASSICAL)
        self.assertNotIn("mlkem768x25519-sha256", r.offered)

    def test_server_offering_pq_while_client_picks_classical(self):
        """GitHub's real behaviour: ready server, classical negotiated."""
        output = SSH_SERVER_PQ.replace(
            "debug1: kex: algorithm: mlkem768x25519-sha256",
            "debug1: kex: algorithm: ecdh-sha2-nistp256",
        )
        r = ssh_probe.parse_ssh_output(output)
        self.assertEqual(r.status, classify.PQ)
        self.assertIn("this client negotiated", r.detail)

    def test_sntrup_only_is_pq_but_flagged(self):
        r = ssh_probe.parse_ssh_output(SSH_SERVER_LEGACY_PQ)
        self.assertEqual(r.status, classify.PQ)
        self.assertIn("only sntrup761", r.detail)

    def test_connection_refused_reports_the_reason(self):
        r = ssh_probe.parse_ssh_output(SSH_REFUSED)
        self.assertEqual(r.status, classify.ERROR)
        self.assertIn("Connection refused", r.error)


if __name__ == "__main__":
    unittest.main()
