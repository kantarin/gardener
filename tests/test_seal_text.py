#!/usr/bin/env python3
"""Tests for tools/seal_text.py — run with: python3 -m unittest discover -s tests

The primitive tests use the RFC 8439 test vectors, so a bug in the pure-Python
ChaCha20/Poly1305 implementation fails here rather than silently weakening the
output.
"""

import hashlib
import io
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "tools"))

import seal_text  # noqa: E402

RFC_KEY = bytes.fromhex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
RFC_NONCE = bytes.fromhex("070000004041424344454647")
RFC_AAD = bytes.fromhex("50515253c0c1c2c3c4c5c6c7")
RFC_PLAINTEXT = (
    b"Ladies and Gentlemen of the class of '99: If I could offer you only one "
    b"tip for the future, sunscreen would be it."
)
RFC_CIPHERTEXT = bytes.fromhex(
    "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6"
    "3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36"
    "92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc"
    "3ff4def08e4b7a9de576d26586cec64b6116"
)
RFC_TAG = bytes.fromhex("1ae10b594f09e26a7e902ecbd0600691")

FAST_SCRYPT = {"n": 1 << 8, "r": 8, "p": 1, "dklen": 32}


class TestPrimitives(unittest.TestCase):
    def test_chacha20_block_rfc8439(self):
        key = bytes(range(32))
        nonce = bytes.fromhex("000000090000004a00000000")
        expected = bytes.fromhex(
            "10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4e"
            "d2826446079faa0914c2d705d98b02a2b5129cd1de164eb9cbd083e8a2503c4e"
        )
        self.assertEqual(seal_text.chacha20_block(key, 1, nonce), expected)

    def test_poly1305_rfc8439(self):
        key = bytes.fromhex("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b")
        message = b"Cryptographic Forum Research Group"
        self.assertEqual(
            seal_text.poly1305(key, message),
            bytes.fromhex("a8061dc1305136c6c22b8baf0c0127a9"),
        )

    def test_poly1305_empty_message(self):
        key = bytes(32)
        self.assertEqual(seal_text.poly1305(key, b""), bytes(16))

    def test_aead_rfc8439(self):
        ciphertext, tag = seal_text.aead_encrypt(
            RFC_KEY, RFC_NONCE, RFC_PLAINTEXT, aad=RFC_AAD
        )
        self.assertEqual(ciphertext, RFC_CIPHERTEXT)
        self.assertEqual(tag, RFC_TAG)
        self.assertEqual(
            seal_text.aead_decrypt(RFC_KEY, RFC_NONCE, ciphertext, tag, aad=RFC_AAD),
            RFC_PLAINTEXT,
        )

    def test_aead_rejects_wrong_aad(self):
        ciphertext, tag = seal_text.aead_encrypt(RFC_KEY, RFC_NONCE, b"secret", aad=b"a")
        with self.assertRaises(ValueError):
            seal_text.aead_decrypt(RFC_KEY, RFC_NONCE, ciphertext, tag, aad=b"b")

    def test_aead_rejects_flipped_ciphertext_bit(self):
        ciphertext, tag = seal_text.aead_encrypt(RFC_KEY, RFC_NONCE, b"secret")
        tampered = bytes([ciphertext[0] ^ 0x01]) + ciphertext[1:]
        with self.assertRaises(ValueError):
            seal_text.aead_decrypt(RFC_KEY, RFC_NONCE, tampered, tag)

    def test_xor_roundtrip_is_involution(self):
        data = os.urandom(200)
        once = seal_text.chacha20_xor(RFC_KEY, RFC_NONCE, data)
        self.assertNotEqual(once, data)
        self.assertEqual(seal_text.chacha20_xor(RFC_KEY, RFC_NONCE, once), data)

    def test_bad_key_or_nonce_length(self):
        with self.assertRaises(ValueError):
            seal_text.chacha20_block(b"short", 0, RFC_NONCE)
        with self.assertRaises(ValueError):
            seal_text.chacha20_block(RFC_KEY, 0, b"short")


class TestSealRoundtrip(unittest.TestCase):
    def test_roundtrip_bytes(self):
        payload = "ข้อความลับ Gardener\nwith two lines\n".encode("utf-8")
        sealed = seal_text.seal_bytes(payload, "correct horse battery", FAST_SCRYPT)
        self.assertEqual(seal_text.open_bytes(sealed, "correct horse battery"), payload)

    def test_wrong_passphrase_fails_cleanly(self):
        sealed = seal_text.seal_bytes(b"secret", "right", FAST_SCRYPT)
        with self.assertRaises(ValueError):
            seal_text.open_bytes(sealed, "wrong")

    def test_document_has_no_plaintext(self):
        payload = b"THE-SECRET-MARKER-42"
        text = seal_text.to_text(seal_text.seal_bytes(payload, "pw", FAST_SCRYPT))
        self.assertNotIn(b"SECRET", text.encode("utf-8"))
        self.assertNotIn("THE-SECRET", text)

    def test_bind_context_is_authenticated(self):
        sealed = seal_text.seal_bytes(b"x", "pw", FAST_SCRYPT, aad_extra=b"title-1")
        self.assertEqual(seal_text.open_bytes(sealed, "pw", aad_extra=b"title-1"), b"x")
        with self.assertRaises(ValueError):
            seal_text.open_bytes(sealed, "pw", aad_extra=b"title-2")

    def test_header_tamper_detected(self):
        sealed = seal_text.seal_bytes(b"x", "pw", FAST_SCRYPT)
        sealed["kdf"]["n"] = FAST_SCRYPT["n"] * 2  # changes derived key AND aad
        with self.assertRaises(ValueError):
            seal_text.open_bytes(sealed, "pw")

    def test_commitment_is_opt_in(self):
        # By default the sealed document must not contain a digest that lets a
        # guesser confirm a candidate plaintext.
        sealed = seal_text.seal_bytes(b"marker", "pw", FAST_SCRYPT)
        self.assertNotIn("commitment", sealed)

    def test_opt_in_commitment_is_recorded_and_checked(self):
        payload = b"marker"
        sealed = seal_text.seal_bytes(payload, "pw", FAST_SCRYPT, store_commitment=True)
        self.assertEqual(sealed["commitment"]["digest"], hashlib.sha256(payload).hexdigest())
        self.assertEqual(seal_text.open_bytes(sealed, "pw"), payload)

    def test_commitment_mismatch_detected(self):
        sealed = seal_text.seal_bytes(b"x", "pw", FAST_SCRYPT, store_commitment=True)
        sealed["commitment"]["digest"] = "0" * 64
        with self.assertRaises(ValueError) as ctx:
            seal_text.open_bytes(sealed, "pw")
        self.assertIn("digest mismatch", str(ctx.exception))

    def test_unknown_format_rejected(self):
        with self.assertRaises(ValueError):
            seal_text.open_bytes({"format": "nope"}, "pw")

    def test_unsupported_version_rejected(self):
        sealed = seal_text.seal_bytes(b"x", "pw", FAST_SCRYPT)
        sealed["version"] = 99
        with self.assertRaises(ValueError):
            seal_text.open_bytes(sealed, "pw")

    def test_unsupported_kdf_or_cipher_rejected(self):
        sealed = seal_text.seal_bytes(b"x", "pw", FAST_SCRYPT)
        broken = json.loads(json.dumps(sealed))
        broken["kdf"]["name"] = "md5"
        with self.assertRaises(ValueError):
            seal_text.open_bytes(broken, "pw")
        broken = json.loads(json.dumps(sealed))
        broken["cipher"]["name"] = "rot13"
        with self.assertRaises(ValueError):
            seal_text.open_bytes(broken, "pw")

    def test_salt_and_nonce_are_random(self):
        first = seal_text.seal_bytes(b"same", "pw", FAST_SCRYPT)
        second = seal_text.seal_bytes(b"same", "pw", FAST_SCRYPT)
        self.assertNotEqual(first["kdf"]["salt"], second["kdf"]["salt"])
        self.assertNotEqual(first["cipher"]["nonce"], second["cipher"]["nonce"])
        self.assertNotEqual(first["ciphertext"], second["ciphertext"])

    def test_default_scrypt_params_match_documented_constants(self):
        self.assertEqual(seal_text.DEFAULT_SCRYPT["dklen"], 32)
        self.assertGreaterEqual(seal_text.DEFAULT_SCRYPT["n"], 1 << 15)


class TestCLI(unittest.TestCase):
    def setUp(self):
        self.tmpdir = os.path.join(
            os.path.dirname(os.path.abspath(__file__)), "..", ".tmp-seal-tests"
        )
        os.makedirs(self.tmpdir, exist_ok=True)

    def tearDown(self):
        for name in os.listdir(self.tmpdir):
            os.remove(os.path.join(self.tmpdir, name))
        os.rmdir(self.tmpdir)

    def _path(self, name):
        return os.path.join(self.tmpdir, name)

    def _run(self, argv):
        """Run the CLI with stdout/stderr captured as text."""
        out, err = io.StringIO(), io.StringIO()
        old_out, old_err = sys.stdout, sys.stderr
        sys.stdout, sys.stderr = out, err
        try:
            rc = seal_text.main(argv)
        finally:
            sys.stdout, sys.stderr = old_out, old_err
        return rc, out.getvalue(), err.getvalue()

    def test_seal_open_inspect_commitment(self):
        os.environ["SEAL_PW"] = "pw-for-tests"
        try:
            src = self._path("secret.txt")
            with open(src, "wb") as fh:
                fh.write(b"top secret\n")
            rc, _, err = self._run(
                ["seal", src, self._path("secret.sealed"),
                 "--scrypt-n", "256", "--passphrase-env", "SEAL_PW"]
            )
            self.assertEqual(rc, 0, err)
            self.assertIn("commitment", err)
            with open(self._path("secret.sealed"), encoding="utf-8") as fh:
                blob = fh.read()
            self.assertNotIn("top secret", blob)

            rc, _, err = self._run(
                ["open", self._path("secret.sealed"), self._path("out.txt"),
                 "--passphrase-env", "SEAL_PW"]
            )
            self.assertEqual(rc, 0, err)
            with open(self._path("out.txt"), "rb") as fh:
                self.assertEqual(fh.read(), b"top secret\n")

            rc, out, err = self._run(["inspect", self._path("secret.sealed")])
            self.assertEqual(rc, 0, err)
            view = json.loads(out)
            self.assertEqual(view["cipher"]["name"], "chacha20-poly1305")
            self.assertEqual(view["ciphertext_bytes"], len(b"top secret\n"))

            rc, out, err = self._run(["commitment", self._path("secret.sealed")])
            self.assertEqual(rc, 0, err)
            with open(self._path("secret.sealed"), "rb") as fh:
                self.assertEqual(out.strip(), hashlib.sha256(fh.read()).hexdigest())
        finally:
            del os.environ["SEAL_PW"]

    def test_wrong_passphrase_exit_code(self):
        os.environ["SEAL_PW"] = "right"
        os.environ["SEAL_BAD"] = "wrong"
        try:
            src = self._path("s.txt")
            with open(src, "wb") as fh:
                fh.write(b"x")
            self.assertEqual(
                self._run(["seal", src, self._path("s.sealed"),
                           "--scrypt-n", "256", "--passphrase-env", "SEAL_PW"])[0], 0
            )
            rc, _, err = self._run(
                ["open", self._path("s.sealed"), self._path("o.txt"),
                 "--passphrase-env", "SEAL_BAD"]
            )
            self.assertEqual(rc, 1)
            self.assertIn("authentication failed", err)
        finally:
            del os.environ["SEAL_PW"]
            del os.environ["SEAL_BAD"]

    def test_bind_mismatch_exit_code(self):
        os.environ["SEAL_PW"] = "pw"
        try:
            src = self._path("b.txt")
            with open(src, "wb") as fh:
                fh.write(b"x")
            self._run(["seal", src, self._path("b.sealed"), "--scrypt-n", "256",
                       "--bind", "doc-a", "--passphrase-env", "SEAL_PW"])
            rc, _, _ = self._run(
                ["open", self._path("b.sealed"), self._path("o.txt"),
                 "--bind", "doc-b", "--passphrase-env", "SEAL_PW"]
            )
            self.assertEqual(rc, 1)
        finally:
            del os.environ["SEAL_PW"]

    def test_scrypt_n_must_be_power_of_two(self):
        os.environ["SEAL_PW"] = "pw"
        try:
            src = self._path("p.txt")
            with open(src, "wb") as fh:
                fh.write(b"x")
            with self.assertRaises(SystemExit):
                self._run(["seal", src, self._path("p.sealed"), "--scrypt-n", "300",
                           "--passphrase-env", "SEAL_PW"])
        finally:
            del os.environ["SEAL_PW"]

    def test_missing_passphrase_source_is_error(self):
        class _NotATty:
            def isatty(self):
                return False

        args = type("Args", (), {"passphrase_env": None, "passphrase_file": None})()
        old_stdin, old_err = sys.stdin, sys.stderr
        sys.stdin, sys.stderr = _NotATty(), io.StringIO()
        try:
            with self.assertRaises(SystemExit) as ctx:
                seal_text.resolve_passphrase(args)
        finally:
            sys.stdin, sys.stderr = old_stdin, old_err
        self.assertIn("no terminal", str(ctx.exception.code))

    def test_missing_env_var_is_error(self):
        args = type("Args", (), {"passphrase_env": "SEAL_UNSET_VAR", "passphrase_file": None})()
        old_err, sys.stderr = sys.stderr, io.StringIO()
        try:
            with self.assertRaises(SystemExit) as ctx:
                seal_text.resolve_passphrase(args)
        finally:
            sys.stderr = old_err
        self.assertIn("empty", str(ctx.exception.code))


if __name__ == "__main__":
    unittest.main(verbosity=2)
