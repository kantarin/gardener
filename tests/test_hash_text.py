#!/usr/bin/env python3
"""Tests for tools/hash_text.py — run with: python3 -m unittest discover -s tests"""

import io
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "tools"))

import hash_text  # noqa: E402

# Digests are pure functions of the input bytes, so these tests use synthetic
# text. The canonical Gardener plaintext is deliberately NOT stored in this
# repository; its published digests live in FINGERPRINT.md.


class TestNormalize(unittest.TestCase):
    def test_exact_is_identity(self):
        self.assertEqual(hash_text.normalize(" a\r\nb \n", "exact"), " a\r\nb \n")

    def test_eol_converts_crlf_and_cr(self):
        self.assertEqual(hash_text.normalize("a\r\nb\rc", "eol"), "a\nb\nc")

    def test_trim_strips_outer_whitespace(self):
        self.assertEqual(hash_text.normalize("\n  a\nb  \n\n", "trim"), "a\nb")

    def test_lines_strips_trailing_per_line(self):
        # 'lines' also trims the whole text first, so the leading indent of the
        # first line goes away with it; interior indentation is preserved.
        self.assertEqual(hash_text.normalize("\n  a  \nb\t\n  c\n", "lines"), "a\nb\n  c")

    def test_lines_preserves_interior_leading_space(self):
        self.assertEqual(hash_text.normalize("a\n    b\n", "lines"), "a\n    b")

    def test_collapse_folds_all_whitespace(self):
        self.assertEqual(hash_text.normalize("\n  a \n\n b\t c \n", "collapse"), "a b c")

    def test_unknown_profile_raises(self):
        with self.assertRaises(ValueError):
            hash_text.normalize("x", "nope")

    def test_profiles_are_supersets(self):
        # 'lines' output must be stable under 'eol' and 'trim'.
        text = "a \r\n\r\n  b  \n"
        lines = hash_text.normalize(text, "lines")
        self.assertEqual(hash_text.normalize(lines, "trim"), lines)


class TestDigests(unittest.TestCase):
    def test_known_vectors(self):
        self.assertEqual(
            hash_text.digests(b"abc", ["sha256"])["sha256"],
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        )
        self.assertEqual(
            hash_text.digests(b"", ["sha256"])["sha256"],
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        )
        self.assertEqual(hash_text.digests(b"abc", ["md5"])["md5"], "900150983cd24fb0d6963f7d28e17f72")

    def test_unknown_algo_raises(self):
        with self.assertRaises(ValueError):
            hash_text.digests(b"x", ["nope"])


class TestCLI(unittest.TestCase):
    def test_file_output(self):
        import tempfile

        with tempfile.NamedTemporaryFile("wb", suffix=".txt", delete=False) as fh:
            fh.write(b'sample text\n\nsecond paragraph\n')
            path = fh.name
        try:
            out = io.StringIO()
            stdout, sys.stdout = sys.stdout, out
            try:
                rc = hash_text.main([path])
            finally:
                sys.stdout = stdout
            self.assertEqual(rc, 0)
            expected = hash_text.digests(
                b'sample text\n\nsecond paragraph\n', ["sha256"]
            )["sha256"]
            self.assertIn(expected, out.getvalue())
        finally:
            os.unlink(path)

    def test_text_flag_upper_and_json(self):
        buf = io.StringIO()
        stdout, sys.stdout = sys.stdout, buf
        try:
            rc = hash_text.main(["--text", "abc", "--upper", "--json", "--algo", "sha256,md5"])
        finally:
            sys.stdout = stdout
        self.assertEqual(rc, 0)
        payload = json.loads(buf.getvalue())
        self.assertEqual(payload["bytes"], 3)
        self.assertEqual(
            payload["digests"]["sha256"], "BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD"
        )
        self.assertEqual(payload["digests"]["md5"], "900150983CD24FB0D6963F7D28E17F72")

    def test_missing_input_is_usage_error(self):
        old_err, sys.stderr = sys.stderr, io.StringIO()
        try:
            with self.assertRaises(SystemExit) as ctx:
                hash_text.main([])
        finally:
            sys.stderr = old_err
        self.assertEqual(ctx.exception.code, 2)

    def test_path_and_text_conflict(self):
        old_err, sys.stderr = sys.stderr, io.StringIO()
        try:
            with self.assertRaises(SystemExit):
                hash_text.main(["/dev/null", "--text", "x"])
        finally:
            sys.stderr = old_err

    def test_bad_algo_rejected(self):
        old_err, sys.stderr = sys.stderr, io.StringIO()
        try:
            with self.assertRaises(SystemExit) as ctx:
                hash_text.main(["--text", "x", "--algo", "nope"])
        finally:
            sys.stderr = old_err
        self.assertEqual(ctx.exception.code, 2)


if __name__ == "__main__":
    unittest.main(verbosity=2)
