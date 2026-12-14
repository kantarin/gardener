#!/usr/bin/env python3
"""hash_text.py — deterministic text fingerprinting.

Why this exists: a hash is only useful as a fingerprint if the *bytes* that go
into it are reproducible. Copy/pasting text through chat apps, editors, or
ticket systems silently changes line endings, adds a trailing newline, or
converts straight quotes to typographic ones. Every one of those changes the
digest completely.

This tool makes the normalization step explicit and named, so a digest can be
quoted alongside the profile that produced it (e.g. ``sha256/collapse``).

Usage:
    python3 tools/hash_text.py path/to/text.txt
    python3 tools/hash_text.py --profile collapse --json path/to/text.txt
    cat notes.txt | python3 tools/hash_text.py - --algo sha256,sha512
    python3 tools/hash_text.py --text 'hello world'

Profiles (applied in this order; each is a superset of the previous one):
    exact      bytes as read — no transformation at all
    eol        CRLF and lone CR converted to LF
    trim       eol + leading/trailing whitespace removed from the whole text
    lines      trim + trailing whitespace stripped from every line
    collapse   lines + every whitespace run collapsed to a single space

The recommended profile for text that travels through chat/email is
``collapse``: it is stable under re-wrapping and stray blank lines. The
recommended profile for files under version control is ``exact``, because the
repository already guarantees the bytes.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from typing import Dict, Iterable, List

PROFILES = ("exact", "eol", "trim", "lines", "collapse")
ALGOS = ("sha256", "sha512", "sha1", "md5")

# Typographic characters that chat apps and word processors substitute for
# their ASCII counterparts. Only used by --ascii-quotes.
_QUOTE_MAP = {
    "\u2018": "'",
    "\u2019": "'",
    "\u201a": "'",
    "\u201b": "'",
    "\u201c": '"',
    "\u201d": '"',
    "\u201e": '"',
    "\u201f": '"',
    "\u00ab": '"',
    "\u00bb": '"',
    "\u2013": "-",
    "\u2014": "-",
    "\u2026": "...",
    "\u00a0": " ",
}


def normalize(text: str, profile: str) -> str:
    """Return *text* normalized according to *profile*."""
    if profile not in PROFILES:
        raise ValueError(f"unknown profile {profile!r}; choose from {', '.join(PROFILES)}")

    if profile == "exact":
        return text

    text = text.replace("\r\n", "\n").replace("\r", "\n")
    if profile == "eol":
        return text

    text = text.strip()
    if profile == "trim":
        return text

    text = "\n".join(line.rstrip() for line in text.split("\n"))
    if profile == "lines":
        return text

    return " ".join(text.split())


def ascii_quotes(text: str) -> str:
    """Fold typographic quotes/dashes to ASCII equivalents."""
    for bad, good in _QUOTE_MAP.items():
        text = text.replace(bad, good)
    return text


def digests(data: bytes, algos: Iterable[str]) -> Dict[str, str]:
    """Return ``{algo: hexdigest}`` for *data*."""
    out = {}
    for algo in algos:
        if algo not in ALGOS:
            raise ValueError(f"unknown algorithm {algo!r}; choose from {', '.join(ALGOS)}")
        out[algo] = hashlib.new(algo, data).hexdigest()
    return out


def read_text(source: str) -> str:
    """Read UTF-8 text from a path, or from stdin when *source* is ``-``."""
    if source == "-":
        raw = sys.stdin.buffer.read()
    else:
        with open(source, "rb") as fh:
            raw = fh.read()
    # newline="" is not relevant here: we decode manually so that CRLF survives
    # into the normalizer instead of being translated by the text layer.
    return raw.decode("utf-8")


def fingerprint(
    text: str,
    profile: str = "exact",
    algos: Iterable[str] = ("sha256",),
    fold_quotes: bool = False,
) -> Dict[str, str]:
    """Normalize *text* then hash it. Returns ``{algo: hexdigest}``."""
    if fold_quotes:
        text = ascii_quotes(text)
    normalized = normalize(text, profile)
    return digests(normalized.encode("utf-8"), algos)


def parse_algos(value: str) -> List[str]:
    algos = [a.strip().lower() for a in value.split(",") if a.strip()]
    if not algos:
        raise argparse.ArgumentTypeError("at least one algorithm is required")
    for algo in algos:
        if algo not in ALGOS:
            raise argparse.ArgumentTypeError(
                f"unknown algorithm {algo!r}; choose from {', '.join(ALGOS)}"
            )
    return algos


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Deterministic text fingerprinting with named normalization profiles.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__.split("Usage:", 1)[1] if "Usage:" in __doc__ else None,
    )
    parser.add_argument(
        "path",
        nargs="?",
        help="file to hash, or '-' for stdin (omit when using --text)",
    )
    parser.add_argument(
        "--text",
        help="hash this literal string instead of reading a file",
    )
    parser.add_argument(
        "--profile",
        default="exact",
        choices=PROFILES,
        help="normalization profile (default: exact)",
    )
    parser.add_argument(
        "--algo",
        default="sha256",
        type=parse_algos,
        help="comma-separated algorithms: sha256, sha512, sha1, md5 (default: sha256)",
    )
    parser.add_argument(
        "--ascii-quotes",
        action="store_true",
        help="fold typographic quotes/dashes to ASCII before hashing",
    )
    parser.add_argument(
        "--all-profiles",
        action="store_true",
        help="report every profile instead of just --profile",
    )
    parser.add_argument(
        "--upper",
        action="store_true",
        help="print digests in uppercase hex",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="emit machine-readable JSON on stdout",
    )
    parser.add_argument(
        "--bytes",
        action="store_true",
        help="also report the normalized byte length",
    )
    return parser


def main(argv: List[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.text is not None:
        if args.path not in (None, "-"):
            parser.error("give either a path or --text, not both")
        text = args.text
        source = "<--text>"
    else:
        if args.path is None:
            parser.error("a path (or '-' for stdin) or --text is required")
        try:
            text = read_text(args.path)
        except OSError as exc:
            print(f"hash_text: cannot read {args.path}: {exc}", file=sys.stderr)
            return 2
        except UnicodeDecodeError as exc:
            print(f"hash_text: {args.path} is not valid UTF-8: {exc}", file=sys.stderr)
            return 2
        source = "<stdin>" if args.path == "-" else args.path

    if args.ascii_quotes:
        text = ascii_quotes(text)

    profiles = PROFILES if args.all_profiles else (args.profile,)

    def fingerprint_for(profile: str) -> Dict[str, object]:
        encoded = normalize(text, profile).encode("utf-8")
        digest_map = digests(encoded, args.algo)
        if args.upper:
            digest_map = {algo: digest.upper() for algo, digest in digest_map.items()}
        return {"bytes": len(encoded), "digests": digest_map}

    results = {profile: fingerprint_for(profile) for profile in profiles}

    if args.json:
        payload = {
            "source": source,
            "ascii_quotes": bool(args.ascii_quotes),
            "profiles": results,
        }
        if not args.all_profiles:
            payload.update({"profile": args.profile, **results[args.profile]})
        print(json.dumps(payload, indent=2, sort_keys=True))
        return 0

    width = max(len(algo) for algo in args.algo)
    for index, profile in enumerate(profiles):
        if index:
            print()
        entry = results[profile]
        if args.all_profiles or args.bytes:
            print(f"profile  {profile} ({entry['bytes']} bytes)")
        for algo in args.algo:
            print(f"{algo:<{width}} {entry['digests'][algo]}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
