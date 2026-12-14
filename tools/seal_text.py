#!/usr/bin/env python3
"""seal_text.py — keep a text secret, without pretending a hash is encryption.

A SHA-256 digest is a *commitment*: it proves you had some text, but it cannot
be reversed to recover that text — not today, not with a quantum computer
(Shor breaks RSA/ECC, not hashes; Grover only halves the exponent, leaving
SHA-256 at 2^128 preimage work, which is still out of reach forever).

So a digest is not a lock. If you want the content to be *recoverable later by
whoever holds the key*, you need encryption. This tool does exactly that, with
no third-party dependencies:

    KDF      scrypt (memory-hard, from hashlib)
    cipher   ChaCha20-Poly1305 AEAD (RFC 8439), pure Python
    format   JSON, base64 fields, header authenticated as AAD

Typical use — publish only the commitment, keep the sealed file private:

    python3 tools/seal_text.py seal secret.txt secret.sealed   # prints commitment
    # publish: sha256 of secret.sealed + the kdf/cipher params
    python3 tools/seal_text.py open secret.sealed recovered.txt

The passphrase can come from GARDENER_PASSPHRASE, --passphrase-env NAME,
--passphrase-file PATH, or an interactive prompt. There is no recovery: if the
passphrase and the sealed file are lost, the text is gone. That is the point.

Security notes, stated plainly:
  * ChaCha20 with a 256-bit key keeps ~128-bit security against Grover. Fine.
  * scrypt cost is tunable; the defaults here take roughly 50-100 ms per guess,
    which stops casual brute force but not a determined attacker with GPUs.
    Use a long passphrase (5+ random words), not a password.
  * Nothing here protects against a compromised machine, a keylogger, or a
    passphrase that was reused elsewhere.
"""

from __future__ import annotations

import argparse
import base64
import getpass
import hashlib
import hmac
import json
import os
import struct
import sys
from typing import Dict, Tuple

FORMAT = "gardener-sealed"
VERSION = 1
DEFAULT_SCRYPT = {"n": 1 << 15, "r": 8, "p": 1, "dklen": 32}
_NONCE_LEN = 12
_TAG_LEN = 16


# --------------------------------------------------------------------------- #
# ChaCha20 (RFC 8439 section 2.4)
# --------------------------------------------------------------------------- #

_M32 = 0xFFFFFFFF


def _rotl(value: int, shift: int) -> int:
    return ((value << shift) & _M32) | (value >> (32 - shift))


def _quarter_round(state: list, a: int, b: int, c: int, d: int) -> None:
    state[a] = (state[a] + state[b]) & _M32
    state[d] = _rotl(state[d] ^ state[a], 16)
    state[c] = (state[c] + state[d]) & _M32
    state[b] = _rotl(state[b] ^ state[c], 12)
    state[a] = (state[a] + state[b]) & _M32
    state[d] = _rotl(state[d] ^ state[a], 8)
    state[c] = (state[c] + state[d]) & _M32
    state[b] = _rotl(state[b] ^ state[c], 7)


def chacha20_block(key: bytes, counter: int, nonce: bytes) -> bytes:
    """Return one 64-byte keystream block."""
    if len(key) != 32:
        raise ValueError("ChaCha20 key must be 32 bytes")
    if len(nonce) != _NONCE_LEN:
        raise ValueError("ChaCha20 nonce must be 12 bytes")
    constants = struct.unpack("<4I", b"expand 32-byte k")
    state = list(constants) + list(struct.unpack("<8I", key)) + [counter] + list(
        struct.unpack("<3I", nonce)
    )
    working = state[:]
    for _ in range(10):
        _quarter_round(working, 0, 4, 8, 12)
        _quarter_round(working, 1, 5, 9, 13)
        _quarter_round(working, 2, 6, 10, 14)
        _quarter_round(working, 3, 7, 11, 15)
        _quarter_round(working, 0, 5, 10, 15)
        _quarter_round(working, 1, 6, 11, 12)
        _quarter_round(working, 2, 7, 8, 13)
        _quarter_round(working, 3, 4, 9, 14)
    mixed = [(working[i] + state[i]) & _M32 for i in range(16)]
    return struct.pack("<16I", *mixed)


def chacha20_xor(key: bytes, nonce: bytes, data: bytes, counter: int = 1) -> bytes:
    """XOR *data* with the ChaCha20 keystream starting at *counter*."""
    out = bytearray(len(data))
    for offset in range(0, len(data), 64):
        block = chacha20_block(key, counter + offset // 64, nonce)
        chunk = data[offset : offset + 64]
        for i, byte in enumerate(chunk):
            out[offset + i] = byte ^ block[i]
    return bytes(out)


# --------------------------------------------------------------------------- #
# Poly1305 (RFC 8439 section 2.5)
# --------------------------------------------------------------------------- #

_POLY_P = (1 << 130) - 5
_CLAMP = 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF


def poly1305(key: bytes, message: bytes) -> bytes:
    """Return the 16-byte Poly1305 tag for *message* under one-time *key*."""
    if len(key) != 32:
        raise ValueError("Poly1305 key must be 32 bytes")
    r = int.from_bytes(key[:16], "little") & _CLAMP
    s = int.from_bytes(key[16:32], "little")
    acc = 0
    for offset in range(0, len(message), 16):
        chunk = message[offset : offset + 16]
        acc = ((acc + int.from_bytes(chunk + b"\x01", "little")) * r) % _POLY_P
    acc = (acc + s) & ((1 << 128) - 1)
    return acc.to_bytes(16, "little")


def _pad16(data: bytes) -> bytes:
    return b"\x00" * (-len(data) % 16)


def _aead_mac_data(aad: bytes, ciphertext: bytes) -> bytes:
    return (
        aad
        + _pad16(aad)
        + ciphertext
        + _pad16(ciphertext)
        + struct.pack("<Q", len(aad))
        + struct.pack("<Q", len(ciphertext))
    )


# --------------------------------------------------------------------------- #
# AEAD (RFC 8439 section 2.8)
# --------------------------------------------------------------------------- #


def aead_encrypt(key: bytes, nonce: bytes, plaintext: bytes, aad: bytes = b"") -> Tuple[bytes, bytes]:
    """Return ``(ciphertext, tag)`` for *plaintext*."""
    poly_key = chacha20_block(key, 0, nonce)[:32]
    ciphertext = chacha20_xor(key, nonce, plaintext, counter=1)
    tag = poly1305(poly_key, _aead_mac_data(aad, ciphertext))
    return ciphertext, tag


def aead_decrypt(
    key: bytes, nonce: bytes, ciphertext: bytes, tag: bytes, aad: bytes = b""
) -> bytes:
    """Return the plaintext, or raise ``ValueError`` if authentication fails."""
    poly_key = chacha20_block(key, 0, nonce)[:32]
    expected = poly1305(poly_key, _aead_mac_data(aad, ciphertext))
    if not hmac.compare_digest(expected, tag):
        raise ValueError("authentication failed: wrong passphrase or tampered file")
    return chacha20_xor(key, nonce, ciphertext, counter=1)


# --------------------------------------------------------------------------- #
# Sealed file format
# --------------------------------------------------------------------------- #


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _unb64(value: str) -> bytes:
    return base64.b64decode(value.encode("ascii"), validate=True)


def derive_key(passphrase: str, salt: bytes, params: Dict[str, int]) -> bytes:
    """scrypt-derive a 32-byte key from *passphrase*."""
    return hashlib.scrypt(
        passphrase.encode("utf-8"),
        salt=salt,
        n=params["n"],
        r=params["r"],
        p=params["p"],
        dklen=params["dklen"],
        maxmem=params["n"] * params["r"] * 256,
    )


def _header(sealed: Dict[str, object]) -> Dict[str, object]:
    """The authenticated, non-secret part of the document (used as AAD)."""
    return {
        "format": sealed["format"],
        "version": sealed["version"],
        "kdf": sealed["kdf"],
        "cipher": sealed["cipher"],
    }


def seal_bytes(
    plaintext: bytes,
    passphrase: str,
    scrypt_params: Dict[str, int] | None = None,
    aad_extra: bytes = b"",
    store_commitment: bool = False,
) -> Dict[str, object]:
    """Encrypt *plaintext* and return the sealed document as a dict."""
    params = dict(scrypt_params or DEFAULT_SCRYPT)
    salt = os.urandom(16)
    nonce = os.urandom(_NONCE_LEN)
    key = derive_key(passphrase, salt, params)
    sealed: Dict[str, object] = {
        "format": FORMAT,
        "version": VERSION,
        "kdf": {"name": "scrypt", "salt": _b64(salt), **params},
        "cipher": {"name": "chacha20-poly1305", "nonce": _b64(nonce)},
    }
    aad = _canonical(_header(sealed)) + aad_extra
    ciphertext, tag = aead_encrypt(key, nonce, plaintext, aad=aad)
    sealed["ciphertext"] = _b64(ciphertext)
    sealed["tag"] = _b64(tag)
    if store_commitment:
        # Opt-in only. A digest of the plaintext inside the sealed file lets
        # anyone holding a *candidate* text confirm a match without knowing the
        # passphrase, so it weakens the seal against guessable content.
        sealed["commitment"] = {
            "algo": "sha256",
            "digest": hashlib.sha256(plaintext).hexdigest(),
        }
    return sealed


def open_bytes(sealed: Dict[str, object], passphrase: str, aad_extra: bytes = b"") -> bytes:
    """Decrypt a sealed document, verifying the header and tag."""
    if sealed.get("format") != FORMAT:
        raise ValueError(f"not a {FORMAT} document")
    if sealed.get("version") != VERSION:
        raise ValueError(f"unsupported version {sealed.get('version')!r}")
    kdf = sealed["kdf"]
    if kdf.get("name") != "scrypt":
        raise ValueError(f"unsupported kdf {kdf.get('name')!r}")
    cipher = sealed["cipher"]
    if cipher.get("name") != "chacha20-poly1305":
        raise ValueError(f"unsupported cipher {cipher.get('name')!r}")

    params = {k: int(kdf[k]) for k in ("n", "r", "p", "dklen")}
    key = derive_key(passphrase, _unb64(kdf["salt"]), params)
    aad = _canonical(_header(sealed)) + aad_extra
    plaintext = aead_decrypt(
        key,
        _unb64(cipher["nonce"]),
        _unb64(sealed["ciphertext"]),
        _unb64(sealed["tag"]),
        aad=aad,
    )
    recorded = (sealed.get("commitment") or {}).get("digest")
    if recorded and hashlib.sha256(plaintext).hexdigest() != recorded:
        raise ValueError("plaintext digest mismatch: document is inconsistent")
    return plaintext


def _canonical(obj: object) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


def to_text(sealed: Dict[str, object]) -> str:
    return json.dumps(sealed, indent=2, sort_keys=True) + "\n"


def from_text(text: str) -> Dict[str, object]:
    try:
        sealed = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ValueError(f"sealed file is not valid JSON: {exc}") from exc
    if not isinstance(sealed, dict):
        raise ValueError("sealed file must contain a JSON object")
    return sealed


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #


DEFAULT_PASSPHRASE_ENV = "GARDENER_PASSPHRASE"


def resolve_passphrase(args: argparse.Namespace, confirm: bool = False) -> str:
    if args.passphrase_env:
        value = os.environ.get(args.passphrase_env)
        if not value:
            raise SystemExit(f"seal_text: environment variable {args.passphrase_env} is empty")
        return value
    default_value = os.environ.get(DEFAULT_PASSPHRASE_ENV)
    if default_value:
        return default_value
    if args.passphrase_file:
        try:
            with open(args.passphrase_file, "rb") as fh:
                return fh.read().decode("utf-8").rstrip("\r\n")
        except OSError as exc:
            raise SystemExit(f"seal_text: cannot read passphrase file: {exc}")
    if not sys.stdin.isatty():
        raise SystemExit(
            "seal_text: no terminal for a passphrase prompt; "
            "use --passphrase-env or --passphrase-file"
        )
    first = getpass.getpass("Passphrase: ")
    if not first:
        raise SystemExit("seal_text: empty passphrase")
    if confirm:
        again = getpass.getpass("Confirm passphrase: ")
        if again != first:
            raise SystemExit("seal_text: passphrases do not match")
    return first


def _read(path: str) -> bytes:
    if path == "-":
        return sys.stdin.buffer.read()
    with open(path, "rb") as fh:
        return fh.read()


def _write(path: str, data: bytes) -> None:
    if path == "-":
        sys.stdout.buffer.write(data)
        sys.stdout.buffer.flush()
        return
    directory = os.path.dirname(os.path.abspath(path))
    if directory:
        os.makedirs(directory, exist_ok=True)
    with open(path, "wb") as fh:
        fh.write(data)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Passphrase-sealed text (scrypt + ChaCha20-Poly1305, no dependencies).",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "examples:\n"
            "  seal_text.py seal texts/secret.txt texts/secret.sealed\n"
            "  seal_text.py open texts/secret.sealed out.txt\n"
            "  seal_text.py inspect texts/secret.sealed\n"
            "\n"
            "The 'commitment' command prints a digest you can publish safely:\n"
            "  seal_text.py commitment texts/secret.sealed\n"
        ),
    )
    sub = parser.add_subparsers(dest="command", required=True)

    def add_passphrase_opts(target: argparse.ArgumentParser) -> None:
        group = target.add_mutually_exclusive_group()
        group.add_argument(
            "--passphrase-env",
            metavar="NAME",
            help="read the passphrase from this environment variable",
        )
        group.add_argument(
            "--passphrase-file",
            metavar="PATH",
            help="read the passphrase from the first line of this file",
        )

    seal = sub.add_parser("seal", help="encrypt a file")
    seal.add_argument("input", help="plaintext path, or '-' for stdin")
    seal.add_argument("output", help="sealed path, or '-' for stdout")
    seal.add_argument(
        "--scrypt-n",
        type=int,
        default=DEFAULT_SCRYPT["n"],
        help=f"scrypt cost (power of two, default {DEFAULT_SCRYPT['n']})",
    )
    seal.add_argument(
        "--plaintext-digest",
        action="store_true",
        help="store sha256(plaintext) in the sealed file (leaks a guess oracle)",
    )
    seal.add_argument(
        "--bind",
        default="",
        help="extra authenticated context, e.g. a document title (not secret)",
    )
    add_passphrase_opts(seal)

    open_cmd = sub.add_parser("open", help="decrypt a sealed file")
    open_cmd.add_argument("input", help="sealed path, or '-' for stdin")
    open_cmd.add_argument("output", help="plaintext path, or '-' for stdout")
    open_cmd.add_argument("--bind", default="", help="must match the value used at seal time")
    add_passphrase_opts(open_cmd)

    inspect = sub.add_parser("inspect", help="show parameters without decrypting")
    inspect.add_argument("input", help="sealed path, or '-' for stdin")

    commitment = sub.add_parser(
        "commitment", help="print the sha256 of the sealed file (safe to publish)"
    )
    commitment.add_argument("input", help="sealed path, or '-' for stdin")

    return parser


def main(argv: list | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        if args.command == "seal":
            plaintext = _read(args.input)
            if args.scrypt_n & (args.scrypt_n - 1) or args.scrypt_n < 2:
                parser.error("--scrypt-n must be a power of two >= 2")
            params = dict(DEFAULT_SCRYPT, n=args.scrypt_n)
            sealed = seal_bytes(
                plaintext,
                resolve_passphrase(args, confirm=True),
                scrypt_params=params,
                aad_extra=args.bind.encode("utf-8"),
                store_commitment=args.plaintext_digest,
            )
            _write(args.output, to_text(sealed).encode("utf-8"))
            payload = to_text(sealed).encode("utf-8")
            lines = [
                f"sealed {len(plaintext)} bytes -> {len(payload)} bytes",
                f"commitment (sha256 of sealed file): {hashlib.sha256(payload).hexdigest()}",
            ]
            if args.plaintext_digest:
                lines.append(f"plaintext digest (sha256): {sealed['commitment']['digest']}")
            print("\n".join(lines), file=sys.stderr)
            return 0

        if args.command == "open":
            sealed = from_text(_read(args.input).decode("utf-8"))
            plaintext = open_bytes(
                sealed, resolve_passphrase(args), aad_extra=args.bind.encode("utf-8")
            )
            _write(args.output, plaintext)
            print(f"opened {len(plaintext)} bytes", file=sys.stderr)
            return 0

        if args.command == "inspect":
            sealed = from_text(_read(args.input).decode("utf-8"))
            view = dict(_header(sealed))
            view["ciphertext_bytes"] = len(_unb64(sealed["ciphertext"]))
            view["commitment"] = sealed.get("commitment")
            print(json.dumps(view, indent=2, sort_keys=True))
            return 0

        if args.command == "commitment":
            raw = _read(args.input)
            from_text(raw.decode("utf-8"))  # validate before vouching for it
            print(hashlib.sha256(raw).hexdigest())
            return 0
    except (OSError, ValueError, UnicodeDecodeError) as exc:
        print(f"seal_text: {exc}", file=sys.stderr)
        return 1

    parser.error("unknown command")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
