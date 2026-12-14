# gardener

Text fingerprinting and passphrase sealing for the **Gardener** narrative.

- `tools/hash_text.py` — SHA-256/SHA-512 of text under a named normalization profile.
- `tools/seal_text.py` — real encryption (scrypt + ChaCha20-Poly1305), stdlib only.
- `FINGERPRINT.md` — the published digests and the rules for quoting them.
- `SECRECY.md` — what a hash protects, what it does not, and how to keep the text secret.
- `tests/` — `python3 -m unittest discover -s tests` (42 tests).

The plaintext itself is **not** in this repository: a digest proves which text
you have, it cannot hand the text back to you. Keep your recoverable copy in a
sealed file, backed up separately.

## Quick start

```sh
# fingerprint a copy of the text you hold
python3 tools/hash_text.py path/to/gardener.txt
python3 tools/hash_text.py --profile collapse path/to/gardener.txt
python3 tools/hash_text.py --all-profiles --json path/to/gardener.txt

# keep a copy secret; the passphrase comes from GARDENER_PASSPHRASE,
# --passphrase-env, --passphrase-file, or a prompt
python3 tools/seal_text.py seal gardener.txt gardener.sealed
python3 tools/seal_text.py inspect gardener.sealed
python3 tools/seal_text.py open gardener.sealed recovered.txt
```

| Profile | What it does |
| --- | --- |
| `exact` | hashes the bytes as read |
| `eol` | CRLF / lone CR → LF |
| `trim` | `eol` + strip outer whitespace |
| `lines` | `trim` + strip trailing whitespace per line |
| `collapse` | `lines` + fold all whitespace runs to one space |

Always quote a digest together with its profile, e.g. `sha256/collapse`. Neither
tool is a password hasher: `hash_text.py` is for identity, `seal_text.py` is for
confidentiality, and `SECRECY.md` explains the difference.
