# Gardener — published fingerprints

> **The plaintext is no longer stored in this repository.** These are the
> digests of a 2,220-byte UTF-8 (ASCII-only) text with LF line endings, one
> trailing newline, and no trailing spaces. Holders of the text can verify it
> against these values; nobody can recover the text from them. See
> [`SECRECY.md`](SECRECY.md) for what that does and does not protect.

## Canonical SHA-256 (`exact` profile — hash the file bytes as they stood)

```
7ec2e4fbdd986be34b4efcd50cf43d1302b10fe4455c862f0da3f9daa3f46ad4
```

This is the value to quote when the text is taken from this repository, because
git already guarantees the bytes. Verify a copy you hold with:

```sh
python3 tools/hash_text.py path/to/gardener.txt
# or without the repo's tooling:
sha256sum path/to/gardener.txt
```

## Transport-safe SHA-256 (`collapse` profile)

When the text has to travel through chat, email, or a ticket system, line
endings, blank lines, and stray spaces get rewritten and the `exact` digest
stops matching. The `collapse` profile removes that whole class of drift — it
converts CRLF to LF, trims the text, strips trailing spaces per line, and folds
every whitespace run to a single space (2,207 bytes of input):

```
b7926845cbb1f54b9e214d6fed0cfbacb97a137d5485b0b17d5cd5eea0b61cd1
```

Both profiles produce the same digest for this file except for the leading and
trailing whitespace handling, so always state which profile a digest came from.
The convention used here is `sha256/collapse` or `sha256/exact`.

## Table of digests for this text

| Profile | Input bytes | SHA-256 |
| --- | ---: | --- |
| `exact` | 2220 | `7ec2e4fbdd986be34b4efcd50cf43d1302b10fe4455c862f0da3f9daa3f46ad4` |
| `eol` | 2220 | `7ec2e4fbdd986be34b4efcd50cf43d1302b10fe4455c862f0da3f9daa3f46ad4` |
| `trim` | 2219 | `88deadeccf72d48951b2abc01050be3f2ae9bbc33f9e15819df9b18f3794f573` |
| `lines` | 2219 | `88deadeccf72d48951b2abc01050be3f2ae9bbc33f9e15819df9b18f3794f573` |
| `collapse` | 2207 | `b7926845cbb1f54b9e214d6fed0cfbacb97a137d5485b0b17d5cd5eea0b61cd1` |

SHA-512/collapse: `83aab7fd592b90861e3d3e493a0e47521ad5320495979038634dfef44977767a59f6c7e958e28e392f747e7e1312eeaf93dcc810be6522b76067df6b9d7404c6`

Regenerate the whole table for any copy you hold with:

```sh
python3 tools/hash_text.py --all-profiles path/to/gardener.txt
```

## Handling rules

- The text is canonical **as bytes**. Do not re-type it, re-flow it, or paste it
  through a word processor before hashing; copy the file.
- The document is not kept here. If you need a recoverable copy, keep a
  passphrase-sealed version somewhere private (see `tools/seal_text.py`) — a
  digest is a commitment, not a backup.
- Typographic quotes are not equivalent to ASCII quotes. `--ascii-quotes` folds
  `“ ” ‘ ’ – — …` to ASCII, and is a no-op on the current text (which is already
  ASCII) — it exists to rescue copies that were mangled on the way in.
- Changing a single byte — one space, one newline — changes every digest above.
  If the text ever needs to change, treat it as a new revision with a new
  fingerprint rather than silently editing the canonical document.
  Since the text is not in this repository, treat any copy on disk as the
  authoritative source and hash it before and after any edit.
- These digests are for **identity and tamper-evidence**, not for secrecy or
  password storage. SHA-256 is not a KDF and not encryption; never hash a secret
  and call it protected.

## Verifying a copy you received

```sh
python3 tools/hash_text.py received.txt --all-profiles
```

Compare the `exact` line first. If only `exact` differs and `collapse` matches,
the content is intact and something touched the whitespace or line endings. If
`collapse` also differs, the wording changed.

## Tests

```sh
python3 -m unittest discover -s tests
```

`tests/test_hash_text.py` exercises the normalizer with synthetic text (CRLF,
extra newlines, curly quotes) rather than the canonical text, because the
canonical text is not in the repository. A digest mismatch against the table
above means the copy you hold is not the canonical one.
