# SECRECY — what a hash hides, and what actually keeps a text secret

Short version: **a SHA-256 digest cannot be decrypted, now or under a quantum
computer.** If you want the text to stay secret *and* be recoverable later, you
need encryption held together with a key you control. This document lays out the
reasoning and the practical options.

## 1. Quantum computers do not break SHA-256

Two different quantum algorithms get conflated in most discussions:

| Algorithm | Breaks | Effect on SHA-256 |
| --- | --- | --- |
| **Shor** | RSA, ECC, Diffie–Hellman, DSA (public-key crypto) | **None.** It solves factoring and discrete logs; hashes have no such structure. |
| **Grover** | Symmetric search: preimage of a hash, brute force of a key | **Quadratic speedup only.** Preimage work drops from 2²⁵⁶ to 2¹²⁸. |

2¹²⁸ operations is not "eventually reachable":

- 10¹⁸ hashes/second (a large, hypothetical dedicated machine) for 10²¹ years
- the universe is ~1.4×10¹⁰ years old — so it is ~10¹¹ times the age of the
  universe, and there is no known algorithmic shortcut
- to put it in perspective, 2¹²⁸ ≈ 3.4×10³⁸; there are ~10⁸⁰ atoms in the
  observable universe, but you cannot run one hash per atom per second for long
  enough to matter

So "wait for quantum computers and the hash becomes reversible" is a
misconception. A published digest is **permanently one-way**. A sealed file is
what gives you a way back.

## 2. A digest is a commitment, not a lock

A digest answers *"is this the same text?"* — it cannot answer *"what was the
text?"*, not even with the key, because there is no key and no ciphertext. If you
throw the plaintext away and keep only the hash, the text is gone forever. There
is no recovery path, and no future technology changes that.

That has a practical consequence for this repository: **the plaintext is not kept
here.** `FINGERPRINT.md` publishes digests so anyone holding a copy can verify it;
`tools/seal_text.py` is how you keep a recoverable copy.

## 3. Three different goals, three different tools

| Goal | Use | Reversible by | Notes |
| --- | --- | --- | --- |
| Prove you had a text, reveal it later | publish `sha256` (commitment) | nobody, until you reveal the text | simplest; text must be stored elsewhere |
| Keep the text confidential, recover with a passphrase | `tools/seal_text.py` (scrypt + ChaCha20-Poly1305) | whoever holds the passphrase | recommended for long-term storage |
| Prove you had a text without letting a guesser confirm candidates | `seal_text.py` + publish only `sha256(sealed file)` | nobody | hides even the plaintext digest |

Never do: hash a secret and call it encrypted. A digest of a guessable string
(a name, a date, a short phrase) is recoverable by dictionary attack in seconds —
not because SHA-256 is weak, but because the set of candidates is small.

## 4. How `seal_text.py` protects the text

```
passphrase ──scrypt(N=32768, r=8, p=1, 16-byte salt)──> 32-byte key
plaintext ──ChaCha20-Poly1305(key, 12-byte nonce, header as AAD)──> ciphertext + 16-byte tag
```

- **scrypt** is memory-hard, so each passphrase guess costs real memory and time
  (roughly 50–100 ms at the defaults) instead of being a fast hash of the
  password. GPUs and ASICs lose most of their advantage.
- **ChaCha20-Poly1305** is authenticated encryption: a wrong passphrase or a
  modified file fails closed with `authentication failed`, never with garbage
  output.
- The **header** (format, version, KDF parameters, nonce) is authenticated as
  associated data, and the salt/nonce are fresh per seal, so two seals of the
  same text produce unrelated files.
- The **plaintext digest is opt-in** (`--plaintext-digest`, off by default).
  Storing `sha256(plaintext)` inside the file would let anyone holding a
  candidate confirm it without the passphrase — fine to publish deliberately,
  bad as a default.
- **Grover-resistant:** a 256-bit key keeps ~128-bit security, same argument as
  §1.

What it does not protect against: a compromised machine, a keylogger, a
passphrase reused from another site, a weak passphrase, or losing the sealed
file. **There is no recovery mechanism.** If both the passphrase and the sealed
file are lost, the text is lost.

Passphrase guidance: use 5+ random words (diceware-style) or a generated
40+ character string, store it in a password manager, and keep one offline copy.
Do not put it in the repository, a CI variable, or a commit message.

## 5. "Unseal only in the future" — time-lock options

If the goal is genuinely *"nobody, including me, can read this until date X"*,
encryption plus a passphrase you keep does not achieve it (you can always read
it). The established approaches:

1. **Puzzle-based time-lock encryption** (Rivest–Shamir–Wagner): encrypt to a
   sequential-computation puzzle; publishing the sealed file lets anyone solve
   it, but only by doing ~T sequential squarings. No trusted party, but the
   cost is real compute and the "time" is machine-dependent.
2. **Trusted timestamp / notary service** holding the key until a date — requires
   trusting a third party.
3. **Verifiable delay function (VDF)** commitments — the modern version of (1):
   mostly research-grade tooling; useful for *proofs* that time passed, and used
   in some blockchain designs.
4. **Threshold/social escrow** — split the key (Shamir) among several people who
   release shares later. Trust moves to those people.

None of these are "wait for quantum computers": quantum hardware does not help
you open a time-lock, and it does not open a hash. If a genuine time-lock is
what you want, say so explicitly — it is a different construction from both a
digest and a sealed file.

## 6. Handling rules for this repository

- Assume anything ever pushed to a public remote is public. `git rm` plus a new
  commit leaves the old blob reachable through history; rewriting history is
  best-effort because clones, forks, and caches may already hold it.
- Publish **digests**, never plaintext, and never sealed files whose passphrase
  is weak.
- State the normalization profile next to every digest (`sha256/exact`,
  `sha256/collapse`) — see `FINGERPRINT.md` — so verification is reproducible.
- Keep the passphrase out of git: environment variable, file outside the repo,
  or an interactive prompt.
- Rotate/re-seal with a fresh passphrase if you suspect exposure; re-sealing is
  cheap (`seal_text.py open` then `seal` with the new passphrase).

### History rewrite log

**2026-12-14** — the branch `arena/8890eb78-gardener` was rewritten to drop a
commit that had added the narrative as `texts/gardener-en.txt` (2,220 bytes,
sha256 `7ec2e4fb…`). Squashed to a single commit on top of `1dce95c` and force
pushed; local reflogs were expired and `git gc --prune=now` was run, so the blob
is gone from this clone.

Two caveats worth recording rather than glossing over:

1. **GitHub still served the blob at the time of writing.** The branch no longer
   references the old commit, but its objects linger server-side until GitHub
   garbage-collects them. Check with:
   `gh api "repos/kantarin/gardener/contents/texts/gardener-en.txt?ref=<old-sha>"`
   — a `size` field means it is still fetchable; `404` means it is gone.
2. **The text was already public**, and its digest and byte length were quoted in
   this repository (`FINGERPRINT.md`) and in conversation. Treat it as disclosed
   and never as a secret again. A rewrite limits future spread; it does not undo
   past exposure (clones, forks, caches, archives, search engines).

The general rule stands: **do not commit plaintext you intend to keep secret.**
Seal it first, and let the repository hold only digests.
