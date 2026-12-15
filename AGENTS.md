# dnssec-bind9-jwk: context for agents

Read the [Strandkip conventions](https://github.com/strandkip/conventions)
first. This file covers what is specific to dnssec-bind9-jwk.

## What it is for

A converter between BIND 9's DNSSEC key files and JWK, as
draft-schlyter-dnsop-dnssec-jwk-00 has it. It exists to make a point
on a mailing list: the draft is simple enough that the whole
conversion fits in an e-mail. So the script stays short, readable and
standard library only. A change that makes it longer has to earn its
lines. The maintainer works on DNS for a living, so the DNS has to be
exactly right.

## Layout

- `dnssec-bind9-jwk`: the script, Python 3, standard library only.
- `dnssec-bind9-jwk.1`: the manual, mdoc.
- `tests/run-tests.sh`: the tests, POSIX sh, TAP. Its first part needs
  only Python. The BIND part runs if `dnssec-keygen`, `dnssec-signzone`
  and `dnssec-verify` are installed, and the library part if jwcrypto,
  dnspython and cryptography are. Each says it was skipped otherwise.
- `tests/libcheck.py`: the library part.
- `tests/fuzz.py`: mutated JWKs and `.key` files, each of which must be
  converted or refused with exit status 1 and a message. Decision
  0007's ASan and UBSan are for C; for Python, a traceback is the
  crash this looks for.
- `tests/draft/`: the draft's appendix A keys, from its
  `draft-schlyter-dnsop-dnssec-jwk-00` tag. They are IETF text, not
  under LICENCE (see the README there). Do not edit them. If the draft
  moves on, add the new revision's keys beside them.
- `docs/draft-notes.md`: what was learnt about the draft, for the
  mailing list.

## Things to know

- BIND's key file format has no specification. Its source is the
  definition: `lib/dns/dst_parse.c`, `include/dst/dst.h`,
  `dns_name_tofilenametext()` in `name.c`, and each algorithm's
  `*_link.c`. Read them, not memory. `docs/draft-notes.md` links them.
- BIND reads the number after `Algorithm:` and ignores the rest of the
  line, so the tool writes no mnemonic. It writes no timing metadata
  either, since JWK has none to give it.
- The `.key` file's base64 may be split across several tokens.
- File names follow `dns_name_tofilenametext()`: letters lower-cased,
  digits, `-` and `_` kept, any other octet as `%XX`. JWK names use
  `\DDD` for `.`, `\`, `"`, `(`, `)`, `;`, `@`, `$` and anything that
  is not printable ASCII. BIND writes `\.`, which the draft does not
  allow.
- ML-DSA-44's private key, in BIND and in JWK alike, is the 32-octet
  seed. The BIND available on Ubuntu 24.04 (9.18) has no ML-DSA, so
  only cryptography's ML-DSA tests it here.
- The tool checks everything it can without cryptography, but not that
  the private key is the public key's pair; the draft asks consumers
  to. Leave it so unless the maintainer decides otherwise: it would
  mean a dependency or a great many lines.
- Bad input is refused with a message on standard error and exit
  status 1, never a traceback: the entry point turns any exception into
  a message, and `refuses` in the tests checks for that. Decode and
  check everything before writing any file.
- Python's base64 decoders skip characters outside the alphabet, so
  `unb64u` checks the alphabet itself.
- When adding tests, break the script on purpose and check that they
  notice.

## Building and testing

    make test    # and: dash, bash --posix and joksh tests/run-tests.sh
    make lint    # mandoc and shellcheck

CI (`.github/workflows/test.yml`) runs the tests with and without the
Python modules, under sh, dash, bash --posix and joksh, with Ubuntu's
BIND tools.

GitHub has no hosted OpenBSD runners, so OpenBSD is tested by hand, in
the maintainer's OpenBSD test VM, before a release and after any change
to the tests' shell or to how the BIND tools are driven. On 15 December
2026, OpenBSD 8.0 arm64 with its python 3.14.7, isc-bind 9.20.29,
py3-cryptography 49.0.0 and py3-dnspython 2.8.0 passed `make test`
with OpenBSD's make and /bin/sh, and a run with `FUZZ_SEED=7`. Four
tests were skipped: that BIND makes no Ed448 or ML-DSA-44 keys
(probably LibreSSL, not confirmed), and jwcrypto is not packaged, so
the library part did not run there.

## Review

`.github/workflows/review.yml` has Lumo review each pull request once,
when it is opened or marked ready, as strandkip/conventions decision
0011 describes. Check each finding against the code and answer it by
number before changing anything; add the label `review` to ask again.
Once every finding is answered, add the label `answered`: Lumo then
checks the answers against the code, once, and labels the pull
request `consensus` or `no-consensus` (decision 0012).
