# dnssec-bind9-jwk

`dnssec-bind9-jwk` converts DNSSEC keys, public and private, between
the key files that BIND 9's `dnssec-keygen` writes and JSON Web Keys
(JWK), as [draft-schlyter-dnsop-dnssec-jwk-00][draft] describes. It is
one Python 3 script, about 115 lines without its licence header, using
only the standard library. It is short enough to paste into an e-mail,
and that is the point: it shows how little the draft asks of an
implementation, and where the draft leaves room for doubt.

## From BIND to JWK

Give it the name of a pair of BIND key files, with or without `.key` or
`.private` on the end, and it prints the JWK:

    $ dnssec-keygen -a ED25519 example.com
    Kexample.com.+015+47320
    $ umask 077
    $ dnssec-bind9-jwk Kexample.com.+015+47320 >k.jwk
    $ cat k.jwk
    {
      "kid": "-NKvhUXgxkbf_B9B02OcJkxV3rUy1h2MorCU-vfAI_k",
      "crv": "Ed25519",
      "kty": "OKP",
      "x": "qBkwOxZRv0-rPMaqkz4fE6noAYX8Bphj5KShnKWDdv0",
      "d": "nstvbjp49EZAc6naP-6yOz-2hpJsPCCgsvp2OVLDlMs",
      "dnskey": {
        "name": "example.com.",
        "flags": 256,
        "protocol": 3,
        "algorithm": 15,
        "keytag": 47320
      }
    }

(This key was made for this page. Don't use it.)

`kid` is the key's RFC 7638 thumbprint, as the draft recommends. The
private key, `d`, is there because `Kexample.com.+015+47320.private`
is, which is why the example sets `umask 077` first. With only the
`.key` file, the JWK holds the public key alone.

## From JWK to BIND

Give it a JWK and it writes the pair of key files in the current
directory, named as BIND names them, and prints their name:

    $ cd elsewhere
    $ dnssec-bind9-jwk ../k.jwk
    Kexample.com.+015+47320
    $ cat Kexample.com.+015+47320.key Kexample.com.+015+47320.private
    example.com. IN DNSKEY 256 3 15 qBkwOxZRv0+rPMaqkz4fE6noAYX8Bphj5KShnKWDdv0=
    Private-key-format: v1.3
    Algorithm: 15
    PrivateKey: nstvbjp49EZAc6naP+6yOz+2hpJsPCCgsvp2OVLDlMs=

The `.private` file is created with mode 0600. Neither file is ever
overwritten: if one is already there, nothing is written.
BIND signs with the result as it would with its own key files.

Before writing anything, it checks what it can without doing any
cryptography: that the key type, curve or parameter set and length
match the DNSSEC algorithm, that the protocol is 3, that an RSA private
key has all its parameters and no `oth`, that base64url is base64url,
and that the key tag is the key's. A JWK whose `dnskey` has
been changed without its key tag being changed too is refused:

    $ dnssec-bind9-jwk ksk.jwk
    inconsistent key

## Owner names

The draft asks for owner names in presentation format with `\DDD`
escapes for `.`, `\` and other special characters. BIND writes `\.`,
so names are rewritten on the way to JWK. File names follow BIND's own
rules, so a key can go out and come back without being renamed:

    $ dnssec-keygen -q -a ECDSAP256SHA256 'ex\.ample.com'
    Kex%2Eample.com.+013+11852
    $ dnssec-bind9-jwk Kex%2Eample.com.+013+11852 | grep name
        "name": "ex\\046ample.com.",

## Algorithms

| Number | Mnemonic                | JWK |
|-------:|-------------------------|-----|
| 5, 7   | RSASHA1, NSEC3RSASHA1   | `kty` RSA |
| 8, 10  | RSASHA256, RSASHA512    | `kty` RSA |
| 13     | ECDSAP256SHA256         | `kty` EC, `crv` P-256 |
| 14     | ECDSAP384SHA384         | `kty` EC, `crv` P-384 |
| 15     | ED25519                 | `kty` OKP, `crv` Ed25519 |
| 16     | ED448                   | `kty` OKP, `crv` Ed448 |
| 18     | MLDSA44                 | `kty` AKP, `alg` ML-DSA-44 |

These are all the algorithms in the IANA registry that are not "MUST
NOT" everywhere, except SM2SM3 (17), ECC-GOST12 (23), PRIVATEDNS (253)
and PRIVATEOID (254). The first two have no JWK curve names and no BIND
key format, and the draft has no way to carry the last two.
[docs/draft-notes.md](docs/draft-notes.md) says more.

## What is lost

Key timing metadata (`Created`, `Publish`, `Activate` and the rest) is
out of the draft's scope, so it does not survive a trip through JWK.
Neither does the TTL of the DNSKEY record, if the `.key` file has one.

## Installing

It needs Python 3 and nothing else (tested with 3.12 and 3.13):

    make install            # into /usr/local/bin and /usr/local/man/man1

or copy `dnssec-bind9-jwk` anywhere on your PATH. The manual page is
[dnssec-bind9-jwk.1](dnssec-bind9-jwk.1).

## Tests

    make test

The tests run under any POSIX sh and print TAP. The first part needs
only Python: the five example keys in the draft's appendix A, each
converted to BIND files and back again; keys and files that must be
refused with a message, not a Python traceback; and a few hundred
randomly mutated JWKs and `.key` files, each of which must be converted
or refused cleanly (set `FUZZ_SEED` to repeat a run, `FUZZ_COUNT` for
more).
The rest runs where it can, and says it was skipped where it cannot:

- with BIND 9's `dnssec-keygen`, `dnssec-signzone` and `dnssec-verify`,
  keys of every algorithm the installed BIND has go to JWK and back.
  BIND signs a zone with each one and verifies it. For RSA and EdDSA
  the signatures match, byte for byte, those made with the original
  key. BIND also signs with the draft's private keys.
- with the Python modules `jwcrypto`, `dnspython` and `cryptography`,
  a JOSE library checks each JWK's `kid` and key pair and verifies a
  JWS. BIND's own RRSIGs are verified with the JWK public keys. ML-DSA
  seeds are checked against their public keys.

On Debian or Ubuntu, `apt install bind9-utils` and `pip install
jwcrypto dnspython cryptography` give the lot.

## Sources

- The draft: [its source, at the -00 tag][draft-src], and
  [on the datatracker][draft].
- BIND's key files have no specification. The
  [`dnssec-keygen` manual page][keygen] says what files it writes, but
  not what is in them. The format is defined by BIND's source:
  [`lib/dns/dst_parse.c`][dst_parse] reads and writes `.private` files,
  [`include/dst/dst.h`][dst_h] gives the format version (1.3),
  `dns_name_tofilenametext()` in [`lib/dns/name.c`][name_c] makes the
  file names, and each algorithm's `*_link.c` decides what its private
  key fields hold: [`opensslmldsa_link.c`][mldsa] stores the ML-DSA-44
  seed, for example.

[draft]: https://datatracker.ietf.org/doc/draft-schlyter-dnsop-dnssec-jwk/
[draft-src]: https://github.com/jschlyter/draft-schlyter-dnsop-dnssec-jwk/blob/draft-schlyter-dnsop-dnssec-jwk-00/draft-schlyter-dnsop-dnssec-jwk.md
[keygen]: https://bind9.readthedocs.io/en/latest/manpages.html#dnssec-keygen-dnssec-key-generation-tool
[dst_parse]: https://gitlab.isc.org/isc-projects/bind9/-/blob/main/lib/dns/dst_parse.c
[dst_h]: https://gitlab.isc.org/isc-projects/bind9/-/blob/main/lib/dns/include/dst/dst.h
[name_c]: https://gitlab.isc.org/isc-projects/bind9/-/blob/main/lib/dns/name.c
[mldsa]: https://gitlab.isc.org/isc-projects/bind9/-/blob/main/lib/dns/opensslmldsa_link.c

## Problems and suggestions

Open an [issue](https://github.com/strandkip/dnssec-bind9-jwk/issues)
or a pull request, or send e-mail to jabley@strandkip.nl.

## Licence

ISC; see [LICENCE](LICENCE). The code was written mostly with an AI
model. It is not settled whether copyright applies to such code. Where
it does, these are the terms, and where it does not, nothing restricts
its use: the end of LICENCE says so.

The example keys in [tests/draft](tests/draft/) are copied from the
draft's appendix A; see [tests/draft/README.md](tests/draft/README.md).
