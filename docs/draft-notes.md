# Notes on draft-schlyter-dnsop-dnssec-jwk-00

Written while building `dnssec-bind9-jwk`, December 2026, against
draft-schlyter-dnsop-dnssec-jwk-00 ([source at its tag][draft-src],
[datatracker][draft]) and BIND 9's key file format. BIND documents
which files [`dnssec-keygen`][keygen] writes, but not what is in them.
The format is defined only by BIND's source:

- [`lib/dns/dst_parse.c`][dst_parse] reads and writes `.private` files:
  the tags, `Private-key-format`, `Algorithm`, and the timing metadata.
- [`lib/dns/include/dst/dst.h`][dst_h] gives the format version, 1.3.
- `dns_name_tofilenametext()` in [`lib/dns/name.c`][name_c] makes file
  names.
- [`lib/dns/opensslrsa_link.c`][rsa] covers RSA, including the OID
  prefixes for algorithm 254.
- [`lib/dns/opensslmldsa_link.c`][mldsa] stores the ML-DSA-44 seed.

As the draft itself says, the BIND format "has never been formally
specified". These links are to `main` in ISC's GitLab. The tool and
tests were checked against commit 5482dba1eabeae4eb6d84493d6a40705c9aaeb0f
of the GitHub mirror, and against BIND 9.18.39's tools.

## How it was checked

`make test` runs the checks. With BIND 9.18.39's `dnssec-keygen`,
`dnssec-signzone` and `dnssec-verify`, jwcrypto 1.6.3, dnspython 2.9.2
and cryptography 50.0.1, all of them run and pass.

- **All five of the draft's examples, A.1 to A.5, round-trip.** Each
  goes to BIND files and back unchanged, with the DNSKEY, key tag and
  `kid` the draft prints.
- **BIND accepts the draft's keys.** It signs with the four of them it
  supports. BIND 9.18 has no ML-DSA; BIND's current source has it,
  through OpenSSL's ML-DSA.
- **The ML-DSA-44 example is consistent.** cryptography confirms that
  the A.4 seed gives the A.4 public key.
- **BIND's own keys round-trip, for every algorithm it has.** Each goes
  to JWK and back unchanged. BIND signs and verifies with the converted
  keys. RSA and EdDSA signatures match the originals byte for byte.
- **JOSE agrees.** jwcrypto agrees with each `kid` and key pair, and
  BIND's RRSIGs verify with the JWK public keys.

## What the IANA registry asks for, and what fits

These are the algorithms not marked MUST NOT in every column of the
IANA registry, as of its update of 10 August 2026: 5, 7, 8, 10, 13, 14,
15, 16, 17, 18, 23, 253 and 254. All but four are covered.

- **17 (SM2SM3) and 23 (ECC-GOST12).** In code, these are a table line
  each: both are a 64-octet x‖y, and GOST also needs the byte order
  reversed. But neither curve has a JWK name, which is why the draft
  excludes them, and BIND has no key file format for either: it never
  had SM2, and it has dropped GOST. Both ends would have to be
  invented.
- **253 (PRIVATEDNS) and 254 (PRIVATEOID).** These cannot be represented
  under the draft. The real algorithm is named by a prefix inside the
  DNSKEY public key field, a domain name or an OID, and the `dnskey`
  object has no member to carry it. The draft says the public key field
  is "derived from the JWK public key parameters". For these
  algorithms it cannot be. BIND's current source signs with 254, for
  RSA/SHA-256 and RSA/SHA-512 behind their OIDs, so real keys of this
  kind exist. A `dnskey` member holding the prefix would fix it, and
  would add about six lines to the tool.

## Gaps and ambiguities

1. **An owner name can be spelled more than one way.** The draft asks
   for `\DDD` escapes for ".", "\" "and other special characters", but
   never lists the others, and says nothing about case. BIND writes
   `ex\.ample.com.`, which does not conform. `dnssec-bind9-jwk`
   rewrites names with `\DDD` for anything outside printable ASCII and
   for `. \ " ( ) ; @ $`, its reading of RFC 1035 section 5.1. Two
   producers can still differ. The fix is a canonical form, or a rule
   that names are compared in wire form.
2. **Checking the key pair needs cryptography.** Consumers MUST verify
   that the private key matches the public one. For ECDSA, EdDSA and
   ML-DSA that takes elliptic-curve or lattice arithmetic, which a
   format converter does not have. `dnssec-bind9-jwk` checks the key
   type, the curve or parameter set, the lengths, the protocol and the
   key tag, but not the key pair. Either converters do not conform, or
   the check belongs to whoever uses the key.
3. **A round trip loses BIND's metadata.** Timing metadata is out of
   scope, so BIND to JWK and back drops `Created`, `Publish`,
   `Activate` and the rest, and any KASP `.state` file. The TTL is not
   carried either. The draft could say plainly that a round trip
   through JWK does not keep them.
4. **There is no `alg` table.** `alg` "MUST be consistent with the
   DNSSEC algorithm", but nothing maps one to the other. For Ed25519,
   `EdDSA` and the fully specified `Ed25519` (RFC 9864) could both
   claim to be consistent.
5. **JOSE libraries carry `dnskey` without checking it.** jwcrypto
   passes the `dnskey` member through import and export without
   complaint. So a generic JOSE tool will pass on a key whose `dnskey`
   disagrees with the key material. `keytag` is the only cross-check
   that travels with the key, which argues for making it more than a
   SHOULD.
6. **Private algorithms 253 and 254 cannot be represented.** See above.
   Of all these gaps, only this one blocks keys that BIND can already
   make.

What the draft gets right: all five examples are consistent, BIND
accepts every key it can handle, and a converter fits in an e-mail.

[draft]: https://datatracker.ietf.org/doc/draft-schlyter-dnsop-dnssec-jwk/
[draft-src]: https://github.com/jschlyter/draft-schlyter-dnsop-dnssec-jwk/blob/draft-schlyter-dnsop-dnssec-jwk-00/draft-schlyter-dnsop-dnssec-jwk.md
[keygen]: https://bind9.readthedocs.io/en/latest/manpages.html#dnssec-keygen-dnssec-key-generation-tool
[dst_parse]: https://gitlab.isc.org/isc-projects/bind9/-/blob/main/lib/dns/dst_parse.c
[dst_h]: https://gitlab.isc.org/isc-projects/bind9/-/blob/main/lib/dns/include/dst/dst.h
[name_c]: https://gitlab.isc.org/isc-projects/bind9/-/blob/main/lib/dns/name.c
[rsa]: https://gitlab.isc.org/isc-projects/bind9/-/blob/main/lib/dns/opensslrsa_link.c
[mldsa]: https://gitlab.isc.org/isc-projects/bind9/-/blob/main/lib/dns/opensslmldsa_link.c
