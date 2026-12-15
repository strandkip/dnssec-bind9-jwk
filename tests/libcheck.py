#!/usr/bin/env python3
#
# Copyright (c) 2026 Joe Abley
#
# Permission to use, copy, modify, and distribute this software for any
# purpose with or without fee is hereby granted, provided that the above
# copyright notice and this permission notice appear in all copies.
#
# THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
# WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
# MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
# ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
# WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
# ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
# OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
#
# Where any part of this software is not protected by copyright, the
# author claims no rights in it, and anyone may use, copy, modify and
# distribute it for any purpose without restriction. The disclaimer
# above applies to it too.
#

# Checks the JWKs that run-tests.sh made with libraries that know the
# cryptography: jwcrypto, a JOSE library, for the kid, the key pair and
# a JWS; dnspython and cryptography to verify BIND's own RRSIGs with the
# JWK public keys; and cryptography's ML-DSA for algorithm 18, which
# jwcrypto does not know.  Prints "ok", "not ok" or "skip" lines for
# run-tests.sh to number.
#
#   python3 tests/libcheck.py PROGRAM TMPDIR

import glob, json, os, subprocess, sys
import dns.dnssec, dns.name, dns.rdataclass, dns.rdatatype, dns.zone
from jwcrypto import jwk, jws
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding
from cryptography.hazmat.primitives.asymmetric.utils import \
    encode_dss_signature

prog, tmp = sys.argv[1:3]
HASH = {5: hashes.SHA1, 8: hashes.SHA256, 10: hashes.SHA512,
        13: hashes.SHA256, 14: hashes.SHA384}
JWSALG = {'RSA': 'RS256', 'P-256': 'ES256', 'P-384': 'ES384',
          'Ed25519': 'EdDSA', 'Ed448': 'EdDSA'}
PRIVATE = ('d', 'p', 'q', 'dp', 'dq', 'qi', 'priv')


def run(cwd, arg):
    return subprocess.run([sys.executable, '-I', prog, arg], cwd=cwd,
                          capture_output=True, text=True,
                          check=True).stdout


def jose(f, signed):
    j = json.load(open(f))
    alg = j['dnskey']['algorithm']
    k = jwk.JWK(**j)
    assert k.thumbprint() == j['kid'], 'kid is not the RFC 7638 thumbprint'
    pub = jwk.JWK(**{m: v for m, v in j.items() if m not in PRIVATE})
    derived = jwk.JWK.from_pyca(k.get_op_key('sign').public_key())
    assert derived.thumbprint() == j['kid'], 'private key is not the pair'
    a = JWSALG[j.get('crv', 'RSA')]
    s = jws.JWS(b'payload')
    s.add_signature(k, alg=a, protected={'alg': a})
    v = jws.JWS()
    v.deserialize(s.serialize())
    v.verify(pub)
    if signed is None:
        return
    z = dns.zone.from_file(signed, origin=j['dnskey']['name'],
                           relativize=False)
    node = z[z.origin]
    soa = node.get_rdataset(dns.rdataclass.IN, dns.rdatatype.SOA)
    sig = node.get_rdataset(dns.rdataclass.IN, dns.rdatatype.RRSIG,
                            dns.rdatatype.SOA)[0]
    data = dns.dnssec._make_rrsig_signature_data((z.origin, soa), sig)
    key = pub.get_op_key('verify')
    if alg in (5, 8, 10):
        key.verify(sig.signature, data, padding.PKCS1v15(), HASH[alg]())
    elif alg in (13, 14):
        n = len(sig.signature) // 2
        r = int.from_bytes(sig.signature[:n], 'big')
        s = int.from_bytes(sig.signature[n:], 'big')
        key.verify(encode_dss_signature(r, s), data, ec.ECDSA(HASH[alg]()))
    else:
        key.verify(sig.signature, data)


for f in sorted(glob.glob(os.path.join(tmp, 'bind', 'c', '*.jwk'))):
    base = os.path.basename(f)[:-4]
    if '+018+' in base:
        continue
    signed = os.path.join(tmp, 'bind', 'a', base + '.signed')
    try:
        jose(f, signed if os.path.exists(signed) else None)
        print('ok %s: jwcrypto agrees on kid and key pair, a JWS verifies,'
              ' and so does BIND\'s RRSIG with the JWK key' % base)
    except Exception as e:
        print('not ok %s: %r' % (base, e))

for f in sorted(glob.glob(os.path.join(tmp, 'draft', '*', 'back.jwk'))):
    name = os.path.basename(os.path.dirname(f))
    if json.load(open(f))['kty'] == 'AKP':
        continue
    try:
        jose(f, None)
        print('ok %s: jwcrypto agrees on kid and key pair' % name)
    except Exception as e:
        print('not ok %s: %r' % (name, e))

try:
    from cryptography.hazmat.primitives.asymmetric import mldsa
    mldsa.MLDSA44PrivateKey.from_seed_bytes(bytes(32))
except Exception:
    print('skip this cryptography has no ML-DSA-44')
    sys.exit(0)

seed = os.urandom(32)
fresh = {'kty': 'AKP', 'alg': 'ML-DSA-44',
         'pub': jwk.base64url_encode(mldsa.MLDSA44PrivateKey.from_seed_bytes(
             seed).public_key().public_bytes_raw()),
         'priv': jwk.base64url_encode(seed),
         'dnskey': {'name': 'example.com.', 'flags': 257, 'protocol': 3,
                    'algorithm': 18}}
draft = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'draft',
                     'A.4-mldsa44.jwk')
for what, j in (('draft A.4', json.load(open(draft))), ('a new key', fresh)):
    d = os.path.join(tmp, 'mldsa-' + what.replace(' ', '-'))
    os.makedirs(d)
    p = os.path.join(d, 'in.jwk')
    json.dump(j, open(p, 'w'))
    try:
        back = json.loads(run(d, run(d, p).strip()))
        k = mldsa.MLDSA44PrivateKey.from_seed_bytes(
            jwk.base64url_decode(back['priv']))
        k.public_key().verify(k.sign(b'payload'), b'payload')
        assert back['pub'] == j['pub'], 'public key changed'
        assert jwk.base64url_decode(back['pub']) == \
            k.public_key().public_bytes_raw(), 'seed does not give pub'
        print('ok ML-DSA-44, %s: through BIND files, the seed still gives'
              ' the public key, and signs' % what)
    except Exception as e:
        print('not ok ML-DSA-44, %s: %r' % (what, e))
