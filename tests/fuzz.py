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

# Throws mutated JWKs and .key files at the program and checks that each
# is either converted or refused with a message: exit status 0 or 1,
# and never a Python traceback.  Standard library only.  Prints "ok" or
# "not ok" lines for run-tests.sh to number.
#
#   python3 tests/fuzz.py PROGRAM TMPDIR [COUNT [SEED]]

import glob, json, os, random, subprocess, sys

prog, tmp = os.path.abspath(sys.argv[1]), sys.argv[2]
count = int(sys.argv[3]) if len(sys.argv) > 3 else 200
seed = int(sys.argv[4]) if len(sys.argv) > 4 else random.randrange(1 << 30)
rnd = random.Random(seed)
here = os.path.dirname(os.path.abspath(__file__))
keys = [json.load(open(f)) for f in sorted(glob.glob(
    os.path.join(here, 'draft', '*.jwk')))]
lines = [open(f).read() for f in sorted(glob.glob(
    os.path.join(here, 'draft', '*.key')))]
JUNK = ['', 'A', '+/', ' ', '\\', '\\999', '\\.', '.', '-1', 'null', '0',
        '=', '\x00', 'é', 'AAAA', '{}', '[]']


def value():
    return rnd.choice([rnd.choice(JUNK), rnd.randrange(-2, 70000), None,
                       [], {}, True, 1.5, 'A' * rnd.randrange(200)])


def mutate_jwk(j):
    j = json.loads(json.dumps(j))
    for _ in range(rnd.randrange(1, 4)):
        o = j['dnskey'] if rnd.random() < 0.5 and \
            isinstance(j.get('dnskey'), dict) else j
        if not o:
            break
        m = rnd.choice(list(o))
        r = rnd.random()
        if r < 0.3:
            del o[m]
        elif r < 0.6 and isinstance(o[m], str) and o[m]:
            i = rnd.randrange(len(o[m]))
            o[m] = o[m][:i] + rnd.choice(JUNK) + o[m][i + rnd.randrange(3):]
        else:
            o[m] = value()
    return json.dumps(j)


def mutate_key(text):
    for _ in range(rnd.randrange(1, 4)):
        i = rnd.randrange(len(text) + 1)
        text = text[:i] + rnd.choice(JUNK + [' ', '\n', ';']) + \
            text[i + rnd.randrange(4):]
    return text


failures = 0
for i in range(count):
    d = os.path.join(tmp, 'fuzz', str(i))
    os.makedirs(d)
    if i % 2:
        arg = 'k.jwk'
        open(os.path.join(d, arg), 'w').write(mutate_jwk(rnd.choice(keys)))
    else:
        arg = 'Kfuzz.+000+00000'
        open(os.path.join(d, arg + '.key'), 'w').write(
            mutate_key(rnd.choice(lines)))
    p = subprocess.run([sys.executable, '-I', prog, arg], cwd=d,
                       capture_output=True, text=True)
    if p.returncode not in (0, 1) or 'Traceback' in p.stderr:
        failures += 1
        if failures <= 5:
            print('not ok fuzz case %d, seed %d: exit %d: %s' % (
                i, seed, p.returncode, p.stderr.strip()[-300:].replace('\n', ' | ')))
if not failures:
    print('ok %d mutated JWKs and .key files are converted or refused,'
          ' seed %d' % (count, seed))
