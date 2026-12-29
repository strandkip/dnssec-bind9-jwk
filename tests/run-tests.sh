#!/bin/sh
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

# Tests for dnssec-bind9-jwk, printing TAP.  The first part needs only
# python3: the draft's own example keys, keys and files the tool must
# refuse with a message rather than a traceback, and fuzz.py's mutated
# input (FUZZ_COUNT cases from FUZZ_SEED, if set).  The rest runs where it can, and is skipped where it cannot: BIND 9's
# dnssec-keygen, dnssec-signzone and dnssec-verify for keys made by
# BIND itself, and the Python modules jwcrypto, dnspython and
# cryptography to check the JWKs with a JOSE library.
#
#   sh tests/run-tests.sh [program]

set -u
here=$(cd "$(dirname "$0")" && pwd)
prog=${1:-$here/../dnssec-bind9-jwk}
prog=$(cd "$(dirname "$prog")" && pwd)/$(basename "$prog")
PYTHON=${PYTHON:-python3}
tmp=$(mktemp -d) || exit 1
trap 'rm -rf "$tmp"' EXIT
trap 'exit 1' HUP INT TERM

n=0
failed=0

ok() {
  n=$((n + 1))
  printf 'ok %d - %s\n' "$n" "$*"
}

notok() {
  n=$((n + 1))
  failed=$((failed + 1))
  printf 'not ok %d - %s\n' "$n" "$*"
}

skip() {
  n=$((n + 1))
  printf 'ok %d # SKIP %s\n' "$n" "$*"
}

# check DESCRIPTION COMMAND...: ok if the command succeeds
check() {
  desc=$1
  shift
  if "$@" >/dev/null 2>&1
  then
    ok "$desc"
  else
    notok "$desc"
  fi
}

# refuses DESCRIPTION COMMAND...: ok if the command fails with a
# message, not a Python traceback
refuses() {
  desc=$1
  shift
  if "$@" >/dev/null 2>"$tmp/stderr"
  then
    notok "$desc"
  elif [ ! -s "$tmp/stderr" ] || grep -q Traceback "$tmp/stderr"
  then
    notok "$desc: no message, or a traceback"
  else
    ok "$desc"
  fi
}

# conv DIR ARG: run the program in DIR
conv() {
  (cd "$1" && "$PYTHON" -I "$prog" "$2")
}

# samejson A B: the two files hold the same JSON value
samejson() {
  "$PYTHON" -I -c 'import json, sys
a, b = (json.load(open(f)) for f in sys.argv[1:])
sys.exit(a != b)' "$1" "$2"
}

# edit IN PYTHON OUT: change the JSON in IN, as j, and write OUT
edit() {
  "$PYTHON" -I -c 'import json, sys
j = json.load(open(sys.argv[1]))
exec(sys.argv[2])
json.dump(j, open(sys.argv[3], "w"))' "$1" "$2" "$3"
}

# samekey A B: the same DNSKEY record, ignoring comments and spacing
samekey() {
  [ "$(grep -v '^;' "$1" | tr -s ' \t' '  ')" = \
    "$(grep -v '^;' "$2" | tr -s ' \t' '  ')" ]
}

# The draft's examples, appendix A: JWK to BIND files and back again.
for v in "$here"/draft/*.jwk
do
  name=$(basename "$v" .jwk)
  case $name in
    A.1-*)
      want=Kexample.com.+008+49458
      ;;

    A.2-*)
      want=Kexample.com.+013+09115
      ;;

    A.3-*)
      want=Kexample.com.+015+63713
      ;;

    A.4-*)
      want=Kexample.com.+018+59828
      ;;

    A.5-*)
      want=Kb%00rken.example.com.+015+17078
      ;;

  esac
  d=$tmp/draft/$name
  mkdir -p "$d"
  got=$(conv "$d" "$v" 2>/dev/null)
  echo "$want" >"$d/base"
  if [ "$got" = "$want" ] && [ -f "$d/$want.key" ]
  then
    ok "$name: BIND file name $want"
  else
    notok "$name: BIND file name '$got', not $want"
    continue
  fi
  check "$name: DNSKEY as in the draft" samekey "$d/$want.key" "${v%.jwk}.key"
  case $(ls -l "$d/$want.private") in
    -rw-------*)
      ok "$name: private key file is mode 0600"
      ;;

    *)
      notok "$name: private key file is mode 0600"
      ;;

  esac
  conv "$d" "$want" >"$d/back.jwk" 2>/dev/null
  check "$name: back to the same JWK, kid and key tag" samejson "$d/back.jwk" "$v"
  refuses "$name: an existing private key file is not overwritten" conv "$d" "$v"
done

# Keys that must be refused, and other cases, made from the draft's
# Ed25519 and RSA keys.
d=$tmp/cases
mkdir -p "$d"
ed=$here/draft/A.3-ed25519.jwk
rsa=$here/draft/A.1-rsasha256.jwk
edit "$ed" 'j["dnskey"]["keytag"] += 1' "$d/tag.jwk"
refuses "wrong key tag" conv "$d" tag.jwk
edit "$ed" 'j["dnskey"]["protocol"] = 2' "$d/proto.jwk"
refuses "protocol other than 3" conv "$d" proto.jwk
edit "$ed" 'j["crv"] = "Ed448"; del j["dnskey"]["keytag"]' "$d/crv.jwk"
refuses "curve that does not match the algorithm" conv "$d" crv.jwk
edit "$ed" 'j["dnskey"]["algorithm"] = 13; del j["dnskey"]["keytag"]' \
  "$d/kty.jwk"
refuses "key type that does not match the algorithm" conv "$d" kty.jwk
edit "$ed" 'j["x"] = j["x"][:-2]; del j["dnskey"]["keytag"]' "$d/short.jwk"
refuses "public key of the wrong length" conv "$d" short.jwk
edit "$ed" 'j["dnskey"]["algorithm"] = 12; del j["dnskey"]["keytag"]' \
  "$d/gost.jwk"
refuses "algorithm with no JWK form" conv "$d" gost.jwk
edit "$rsa" 'j["oth"] = []; del j["dnskey"]["keytag"]' "$d/oth.jwk"
refuses "RSA key with oth" conv "$d" oth.jwk
edit "$rsa" 'for m in ("p", "q", "dp", "dq", "qi"): del j[m]' "$d/donly.jwk"
refuses "RSA private key with d alone" conv "$d" donly.jwk
check "and it says the key is inconsistent" grep -q 'inconsistent key' \
  "$tmp/stderr"
edit "$ed" 'j["x"] = j["x"][:10] + "+" + j["x"][11:]; del j["dnskey"]["keytag"]' \
  "$d/plus.jwk"
refuses "base64 rather than base64url" conv "$d" plus.jwk
edit "$ed" 'j["d"] = j["d"][:10] + "    " + j["d"][10:]' "$d/space.jwk"
refuses "white space in base64url" conv "$d" space.jwk
edit "$ed" 'j["dnskey"]["name"] = "b\\256d.example."' "$d/octet.jwk"
refuses "name with an escape that is not an octet" conv "$d" octet.jwk
echo '{"kty": "OKP"' >"$d/json.jwk"
refuses "not JSON" conv "$d" json.jwk
edit "$ed" 'del j["dnskey"]' "$d/nodnskey.jwk"
refuses "no dnskey member" conv "$d" nodnskey.jwk
refuses "no argument" "$PYTHON" -I "$prog"
refuses "no such file" conv "$d" Knone.+015+00000
mkdir "$d/bad"
printf '%s\n' '; no DNSKEY here' >"$d/bad/Knokey.+015+00001.key"
refuses ".key file without a DNSKEY record" conv "$d/bad" Knokey.+015+00001
printf '%s\n' 'example.com. IN DNSKEY 256 3 8 AwEA' >"$d/bad/Kshort.+008+00002.key"
refuses ".key file with an RSA key but no modulus" conv "$d/bad" Kshort.+008+00002
printf '%s\n' 'example.com. IN DNSKEY 256 3 8 AA==' >"$d/bad/Kshort.+008+00003.key"
refuses ".key file with an RSA key of one octet" conv "$d/bad" Kshort.+008+00003
printf '%s\n' 'example.com. IN DNSKEY 256 3 13 AAAA' >"$d/bad/Kshort.+013+00004.key"
refuses ".key file with a short ECDSA key" conv "$d/bad" Kshort.+013+00004
mkdir "$d/rsa"
(cd "$d/rsa" && "$PYTHON" -I "$prog" "$rsa") >/dev/null 2>&1
grep -v '^Prime2:' "$d/rsa/Kexample.com.+008+49458.private" >"$d/rsa/p"
mv "$d/rsa/p" "$d/rsa/Kexample.com.+008+49458.private"
refuses ".private file missing a field" conv "$d/rsa" Kexample.com.+008+49458
if ls "$d"/K* >/dev/null 2>&1
then
  notok "refused keys leave no files"
else
  ok "refused keys leave no files"
fi

# Without a key tag, one is computed.
edit "$ed" 'del j["dnskey"]["keytag"]' "$d/notag.jwk"
check "no key tag in the JWK" [ "$(conv "$d" notag.jwk)" = \
  Kexample.com.+015+63713 ]

# A public key alone, both ways.
mkdir "$d/pub"
edit "$ed" 'del j["d"]' "$d/pub/pub.jwk"
conv "$d/pub" pub.jwk >/dev/null 2>&1
check "public JWK gives a .key file" [ -f "$d/pub/Kexample.com.+015+63713.key" ]
check "public JWK gives no .private file" \
  test ! -f "$d/pub/Kexample.com.+015+63713.private"
conv "$d/pub" Kexample.com.+015+63713.key >"$d/pub/back.jwk" 2>/dev/null
check "public .key file gives the public JWK" \
  samejson "$d/pub/back.jwk" "$d/pub/pub.jwk"

# Owner names: BIND writes "\." where the draft wants "\046"; a TTL may
# come before the class; case is kept in the name but not the file name.
mkdir "$d/name"
x=$(awk '{ print $NF }' "$here/draft/A.3-ed25519.key")
printf '%s\n' '; comment' "Ex\\.Ample.com. 3600 IN DNSKEY 256 3 15 $x" \
  >"$d/name/Kex%2Eample.com.+015+63713.key"
conv "$d/name" Kex%2Eample.com.+015+63713 >"$d/name/k.jwk" 2>/dev/null
check "name with \\. becomes \\046, after a TTL" "$PYTHON" -I -c '
import json, sys
sys.exit(json.load(open(sys.argv[1]))["dnskey"]["name"] != "Ex\\046Ample.com.")
' "$d/name/k.jwk"
mkdir "$d/name/out"
check "and its file name is as BIND makes it" \
  [ "$(conv "$d/name/out" ../k.jwk)" = Kex%2Eample.com.+015+63713 ]

# A name in a JWK reaches the .key file escaped, on its one line.
edit "$ed" 'j["dnskey"]["name"] = "a b;\nc$.example."' "$d/name/odd.jwk"
odd=$(conv "$d/name" odd.jwk 2>/dev/null)
check "an odd name is escaped in the .key file" [ "$(cat "$d/name/$odd.key")" = \
  "a\\032b\\059\\010c\\036.example. IN DNSKEY 256 3 15 $x" ]
edit "$ed" 'j["dnskey"]["name"] = ""' "$d/name/none.jwk"
refuses "an empty name" conv "$d/name" none.jwk

# Files already there stay as they are, and nothing is written.
mkdir "$d/there"
echo mine >"$d/there/Kexample.com.+015+63713.key"
refuses "an existing .key file is not overwritten" conv "$d/there" "$ed"
check "and is as it was, alone" [ "$(cat "$d/there"/*)" = mine ]
mv "$d/there/Kexample.com.+015+63713.key" \
  "$d/there/Kexample.com.+015+63713.private"
refuses "nor is a .private file" conv "$d/there" "$ed"
check "and no .key file is left beside it" [ "$(cat "$d/there"/*)" = mine ]

# Keys made by BIND itself: to JWK, back again, and signing with them.
if command -v dnssec-keygen >/dev/null && command -v dnssec-signzone >/dev/null &&
  command -v dnssec-verify >/dev/null
then
  a=$tmp/bind/a
  b=$tmp/bind/b
  c=$tmp/bind/c
  mkdir -p "$a" "$b" "$c"
  for spec in RSASHA1:example.org RSASHA256:example.com RSASHA512:example.com \
    ECDSAP256SHA256:example.com ECDSAP384SHA384:example.com \
    ED25519:example.com ED448:example.com 'ED25519:ex\.Ample.com' \
    'ED25519:b\000rken.example.com' MLDSA44:example.com
  do
    alg=${spec%%:*}
    if ! (cd "$a" && dnssec-keygen -q -a "$alg" "${spec#*:}") >/dev/null 2>&1
    then
      skip "this BIND cannot make $alg keys"
    fi
  done
  # shellcheck disable=SC2016
  printf '%s\n' '$TTL 300' '@ SOA ns h 1 3600 600 86400 300' '@ NS ns' \
    'ns A 192.0.2.1' >"$tmp/bind/zone"

  # signs DIR BASE: BIND signs a zone with the key and verifies it
  signs() {
    o=$(grep -v '^;' "$1/$2.key" | awk '{ print $1; exit }')
    # shellcheck disable=SC2016
    { printf '$ORIGIN %s\n' "$o"; cat "$tmp/bind/zone" "$1/$2.key"; } >"$1/$2.zone"
    dnssec-signzone -q -z -d "$1" -o "$o" -s 20261201000000 -e 20270101000000 \
      -f "$1/$2.signed" "$1/$2.zone" "$1/$2" >/dev/null 2>&1 &&
      dnssec-verify -q -z -o "$o" "$1/$2.signed" >/dev/null 2>&1
  }

  for k in "$a"/K*.key
  do
    base=$(basename "$k" .key)
    conv "$a" "$base" >"$c/$base.jwk" 2>/dev/null
    got=$(conv "$b" "$c/$base.jwk" 2>/dev/null)
    if [ "$got" != "$base" ]
    then
      notok "$base: back to BIND gives '$got'"
      continue
    fi
    check "$base: same DNSKEY data" [ "$(grep -v '^;' "$a/$base.key" |
      cut -d' ' -f2- | tr -d ' ')" = "$(cut -d' ' -f2- "$b/$base.key" |
      tr -d ' ')" ]
    check "$base: same private key" [ "$(grep -Ev \
      '^(Private-key-format|Algorithm|Created|Publish|Activate):' \
      "$a/$base.private")" = "$(grep -Ev '^(Private-key-format|Algorithm):' \
      "$b/$base.private")" ]
    if signs "$a" "$base" && signs "$b" "$base"
    then
      ok "$base: BIND signs and verifies with the converted key"
    else
      notok "$base: BIND signs and verifies with the converted key"
      continue
    fi
    case $base in
      *+013+*|*+014+*)
        ;;

      *)
        # without the comment that says when the file was written
        grep -v '^;' "$a/$base.signed" | sort >"$a/$base.sorted"
        grep -v '^;' "$b/$base.signed" | sort >"$b/$base.sorted"
        check "$base: the same signatures as the original key" \
          cmp -s "$a/$base.sorted" "$b/$base.sorted"
        ;;

    esac
  done

  # The draft's keys, signed with by BIND, where BIND has the algorithm.
  for v in "$here"/draft/*.jwk
  do
    name=$(basename "$v" .jwk)
    base=$(cat "$tmp/draft/$name/base")
    alg=${base#*+}
    alg=${alg%+*}
    if ls "$a"/K*+"$alg"+*.key >/dev/null 2>&1
    then
      check "$name: BIND signs with the draft's private key" \
        signs "$tmp/draft/$name" "$base"
    else
      skip "$name: this BIND has no algorithm $alg"
    fi
  done
else
  skip "no dnssec-keygen, dnssec-signzone and dnssec-verify"
fi

# relay FILE: number the ok, not ok and skip lines that a helper wrote
relay() {
  while IFS= read -r line
  do
    case $line in
      'ok '*)
        ok "${line#ok }"
        ;;

      'not ok '*)
        notok "${line#not ok }"
        ;;

      'skip '*)
        skip "${line#skip }"
        ;;

      *)
        printf '# %s\n' "$line"
        ;;

    esac
  done <"$1"
}

# Mutated input, which must be converted or refused, never a traceback.
# FUZZ_COUNT cases, 200 by default, from FUZZ_SEED, or a random seed
# that the output names.
# shellcheck disable=SC2086
"$PYTHON" -I "$here/fuzz.py" "$prog" "$tmp" "${FUZZ_COUNT:-200}" \
  ${FUZZ_SEED-} >"$tmp/fuzz.out" 2>&1
relay "$tmp/fuzz.out"

# The JWKs, checked with a JOSE library.
if "$PYTHON" -c 'import jwcrypto, dns.dnssec, cryptography' 2>/dev/null
then
  "$PYTHON" "$here/libcheck.py" "$prog" "$tmp" >"$tmp/lib.out" 2>&1
  relay "$tmp/lib.out"
else
  skip "no jwcrypto, dnspython and cryptography for $PYTHON"
fi

echo "1..$n"
[ "$failed" -eq 0 ]
