#!/usr/bin/env bash
# Writes the TLS test certificates into the directory given (made fresh each run, never
# committed): two throwaway test authorities and five server certificates, each with its
# own new key. tests/tls.rs runs this into Cargo's target directory; live.sh runs it for
# the live https:// run. Nothing here is a key that matters: every key is new, lives only
# in that directory, and signs only for 127.0.0.1 and localhost or a name under .invalid.
#
#   ca.pem             the test authority the tests trust (with_root_certificate_file)
#   good.pem/.key      for localhost and 127.0.0.1, from ca, valid now
#   wrongname.pem/.key for elsewhere.invalid only, from ca, valid now
#   expired.pem/.key   for localhost and 127.0.0.1, from ca, valid only during 2020
#   selfsigned.pem/.key for localhost and 127.0.0.1, signed by its own key
#   unknown.pem/.key   for localhost and 127.0.0.1, from a second authority no test trusts
#
# Needs the openssl command (3.0 or later).
set -euo pipefail
out="${1:?usage: tls-certs.sh OUTDIR}"
rm -rf "$out"
mkdir -p "$out"
cd "$out"
umask 077

key() { openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$1" 2>/dev/null; }

# A minimal authority configuration for openssl ca, which (unlike openssl x509 in 3.0) can
# set a certificate's start and end dates, so the expired certificate is a real one.
authority() {
  local name="$1"
  mkdir -p "$name.db"
  : >"$name.db/index.txt"
  echo 1000 >"$name.db/serial"
  cat >"$name.cnf" <<CNF
[ca]
default_ca = this
[this]
dir = $name.db
database = \$dir/index.txt
serial = \$dir/serial
new_certs_dir = \$dir
certificate = $name.pem
private_key = $name.key
default_md = sha256
policy = anything
unique_subject = no
copy_extensions = none
[anything]
commonName = supplied
[server]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = \$ENV::SAN
CNF
  key "$name.key"
  openssl req -x509 -new -key "$name.key" -subj "/CN=plimsoll test authority $name" -days 2 -sha256 \
    -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -out "$name.pem" 2>/dev/null
}

# server NAME AUTHORITY SAN START END: a server certificate from AUTHORITY.
server() {
  local name="$1" ca="$2" san="$3" start="$4" end="$5"
  key "$name.key"
  openssl req -new -key "$name.key" -subj "/CN=$name" -out "$name.csr" 2>/dev/null
  SAN="$san" openssl ca -batch -notext -config "$ca.cnf" -extensions server -startdate "$start" -enddate "$end" \
    -in "$name.csr" -out "$name.pem" 2>/dev/null
  rm "$name.csr"
}

now="$(date -u -d '-1 hour' +%Y%m%d%H%M%SZ)"
later="$(date -u -d '+2 days' +%Y%m%d%H%M%SZ)"
local_names="DNS:localhost,IP:127.0.0.1"

authority ca
authority stranger
server good ca "$local_names" "$now" "$later"
server wrongname ca "DNS:elsewhere.invalid" "$now" "$later"
server expired ca "$local_names" 20200101000000Z 20201231000000Z
server unknown stranger "$local_names" "$now" "$later"
key selfsigned.key
openssl req -x509 -new -key selfsigned.key -subj "/CN=selfsigned" -days 2 -sha256 \
  -addext "basicConstraints=critical,CA:FALSE" -addext "keyUsage=critical,digitalSignature" \
  -addext "extendedKeyUsage=serverAuth" -addext "subjectAltName=$local_names" -out selfsigned.pem 2>/dev/null
rm -rf ca.db stranger.db ca.cnf stranger.cnf stranger.key ca.key
echo "$out"
