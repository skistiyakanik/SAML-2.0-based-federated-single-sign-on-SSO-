#!/usr/bin/env bash
# Creates: a private CA, one TLS cert per server, and SEPARATE SAML keys.
set -euo pipefail
cd "$(dirname "$0")/.."
R=runtime
if [ -e $R/ca/ca.key ] && [ "${1:-}" != "--force" ]; then
  echo "Keys already exist (use --force to regenerate)"; exit 0
fi
mkdir -p $R/ca $R/idp/{keys,partner,own} $R/sp/{keys,partner,own}

openssl req -x509 -newkey rsa:3072 -nodes -days 365 -sha256 -subj "/CN=CSE722 Project CA" \
  -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -keyout $R/ca/ca.key -out $R/ca/ca.crt 2>/dev/null

for side in idp sp; do
  host=$side.example.com
  openssl req -newkey rsa:2048 -nodes -subj "/CN=$host" \
    -keyout $R/$side/keys/tls.key -out $R/$side/keys/tls.csr 2>/dev/null
  printf "subjectAltName=DNS:%s\nbasicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n" $host > $R/$side/keys/ext.cnf
  openssl x509 -req -in $R/$side/keys/tls.csr -CA $R/ca/ca.crt -CAkey $R/ca/ca.key -CAcreateserial \
    -days 365 -sha256 -extfile $R/$side/keys/ext.cnf -out $R/$side/keys/tls.crt 2>/dev/null
  rm $R/$side/keys/{tls.csr,ext.cnf}
  usages="sign"; [ $side = sp ] && usages="sign enc"
  for u in $usages; do
    openssl req -x509 -newkey rsa:3072 -nodes -days 365 -sha256 -subj "/CN=$host SAML $u" \
      -keyout $R/$side/keys/saml-$u.key -out $R/$side/keys/saml-$u.crt 2>/dev/null
  done
done
chmod 600 $R/ca/ca.key $R/*/keys/*.key
echo "Certificates written to $R/"
