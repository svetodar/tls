#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"

# ============================================================
# RSA CA (self-signed)
# ============================================================
openssl genrsa -out ca_rsa.key 2048 2>/dev/null

openssl req -x509 -new -key ca_rsa.key \
  -sha256 -days 3650 \
  -subj "/C=US/ST=Test/L=Test/O=TLS Test CA/CN=TLS Test RSA CA" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -addext "subjectKeyIdentifier=hash" \
  -out ca_rsa.crt

# ============================================================
# RSA Leaf (signed by CA)
# ============================================================
openssl genrsa -out leaf_rsa.key 2048 2>/dev/null

openssl req -new -key leaf_rsa.key \
  -subj "/C=US/ST=Test/L=Test/O=TLS Test/CN=localhost" \
  -out leaf_rsa.csr

cat > leaf_rsa.ext << 'EXT'
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = DNS:localhost, DNS:example.com, DNS:*.example.com
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid,issuer
EXT

openssl x509 -req -in leaf_rsa.csr -CA ca_rsa.crt -CAkey ca_rsa.key \
  -CAcreateserial -days 365 -sha256 \
  -extfile leaf_rsa.ext \
  -out leaf_rsa.crt 2>/dev/null

# ============================================================
# Non-CA RSA leaf (CA:FALSE, no SAN) signed by the RSA CA
# ============================================================
openssl genrsa -out nonca_rsa.key 2048 2>/dev/null

openssl req -new -key nonca_rsa.key \
  -subj "/C=US/ST=Test/L=Test/O=TLS Test/CN=nonca.example.com" \
  -out nonca_rsa.csr

cat > nonca_rsa.ext << 'EXT'
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid,issuer
EXT

openssl x509 -req -in nonca_rsa.csr -CA ca_rsa.crt -CAkey ca_rsa.key \
  -CAserial ca_rsa.srl -days 365 -sha256 \
  -extfile nonca_rsa.ext \
  -out nonca_rsa.crt 2>/dev/null

# ============================================================
# Hostname-mismatch RSA leaf (SAN does not contain localhost)
# ============================================================
openssl genrsa -out mismatch_rsa.key 2048 2>/dev/null

openssl req -new -key mismatch_rsa.key \
  -subj "/C=US/ST=Test/L=Test/O=TLS Test/CN=wrong.example.com" \
  -out mismatch_rsa.csr

cat > mismatch_rsa.ext << 'EXT'
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = DNS:wrong.example.com, DNS:other.example.com
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid,issuer
EXT

openssl x509 -req -in mismatch_rsa.csr -CA ca_rsa.crt -CAkey ca_rsa.key \
  -CAserial ca_rsa.srl -days 365 -sha256 \
  -extfile mismatch_rsa.ext \
  -out mismatch_rsa.crt 2>/dev/null

# ============================================================
# Expired RSA leaf (validity window entirely in the past)
# ============================================================
openssl genrsa -out expired_rsa.key 2048 2>/dev/null

openssl req -new -key expired_rsa.key \
  -subj "/C=US/ST=Test/L=Test/O=TLS Test/CN=localhost" \
  -out expired_rsa.csr

cat > expired_rsa.ext << 'EXT'
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = DNS:localhost, DNS:example.com
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid,issuer
EXT

# Expired RSA leaf signed with the validity window OpenSSL's x509 app cannot
# express on its own (-not_before/-not_after arrived after 1.1.1). The
# fallback signs the very same certificate with Python's cryptography:
# subject from the CSR, issuer from the CA, the extensions of expired_rsa.ext
# and the CA serial file advanced exactly as openssl -CAserial does. Only the
# validity window differs from what openssl would print; every consumer of
# this fixture reads notBefore/notAfter and the chain, nothing else.
sign_expired_with_python() {
  local py=""
  local c
  # Verify the interpreter really imports cryptography: on Windows the
  # python3/python names may only be the Microsoft Store stubs, which exit
  # with an error instead of running code.
  for c in python3 python py; do
    if command -v "$c" > /dev/null 2>&1 \
      && "$c" -c "import cryptography" > /dev/null 2>&1; then
      py="$c"; break
    fi
  done
  [ -n "$py" ] || fail_with \
    "openssl x509 lacks -not_before and no python with cryptography was found"
  # `py` is the Windows launcher and needs its -3 selector.
  if [ "$py" = "py" ]; then
    set -- py -3
  else
    set -- "$py"
  fi
  "$@" - ca_rsa.crt ca_rsa.key ca_rsa.srl expired_rsa.csr expired_rsa.crt << 'PYEOF'
import sys, datetime
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.x509 import extensions as ext

ca_cert_path, ca_key_path, srl_path, csr_path, out_path = sys.argv[1:6]

with open(ca_cert_path, 'rb') as f:
    ca = x509.load_pem_x509_certificate(f.read())
with open(ca_key_path, 'rb') as f:
    ca_key = serialization.load_pem_private_key(f.read(), None)
with open(csr_path, 'rb') as f:
    csr = x509.load_pem_x509_csr(f.read())

with open(srl_path) as f:
    serial = int(f.read().strip(), 16) + 1
with open(srl_path, 'w') as f:
    f.write('%04X\n' % serial)

cert = (x509.CertificateBuilder()
    .subject_name(csr.subject)
    .issuer_name(ca.subject)
    .public_key(csr.public_key())
    .serial_number(serial)
    .not_valid_before(datetime.datetime(2025, 1, 1, tzinfo=datetime.timezone.utc))
    .not_valid_after(datetime.datetime(2025, 6, 1, tzinfo=datetime.timezone.utc))
    .add_extension(ext.BasicConstraints(False, None), critical=True)
    .add_extension(
        ext.KeyUsage(digital_signature=True, key_encipherment=True,
                     content_commitment=False, data_encipherment=False,
                     key_agreement=False, key_cert_sign=False,
                     crl_sign=False, encipher_only=False,
                     decipher_only=False), critical=True)
    .add_extension(
        ext.ExtendedKeyUsage([ext.ObjectIdentifier('1.3.6.1.5.5.7.3.1')]),
        critical=False)
    .add_extension(
        ext.SubjectAlternativeName([x509.DNSName('localhost'),
                                    x509.DNSName('example.com')]),
        critical=False)
    .sign(ca_key, hashes.SHA256()))

with open(out_path, 'wb') as f:
    f.write(cert.public_bytes(serialization.Encoding.PEM))
PYEOF
}

openssl x509 -req -in expired_rsa.csr -CA ca_rsa.crt -CAkey ca_rsa.key \
  -CAserial ca_rsa.srl -sha256 \
  -not_before 20250101000000Z -not_after 20250601000000Z \
  -extfile expired_rsa.ext \
  -out expired_rsa.crt 2>/dev/null \
  || sign_expired_with_python

# ============================================================
# ECDSA CA (self-signed, P-256)
# ============================================================
openssl ecparam -name prime256v1 -genkey -noout -out ca_ec.key 2>/dev/null

openssl req -x509 -new -key ca_ec.key \
  -sha256 -days 3650 \
  -subj "/C=US/ST=Test/L=Test/O=TLS Test CA/CN=TLS Test EC CA" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -addext "subjectKeyIdentifier=hash" \
  -out ca_ec.crt

# ============================================================
# ECDSA Leaf (signed by EC CA)
# ============================================================
openssl ecparam -name prime256v1 -genkey -noout -out leaf_ec.key 2>/dev/null

openssl req -new -key leaf_ec.key \
  -subj "/C=US/ST=Test/L=Test/O=TLS Test/CN=localhost" \
  -out leaf_ec.csr

cat > leaf_ec.ext << 'EXT'
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = DNS:localhost, DNS:example.com, DNS:*.example.com
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid,issuer
EXT

openssl x509 -req -in leaf_ec.csr -CA ca_ec.crt -CAkey ca_ec.key \
  -CAcreateserial -days 365 -sha256 \
  -extfile leaf_ec.ext \
  -out leaf_ec.crt 2>/dev/null

# ============================================================
# Server private keys in every encoding tls.privkey reads (task 21).
#
# All of these are git-ignored (`*.key`): `make fixtures` rebuilds them, and
# the tests compare the parsed key against the values the generator publishes
# (`openssl rsa -modulus`, `openssl ec -pubout`), never against our own
# encoder. One key per algorithm is generated and then re-encoded, so the
# PKCS#1 / PKCS#8 / SEC1 variants of the same key must parse to identical
# material — the cross-check at the end of this section asserts that.
# ============================================================

# --- RSA 2048: PKCS#8 PEM is the generated form, the rest are re-encodings ---
# -traditional is the OpenSSL 3.x spelling; 1.1.1's `openssl rsa` already
# writes the PKCS#1 form by default, so the flag is only needed on 3.x.
# 1.1.1's `genrsa` writes the PKCS#1 form too, so on 1.1.1 the generated key
# becomes the PKCS#1 fixture and is wrapped into PKCS#8 for srv_rsa_pkcs8.key.
openssl genrsa -out srv_rsa_genrsa.key 2048 2>/dev/null
if openssl version | grep -q "^OpenSSL 1"; then
  RSA_TRADITIONAL=""
  cp srv_rsa_genrsa.key srv_rsa_pkcs1.key
  openssl pkcs8 -topk8 -nocrypt -in srv_rsa_pkcs1.key \
    -out srv_rsa_pkcs8.key 2>/dev/null
else
  RSA_TRADITIONAL="-traditional"
  cp srv_rsa_genrsa.key srv_rsa_pkcs8.key
fi
rm -f srv_rsa_genrsa.key
openssl rsa $RSA_TRADITIONAL -in srv_rsa_pkcs8.key -out srv_rsa_pkcs1.key 2>/dev/null
openssl rsa $RSA_TRADITIONAL -in srv_rsa_pkcs8.key -outform DER -out srv_rsa_pkcs1_der.key 2>/dev/null
openssl pkcs8 -topk8 -nocrypt -in srv_rsa_pkcs1.key -outform DER -out srv_rsa_pkcs8_der.key 2>/dev/null

# Encrypted PKCS#8 (PBES2): tls.privkey must reject it, never decrypt it.
openssl pkcs8 -topk8 -in srv_rsa_pkcs8.key -passout pass:testpass \
  -out srv_rsa_enc_pkcs8.key 2>/dev/null
# --- EC P-256: SEC1 PEM is the generated form, PKCS#8 is a re-encoding ---
openssl ecparam -name prime256v1 -genkey -noout -out srv_ec_p256_sec1.key 2>/dev/null
openssl ec -in srv_ec_p256_sec1.key -outform DER -out srv_ec_p256_sec1_der.key 2>/dev/null
openssl pkcs8 -topk8 -nocrypt -in srv_ec_p256_sec1.key -out srv_ec_p256_pkcs8.key 2>/dev/null
openssl pkcs8 -topk8 -nocrypt -in srv_ec_p256_sec1.key -outform DER -out srv_ec_p256_pkcs8_der.key 2>/dev/null

# --- EC P-384 ---
openssl ecparam -name secp384r1 -genkey -noout -out srv_ec_p384_sec1.key 2>/dev/null
openssl ec -in srv_ec_p384_sec1.key -outform DER -out srv_ec_p384_sec1_der.key 2>/dev/null
openssl pkcs8 -topk8 -nocrypt -in srv_ec_p384_sec1.key -out srv_ec_p384_pkcs8.key 2>/dev/null
openssl pkcs8 -topk8 -nocrypt -in srv_ec_p384_sec1.key -outform DER -out srv_ec_p384_pkcs8_der.key 2>/dev/null

# --- PEM headers produced, for the reader dispatch in tls.privkey ---
for f in srv_rsa_pkcs1.key srv_rsa_pkcs8.key srv_ec_p256_sec1.key \
         srv_ec_p256_pkcs8.key srv_ec_p384_sec1.key srv_ec_p384_pkcs8.key \
         srv_rsa_enc_pkcs8.key; do
  printf "%-24s %s\n" "$f" "$(head -n 1 "$f")"
done

# --- Cross-check: every encoding of one key publishes the same parameters ---
# The *_der.key files are DER: 1.1.1's rsa app does not auto-detect DER, so
# the input format is stated explicitly (3.x accepts -inform DER as well).
rsa_modulus=$(openssl rsa -in srv_rsa_pkcs1.key -modulus -noout)
for f in srv_rsa_pkcs8.key srv_rsa_pkcs1_der.key srv_rsa_pkcs8_der.key; do
  case "$f" in
    *_der.key) m=$(openssl rsa -inform DER -in "$f" -modulus -noout) ;;
    *) m=$(openssl rsa -in "$f" -modulus -noout) ;;
  esac
  if [ "$m" != "$rsa_modulus" ]; then
    echo "ERROR: $f modulus differs from srv_rsa_pkcs1.key" >&2
    exit 1
  fi
done
for curve in p256 p384; do
  pub=$(openssl ec -in "srv_ec_${curve}_sec1.key" -pubout 2>/dev/null)
  for f in "srv_ec_${curve}_pkcs8.key" "srv_ec_${curve}_sec1_der.key" \
           "srv_ec_${curve}_pkcs8_der.key"; do
    case "$f" in
      *_pkcs8_der.key)
        # 1.1.1's ec app cannot read a PKCS#8 DER even with -inform; the pkey
        # app reads both DER forms. 3.x's ec app handles it too.
        p=$(openssl pkey -inform DER -in "$f" -pubout 2>/dev/null) ;;
      *_der.key) p=$(openssl ec -inform DER -in "$f" -pubout 2>/dev/null) ;;
      *) p=$(openssl ec -in "$f" -pubout 2>/dev/null) ;;
    esac
    if [ "$p" != "$pub" ]; then
      echo "ERROR: $f public point differs from srv_ec_${curve}_sec1.key" >&2
      exit 1
    fi
  done
done
echo "RSA modulus and EC public points match across all encodings."

# ============================================================
# Self-signed certificates for the server keys (task 21).
#
# These certificates are built by tests/tools/certgen.lpr — the library's own
# DER builder, signing with the key imported through tls.privkey — not by
# openssl, so the certificate encoder is exercised by our code and then checked
# against an independent reference:
#   * the public key the certificate publishes must be the key's own public key
#     (`openssl x509 -pubkey` against `openssl rsa/ec -pubout`),
#   * the signature must verify with `openssl dgst -verify` over the
#     TBSCertificate bytes and the signature bytes certgen writes alongside the
#     certificate,
#   * a CA certificate must pass `openssl verify`, and the extensions openssl
#     prints must say what the certificate is for (CA:TRUE + Certificate Sign
#     for an anchor, CA:FALSE + DNS names + Server Authentication for a leaf).
#
# Only PEM is written (`*.pem` is git-ignored): the serial number is random, so
# a regenerated certificate is never byte-identical and must not be committed.
# ============================================================
CERTGEN="../../bin/certgen"
CHECKDIR="selfsigned.check"
mkdir -p "$CHECKDIR"

if [ ! -x "$CERTGEN" ] && command -v fpc > /dev/null 2>&1; then
  mkdir -p ../../build/certgen ../../bin
  # The unit paths are relative to this directory, not to the repository root,
  # so both src/ and tests/ are named explicitly (make passes -Fusrc instead).
  fpc -O2 -gl -Fu../../src -Fu../../tests -FU../../build/certgen \
    -o../../bin/certgen ../../tests/tools/certgen.lpr > /dev/null || true
fi

fail_with() {
  echo "ERROR: $1" >&2
  exit 1
}

# certgen --key KEY --out CERT [--ca], writing the signed TBSCertificate and the
# signature next to the certificate for the openssl checks below.
gen_selfsigned() {
  local key="$1" cert="$2" cn="$3" names="$4" ca="$5" extra=""
  if [ "$ca" = "1" ]; then extra="--ca"; fi
  "$CERTGEN" --key "$key" --out "$cert" --cn "$cn" --names "$names" \
    --tbs-out "$CHECKDIR/${cert}.tbs" --sig-out "$CHECKDIR/${cert}.sig" $extra \
    || fail_with "certgen failed for $key -> $cert"
}

# Checks one generated certificate against openssl. digest is the hash the
# certificate signs with (sha256 for RSA and P-256, sha384 for P-384), alg the
# signature algorithm OID name openssl prints for it, and ca says whether the
# certificate is a trust anchor or a server certificate.
verify_selfsigned() {
  local cert="$1" key="$2" digest="$3" alg="$4" ca="$5" text=""
  openssl x509 -in "$cert" -pubkey -noout > "$CHECKDIR/cert.pub.pem"
  openssl rsa -in "$key" -pubout -out "$CHECKDIR/key.pub.pem" 2> /dev/null \
    || openssl ec -in "$key" -pubout -out "$CHECKDIR/key.pub.pem" 2> /dev/null \
    || fail_with "openssl could not read the public key of $key"
  cmp -s "$CHECKDIR/cert.pub.pem" "$CHECKDIR/key.pub.pem" \
    || fail_with "$cert publishes a public key different from $key"

  openssl dgst "-$digest" -verify "$CHECKDIR/cert.pub.pem" \
    -signature "$CHECKDIR/${cert}.sig" "$CHECKDIR/${cert}.tbs" \
    | grep -q "Verified OK" \
    || fail_with "openssl dgst did not verify the signature of $cert"

  text=$(openssl x509 -in "$cert" -noout -text)
  echo "$text" | grep -q "Signature Algorithm: ${alg}" \
    || fail_with "openssl reports an unexpected signature algorithm in $cert"

  if [ "$ca" = "1" ]; then
    echo "$text" | grep -q "CA:TRUE" \
      || fail_with "$cert is not marked CA:TRUE"
    echo "$text" | grep -q "Certificate Sign" \
      || fail_with "$cert has no keyCertSign in its keyUsage"
    openssl verify -CAfile "$cert" "$cert" > /dev/null \
      || fail_with "openssl verify rejected the self-signed CA $cert"
  else
    echo "$text" | grep -q "CA:FALSE" \
      || fail_with "$cert is not marked CA:FALSE"
    echo "$text" | grep -q "DNS:localhost" \
      || fail_with "$cert has no DNS:localhost in its subjectAltName"
    echo "$text" | grep -q "Server Authentication" \
      || fail_with "$cert has no serverAuth in its extendedKeyUsage"
  fi
}

if [ ! -x "$CERTGEN" ]; then
  echo "WARNING: certgen is not built (no fpc, or its build failed);"
  echo "         skipping the self-signed server certificates."
else
  gen_selfsigned srv_rsa_pkcs1.key srv_rsa_selfsigned.pem \
    localhost "localhost,example.com" 0
  gen_selfsigned srv_rsa_pkcs1.key srv_rsa_selfsigned_ca.pem \
    "TLS Test Self-Signed RSA CA" "" 1
  gen_selfsigned srv_ec_p256_sec1.key srv_ec_p256_selfsigned.pem \
    localhost "localhost,example.com" 0
  gen_selfsigned srv_ec_p256_sec1.key srv_ec_p256_selfsigned_ca.pem \
    "TLS Test Self-Signed EC CA" "" 1
  gen_selfsigned srv_ec_p384_sec1.key srv_ec_p384_selfsigned.pem \
    localhost "localhost,example.com" 0
  gen_selfsigned srv_ec_p384_sec1.key srv_ec_p384_selfsigned_ca.pem \
    "TLS Test Self-Signed EC P-384 CA" "" 1

  verify_selfsigned srv_rsa_selfsigned.pem srv_rsa_pkcs1.key \
    sha256 sha256WithRSAEncryption 0
  verify_selfsigned srv_rsa_selfsigned_ca.pem srv_rsa_pkcs1.key \
    sha256 sha256WithRSAEncryption 1
  verify_selfsigned srv_ec_p256_selfsigned.pem srv_ec_p256_sec1.key \
    sha256 ecdsa-with-SHA256 0
  verify_selfsigned srv_ec_p256_selfsigned_ca.pem srv_ec_p256_sec1.key \
    sha256 ecdsa-with-SHA256 1
  verify_selfsigned srv_ec_p384_selfsigned.pem srv_ec_p384_sec1.key \
    sha384 ecdsa-with-SHA384 0
  verify_selfsigned srv_ec_p384_selfsigned_ca.pem srv_ec_p384_sec1.key \
    sha384 ecdsa-with-SHA384 1
  echo "Self-signed certificates verified by openssl (pubkey, dgst, verify)."
fi

# ============================================================
# DER copies (for ASN.1 parser tests)
# ============================================================
openssl x509 -in ca_rsa.crt  -outform DER -out ca_rsa.der
openssl x509 -in leaf_rsa.crt -outform DER -out leaf_rsa.der
openssl x509 -in nonca_rsa.crt -outform DER -out nonca_rsa.der
openssl x509 -in mismatch_rsa.crt -outform DER -out mismatch_rsa.der
openssl x509 -in expired_rsa.crt -outform DER -out expired_rsa.der
openssl x509 -in ca_ec.crt   -outform DER -out ca_ec.der
openssl x509 -in leaf_ec.crt -outform DER -out leaf_ec.der

# ============================================================
# OpenSSL test/certs → DER (for X.509 + ASN.1 tests)
# ============================================================
# The script has already cd'd into tests/fixtures, so the reference OpenSSL
# sources live two levels up (repo root).
OPENSSL_CERTS="../../OpenSSL/openssl-3.5.9/test/certs"
if [ -d "$OPENSSL_CERTS" ]; then
  for pair in \
    "ca-cert.pem:openssl_ca.der" \
    "ca-cert-ec-named.pem:openssl_ca_ec.der" \
    "cert-key-cert.pem:openssl_leaf.der" \
    "ca-expired.pem:openssl_expired.der" \
    "ca-nonca.pem:openssl_nonca.der" \
    "bad.pem:openssl_bad.der" \
    "ca-pss-cert.pem:openssl_ca_pss.der" \
    "ca-cert-md5.pem:openssl_ca_md5.der"; do
    src="${pair%%:*}"; dst="${pair##*:}"
    openssl x509 -in "$OPENSSL_CERTS/$src" -outform DER -out "$dst"
  done
  echo "Converted 8 OpenSSL test certs to DER."
else
  echo "WARNING: $OPENSSL_CERTS not found, skipping OpenSSL cert conversion."
fi

# ============================================================
# Hand-crafted DER test vectors (for ASN.1 parser tests)
# ============================================================
# The vectors need a python interpreter; on Windows python3 may only be the
# Microsoft Store stub that exits without running code, so fall back the same
# way sign_expired_with_python does (py launcher with its -3 selector).
PYCMD=""
for c in python3 python py; do
  if command -v "$c" > /dev/null 2>&1 \
    && "$c" -c "" > /dev/null 2>&1; then
    PYCMD="$c"; break
  fi
done
[ -n "$PYCMD" ] || fail_with "no working python interpreter for the DER vectors"
if [ "$PYCMD" = "py" ]; then
  set -- py -3
else
  set -- "$PYCMD"
fi
"$@" - << 'PYEOF'
import sys

def w(name, data):
    with open(name, 'wb') as f:
        f.write(data)

# --- INTEGER ---
w("der_int_zero.der",    bytes([0x02, 0x01, 0x00]))
w("der_int_127.der",     bytes([0x02, 0x01, 0x7F]))
w("der_int_128.der",     bytes([0x02, 0x02, 0x00, 0x80]))
w("der_int_neg1.der",    bytes([0x02, 0x01, 0xFF]))
w("der_int_256.der",     bytes([0x02, 0x02, 0x01, 0x00]))
w("der_int_long.der",    bytes([0x02, 0x81, 0x80]) + bytes([0x01]) * 128)

# --- NULL ---
w("der_null.der",        bytes([0x05, 0x00]))

# --- OID ---
w("der_oid_1_2_840.der",      bytes([0x06, 0x03, 0x2A, 0x86, 0x48]))
w("der_oid_1_2_3_4_1.der",    bytes([0x06, 0x04, 0x2A, 0x03, 0x04, 0x01]))
w("der_oid_sha256_rsa.der",   bytes([0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0F]))

# --- Time ---
utc = b"201212201650Z"
w("der_utctime.der",         bytes([0x17, len(utc)]) + utc)
gt = b"21201213201650Z"
w("der_generalizedtime.der", bytes([0x18, len(gt)]) + gt)

# --- Strings ---
w("der_octet_hello.der",  bytes([0x04, 0x05]) + b"hello")
w("der_octet_empty.der",  bytes([0x04, 0x00]))
w("der_bitstring.der",    bytes([0x03, 0x02, 0x01, 0x5A]))
w("der_printable.der",    bytes([0x13, 0x0B]) + b"Test String")
w("der_ia5.der",          bytes([0x16, 0x0F]) + b"hello@world.com")
utf8 = b"h\xc3\xa9llo"
w("der_utf8.der",         bytes([0x12, len(utf8)]) + utf8)

# --- SEQUENCE / SET ---
w("der_seq_empty.der",    bytes([0x30, 0x00]))
int1 = bytes([0x02, 0x01, 0x01]); int2 = bytes([0x02, 0x01, 0x02])
w("der_seq_two_ints.der", bytes([0x30, 0x06]) + int1 + int2)
w("der_set_two_ints.der", bytes([0x31, 0x06]) + int1 + int2)
inner = bytes([0x30, 0x03, 0x02, 0x01, 0x2A])
w("der_nested_seq.der",   bytes([0x30, 0x07]) + inner + bytes([0x05, 0x00]))

# --- Boolean ---
w("der_bool_true.der",    bytes([0x01, 0x01, 0xFF]))
w("der_bool_false.der",   bytes([0x01, 0x01, 0x00]))

# --- Context-specific / Application tags ---
w("der_app12.der",              bytes([0x4C, 0x03, 0x02, 0x01, 0x01]))
w("der_ctx0.der",               bytes([0x80, 0x03, 0x02, 0x01, 0x01]))
w("der_ctx0_constructed.der",   bytes([0xA0, 0x03, 0x02, 0x01, 0x01]))

# --- Error / edge cases ---
w("der_truncated.der",    bytes([0x30, 0x0A, 0x02, 0x01, 0x01]))
w("der_single_byte.der",  bytes([0x30]))
w("der_trunc2.der",       bytes([0x02, 0x05, 0x01, 0x02]))
w("der_indefinite.der",   bytes([0x30, 0x80, 0x02, 0x01, 0x01, 0x00, 0x00]))

print("Created 31 DER test vectors.")
PYEOF

# ============================================================
# Cleanup temp files
# ============================================================
rm -f leaf_rsa.csr leaf_ec.csr leaf_rsa.ext leaf_ec.ext \
      nonca_rsa.csr nonca_rsa.ext mismatch_rsa.csr mismatch_rsa.ext \
      expired_rsa.csr expired_rsa.ext ca_rsa.srl ca_ec.srl
# The openssl views of the self-signed certificates (public keys, TBSCertificate
# bytes, signatures) exist only for the checks above.
rm -rf "$CHECKDIR"

echo "=== Generated fixtures ==="
ls -la *.crt *.key *.der *.pem
