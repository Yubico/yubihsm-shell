#!/bin/bash
set -u

if [ "$#" -ne 1 ]; then
  BIN="yubihsm-shell"
else
  BIN=$1 # path to the yubihsm-shell command line tool
fi

if [ -e yubihsm-shell_test_dir ]; then
    rm -rf yubihsm-shell_test_dir
fi
mkdir yubihsm-shell_test_dir; cd yubihsm-shell_test_dir
echo test signing and decryption data > data.txt

test () {
  set +e
  $1 > output.txt 2>&1
  ret=$?
  if [ $ret -ne 0 ]; then
    echo $1
    cat output.txt
    rm output.txt
    exit 1
  else
    echo "   $2 ... OK!"
    rm output.txt
  fi
  set -e
}

test_with_resp () {
  set +e
  $1 > resp.txt 2>&1
  ret=$?
  if [ $ret -ne 0 ]; then
    echo $1
    cat resp.txt
    rm resp.txt
    exit 1
  else
    echo "   $2 ... OK!"
  fi
  set -e
}

set -e

HASHES=("sha1" "sha256" "sha384" "sha512")
OAEP_LABEL="oaeplabel"
OAEP_LABEL_HEX=$(printf "$OAEP_LABEL" | od -An -tx1 | tr -d ' \n')

# Check that the output of get-object-info ($1) contains the fragment $2. $3 is the test description.
# test() can not be used for this, since it does not support pipes.
check_info_contains () {
  if echo "$1" | grep -qF -- "$2"; then
    echo "   $3 ... OK!"
  else
    echo "   $3 ... FAILED! Expected \"$2\" in:"
    echo "$1"
    exit 1
  fi
}

# Check the information of an asymmetric RSA key
# $1: key ID, $2: label, $3: domains, $4: origin, $5: key size
check_key_info () {
  test "$BIN -p password -a get-object-info -i $1 -t asymmetric-key" "Get object info"
  local info
  info=$($BIN -p password -a get-object-info -i $1 -t asymmetric-key 2> /dev/null)
  check_info_contains "$info" "id: $1," "Object info contains correct ID"
  check_info_contains "$info" "type: asymmetric-key," "Object info contains correct type"
  check_info_contains "$info" "algorithm: rsa$5," "Object info contains correct algorithm"
  check_info_contains "$info" "label: \"$2\"," "Object info contains correct label"
  check_info_contains "$info" "domains: $3," "Object info contains correct domains"
  check_info_contains "$info" "origin: $4," "Object info contains correct origin"
  check_info_contains "$info" "capabilities: decrypt-oaep:decrypt-pkcs:sign-attestation-certificate:sign-pkcs:sign-pss" "Object info contains correct capabilities"
}

# Check that the public key of an imported key, as returned by the HSM, is the public key of the key that was
# imported. Both keys are converted to DER, to not depend on the PEM encoding.
# $1: private key file that was imported, $2: public key file got from the HSM, $3: name used for the temporary files
check_imported_public_key () {
  test "openssl pkey -in $1 -pubout -outform DER -out $3.expected.der" "Get the expected public key with OpenSSL"
  test "openssl pkey -pubin -in $2 -outform DER -out $3.hsm.der" "Convert the public key from the HSM to DER"
  test "cmp $3.expected.der $3.hsm.der" "Compare the public key of the imported key with the expected public key"
  test "rm $3.expected.der $3.hsm.der" "Clean up"
}

# Sign with PKCS1v15 and PSS and verify the signatures with OpenSSL
# $1: key ID, $2: public key file, $3: key size, $4: tag used in the names of the generated files
# $5...: hash algorithms to test with
sign_and_verify () {
  local keyid=$1 pubkey=$2 size=$3 tag=$4
  shift 4

  for h in "$@"; do
    test "$BIN -p password -a sign-pkcs1v15 -i $keyid -A rsa-pkcs1-$h --in data.txt --outformat binary --out data.$size-pkcs1$h$tag.sig" "Sign with rsa-pkcs1-$h"
    test "openssl dgst -$h -verify $pubkey -signature data.$size-pkcs1$h$tag.sig data.txt" "Verify signature with OpenSSL"
  done

  for h in "$@"; do
    test "$BIN -p password -a sign-pss -i $keyid -A rsa-pss-$h --in data.txt --outformat binary --out data.$size-pss$h$tag.sig" "Sign with rsa-pss-$h"
    test "openssl dgst -$h -binary -out data.$h data.txt" "Hash data with OpenSSL"
    test "openssl pkeyutl -verify -in data.$h -sigfile data.$size-pss$h$tag.sig -pkeyopt rsa_padding_mode:pss -pubin -inkey $pubkey -pkeyopt rsa_pss_saltlen:-1 -pkeyopt digest:$h" "Verify signature with OpenSSL"
  done
}

# Encrypt with OpenSSL, decrypt with yubihsm-shell and compare the result with the original data
# $1: key ID, $2: public key file, $3: description of the key (generated/imported)
# $4: "full" to test all hash algorithms, OAEP labels and a wrong label. "quick" to test PKCS1v15 and one OAEP hash algorithm
decrypt_and_compare () {
  local keyid=$1 pubkey=$2 desc=$3 mode=$4
  local hashes=("${HASHES[@]}")
  if [ "$mode" = "quick" ]; then
    hashes=("sha256")
  fi

  echo "=== Decrypt with $desc key and PKCS1v15:"
  test "openssl rsautl -encrypt -inkey $pubkey -pubin -in data.txt -out data.enc" "Encrypt with OpenSSL"
  test "$BIN -p password -a decrypt-pkcs1v15 -i $keyid --in data.enc --out data.dec" "Decrypt with yubihsm-shell"
  test "cmp data.txt data.dec" "Compare decrypted data with plain text data"
  test "rm data.dec" "Clean up"

  # The MGF1 hash algorithm always matches the OAEP hash algorithm
  echo "=== Decrypt with $desc key and OAEP:"
  for h in "${hashes[@]}"; do
    test "openssl pkeyutl -encrypt -pubin -inkey $pubkey -pkeyopt rsa_padding_mode:oaep -pkeyopt rsa_oaep_md:$h -pkeyopt rsa_mgf1_md:$h -in data.txt -out data.enc" "Encrypt with OpenSSL using OAEP and $h"
    test "$BIN -p password -a decrypt-oaep -i $keyid -A rsa-oaep-$h --in data.enc --out data.dec" "Decrypt with yubihsm-shell using rsa-oaep-$h"
    test "cmp data.txt data.dec" "Compare decrypted data with plain text data"
    test "rm data.dec" "Clean up"
  done

  if [ "$mode" = "quick" ]; then
    return
  fi

  echo "=== Decrypt with $desc key and OAEP with label:"
  for h in "${hashes[@]}"; do
    test "openssl pkeyutl -encrypt -pubin -inkey $pubkey -pkeyopt rsa_padding_mode:oaep -pkeyopt rsa_oaep_md:$h -pkeyopt rsa_mgf1_md:$h -pkeyopt rsa_oaep_label:$OAEP_LABEL_HEX -in data.txt -out data.enc" "Encrypt with OpenSSL using OAEP, $h and a label"
    test "$BIN -p password -a decrypt-oaep -i $keyid -A rsa-oaep-$h -l $OAEP_LABEL --in data.enc --out data.dec" "Decrypt with yubihsm-shell using rsa-oaep-$h and a label"
    test "cmp data.txt data.dec" "Compare decrypted data with plain text data"
    test "rm data.dec" "Clean up"
  done

  # A wrong label must make the decryption fail. This command is run directly, because test() expects success
  test "openssl pkeyutl -encrypt -pubin -inkey $pubkey -pkeyopt rsa_padding_mode:oaep -pkeyopt rsa_oaep_md:sha256 -pkeyopt rsa_mgf1_md:sha256 -pkeyopt rsa_oaep_label:$OAEP_LABEL_HEX -in data.txt -out data.enc" "Encrypt with OpenSSL using OAEP, sha256 and a label"
  set +e
  $BIN -p password -a decrypt-oaep -i $keyid -A rsa-oaep-sha256 -l wronglabel --in data.enc --out data.dec > /dev/null 2>&1
  wrong_label_rc=$?
  set -e
  if [ $wrong_label_rc -eq 0 ]; then
    echo "Decryption with OAEP succeeded with the wrong label"
    exit 1
  fi
  echo "   Decrypt with yubihsm-shell using the wrong OAEP label fails ... OK!"
}

echo "====================== RSA keys ===================== "

RSA_KEYSIZE=("2048" "3072" "4096")

for k in ${RSA_KEYSIZE[@]}; do

  echo "**********************************"
  echo "            RSA$k"
  echo "**********************************"
  echo "=== Generate key"
  test_with_resp "$BIN -p password -a generate-asymmetric-key -i 0 -l rsaKey -d 1 -c sign-pkcs,sign-pss,decrypt-pkcs,decrypt-oaep,sign-attestation-certificate -A rsa$k" "Generate key"
  keyid=$(tail -1 resp.txt | awk '{print $4}')
  check_key_info $keyid rsaKey 1 generated $k
  test "$BIN -p password -a get-public-key -i $keyid --outformat=PEM --out pubkey_rsa$k.pem" "Get public key"

  echo "=== Import key:"
  test "openssl genrsa -out rsa$k-keypair.pem $k" "Generate key with OpenSSL"
  test_with_resp "$BIN -p password -a put-asymmetric-key -i 0 -l rsaKeyImport -d 2 -c sign-pkcs,sign-pss,decrypt-pkcs,decrypt-oaep,sign-attestation-certificate --in=rsa$k-keypair.pem" "Import key"
  import_keyid=$(tail -1 resp.txt | awk '{print $4}')
  check_key_info $import_keyid rsaKeyImport 2 imported $k
  test "$BIN -p password -a get-public-key -i $import_keyid --outformat=PEM --out pubkey_rsa$k.imported.pem" "Get public key"

  echo "=== Verify that the imported key is the key that was imported:"
  check_imported_public_key rsa$k-keypair.pem pubkey_rsa$k.imported.pem rsa$k

  # The generated key is tested with all hash algorithms. The imported key is handled in the same way by the
  # HSM once it is imported, so one hash algorithm for each operation is enough to test that it works
  echo "=== Signing with generated key:"
  sign_and_verify $keyid pubkey_rsa$k.pem $k gen "${HASHES[@]}"

  echo "=== Signing with imported key:"
  sign_and_verify $import_keyid pubkey_rsa$k.imported.pem $k import sha256

  echo "=== Make self signed certificate:"
  set +e
  $BIN -p password -a sign-attestation-certificate -i $keyid --attestation-id 0 2>&1 > /dev/null # Some YubiHSMs does not have default attestation certificate
  def_attestation=$?
  set -e
  if [ $def_attestation -eq 0 ]; then
    test "$BIN -p password -a sign-attestation-certificate -i $keyid --attestation-id 0 --out cert.pem" "Sign attestation cert with default key"
    test "openssl x509 -in cert.pem -out cert.der -outform DER" "Convert cert format"
    test "$BIN -p password -a put-opaque -i $keyid -l template_cert -A opaque-x509-certificate --in cert.der" "Import attestation cert as template cert (same ID as generated key)"
    test "$BIN -p password -a put-opaque -i $import_keyid -l template_cert -A opaque-x509-certificate --in cert.der" "Import attestation cert as template cert (same ID as imported key)"
    test "rm cert.der" "Cleaning up"
  else
    test "$BIN -p password -a put-opaque -i $keyid -l template_cert_gen -A opaque-x509-certificate --informat=PEM --in ../test_x509template.pem" "Import attestation cert as template cert (same ID as generated key)"
    test "$BIN -p password -a put-opaque -i $import_keyid -l template_cert_imp -A opaque-x509-certificate --informat=PEM --in ../test_x509template.pem" "Import attestation cert as template cert (same ID as imported key)"
  fi
  test "$BIN -p password -a sign-attestation-certificate -i $keyid --attestation-id=$keyid --out selfsigned_cert.pem" "Sign attestation with same key (aka. get selfsigned cert)"
  test "$BIN -p password -a delete-object -i $keyid -t opaque" "Delete template cert"
  test "$BIN -p password -a put-opaque -i $keyid -l java_cert -A opaque-x509-certificate --informat=PEM --in selfsigned_cert.pem" "Import selfsigned cert with same key ID"
  test "rm selfsigned_cert.pem" "Cleaning up"
  #-- Sign attestation certificate
  test "$BIN -p password -a sign-attestation-certificate -i $keyid --attestation-id=$import_keyid --out selfsigned_cert.pem" "Sign attestation cert with imported key"
  test "rm selfsigned_cert.pem" "Cleaning up"
  test "$BIN -p password -a delete-object -i $import_keyid -t opaque" "Delete certificate template"
  test "$BIN -p password -a delete-object -i $keyid -t opaque" "Delete certificate"

  decrypt_and_compare $keyid pubkey_rsa$k.pem generated full
  decrypt_and_compare $import_keyid pubkey_rsa$k.imported.pem imported quick

  echo "=== Make PKCS10 Certificate Signing Request:"
  test "openssl req -new -key rsa$k-keypair.pem -subj /CN=test -out csr-ossl.pem" "Generate CSR with OpenSSL"
  test "$BIN -p password -a generate-csr -i $import_keyid -S /CN=test/ --out csr.pem" "Generate CSR with yubihsm-shell"
  test "openssl req -in csr.pem -verify" "Verify CSR with openssl"
  test "cmp csr-ossl.pem csr.pem" "Compare CSRs generated with openssl and yubihsm-shell"
  test "rm csr.pem csr-ossl.pem" "Clean up"

  echo "=== Clean up:"
  test "$BIN -p password -a delete-object -i $keyid -t asymmetric-key" "Delete generated key"
  test "$BIN -p password -a delete-object -i $import_keyid -t asymmetric-key" "Delete imported key"
done

echo "****************************************************"
echo "         Compress X509 Certificate"
echo "****************************************************"

openssl req -x509 -newkey rsa:4096 -out too_large_cert.pem -sha256 -days 3650 -nodes -subj '/C=01/ST=01234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567/L=01234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567/O=0123456789012345678901234567890123456789012345678901234567890123/OU=0123456789012345678901234567890123456789012345678901234567890123/CN=0123456789012345678901234567890123456789012345678901234567890123/CN=0123456789012345678901234567890123456789012345678901234567890123' > /dev/null 2>&1
test "$BIN -p password -a put-opaque -i 100 -l too_large_cert -A opaque-x509-certificate --with-compression --in too_large_cert.pem --informat PEM" "Import compressed X509 certificate"
test "$BIN -p password -a get-opaque -i 100 --outformat=PEM --out too_large_cert_out.pem" "Read the large certificate from device"
test "cmp too_large_cert.pem too_large_cert_out.pem" "Compare read certificate with the one imported"
test "$BIN -p password -a delete-object -i 100 -t opaque" "Delete certificate"

cd ..
rm -rf yubihsm-shell_test_dir

set +e
set +x