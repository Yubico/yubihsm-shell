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
echo test signing data > data.txt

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
    echo "$2 ... OK!"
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
    echo "$2 ... OK!"
  fi
  set -e
}

# Check that the output of get-object-info ($1) contains the fragment $2. $3 is the test description.
# test() can not be used for this, since it does not support pipes.
check_info_contains () {
  if echo "$1" | grep -qF -- "$2"; then
    echo "$3 ... OK!"
  else
    echo "$3 ... FAILED! Expected \"$2\" in:"
    echo "$1"
    exit 1
  fi
}

# Check that the public key of an imported key, as returned by the HSM, is the public key of the key that was
# imported. Both keys are converted to DER, to not depend on the PEM encoding.
# $1: private key file that was imported, $2: public key file got from the HSM, $3: name used for the temporary files
check_imported_public_key () {
  test "openssl pkey -in $1 -pubout -outform DER -out $3.expected.der" "   Get the expected public key with OpenSSL"
  test "openssl pkey -pubin -in $2 -outform DER -out $3.hsm.der" "   Convert the public key from the HSM to DER"
  test "cmp $3.expected.der $3.hsm.der" "   Compare the public key of the imported key with the expected public key"
  test "rm $3.expected.der $3.hsm.der" "   Clean up"
}

# Sign with ECDSA and verify the signatures with OpenSSL. The algorithm of the key ($algo) is used in the file names
# $1: key ID, $2: public key file, $3: tag used in the names of the generated files, $4: description of the key
# $5...: hash sizes to test with
sign_and_verify () {
  local keyid=$1 pubkey=$2 tag=$3 desc=$4
  shift 4

  for h in "$@"; do
    test "$BIN -p password -a sign-ecdsa -i $keyid -A ecdsa-sha$h --in data.txt --outformat=PEM --out data.$algo-sha$h$tag.sig" "   Sign with $desc key and ecdsa-sha$h"
    test "openssl dgst -sha$h -verify $pubkey -signature data.$algo-sha$h$tag.sig data.txt" "   Verify signature with OpenSSL"
  done
}

set -e

GEN_KEY_ID=100
IMPORT_KEY_ID=200
EC_ALGOS=("ecp224" "ecp256" "ecp384" "ecp521" "eck256")
EC_CURVES=("secp224r1" "secp256r1" "secp384r1" "secp521r1" "secp256k1")
HASH_SIZES=("1" "256" "384" "512")

set +e
cat /etc/os-release | grep 'Fedora'
is_fedora=$?
set -e

echo "====================== EC keys ===================== "

if [ $is_fedora -ne 0 ]; then
  EC_ALGOS=(${EC_ALGOS[@]} "ecbp256" "ecbp384" "ecbp512")
  EC_CURVES=(${EC_CURVES[@]} "brainpoolP256r1" "brainpoolP384r1" "brainpoolP512r1")
fi

for i in "${!EC_ALGOS[@]}"; do

  algo=${EC_ALGOS[i]}
  curve=${EC_CURVES[i]}

  echo "**********************************"
  echo "            $algo"
  echo "**********************************"
  echo "=== Generate key"
  test_with_resp "$BIN -p password -a generate-asymmetric-key -i $GEN_KEY_ID -l ecKey -d 5,8,13 -c sign-ecdsa,derive-ecdh,sign-attestation-certificate -A $algo" "   Generate key"
  test "$BIN -p password -a get-object-info -i $GEN_KEY_ID -t asymmetric-key" "   get-object-info"
  info=$($BIN -p password -a get-object-info -i $GEN_KEY_ID -t asymmetric-key  2> /dev/null)
  check_info_contains "$info" "id: $(printf '0x%04x' $GEN_KEY_ID)," "   Object info contains correct ID"
  check_info_contains "$info" "type: asymmetric-key," "   Object info contains correct type"
  check_info_contains "$info" "algorithm: $algo," "   Object info contains correct algorithm"
  check_info_contains "$info" "label: \"ecKey\"," "   Object info contains correct label"
  check_info_contains "$info" "domains: 5:8:13," "   Object info contains correct domains"
  check_info_contains "$info" "origin: generated," "   Object info contains correct origin"
  check_info_contains "$info" "capabilities: derive-ecdh:sign-attestation-certificate:sign-ecdsa" "   Object info contains correct capabilities"
  test "$BIN -p password -a get-public-key -i $GEN_KEY_ID --outformat=PEM --out $algo-gen.pubkey" "   Get public key"

  echo "=== Import Key"
  test "openssl ecparam -genkey -name $curve -noout -out $curve-keypair.pem" "   Generate key with OpenSSL"
  test_with_resp "$BIN -p password -a put-asymmetric-key -i $IMPORT_KEY_ID -l "ecKeyImport" -d "2,6,7" -c "sign-ecdsa,sign-attestation-certificate" --in=$curve-keypair.pem" "   Import key"
  test "$BIN -p password -a get-object-info -i $IMPORT_KEY_ID -t asymmetric-key" "   get-object-info"
  info=$($BIN -p password -a get-object-info -i $IMPORT_KEY_ID -t asymmetric-key 2> /dev/null)
  check_info_contains "$info" "id: $(printf '0x%04x' $IMPORT_KEY_ID)," "   Object info contains correct ID"
  check_info_contains "$info" "type: asymmetric-key," "   Object info contains correct type"
  check_info_contains "$info" "algorithm: $algo," "   Object info contains correct algorithm"
  check_info_contains "$info" "label: \"ecKeyImport\"," "   Object info contains correct label"
  check_info_contains "$info" "domains: 2:6:7," "   Object info contains correct domains"
  check_info_contains "$info" "origin: imported," "   Object info contains correct origin"
  check_info_contains "$info" "capabilities: sign-attestation-certificate:sign-ecdsa" "   Object info contains correct capabilities"
  test "$BIN -p password -a get-public-key -i $IMPORT_KEY_ID --outformat=PEM --out $algo-import.pubkey" "   Get public key"

  echo "=== Verify that the imported key is the key that was imported:"
  test "openssl ec -in $curve-keypair.pem -pubout -out $curve-pubkey.pem" "   Get imported key public key with OpenSSL"
  check_imported_public_key $curve-keypair.pem $algo-import.pubkey $algo

  # The generated key is tested with all hash algorithms. The imported key is handled in the same way by the
  # HSM once it is imported, so one hash algorithm is enough to test that it works
  echo "=== Signing with generated key:"
  sign_and_verify $GEN_KEY_ID $algo-gen.pubkey gen generated "${HASH_SIZES[@]}"

  echo "=== Signing with imported key:"
  sign_and_verify $IMPORT_KEY_ID $algo-import.pubkey import imported 256

  echo "=== Get attestation certificate and a selfsigned certificate"
  set +e
  $BIN -p password -a sign-attestation-certificate -i $GEN_KEY_ID --attestation-id 0 2>&1 > /dev/null # Some YubiHSMs does not have default attestation certificate
  def_attestation=$?
  set -e
  if [ $def_attestation -eq 0 ]; then
    test "$BIN -p password -a sign-attestation-certificate -i $GEN_KEY_ID --attestation-id 0 --out cert.pem" "   Sign attestation cert with default key"
    test "openssl x509 -in cert.pem -out cert.der -outform DER" "   Convert cert format"
    test "$BIN -p password -a put-opaque -i $GEN_KEY_ID -l template_cert -A opaque-x509-certificate --in cert.der" "   Import attestation cert as template cert (same ID as generated key)"
    test "$BIN -p password -a put-opaque -i $IMPORT_KEY_ID -l template_cert -A opaque-x509-certificate --in cert.der" "   Import attestation cert as template cert (same ID as imported key)"
    test "rm cert.der" "   Cleaning up"
  else
    test "$BIN -p password -a put-opaque -i $GEN_KEY_ID -l template_cert_gen -A opaque-x509-certificate --informat=PEM --in ../test_x509template.pem" "   Import attestation cert as template cert (same ID as generated key)"
    test "$BIN -p password -a put-opaque -i $IMPORT_KEY_ID -l template_cert_imp -A opaque-x509-certificate --informat=PEM --in ../test_x509template.pem" "   Import attestation cert as template cert (same ID as imported key)"
  fi
  test "$BIN -p password -a sign-attestation-certificate -i $GEN_KEY_ID --attestation-id=$GEN_KEY_ID --out selfsigned_cert.pem" "   Sign attestation with same key (aka. get selfsigned cert)"
  test "$BIN -p password -a delete-object -i $GEN_KEY_ID -t opaque" "   Delete template cert"
  test "$BIN -p password -a put-opaque -i $GEN_KEY_ID -l java_cert -A opaque-x509-certificate --informat=PEM --in selfsigned_cert.pem" "   Import selfsigned cert with same key ID"
  test "rm selfsigned_cert.pem" "   Cleaning up"
  #-- Sign attestation certificate
  test "$BIN -p password -a sign-attestation-certificate -i $GEN_KEY_ID --attestation-id=$IMPORT_KEY_ID --out selfsigned_cert.pem" "   Sign attestation cert with imported key"
  test "$BIN -p password -a delete-object -i $GEN_KEY_ID -t opaque" "   Delete template cert"
  test "$BIN -p password -a delete-object -i $IMPORT_KEY_ID -t opaque" "   Delete template cert"
  test "rm selfsigned_cert.pem" "   Cleaning up"

  echo "=== Derive ECDH:"
  test "$BIN -p password -a derive-ecdh -i $GEN_KEY_ID --in $curve-pubkey.pem --outformat binary --out $algo-ecdh-shell.key" "   Derive ECDH using yubihsm-shell"
  test "openssl pkeyutl -derive -inkey $curve-keypair.pem -peerkey $algo-gen.pubkey -out $algo-ecdh-openssl.key" "   Derive ECDH using OpenSSL"
  test "cmp $algo-ecdh-openssl.key $algo-ecdh-shell.key" "   Compare ECDH value from yubihsm-shell and OpenSSL"

  echo "=== Make PKCS10 Certificate Signing Request:"
  test "$BIN -p password -a generate-csr -i $GEN_KEY_ID -S /CN=test/ --out csr.pem" "   Generate CSR with yubihsm-shell"
  test "openssl req -in csr.pem -verify" "   Verify CSR with openssl"
  test "rm csr.pem" "   Clean up"

  echo "=== Clean up:"
  test "$BIN -p password -a delete-object -i $GEN_KEY_ID -t asymmetric-key" "   Delete generated key"
  test "$BIN -p password -a delete-object -i $IMPORT_KEY_ID -t asymmetric-key" "   Delete imported key"


done