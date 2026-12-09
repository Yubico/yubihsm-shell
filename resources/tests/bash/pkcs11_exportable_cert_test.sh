#!/bin/bash

if [ "$#" -ne 3 ]; then
    echo "Usage: ./pkcs11_authkey_file_test.sh <connector URL> <path to yubihsm-shell> <path to PKCS11 module>"
    echo ""
    echo "Tests that a certificate imported through PKCS11 is exportable"
    exit
fi

CONNECTOR=$1
BIN="$2 -C $1" # path to the yubihsm-shell command line tool - using specified connector
MODULE=$3

CERT_ID=2525
TEST_DIR="pkcs11_test_dir"
SCRIPT_DIR="$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")"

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

set -e

rm -rf $TEST_DIR; mkdir $TEST_DIR; cd $TEST_DIR
printf "connector=$CONNECTOR\n" > pkcs11.conf
export YUBIHSM_PKCS11_CONF=$PWD/pkcs11.conf

echo "****************************************************"
echo "     PKCS11 exportable certificate"
echo "****************************************************"

test "pkcs11-tool --module $MODULE --login --pin 0001password --write-object $SCRIPT_DIR/test_x509template.pem --id $CERT_ID --type cert" "   Import X509Certificate"
test "$BIN -p password -a get-object-info -i 0x$CERT_ID -t opaque | grep exportable-under-wrap" "   Get info for the certificate object"

# Clean up
unset YUBIHSM_PKCS11_CONF
test "$BIN -p password -a delete-object -i 0x$CERT_ID -t opaque" "   Delete certificate object $CERT_ID"
cd ..
rm -r $TEST_DIR
