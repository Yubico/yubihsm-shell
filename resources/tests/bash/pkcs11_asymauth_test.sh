#!/bin/bash

if [ "$#" -ne 3 ]; then
    echo "Usage: ./pkcs11_authkey_file_test.sh <path to yubihsm-shell> <connector URL> <path to PKCS11 module>"
    echo ""
    echo "Tests asymmetric authentication through the PKCS11 module using an EC P256 key"
    echo "stored in a password protected PEM file (the 'authkey-file' configuration option)"
    exit
fi

BIN="$1 -C $2" # path to the yubihsm-shell command line tool - using specified connector
CONNECTOR=$2
MODULE=$3

AUTHKEY_ID=0003
AUTHKEY_PASSWORD=foo123bar

# Key stored in a PEM file that is not password protected. The PKCS11 PIN is just "@<key ID>"
NOPASS_AUTHKEY_ID=0004

# Key derived from a password. There is no 'authkey-file' entry for this ID, so the
# PKCS11 module derives the private key from the PIN
DERIVED_AUTHKEY_ID=0005
DERIVED_AUTHKEY_PASSWORD=derivedpass123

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

# Runs a command that is expected to fail
test_fail () {
  set +e
  $1 > output.txt 2>&1
  ret=$?
  set -e
  if [ $ret -eq 0 ]; then
    echo $1
    cat output.txt
    rm output.txt
    exit 1
  else
    echo "$2 ... OK!"
    rm output.txt
  fi
}

cleanup () {
  set +e
  for id in $AUTHKEY_ID $DERIVED_AUTHKEY_ID $NOPASS_AUTHKEY_ID; do
    $BIN -p password -a delete-object -i $id -t authentication-key > /dev/null 2>&1
  done
  rm -f authkey_file_privkey.pem authkey_file_privkey_plain.pem authkey_file_pubkey.pem \
        authkey_derived_password.txt authkey_file_pkcs11.conf output.txt
}
trap cleanup EXIT

set -e

echo "****************************************************"
echo "     PKCS11 asymmetric authentication using a file"
echo "****************************************************"

# Generate an EC P256 keypair. The private key is stored encrypted, the PKCS11 module uses the PIN as its password
test "openssl ecparam -genkey -name prime256v1 -noout -out authkey_file_privkey_plain.pem" "   Generate EC P256 keypair with OpenSSL"
test "openssl ec -in authkey_file_privkey_plain.pem -aes256 -passout pass:$AUTHKEY_PASSWORD -out authkey_file_privkey.pem" "   Encrypt private key with a password"
test "openssl ec -in authkey_file_privkey_plain.pem -pubout -out authkey_file_pubkey.pem" "   Extract public key"

# Import the public key as an asymmetric authentication key
test "$BIN -p password -a put-authentication-key-asym -i $AUTHKEY_ID -l authkey_file -d 1 -c all --delegated all --in authkey_file_pubkey.pem" "   Import public key as asymmetric authentication key 0x$AUTHKEY_ID"
test "$BIN -p password -a get-object-info -i $AUTHKEY_ID -t authentication-key" "   Get info for the asymmetric authentication key"

# Import the same public key again under another ID. It is used with authkey_file_privkey_plain.pem, the unencrypted private key
test "$BIN -p password -a put-authentication-key-asym -i $NOPASS_AUTHKEY_ID -l authkey_nopass -d 1 -c all --delegated all --in authkey_file_pubkey.pem" "   Import public key as asymmetric authentication key 0x$NOPASS_AUTHKEY_ID"

# Import the public key derived from a password as an asymmetric authentication key
printf "$DERIVED_AUTHKEY_PASSWORD" > authkey_derived_password.txt
test "$BIN -p password -a put-authentication-key-asym -i $DERIVED_AUTHKEY_ID -l authkey_derived -d 1 -c all --delegated all --informat password --in authkey_derived_password.txt" "   Import derived public key as asymmetric authentication key 0x$DERIVED_AUTHKEY_ID"

# Create the PKCS11 configuration file
printf "connector=$CONNECTOR\nauthkey-file=$AUTHKEY_ID:$PWD/authkey_file_privkey.pem\nauthkey-file=$NOPASS_AUTHKEY_ID:$PWD/authkey_file_privkey_plain.pem\n" > authkey_file_pkcs11.conf
export YUBIHSM_PKCS11_CONF=$PWD/authkey_file_pkcs11.conf
echo "   Create PKCS11 configuration file ... OK!"

# Authenticate through the PKCS11 module using the key in the file. The PIN is "@<key ID><password>"
test "pkcs11-tool --module $MODULE --login --pin @$AUTHKEY_ID$AUTHKEY_PASSWORD --list-objects" "   List objects using the authentication key from file"

# A wrong password must not be able to decrypt the key file
test_fail "pkcs11-tool --module $MODULE --login --pin @${AUTHKEY_ID}wrongpassword --list-objects" "   Login with wrong password fails"

# The key file is not encrypted, so only the key ID is needed as PIN
test "pkcs11-tool --module $MODULE --login --pin @$NOPASS_AUTHKEY_ID --list-objects" "   List objects using the unprotected authentication key from file"

# Only the key ID is not enough for an encrypted key file or for a derived key
test_fail "pkcs11-tool --module $MODULE --login --pin @$AUTHKEY_ID --list-objects" "   Login with only the key ID fails for a password protected key file"
test_fail "pkcs11-tool --module $MODULE --login --pin @$DERIVED_AUTHKEY_ID --list-objects" "   Login with only the key ID fails for a derived key"

# No 'authkey-file' entry for this ID: the private key is derived from the PIN
test "pkcs11-tool --module $MODULE --login --pin @$DERIVED_AUTHKEY_ID$DERIVED_AUTHKEY_PASSWORD --list-objects" "   List objects using the derived authentication key"

unset YUBIHSM_PKCS11_CONF
for id in $AUTHKEY_ID $DERIVED_AUTHKEY_ID $NOPASS_AUTHKEY_ID; do
  test "$BIN -p password -a delete-object -i $id -t authentication-key" "   Delete asymmetric authentication key $id"
done
