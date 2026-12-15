#!/bin/bash
set -u

if [ "$#" -ne 1 ]; then
  BIN="yubihsm-shell"
else
  BIN=$1 # path to the yubico-piv-tool command line tool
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

set -e


echo "====================== AEAD keys ===================== "
echo "------------- AEAD Key 128"
test_with_resp "$BIN -p password -a generate-otp-aead-key -i 0 -l aeadkey -d 1,2,3 -c randomize-otp-aead -A aes128-yubico-otp --nonce 0x01020304" "   Generate key"
keyid=$(tail -1 resp.txt | awk '{print $5}')
test "$BIN -p password -a get-object-info -i $keyid -t otp-aead-key" "   Get object info"
info=$($BIN -p password -a get-object-info -i $keyid -t otp-aead-key 2> /dev/null)
check_info_contains "$info" "id: $keyid," "   Object info contains correct ID"
check_info_contains "$info" "type: otp-aead-key," "   Object info contains correct type"
check_info_contains "$info" "algorithm: aes128-yubico-otp," "   Object info contains correct algorithm"
check_info_contains "$info" "label: \"aeadkey\"," "   Object info contains correct label"
check_info_contains "$info" "domains: 1:2:3," "   Object info contains correct domains"
check_info_contains "$info" "origin: generated," "   Object info contains correct origin"
check_info_contains "$info" "capabilities: randomize-otp-aead" "   Object info contains correct capabilities"
test "$BIN -p password -a randomize-otp-aead -i $keyid" "   Randomize OTP AEAD"
test "$BIN -p password -a delete-object -i $keyid -t otp-aead-key" "   Delete key"

echo "------------- AEAD Key 128"
test_with_resp "$BIN -p password -a generate-otp-aead-key -i 0 -l aeadkey -d 1,2,3 -c randomize-otp-aead -A aes192-yubico-otp --nonce 0x01020304" "   Generate key"
keyid=$(tail -1 resp.txt | awk '{print $5}')
test "$BIN -p password -a get-object-info -i $keyid -t otp-aead-key" "   Get object info"
info=$($BIN -p password -a get-object-info -i $keyid -t otp-aead-key 2> /dev/null)
check_info_contains "$info" "algorithm: aes192-yubico-otp," "   Object info contains correct algorithm"
test "$BIN -p password -a randomize-otp-aead -i $keyid" "   Randomize OTP AEAD"
test "$BIN -p password -a delete-object -i $keyid -t otp-aead-key" "   Delete key"

echo "------------- AEAD Key 256"
test_with_resp "$BIN -p password -a generate-otp-aead-key -i 0 -l aeadkey -d 1,2,3 -c randomize-otp-aead -A aes256-yubico-otp --nonce 0x01020304" "   Generate key"
keyid=$(tail -1 resp.txt | awk '{print $5}')
test "$BIN -p password -a get-object-info -i $keyid -t otp-aead-key" "   Get object info"
info=$($BIN -p password -a get-object-info -i $keyid -t otp-aead-key 2> /dev/null)
check_info_contains "$info" "algorithm: aes256-yubico-otp," "   Object info contains correct algorithm"
test "$BIN -p password -a randomize-otp-aead -i $keyid" "   Randomize OTP AEAD"
test "$BIN -p password -a delete-object -i $keyid -t otp-aead-key" "   Delete key"

cd ..
rm -rf yubihsm-shell_test_dir

set +e
