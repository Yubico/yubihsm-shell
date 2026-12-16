$ARCH=$args[0]
if($ARCH -eq "x86")
{
    if ((Get-Command "yubihsm-shell.exe" -ErrorAction SilentlyContinue) -eq $null)
    {
        $env:Path += ";C:/Program Files (x86)/Yubico/YubiHSM Shell/bin"
    }
}
elseif ($ARCH -eq "x64")
{
    if ((Get-Command "yubihsm-shell.exe" -ErrorAction SilentlyContinue) -eq $null)
    {
        $env:Path += ";C:/Program Files/Yubico/YubiHSM Shell/bin"
    }
}
else {
    echo "Usage: ./cmdline_test.ps1 <x86|x64>"
    echo ""
    echo "This is a test script that uses the yubihsm-shell command line tool to reset the conncted YubiHSM and then
           different commands."
    echo ""
    echo "   x86        expects that yubihsm-shell.exe is installed in 'C:/Program Files (x86)/Yubico/Yubico PIV Tool/bin'"
    echo "   x64        expects that yubhsm-shell.exe is installed in 'C:/Program Files/Yubico/Yubico PIV Tool/bin'"
    exit
}

echo "Running commands on $ARCH architecture"

$TEST_DIR = "yubihsm-shell_test_dir"
Remove-Item -Path "$TEST_DIR" -Recurse -ErrorAction SilentlyContinue
New-Item $TEST_DIR -type Directory -Force
cd $TEST_DIR
echo "test signing data" > data.txt
Set-PSDebug -Trace 1
$ErrorActionPreference = "Stop"

function CheckExitStatus {
    param (
        $ECode
    )
    if(!$ECode) {
        echo "Fail!"
        exit
    }
}

# Select-String does not make $? false when nothing matches, so the result has to be checked explicitly
function CheckInfoContains {
    param (
        $File,
        $Fragment
    )
    if (-not (Select-String -Path $File -Pattern $Fragment -SimpleMatch -Quiet)) {
        echo "Fail! Expected '$Fragment' in $File"
        Get-Content $File
        exit 1
    }
}

# Check the information of an asymmetric key
function CheckKeyInfo {
    param (
        $KeyId,
        $Algorithm,
        $Label,
        $Domains,
        $Origin,
        $Capabilities
    )
    yubihsm-shell.exe -p password -a get-object-info -i $KeyId -t asymmetric-key > info.txt; CheckExitStatus -ECode $?
    CheckInfoContains "info.txt" ("id: 0x{0:x4}," -f $KeyId)
    CheckInfoContains "info.txt" "type: asymmetric-key,"
    CheckInfoContains "info.txt" "algorithm: $Algorithm,"
    CheckInfoContains "info.txt" ('label: "{0}",' -f $Label)
    CheckInfoContains "info.txt" "domains: $Domains,"
    CheckInfoContains "info.txt" "origin: $Origin,"
    CheckInfoContains "info.txt" "capabilities: $Capabilities"
    rm info.txt
}

# Check that the public key of an imported key, as returned by the HSM, is the public key of the key that was
# imported. Both keys are converted to DER, to not depend on the PEM encoding.
function CheckImportedPublicKey {
    param (
        $KeyFile,
        $HsmPubKey,
        $Name
    )
    openssl.exe pkey -in $KeyFile -pubout -outform DER -out "$Name.expected.der"; CheckExitStatus -ECode $?
    openssl.exe pkey -pubin -in $HsmPubKey -outform DER -out "$Name.hsm.der"; CheckExitStatus -ECode $?
    if ((Get-FileHash "$Name.expected.der").Hash -ne (Get-FileHash "$Name.hsm.der").Hash) {
        echo "Fail! The public key of the imported key is not the expected public key"
        exit 1
    }
    rm "$Name.expected.der", "$Name.hsm.der"
}

function CompareWithPlaintext {
    if (@(Compare-Object $(Get-Content "data.txt") $(Get-Content "data.dec") -sync 0).length -ne 0)
    {
        echo "Decrypt failed"
        exit 2
    }
    rm data.dec
}

# Sign with PKCS1v15 and PSS using the given hash algorithms
function SignWithRsaKey {
    param (
        $KeyId,
        $Size,
        $Tag,
        $Hashes
    )
    foreach ($h in $Hashes) {
        echo "===== rsa-pkcs1-$h"
        yubihsm-shell.exe -p password -a sign-pkcs1v15 -i $KeyId -A "rsa-pkcs1-$h" --in data.txt --out "data.$Size-pkcs1$h$Tag.sig"; CheckExitStatus -ECode $?
    }
    foreach ($h in $Hashes) {
        echo "===== rsa-pss-$h"
        yubihsm-shell.exe -p password -a sign-pss -i $KeyId -A "rsa-pss-$h" --in data.txt --out "data.$Size-pss$h$Tag.sig"; CheckExitStatus -ECode $?
    }
}

# Encrypt with OpenSSL, decrypt with yubihsm-shell and compare the result with the original data
# Mode "full" tests all hash algorithms, OAEP labels and a wrong label. "quick" tests PKCS1v15 and one OAEP hash algorithm
function DecryptAndCompare {
    param (
        $KeyId,
        $PubKey,
        $Description,
        $Mode
    )
    $oaepHashes = $HASHES
    if ($Mode -eq "quick") {
        $oaepHashes = @("sha256")
    }

    echo "=== Decrypt with $Description key and PKCS1v15"
    openssl.exe rsautl -encrypt -inkey $PubKey -pubin -in data.txt -out data.enc; CheckExitStatus -ECode $?
    yubihsm-shell.exe -p password -a decrypt-pkcs1v15 -i $KeyId --in data.enc --out data.dec; CheckExitStatus -ECode $?
    CompareWithPlaintext

    # The MGF1 hash algorithm always matches the OAEP hash algorithm
    echo "=== Decrypt with $Description key and OAEP"
    foreach ($h in $oaepHashes) {
        echo "===== rsa-oaep-$h"
        openssl.exe pkeyutl -encrypt -pubin -inkey $PubKey -pkeyopt rsa_padding_mode:oaep -pkeyopt "rsa_oaep_md:$h" -pkeyopt "rsa_mgf1_md:$h" -in data.txt -out data.enc; CheckExitStatus -ECode $?
        yubihsm-shell.exe -p password -a decrypt-oaep -i $KeyId -A "rsa-oaep-$h" --in data.enc --out data.dec; CheckExitStatus -ECode $?
        CompareWithPlaintext
    }

    if ($Mode -eq "quick") {
        return
    }

    echo "=== Decrypt with $Description key and OAEP with label"
    foreach ($h in $oaepHashes) {
        echo "===== rsa-oaep-$h with label"
        openssl.exe pkeyutl -encrypt -pubin -inkey $PubKey -pkeyopt rsa_padding_mode:oaep -pkeyopt "rsa_oaep_md:$h" -pkeyopt "rsa_mgf1_md:$h" -pkeyopt "rsa_oaep_label:$OAEP_LABEL_HEX" -in data.txt -out data.enc; CheckExitStatus -ECode $?
        yubihsm-shell.exe -p password -a decrypt-oaep -i $KeyId -A "rsa-oaep-$h" -l $OAEP_LABEL --in data.enc --out data.dec; CheckExitStatus -ECode $?
        CompareWithPlaintext
    }

    # A wrong label must make the decryption fail
    echo "=== Decrypt with $Description key and OAEP with the wrong label must fail"
    openssl.exe pkeyutl -encrypt -pubin -inkey $PubKey -pkeyopt rsa_padding_mode:oaep -pkeyopt "rsa_oaep_md:sha256" -pkeyopt "rsa_mgf1_md:sha256" -pkeyopt "rsa_oaep_label:$OAEP_LABEL_HEX" -in data.txt -out data.enc; CheckExitStatus -ECode $?
    $ErrorActionPreference = "Continue" # the error output of yubihsm-shell must not stop the script
    yubihsm-shell.exe -p password -a decrypt-oaep -i $KeyId -A rsa-oaep-sha256 -l wronglabel --in data.enc --out data.dec 2>&1 | Out-Null
    $rc = $LASTEXITCODE
    if ($rc -eq 0) {
        echo "Decryption with OAEP succeeded with the wrong label"
        exit 1
    }
}

$keyid=100
$import_keyid=200
$RSA_KEYSIZES = @(2048, 3072, 4096)
$HASHES = @("sha1", "sha256", "sha384", "sha512")
$OAEP_LABEL = "oaeplabel"
$OAEP_LABEL_HEX = (($OAEP_LABEL.ToCharArray() | ForEach-Object { "{0:x2}" -f [int]$_ }) -join "")
$RSA_CAPABILITIES = "decrypt-oaep:decrypt-pkcs:sign-attestation-certificate:sign-pkcs:sign-pss"

echo "---------------------- RSA keys --------------------- "

foreach ($size in $RSA_KEYSIZES) {
    echo "**********************************"
    echo "            RSA$size"
    echo "**********************************"
    echo "=== Generate on YubiHSM"
    yubihsm-shell.exe -p password -a generate-asymmetric-key -i $keyid -l "rsaKey" -d "1" -c "sign-pkcs,sign-pss,decrypt-pkcs,decrypt-oaep,sign-attestation-certificate" -A "rsa$size"; CheckExitStatus -ECode $?
    CheckKeyInfo -KeyId $keyid -Algorithm "rsa$size" -Label "rsaKey" -Domains "1" -Origin "generated" -Capabilities $RSA_CAPABILITIES
    echo "=== Get public key of generated key"
    yubihsm-shell.exe -p password -a get-public-key -i $keyid --outformat=PEM --out pubkey.pem; CheckExitStatus -ECode $?

    echo "=== Import into YubiHSM"
    openssl.exe genrsa -out "rsa$size-keypair.pem" $size; CheckExitStatus -ECode $?
    yubihsm-shell.exe -p password -a put-asymmetric-key -i $import_keyid -l "rsaKeyImport" -d "2" -c "sign-pkcs,sign-pss,decrypt-pkcs,decrypt-oaep,sign-attestation-certificate" "--in=rsa$size-keypair.pem"; CheckExitStatus -ECode $?
    CheckKeyInfo -KeyId $import_keyid -Algorithm "rsa$size" -Label "rsaKeyImport" -Domains "2" -Origin "imported" -Capabilities $RSA_CAPABILITIES
    echo "=== Get public key of imported key"
    yubihsm-shell.exe -p password -a get-public-key -i $import_keyid --outformat=PEM --out pubkey_imported.pem; CheckExitStatus -ECode $?
    echo "=== Verify that the imported key is the key that was imported"
    CheckImportedPublicKey -KeyFile "rsa$size-keypair.pem" -HsmPubKey pubkey_imported.pem -Name "rsa$size"

    # The generated key is tested with all hash algorithms. The imported key is handled in the same way by the
    # HSM once it is imported, so one hash algorithm for each operation is enough to test that it works
    echo "=== Signing with generated key and"
    SignWithRsaKey -KeyId $keyid -Size $size -Tag "gen" -Hashes $HASHES
    echo "=== Signing with imported key and"
    SignWithRsaKey -KeyId $import_keyid -Size $size -Tag "import" -Hashes @("sha256")

    echo "=== Make self signed certificate"
    yubihsm-shell.exe -p password -a sign-attestation-certificate -i $keyid --attestation-id 0 --out cert.pem; CheckExitStatus -ECode $?
    openssl.exe x509 -in cert.pem -out cert.der -outform DER; CheckExitStatus -ECode $?
    yubihsm-shell.exe -p password -a put-opaque -i $keyid -l template_cert -A opaque-x509-certificate --in cert.der; CheckExitStatus -ECode $?
    yubihsm-shell.exe -p password -a sign-attestation-certificate -i $keyid --attestation-id=$keyid --out selfsigned_cert.pem; CheckExitStatus -ECode $?
    yubihsm-shell.exe -p password -a delete-object -i $keyid -t opaque; CheckExitStatus -ECode $?
    yubihsm-shell.exe -p password -a put-opaque -i $keyid -l java_cert -A opaque-x509-certificate --in selfsigned_cert.pem; CheckExitStatus -ECode $?
    echo "=== Sign attestation certificate"
    yubihsm-shell.exe -p password -a put-opaque -i $import_keyid -l template_cert -A opaque-x509-certificate --in cert.der; CheckExitStatus -ECode $?
    yubihsm-shell.exe -p password -a sign-attestation-certificate -i $keyid --attestation-id=$import_keyid --out selfsigned_cert.der; CheckExitStatus -ECode $?
    yubihsm-shell.exe -p password -a delete-object -i $import_keyid -t opaque; CheckExitStatus -ECode $?
    yubihsm-shell.exe -p password -a delete-object -i $keyid -t opaque; CheckExitStatus -ECode $?

    DecryptAndCompare -KeyId $keyid -PubKey pubkey.pem -Description "generated" -Mode "full"
    DecryptAndCompare -KeyId $import_keyid -PubKey pubkey_imported.pem -Description "imported" -Mode "quick"

    echo "=== Delete keys"
    yubihsm-shell.exe -p password -a delete-object -i $keyid -t asymmetric-key; CheckExitStatus -ECode $?
    yubihsm-shell.exe -p password -a delete-object -i $import_keyid -t asymmetric-key; CheckExitStatus -ECode $?
}

cd ..
Remove-Item -Path "$TEST_DIR" -Recurse -ErrorAction SilentlyContinue

Set-PSDebug -Trace 0
