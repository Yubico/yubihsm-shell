$ARCH=$args[0]
if($ARCH -eq "x86")
{
    if ((Get-Command "yubihsm-shell.exe" -ErrorAction SilentlyContinue) -eq $null)
    {
        $env:Path += ";C:/Program Files (x86)/Yubico/YubiHSM Shell/bin;C:/Users/dev/vcpkg/vcpkg-master/packages/openssl-windows_x86-windows/bin"
    }
}
elseif ($ARCH -eq "x64")
{
    if ((Get-Command "yubihsm-shell.exe" -ErrorAction SilentlyContinue) -eq $null)
    {
        $env:Path += ";C:/Program Files/Yubico/YubiHSM Shell/bin;C:/Users/dev/vcpkg/vcpkg-master/packages/openssl-windows_x64-windows/bin"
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

$env:Path += ";C:\Users\dev\vcpkg\vcpkg-master\packages\openssl-windows_x64-windows\tools\openssl"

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

# Sign with ECDSA using the given hash sizes. The algorithm of the key ($Algo) is used in the file names
function SignWithEcKey {
    param (
        $KeyId,
        $Algo,
        $Tag,
        $HashSizes
    )
    foreach ($h in $HashSizes) {
        echo "===== ecdsa-sha$h"
        yubihsm-shell.exe -p password -a sign-ecdsa -i $KeyId -A "ecdsa-sha$h" --in data.txt --out "data.$Algo-sha$h$Tag.sig"; CheckExitStatus -ECode $?
    }
}

$keyid=100
$import_keyid=200
$EC_ALGOS = @("ecp224", "ecp256", "ecp384", "ecp521", "eck256", "ecbp256", "ecbp384", "ecbp512")
$EC_CURVES = @("secp224r1", "secp256r1", "secp384r1", "secp521r1", "secp256k1", "brainpoolP256r1", "brainpoolP384r1", "brainpoolP512r1")
$HASH_SIZES = @("1", "256", "384", "512")

echo "---------------------- EC keys --------------------- "

for ($i = 0; $i -lt $EC_ALGOS.Count; $i++) {
    $algo = $EC_ALGOS[$i]
    $curve = $EC_CURVES[$i]

    echo "**********************************"
    echo "            $algo"
    echo "**********************************"
    echo "=== Generate"
    yubihsm-shell.exe -p password -a generate-asymmetric-key -i $keyid -l "ecKey" -d "5,8,13" -c "sign-ecdsa,derive-ecdh,sign-attestation-certificate" -A $algo; CheckExitStatus -ECode $?
    CheckKeyInfo -KeyId $keyid -Algorithm $algo -Label "ecKey" -Domains "5:8:13" -Origin "generated" -Capabilities "derive-ecdh:sign-attestation-certificate:sign-ecdsa"
    yubihsm-shell.exe -p password -a get-public-key -i $keyid --outformat=PEM --out "$algo-gen.pubkey"; CheckExitStatus -ECode $?

    echo "=== Import"
    openssl.exe ecparam -genkey -name $curve -noout -out "$curve-keypair.pem"; CheckExitStatus -ECode $?
    yubihsm-shell.exe -p password -a put-asymmetric-key -i $import_keyid -l "ecKeyImport" -d "2,6,7" -c "sign-ecdsa,sign-attestation-certificate" "--in=$curve-keypair.pem"; CheckExitStatus -ECode $?
    CheckKeyInfo -KeyId $import_keyid -Algorithm $algo -Label "ecKeyImport" -Domains "2:6:7" -Origin "imported" -Capabilities "sign-attestation-certificate:sign-ecdsa"
    yubihsm-shell.exe -p password -a get-public-key -i $import_keyid --outformat=PEM --out "$algo-import.pubkey"; CheckExitStatus -ECode $?
    echo "=== Verify that the imported key is the key that was imported"
    openssl.exe ec -in "$curve-keypair.pem" -pubout -out "$curve-pubkey.pem"; CheckExitStatus -ECode $?
    CheckImportedPublicKey -KeyFile "$curve-keypair.pem" -HsmPubKey "$algo-import.pubkey" -Name $algo

    # The generated key is tested with all hash algorithms. The imported key is handled in the same way by the
    # HSM once it is imported, so one hash algorithm is enough to test that it works
    echo "=== Signing with generated key and"
    SignWithEcKey -KeyId $keyid -Algo $algo -Tag "gen" -HashSizes $HASH_SIZES
    echo "=== Signing with imported key and"
    SignWithEcKey -KeyId $import_keyid -Algo $algo -Tag "import" -HashSizes @("256")

    echo "=== Get attestation certificate and a selfsigned certificate"
    yubihsm-shell.exe -p password -a sign-attestation-certificate -i $keyid --attestation-id 0 --out cert.pem; CheckExitStatus -ECode $?
    openssl.exe x509 -in cert.pem -out cert.der -outform DER; CheckExitStatus -ECode $?
    yubihsm-shell.exe -p password -a put-opaque -i $keyid -l template_cert -A opaque-x509-certificate --in cert.der; CheckExitStatus -ECode $?
    yubihsm-shell.exe -p password -a sign-attestation-certificate -i $keyid --attestation-id=$keyid --out selfsigned_cert.pem; CheckExitStatus -ECode $?
    yubihsm-shell.exe -p password -a delete-object -i $keyid -t opaque; CheckExitStatus -ECode $?
    yubihsm-shell.exe -p password -a put-opaque -i $keyid -l java_cert -A opaque-x509-certificate --in selfsigned_cert.pem; CheckExitStatus -ECode $?
    rm selfsigned_cert.pem
    echo "=== Sign attestation certificate"
    yubihsm-shell.exe -p password -a put-opaque -i $import_keyid -l template_cert -A opaque-x509-certificate --in cert.der; CheckExitStatus -ECode $?
    yubihsm-shell.exe -p password -a sign-attestation-certificate -i $keyid --attestation-id=$import_keyid --out selfsigned_cert.der; CheckExitStatus -ECode $?

    echo "=== Derive ECDH"
    yubihsm-shell.exe -p password -a derive-ecdh -i $keyid --in "$curve-pubkey.pem"; CheckExitStatus -ECode $?

    echo "=== Delete"
    yubihsm-shell.exe -p password -a delete-object -i $keyid -t asymmetric-key; CheckExitStatus -ECode $?
    yubihsm-shell.exe -p password -a delete-object -i $keyid -t opaque; CheckExitStatus -ECode $?
    yubihsm-shell.exe -p password -a delete-object -i $import_keyid -t asymmetric-key; CheckExitStatus -ECode $?
    yubihsm-shell.exe -p password -a delete-object -i $import_keyid -t opaque; CheckExitStatus -ECode $?
}

cd ..
Remove-Item -Path "$TEST_DIR" -Recurse -ErrorAction SilentlyContinue

Set-PSDebug -Trace 0
