# This script runs on Powershell. If running tests on the current Powershell terminal is not permitted, run the
# following command to allow it only on the current terminal:
#       >> Set-ExecutionPolicy -ExecutionPolicy Bypass -Scope Process

if($args.length -ne 3) {
    echo "Usage: ./pkcs11_asymauth_test.ps1 <path to yubihsm-shell.exe> <connector URL> <path to PKCS11 module>"
    echo ""
    echo "Tests asymmetric authentication through the PKCS11 module using an EC P256 key"
    echo "stored in a PEM file (the 'authkey-file' configuration option), as well as a key derived from a password."
    echo ""
    echo "This script expects that libyubihsm.dll and libcrypto.dll are on PATH, and that openssl.exe is available"
    exit
}

if ((Get-Command "pkcs11-tool.exe" -ErrorAction SilentlyContinue) -eq $null)
{
    $env:Path +=";C:\Program Files\OpenSC Project\OpenSC\tools"
}

$SHELL_BIN=$args[0]
$CONNECTOR=$args[1]
$MODULE=$args[2]

$AUTHKEY_ID="0003"
$AUTHKEY_PASSWORD="foo123bar"

# Key stored in a PEM file that is not password protected. The PKCS11 PIN is just "@<key ID>"
$NOPASS_AUTHKEY_ID="0004"

# Key derived from a password. There is no 'authkey-file' entry for this ID, so the
# PKCS11 module derives the private key from the PIN
$DERIVED_AUTHKEY_ID="0005"
$DERIVED_AUTHKEY_PASSWORD="derivedpass123"

$WORK_DIR = (Get-Location).Path
$PLAIN_KEY = "$WORK_DIR\authkey_file_privkey_plain.pem"
$ENC_KEY = "$WORK_DIR\authkey_file_privkey.pem"
$PUBKEY = "$WORK_DIR\authkey_file_pubkey.pem"
$DERIVED_PASSWORD_FILE = "$WORK_DIR\authkey_derived_password.txt"
$PKCS11_CONF = "$WORK_DIR\authkey_file_pkcs11.conf"

# Native commands write progress to stderr, which must not be treated as an error
$ErrorActionPreference = "Continue"

# Writes text to a file as UTF-8 without BOM and without a trailing newline
function WriteFile {
    param (
        $Path,
        $Text
    )
    [System.IO.File]::WriteAllText($Path, $Text, (New-Object System.Text.UTF8Encoding $false))
}

# Runs a command and fails the script if it does not succeed
function Test {
    param (
        $Description,
        $Exe,
        $Arguments
    )
    $output = & $Exe @Arguments 2>&1 | Out-String
    if ($LASTEXITCODE -ne 0) {
        echo "$Exe $Arguments"
        echo $output
        Cleanup
        exit 1
    }
    echo "$Description ... OK!"
}

# Runs a command that is expected to fail
function TestFail {
    param (
        $Description,
        $Exe,
        $Arguments
    )
    $output = & $Exe @Arguments 2>&1 | Out-String
    if ($LASTEXITCODE -eq 0) {
        echo "$Exe $Arguments"
        echo $output
        Cleanup
        exit 1
    }
    echo "$Description ... OK!"
}

function Cleanup {
    Remove-Item Env:\YUBIHSM_PKCS11_CONF -ErrorAction SilentlyContinue
    foreach ($id in @($AUTHKEY_ID, $DERIVED_AUTHKEY_ID, $NOPASS_AUTHKEY_ID)) {
        & $SHELL_BIN -C $CONNECTOR -p password -a delete-object -i $id -t authentication-key > $null 2>&1
    }
    Remove-Item -Path $PLAIN_KEY, $ENC_KEY, $PUBKEY, $DERIVED_PASSWORD_FILE, $PKCS11_CONF -ErrorAction SilentlyContinue
}

echo "****************************************************"
echo "     PKCS11 asymmetric authentication using a file"
echo "****************************************************"

# Generate an EC P256 keypair. The private key is stored encrypted, the PKCS11 module uses the PIN as its password
Test "   Generate EC P256 keypair with OpenSSL" "openssl.exe" @("ecparam", "-genkey", "-name", "prime256v1", "-noout", "-out", $PLAIN_KEY)
Test "   Encrypt private key with a password" "openssl.exe" @("ec", "-in", $PLAIN_KEY, "-aes256", "-passout", "pass:$AUTHKEY_PASSWORD", "-out", $ENC_KEY)
Test "   Extract public key" "openssl.exe" @("ec", "-in", $PLAIN_KEY, "-pubout", "-out", $PUBKEY)

# Import the public key as an asymmetric authentication key
Test "   Import public key as asymmetric authentication key 0x$AUTHKEY_ID" $SHELL_BIN @("-C", $CONNECTOR, "-p", "password", "-a", "put-authentication-key-asym", "-i", $AUTHKEY_ID, "-l", "authkey_file", "-d", "1", "-c", "all", "--delegated", "all", "--in", $PUBKEY)
Test "   Get info for the asymmetric authentication key" $SHELL_BIN @("-C", $CONNECTOR, "-p", "password", "-a", "get-object-info", "-i", $AUTHKEY_ID, "-t", "authentication-key")

# Import the same public key again under another ID. It is used with authkey_file_privkey_plain.pem, the unencrypted private key
Test "   Import public key as asymmetric authentication key 0x$NOPASS_AUTHKEY_ID" $SHELL_BIN @("-C", $CONNECTOR, "-p", "password", "-a", "put-authentication-key-asym", "-i", $NOPASS_AUTHKEY_ID, "-l", "authkey_nopass", "-d", "1", "-c", "all", "--delegated", "all", "--in", $PUBKEY)

# Import the public key derived from a password as an asymmetric authentication key
WriteFile $DERIVED_PASSWORD_FILE $DERIVED_AUTHKEY_PASSWORD
Test "   Import derived public key as asymmetric authentication key 0x$DERIVED_AUTHKEY_ID" $SHELL_BIN @("-C", $CONNECTOR, "-p", "password", "-a", "put-authentication-key-asym", "-i", $DERIVED_AUTHKEY_ID, "-l", "authkey_derived", "-d", "1", "-c", "all", "--delegated", "all", "--informat", "password", "--in", $DERIVED_PASSWORD_FILE)

# Create the PKCS11 configuration file. Forward slashes are used in the paths of the key files
$ENC_KEY_CFG = $ENC_KEY.Replace("\", "/")
$PLAIN_KEY_CFG = $PLAIN_KEY.Replace("\", "/")
WriteFile $PKCS11_CONF ("connector=$CONNECTOR`nauthkey-file=${AUTHKEY_ID}:$ENC_KEY_CFG`nauthkey-file=${NOPASS_AUTHKEY_ID}:$PLAIN_KEY_CFG`n")
$env:YUBIHSM_PKCS11_CONF = $PKCS11_CONF
echo "   Create PKCS11 configuration file ... OK!"

# Authenticate through the PKCS11 module using the key in the file. The PIN is "@<key ID><password>"
Test "   List objects using the authentication key from file" "pkcs11-tool.exe" @("--module", $MODULE, "--login", "--pin", "@$AUTHKEY_ID$AUTHKEY_PASSWORD", "--list-objects")

# A wrong password must not be able to decrypt the key file
TestFail "   Login with wrong password fails" "pkcs11-tool.exe" @("--module", $MODULE, "--login", "--pin", "@${AUTHKEY_ID}wrongpassword", "--list-objects")

# The key file is not encrypted, so only the key ID is needed as PIN
Test "   List objects using the unprotected authentication key from file" "pkcs11-tool.exe" @("--module", $MODULE, "--login", "--pin", "@$NOPASS_AUTHKEY_ID", "--list-objects")

# Only the key ID is not enough for an encrypted key file or for a derived key
TestFail "   Login with only the key ID fails for a password protected key file" "pkcs11-tool.exe" @("--module", $MODULE, "--login", "--pin", "@$AUTHKEY_ID", "--list-objects")
TestFail "   Login with only the key ID fails for a derived key" "pkcs11-tool.exe" @("--module", $MODULE, "--login", "--pin", "@$DERIVED_AUTHKEY_ID", "--list-objects")

# No 'authkey-file' entry for this ID: the private key is derived from the PIN
Test "   List objects using the derived authentication key" "pkcs11-tool.exe" @("--module", $MODULE, "--login", "--pin", "@$DERIVED_AUTHKEY_ID$DERIVED_AUTHKEY_PASSWORD", "--list-objects")

Remove-Item Env:\YUBIHSM_PKCS11_CONF -ErrorAction SilentlyContinue
foreach ($id in @($AUTHKEY_ID, $DERIVED_AUTHKEY_ID, $NOPASS_AUTHKEY_ID)) {
    Test "   Delete asymmetric authentication key $id" $SHELL_BIN @("-C", $CONNECTOR, "-p", "password", "-a", "delete-object", "-i", $id, "-t", "authentication-key")
}

Cleanup
