# This script runs on Powershell. If running tests on the current Powershell terminal is not permitted, run the
# following command to allow it only on the current terminal:
#       >> Set-ExecutionPolicy -ExecutionPolicy Bypass -Scope Process

if($args.length -ne 3) {
    echo "Usage: ./pkcs11_exportable_cert_test.ps1 <connector URL> <path to yubihsm-shell.exe> <path to PKCS11 module>"
    echo ""
    echo "Tests that a certificate imported through PKCS11 is exportable"
    echo ""
    echo "This script expects that libyubihsm.dll and libcrypto.dll are on PATH"
    exit
}

if ((Get-Command "pkcs11-tool.exe" -ErrorAction SilentlyContinue) -eq $null)
{
    $env:Path +=";C:\Program Files\OpenSC Project\OpenSC\tools"
}

$CONNECTOR=$args[0]
$SHELL_BIN=$args[1]
$MODULE=$args[2]

$CERT_ID="2525"

# The certificate template is shared with the bash tests
$CERT_FILE = (Resolve-Path "$PSScriptRoot\..\bash\test_x509template.pem").Path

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
        exit 1
    }
    echo "$Description ... OK!"
}

# Runs a command and fails the script if it does not succeed or if its output does not match the pattern
function TestMatch {
    param (
        $Description,
        $Pattern,
        $Exe,
        $Arguments
    )
    $output = & $Exe @Arguments 2>&1 | Out-String
    if (($LASTEXITCODE -ne 0) -or ($output -notmatch $Pattern)) {
        echo "$Exe $Arguments"
        echo $output
        exit 1
    }
    echo "$Description ... OK!"
}

$TEST_DIR = "pkcs11_test_dir"
Remove-Item -Path "$TEST_DIR" -Recurse -ErrorAction SilentlyContinue
New-Item $TEST_DIR -type Directory -Force
cd $TEST_DIR

$PKCS11_CONF = "$((Get-Location).Path)\pkcs11.conf"
WriteFile $PKCS11_CONF "connector=$CONNECTOR`n"
$env:YUBIHSM_PKCS11_CONF = $PKCS11_CONF

echo "****************************************************"
echo "     PKCS11 exportable certificate"
echo "****************************************************"

Test "   Import X509Certificate" "pkcs11-tool.exe" @("--module", $MODULE, "--login", "--pin", "0001password", "--write-object", $CERT_FILE, "--id", $CERT_ID, "--type", "cert")
TestMatch "   Get info for the certificate object" "exportable-under-wrap" $SHELL_BIN @("-C", $CONNECTOR, "-p", "password", "-a", "get-object-info", "-i", "0x$CERT_ID", "-t", "opaque")

# Clean up
Remove-Item Env:\YUBIHSM_PKCS11_CONF -ErrorAction SilentlyContinue
Test "   Delete certificate object $CERT_ID" $SHELL_BIN @("-C", $CONNECTOR, "-p", "password", "-a", "delete-object", "-i", "0x$CERT_ID", "-t", "opaque")
cd ..
Remove-Item -Path "$TEST_DIR" -Recurse -ErrorAction SilentlyContinue
