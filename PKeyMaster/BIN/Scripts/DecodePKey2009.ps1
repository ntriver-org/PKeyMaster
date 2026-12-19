<#
.SYNOPSIS
    Decodes Windows 8+ and Office 2013+ (PKey2009) product keys.

.DESCRIPTION
    Decodes PKey2009-format product keys (Windows 8+, Office 2013+) by unpacking the Base24
    sequence. Uses the position of 'N' to realign the base conversion. Extracts Group ID,
    Serial, Security, Upgrade, and Extra, and validates the CRC checksum.

.PARAMETER Key
    The 25-character product key to decode (must contain exactly one 'N', not as the last character).

.PARAMETER PassThru
    Returns a custom PowerShell object with the decoded properties instead of just writing to the console.

.NOTES
    Compatible with PowerShell 3.0 (.NET Framework 4.0) and later.
    Requires Libs\Common.psm1 for shared helper functions.

.EXAMPLE
    .\DecodePKey2009.ps1 -Key "XXXXN-XXXXX-XXXXX-XXXXX-XXXXX"
#>
param(
    [Parameter(Mandatory = $true)]
    [string]$Key,
    [switch]$PassThru
)

# ===============================================================================================================================
# Initialization & dependencies
# ===============================================================================================================================

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
if (-not $scriptDir) { $scriptDir = "." }
Import-Module "$scriptDir\Libs\Common.psm1"

# ===============================================================================================================================
# Product key validation & cleanup
# ===============================================================================================================================

# PKey2009 keys always contain exactly one 'N', never as the last character
$Key = $Key.Trim().ToUpper()
$cleanKey = $Key.Replace('-', '')
$nPos = $cleanKey.IndexOf('N')
$alphabet = 'BCDFGHJKMPQRTVWXY2346789'
$group = "[${alphabet}N]{5}"

if ($Key -notmatch "^$group-$group-$group-$group-[${alphabet}N]{4}[$alphabet]$" -or
    $nPos -lt 0 -or $nPos -ne $cleanKey.LastIndexOf('N')) {
    Write-Color "'$Key' is not a valid PKey2009 key." "BgRed"
    return
}

# ===============================================================================================================================
# Base24 decoding
# ===============================================================================================================================

# The position of 'N' in the key is used as the first digit; the rest follow in order
[bigint]$keyNum = $nPos
foreach ($ch in $cleanKey.ToCharArray()) {
    if ($ch -ne 'N') { $keyNum = $keyNum * 24 + $alphabet.IndexOf($ch) }
}

# ===============================================================================================================================
# Bit parsing & decoding
# ===============================================================================================================================

[int64]$grp = $keyNum -band 0xFFFFF
[int64]$ser = ($keyNum -shr 20) -band 0x3FFFFFFF
[int64]$sec = ($keyNum -shr 50) -band 0x1FFFFFFFFFFFFF
[int64]$csum = ($keyNum -shr 103) -band 0x3FF
[int64]$upg = ($keyNum -shr 113) -band 1
[int64]$ext = ($keyNum -shr 114) -band 1

# ===============================================================================================================================
# CRC checksum validation
# ===============================================================================================================================

# Zero checksum (bits 103..112) and unused high bits (115..127)
$checkBytes = New-Object byte[] 16
$rawBytes = $keyNum.ToByteArray()
[Array]::Copy($rawBytes, $checkBytes, [Math]::Min($rawBytes.Length, 16))
$checkBytes[12] = $checkBytes[12] -band 0x7F
$checkBytes[13] = 0
$checkBytes[14] = $checkBytes[14] -band 0x06
$checkBytes[15] = 0

# CRC-32/BZIP2
$crcPoly = 0x04C11DB7
$crcMask32 = 0xFFFFFFFFL
$crcHighBit = 0x80000000L

[uint32]$crc = $crcMask32
foreach ($byte in $checkBytes) {
    $crc = $crc -bxor ([uint32]$byte -shl 24)
    for ($bit = 0; $bit -lt 8; $bit++) {
        $msbSet = ($crc -band $crcHighBit) -ne 0
        $crc = $crc -shl 1
        if ($msbSet) { $crc = $crc -bxor $crcPoly }
    }
}

$expected = [int64](($crc -bxor $crcMask32) -band 0x3FF)
$valid = ($csum -eq $expected)

# ===============================================================================================================================
# Console output
# ===============================================================================================================================

$upgText = if ($upg -eq 1) { "Yes" } else { "No" }
$csumStatus = if ($valid) { "Valid" } else { "Invalid" }
$csumText = "$csum ($csumStatus)"
$f = "{0,-18}: {1}"

Write-Output ""
Write-Output ($f -f "Product Key", $Key)
Write-Output ($f -f "Group", $grp)
Write-Output ($f -f "Serial", $ser)
Write-Output ($f -f "Security", $sec)
if ($valid) {
    Write-Output ($f -f "Checksum", $csumText)
}
else {
    Write-Color ($f -f "Checksum", $csumText) "BgRed"
}
Write-Output ($f -f "Upgrade", $upgText)
Write-Output ($f -f "Extra", $ext)
Write-Output ""

# ===============================================================================================================================
# Object return (PassThru)
# ===============================================================================================================================

if ($PassThru) {
    [pscustomobject]@{
        Key           = $Key
        Group         = $grp
        Serial        = $ser
        Security      = $sec
        Checksum      = $csum
        ChecksumValid = $valid
        Upgrade       = $upg
        Extra         = $ext
    }
}

# ===============================================================================================================================
