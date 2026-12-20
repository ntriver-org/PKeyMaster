<#
.SYNOPSIS
    Encodes a PKey2005 or PKey2009 product key into its PKey ID.

.DESCRIPTION
    Computes the PKey ID from a PKey2005 or PKey2009 product key and algorithm by
    building the SPP binding blocks (with CRC-32/BZIP2 checksums), hashing them with
    SHA-256, and formatting the first 16 bytes as a GUID.

    Encoding only: PKey IDs are one-way SHA-256 hashes and cannot be decoded back into
    a product key.

.PARAMETER Encode
    Encodes the product key into a PKey ID. Optional, as encoding is the only supported mode.

.PARAMETER ProductKey
    The 25-character 5x5 product key to encode.

.PARAMETER Algorithm
    The algorithm type: 'PKey2005' or 'PKey2009'.

.PARAMETER PassThru
    Returns a custom PowerShell object with PKeyId, ProductKey, Algorithm, and Note
    instead of only writing to the console.

.NOTES
    Compatible with PowerShell 3.0 (.NET Framework 4.0) and later.
    Requires Libs\Common.psm1 for shared helper functions.
    PKey ID is a one-way hash (encode only; decoding is not possible).
    The formula for Windows Vista is different and is not included yet.

.EXAMPLE
    .\PKeyId.ps1 -Encode -ProductKey "FJ82H-XT6CR-J8D7P-XQJJ2-GPDD4" -Algorithm "PKey2005"
.EXAMPLE
    .\PKeyId.ps1 -Encode -ProductKey "VK7JG-NPHTM-C97JM-9MPGT-3V66T" -Algorithm "PKey2009"
.EXAMPLE
    .\PKeyId.ps1 -ProductKey "VK7JG-NPHTM-C97JM-9MPGT-3V66T" -Algorithm "2009" -PassThru
#>
param(
    [switch]$Encode,

    [string]$ProductKey,
    [string]$Algorithm,
    [switch]$PassThru
)

# ===============================================================================================================================
# Initialization & dependencies
# ===============================================================================================================================

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
if (-not $scriptDir) { $scriptDir = "." }
Import-Module "$scriptDir\..\Libs\Common.psm1"

# ===============================================================================================================================
# Helper functions
# ===============================================================================================================================

function Get-Crc32Bzip2([byte[]]$Bytes) {
    # CRC-32/BZIP2
    $crcPoly = 0x04C11DB7
    $crcMask32 = 0xFFFFFFFFL
    $crcHighBit = 0x80000000L

    [uint32]$crc = $crcMask32
    foreach ($byte in $Bytes) {
        $crc = $crc -bxor ([uint32]$byte -shl 24)
        for ($bit = 0; $bit -lt 8; $bit++) {
            $msbSet = ($crc -band $crcHighBit) -ne 0
            $crc = $crc -shl 1
            if ($msbSet) { $crc = $crc -bxor $crcPoly }
        }
    }

    return [uint32]($crc -bxor $crcMask32)
}

# ===============================================================================================================================

function New-PKeyBindingBlock {
    param(
        [int]$Type,
        [string]$Value,
        [string]$Data = $null
    )

    # Encode strings as null-terminated UTF-16LE
    $bufValue = [System.Text.Encoding]::Unicode.GetBytes($Value + "`0")
    $bufData = [byte[]]@()
    if ($Data) {
        $bufData = [System.Text.Encoding]::Unicode.GetBytes($Data + "`0")
    }

    # Zero-pad each string to an 8-byte boundary (CRC uses unpadded bytes)
    $padValue = New-Object byte[] ($bufValue.Length + ((8 - ($bufValue.Length % 8)) % 8))
    $bufValue.CopyTo($padValue, 0)

    $padData = [byte[]]@()
    if ($bufData.Length) {
        $padData = New-Object byte[] ($bufData.Length + ((8 - ($bufData.Length % 8)) % 8))
        $bufData.CopyTo($padData, 0)
    }

    # Build 16-byte header: [CRC32, Type, ValueLen, DataLen]
    $header = [byte[]](
        [BitConverter]::GetBytes(0) +
        [BitConverter]::GetBytes($Type) +
        [BitConverter]::GetBytes($bufValue.Length) +
        [BitConverter]::GetBytes($bufData.Length)
    )

    # Compute CRC-32/BZIP2 over header (CRC field = 0) + unpadded strings
    $crc = Get-Crc32Bzip2 ([byte[]]($header + $bufValue + $bufData))
    [BitConverter]::GetBytes($crc).CopyTo($header, 0)

    return , ([byte[]]($header + $padValue + $padData))
}

# ===============================================================================================================================
# Encode processing
# ===============================================================================================================================

if (-not $Algorithm -or ($Algorithm -notmatch "2005|2009")) {
    Write-Color "Please specify -Algorithm ('PKey2005' or 'PKey2009') to encode a PKey ID." "BgRed"
    return
}
$algoNum = if ($Algorithm -match "2009") { "2009" } else { "2005" }
$Algorithm = "msft:rm/algorithm/pkey/$algoNum"

if (-not $ProductKey) {
    Write-Color "Please provide -ProductKey to encode a PKey ID." "BgRed"
    return
}

$ProductKey = $ProductKey.Trim().ToUpper()
$cleanKey = $ProductKey.Replace('-', '')
$alphabet = 'BCDFGHJKMPQRTVWXY2346789'

if ($algoNum -eq "2009") {
    $nPos = $cleanKey.IndexOf('N')
    $group = "[${alphabet}N]{5}"
    if ($ProductKey -notmatch "^$group-$group-$group-$group-[${alphabet}N]{4}[$alphabet]$" -or
        $nPos -lt 0 -or $nPos -ne $cleanKey.LastIndexOf('N')) {
        Write-Color "'$ProductKey' is not a valid PKey2009 key." "BgRed"
        return
    }
}
else {
    $group = "[$alphabet]{5}"
    if ($ProductKey -notmatch "^$group-$group-$group-$group-$group$") {
        Write-Color "'$ProductKey' is not a valid PKey2005 key." "BgRed"
        return
    }
}

$bKey = New-PKeyBindingBlock -Type 2 -Value "SppPkeyBindingProductKey" -Data $ProductKey
$bMisc = New-PKeyBindingBlock -Type 4 -Value "SppPkeyBindingMiscData"
$bAlgo = New-PKeyBindingBlock -Type 2 -Value "SppPkeyBindingAlgorithm" -Data $Algorithm

$payload = [byte[]]($bKey + $bMisc + $bAlgo)

$sha256 = [System.Security.Cryptography.SHA256]::Create()
try {
    $hash = $sha256.ComputeHash($payload)
}
finally {
    $sha256.Dispose()
}

$guidBytes = New-Object byte[] 16
[Array]::Copy($hash, 0, $guidBytes, 0, 16)
$PKeyId = (New-Object System.Guid (, $guidBytes)).ToString()

$note = if ($algoNum -eq "2005") {
    "The formula for Windows Vista is different and is not included yet."
}
else {
    $null
}

# ===============================================================================================================================
# Console output
# ===============================================================================================================================

$f = "{0,-18}: {1}"

Write-Output ""
Write-Color ($f -f "PKey ID", $PKeyId) "BgGreen"
Write-Output ($f -f "Product Key", $ProductKey)
Write-Output ($f -f "Algorithm", $Algorithm)
if ($note) {
    Write-Color ($f -f "Note", $note) "BgGray"
}
Write-Output ""

# ===============================================================================================================================
# Object return (PassThru)
# ===============================================================================================================================

if ($PassThru) {
    [pscustomobject]@{
        PKeyId     = $PKeyId
        ProductKey = $ProductKey
        Algorithm  = $Algorithm
        Note       = $note
    }
}

# ===============================================================================================================================
