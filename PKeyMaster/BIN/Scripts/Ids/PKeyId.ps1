<#
.SYNOPSIS
    Encodes a PKey2005 or PKey2009 product key into its PKey ID.

.DESCRIPTION
    Computes the PKey ID from a PKey2005 or PKey2009 product key by building the SPP
    binding blocks (with CRC-32/BZIP2 checksums), hashing them with SHA-256, and
    formatting the first 16 bytes as a GUID.

    The algorithm is detected automatically: keys containing 'N' use PKey2009;
    otherwise PKey2005 is used. Use -Vista for Windows Vista (PKey2005) keys.

    Encoding only: PKey IDs are one-way SHA-256 hashes and cannot be decoded back into
    a product key.

.PARAMETER Encode
    Encodes the product key into a PKey ID. Optional, as encoding is the only supported mode.

.PARAMETER ProductKey
    The 25-character 5x5 product key to encode.

.PARAMETER Vista
    Uses the Windows Vista PKey2005 binding block format.

.PARAMETER PassThru
    Returns a custom PowerShell object with PKeyId, ProductKey, Algorithm, and Vista
    instead of only writing to the console.

.NOTES
    Compatible with PowerShell 3.0 (.NET Framework 4.0) and later.
    Requires Libs\Common.psm1 for shared helper functions.
    PKey ID is a one-way hash (encode only; decoding is not possible).

.EXAMPLE
    .\PKeyId.ps1 -Encode -ProductKey "FJ82H-XT6CR-J8D7P-XQJJ2-GPDD4"
.EXAMPLE
    .\PKeyId.ps1 -Encode -ProductKey "4D2XH-PRBMM-8Q22B-K8BM3-MRW4W" -Vista
.EXAMPLE
    .\PKeyId.ps1 -ProductKey "VK7JG-NPHTM-C97JM-9MPGT-3V66T" -PassThru
#>
param(
    [switch]$Encode,

    [string]$ProductKey,
    [switch]$Vista,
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

function New-VistaPKeyBindingBlock {
    param(
        [int]$Type,
        [string]$Value,
        [string]$Data = $null
    )

    # Encode strings as null-terminated UTF-16LE (no 8-byte padding on Vista)
    $bufValue = [System.Text.Encoding]::Unicode.GetBytes($Value + "`0")
    $bufData = [byte[]]@()
    if ($Data) {
        $bufData = [System.Text.Encoding]::Unicode.GetBytes($Data + "`0")
    }

    # Build 20-byte header: [Type, 0, ValueLen, DataLen, CRC32(data only)]
    $crc = Get-Crc32Bzip2 $bufData
    $header = [byte[]](
        [BitConverter]::GetBytes([int32]$Type) +
        [BitConverter]::GetBytes([int32]0) +
        [BitConverter]::GetBytes([int32]$bufValue.Length) +
        [BitConverter]::GetBytes([int32]$bufData.Length) +
        [BitConverter]::GetBytes([uint32]$crc)
    )

    return , ([byte[]]($header + $bufValue + $bufData))
}

# ===============================================================================================================================
# Encode processing
# ===============================================================================================================================

if (-not $ProductKey) {
    Write-Color "Please provide -ProductKey to encode a PKey ID." "BgRed"
    return
}

$ProductKey = $ProductKey.Trim().ToUpper()
$alphabet = 'BCDFGHJKMPQRTVWXY2346789N'
$group = "[$alphabet]{5}"
if ($ProductKey -notmatch "^($group-){4}$group$") {
    Write-Color "'$ProductKey' is not a valid 5x5 product key format." "BgRed"
    return
}

$algoNum = if ($ProductKey.Contains('N')) { "2009" } else { "2005" }
if ($Vista -and $algoNum -eq "2009") {
    Write-Color "Windows Vista only supports PKey2005 keys." "BgRed"
    return
}
$Algorithm = "msft:rm/algorithm/pkey/$algoNum"

if ($Vista) {
    $bAlgo = New-VistaPKeyBindingBlock -Type 1 -Value "PKeyAlgorithm" -Data $Algorithm
    $bSpec = New-VistaPKeyBindingBlock -Type 3 -Value "PKeySpecificData"
    $bKey = New-VistaPKeyBindingBlock -Type 1 -Value "PKeyString" -Data $ProductKey
    $payload = [byte[]]($bAlgo + $bSpec + $bKey)
}
else {
    $bKey = New-PKeyBindingBlock -Type 2 -Value "SppPkeyBindingProductKey" -Data $ProductKey
    $bMisc = New-PKeyBindingBlock -Type 4 -Value "SppPkeyBindingMiscData"
    $bAlgo = New-PKeyBindingBlock -Type 2 -Value "SppPkeyBindingAlgorithm" -Data $Algorithm
    $payload = [byte[]]($bKey + $bMisc + $bAlgo)
}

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

# ===============================================================================================================================
# Console output
# ===============================================================================================================================

$f = "{0,-18}: {1}"

Write-Output ""
Write-Color ($f -f "PKey ID", $PKeyId) "BgGreen"
Write-Output ($f -f "Product Key", $ProductKey)
Write-Output ($f -f "Algorithm", $Algorithm)
if ($Vista) {
    Write-Output ($f -f "Format", "Windows Vista")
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
        Vista      = [bool]$Vista
    }
}

# ===============================================================================================================================
