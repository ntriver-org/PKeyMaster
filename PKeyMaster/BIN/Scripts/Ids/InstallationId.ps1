<#
.SYNOPSIS
    Encodes and decodes Windows/Office Installation IDs (IIDs).

.DESCRIPTION
    Encodes licensing parameters (Hardware ID, Group ID, Key ID, Security, and Upgrade
    flag) into a 54-digit (PKey2005) or 63-digit (PKey2009) Installation ID, or decodes
    an existing Installation ID back into its embedded fields.

    Uses the 16-round SHA-1 Feistel cipher and mod-7 group checksums.

.PARAMETER Encode
    Encodes HWID, Group, Serial, Security, and Upgrade into an Installation ID.

.PARAMETER Decode
    Decodes an Installation ID (54 or 63 digits, dashes optional) to show its details.

.PARAMETER InstallationId
    The Installation ID string to decode.

.PARAMETER Format
    The IID format for encoding: 'PKey2005' (54-digit) or 'PKey2009' (63-digit).

.PARAMETER Hwid
    The 64-bit short Hardware ID (decimal or hex with '0x' prefix). Defaults to 0 if omitted.

.PARAMETER Group
    The group ID.

.PARAMETER Serial
    The product key serial number (Key ID).

.PARAMETER Security
    The security value (10-bit for PKey2005, 53-bit for PKey2009; bits 28..39 are not
    stored in 63-digit PKey2009 IIDs).

.PARAMETER Upgrade
    Upgrade flag ($true / $false).

.PARAMETER GetProductDetails
    Queries the PKeyConfigsMap database to retrieve and display matching product details.

.PARAMETER PassThru
    Returns a custom PowerShell object with the decoded/encoded properties instead of
    only writing to the console.

.NOTES
    Compatible with PowerShell 3.0 (.NET Framework 4.0) and later.
    Requires Libs\Common.psm1 for shared helper functions.

.EXAMPLE
    .\InstallationId.ps1 -Decode -InstallationId "032256117831434678074230602314074523249126309084049253142561841"
.EXAMPLE
    .\InstallationId.ps1 -Decode -InstallationId "0322561-1783143-4678074-2306023-1407452-3249126-3090840-4925314-2561841" -GetProductDetails
.EXAMPLE
    .\InstallationId.ps1 -Encode -Format "PKey2009" -Hwid "0xCBA7366804C7E00A" -Group 3312 -Serial 31048145 -Security 0
#>
param(
    [switch]$Encode,
    [switch]$Decode,

    [string]$InstallationId,

    [string]$Format,
    [string]$Hwid,
    [int]$Group = 0,
    [long]$Serial = 0,
    [long]$Security = 0,
    [bool]$Upgrade = $false,
    [switch]$GetProductDetails,
    [switch]$PassThru
)

# ===============================================================================================================================
# Initialization & dependencies
# ===============================================================================================================================

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
if (-not $scriptDir) { $scriptDir = "." }
Import-Module "$scriptDir\..\Libs\Common.psm1"

[byte[]]$iidKey = @(
    0x6B, 0xC8, 0x5E, 0xD4, 0xF0, 0xF8, 0xD8, 0x84,
    0x77, 0x41, 0x2A, 0x2F, 0x7D, 0x93, 0x13, 0xF4,
    0x1B, 0x8A, 0x66, 0xE6, 0xA2, 0x15, 0x95, 0xBB,
    0x0E, 0x9D, 0xB0, 0x67, 0x83, 0x32, 0x2B, 0x97,
    0x49, 0xFE, 0xD9, 0xCD, 0x7C, 0x7D, 0xDC, 0xEE,
    0xB0, 0x07, 0x12, 0xDF, 0xE7, 0x0B, 0x3B, 0xEB,
    0x56, 0xBD, 0x98, 0xDF, 0xFD, 0x27, 0xA6, 0xCF,
    0x5D, 0x84, 0x36, 0xC2, 0xF8, 0x73, 0x3A, 0x57
)

# ===============================================================================================================================
# Helper functions
# ===============================================================================================================================

function ConvertFrom-UnsignedBytes([byte[]]$Bytes) {
    $unsigned = New-Object byte[] ($Bytes.Length + 1)
    [Array]::Copy($Bytes, $unsigned, $Bytes.Length)
    return (New-Object System.Numerics.BigInteger (, $unsigned))
}

# ===============================================================================================================================

function ConvertTo-FixedBytes([System.Numerics.BigInteger]$Value, [int]$Length) {
    $buf = New-Object byte[] $Length
    $raw = $Value.ToByteArray()
    [Array]::Copy($raw, $buf, [Math]::Min($raw.Length, $Length))
    return , $buf
}

# ===============================================================================================================================

function Invoke-IidFeistel([byte[]]$Data, [switch]$Decrypt) {
    $half = [int][Math]::Floor($Data.Length / 2)
    $halfDwords = $half - ($half % 4)
    $tailOffset = $halfDwords + 4 - ($half % 4)
    $tailLen = $half - $halfDwords

    $first = New-Object byte[] $half
    $second = New-Object byte[] $half
    [Array]::Copy($Data, 0, $first, 0, $half)
    [Array]::Copy($Data, $half, $second, 0, $half)

    $lastLen = $Data.Length - ($half * 2)
    $shaInput = New-Object byte[] (1 + $half + 4)
    $shaInput[0] = 0x79

    $sha1 = [System.Security.Cryptography.SHA1]::Create()
    try {
        for ($i = 0; $i -lt 16; $i++) {
            $keyOff = if ($Decrypt) { 0x3C - (4 * $i) } else { 4 * $i }
            if ($Decrypt) {
                $source = $first
                $target = $second
            }
            else {
                $source = $second
                $target = $first
            }

            [Array]::Copy($source, 0, $shaInput, 1, $half)
            [Array]::Copy($iidKey, $keyOff, $shaInput, 1 + $half, 4)

            $digest = $sha1.ComputeHash($shaInput)
            for ($j = 0; $j -lt $halfDwords; $j++) {
                $target[$j] = $target[$j] -bxor $digest[$j]
            }
            for ($j = 0; $j -lt $tailLen; $j++) {
                $target[$halfDwords + $j] = $target[$halfDwords + $j] -bxor $digest[$tailOffset + $j]
            }

            $first, $second = $second, $first
        }
    }
    finally {
        $sha1.Dispose()
    }

    $result = New-Object byte[] $Data.Length
    [Array]::Copy($first, 0, $result, 0, $half)
    [Array]::Copy($second, 0, $result, $half, $half)
    if ($lastLen -gt 0) {
        [Array]::Copy($Data, $half * 2, $result, $half * 2, $lastLen)
    }
    return , $result
}

# ===============================================================================================================================

function Add-IidMod7Checksum([System.Numerics.BigInteger]$Value, [int]$PayloadDigits) {
    $digits = ([string]$Value).PadLeft($PayloadDigits, '0')
    $chunkSize = [int]($PayloadDigits / 9)

    $groups = for ($start = 0; $start -lt $PayloadDigits; $start += $chunkSize) {
        $chunk = $digits.Substring($start, $chunkSize)
        $sum = 0
        for ($i = 0; $i -lt $chunkSize; $i++) {
            $d = [int]$chunk[$i] - 48
            $sum += if ($i -band 1) { $d * 2 } else { $d }
        }
        $chunk + ($sum % 7)
    }

    return ($groups -join '')
}

# ===============================================================================================================================

function Remove-IidMod7Checksum([string]$CleanIid) {
    $chunkSize = if ($CleanIid.Length -eq 63) { 7 } else { 6 }
    $sb = New-Object System.Text.StringBuilder
    for ($start = 0; $start -lt $CleanIid.Length; $start += $chunkSize) {
        [void]$sb.Append($CleanIid.Substring($start, $chunkSize - 1))
    }
    return $sb.ToString()
}

# ===============================================================================================================================

function Test-IidFormat([byte[]]$PlainBytes, [string]$Format) {
    switch ($Format) {
        "PKey2005" {
            return ($PlainBytes.Length -eq 19 -and $PlainBytes[0] -eq 1 -and ($PlainBytes[7] -band 0xF8) -eq 0)
        }
        "PKey2009" {
            return ($PlainBytes.Length -eq 22)
        }
    }
    return $false
}

# ===============================================================================================================================
# Encode / Decode processing
# ===============================================================================================================================

if (-not $Encode -and -not $Decode) {
    Write-Color "Please specify either -Encode or -Decode." "BgRed"
    return
}

$hwidMask64 = [bigint][uint64]::MaxValue
$note = $null

if ($Decode) {
    $cleanIid = if ($InstallationId) { $InstallationId -replace '[\s-]', '' } else { '' }
    if ($cleanIid -notmatch '^(?:[0-9]{54}|[0-9]{63})$') {
        Write-Color "$InstallationId" "BgRed"
        Write-Color "This is not a valid 54-digit or 63-digit Installation ID." "BgRed"
        return
    }
    if (-not (Test-IidMod7 $cleanIid)) {
        Write-Color "$InstallationId" "BgRed"
        Write-Color "This failed mod-7 checksum verification." "BgRed"
        return
    }

    $is2009 = ($cleanIid.Length -eq 63)
    $Format = if ($is2009) { "PKey2009" } else { "PKey2005" }
    $payloadDigits = Remove-IidMod7Checksum $cleanIid
    [bigint]$iidEnc = [System.Numerics.BigInteger]::Parse($payloadDigits, [System.Globalization.CultureInfo]::InvariantCulture)

    if ($is2009) {
        $iidEnc = $iidEnc -shr 3
        $encBytes = ConvertTo-FixedBytes $iidEnc 22
        $rawBytes = Invoke-IidFeistel $encBytes -Decrypt
        if (-not (Test-IidFormat $rawBytes $Format)) {
            Write-Color "$InstallationId" "BgRed"
            Write-Color "This does not appear to be a valid $Format Installation ID." "BgRed"
            return
        }
        [bigint]$raw = ConvertFrom-UnsignedBytes $rawBytes

        [int64]$secLow = $raw -band 0xFFFFFFF
        [int64]$secHigh = ($raw -shr 28) -band 0x1FFF
        $Security = ($secHigh -shl 40) -bor $secLow
        $Group = [int](($raw -shr 41) -band 0xFFFFF)
        [int64]$Serial = ($raw -shr 61) -band 0x3FFFFFFF
        $Upgrade = ((($raw -shr 91) -band 1) -eq 1)
        [bigint]$hwidVal = ($raw -shr 92) -band $hwidMask64
        $note = "Bits 28..39 of Security are not stored in PKey2009 IIDs."
    }
    else {
        $encBytes = ConvertTo-FixedBytes $iidEnc 19
        $rawBytes = Invoke-IidFeistel $encBytes -Decrypt
        if (-not (Test-IidFormat $rawBytes $Format)) {
            Write-Color "$InstallationId" "BgRed"
            Write-Color "This does not appear to be a valid $Format Installation ID." "BgRed"
            return
        }
        [bigint]$raw = ConvertFrom-UnsignedBytes $rawBytes

        $Upgrade = ((($raw -shr 8) -band 1) -eq 1)
        [int64]$Serial = ($raw -shr 9) -band 0x3FFFFFFF
        [int64]$Security = ($raw -shr 39) -band 0x3FF
        $Group = [int](($raw -shr 49) -band 0x3FF)
        [bigint]$hwidVal = ($raw -shr 64) -band $hwidMask64
    }

    $Hwid = "0x{0:X16}" -f ([uint64]$hwidVal)
    $InstallationId = $cleanIid
}
else {
    if (-not $Format -or ($Format -notmatch "2005|2009")) {
        Write-Color "Please specify -Format ('PKey2005' or 'PKey2009') to encode an Installation ID." "BgRed"
        return
    }
    if ([string]::IsNullOrWhiteSpace($Hwid)) {
        [bigint]$hwidVal = 0
    }
    else {
        try {
            [bigint]$hwidVal = [uint64]$Hwid.Trim()
        }
        catch {
            Write-Color "Please provide a valid 64-bit -Hwid (decimal or 0x hex) to encode an Installation ID." "BgRed"
            return
        }
    }

    $is2009 = ($Format -match "2009")
    $Format = if ($is2009) { "PKey2009" } else { "PKey2005" }
    $upgBit = if ($Upgrade) { [bigint]1 } else { [bigint]0 }

    if ($is2009) {
        [bigint]$raw = ([bigint]($Security -band 0xFFFFFFF)) -bor
        (([bigint](($Security -shr 40) -band 0x1FFF)) -shl 28) -bor
        (([bigint]($Group -band 0xFFFFF)) -shl 41) -bor
        (([bigint]($Serial -band 0x3FFFFFFF)) -shl 61) -bor
        ($upgBit -shl 91) -bor
        ($hwidVal -shl 92)

        $rawBytes = ConvertTo-FixedBytes $raw 22
        $encBytes = Invoke-IidFeistel $rawBytes
        [bigint]$iidEnc = (ConvertFrom-UnsignedBytes $encBytes) -shl 3
        $InstallationId = Add-IidMod7Checksum $iidEnc 54
    }
    else {
        [bigint]$raw = [bigint]1 -bor
        ($upgBit -shl 8) -bor
        (([bigint]($Serial -band 0x3FFFFFFF)) -shl 9) -bor
        (([bigint]($Security -band 0x3FF)) -shl 39) -bor
        (([bigint]($Group -band 0x3FF)) -shl 49) -bor
        ($hwidVal -shl 64)

        $rawBytes = ConvertTo-FixedBytes $raw 19
        $encBytes = Invoke-IidFeistel $rawBytes
        [bigint]$iidEnc = ConvertFrom-UnsignedBytes $encBytes
        $InstallationId = Add-IidMod7Checksum $iidEnc 45
    }

    $Hwid = "0x{0:X16}" -f ([uint64]$hwidVal)
}

$productDetails = if ($GetProductDetails) { Get-ProductDetails -GroupId $Group -KeyId $Serial -Algorithm $Format } else { $null }

# ===============================================================================================================================
# Console output
# ===============================================================================================================================

$f = "{0,-18}: {1}"
$plainHex = ([BitConverter]::ToString($rawBytes) -replace '-', ' ')

Write-Output ""
Write-Color ($f -f "Installation ID", $InstallationId) "BgGreen"
Write-Output ($f -f "Format", $Format)
Write-Output ($f -f "Raw Bytes", $plainHex)
Write-Output ""
if ($is2009) {
    Write-Output ($f -f "Security", ("{0} (0x{0:X})" -f $Security))
    Write-Output ($f -f "Group ID", ("{0} (0x{0:X})" -f $Group))
    Write-Output ($f -f "Key ID", ("{0} (0x{0:X})" -f $Serial))
    Write-Output ($f -f "Upgrade", $(if ($Upgrade) { "Yes" } else { "No" }))
    Write-Output ($f -f "HWID (Short)", $Hwid)
    Write-Output ($f -f "Padding", ("0x{0:X5}" -f [int]($raw -shr 156)))
}
else {
    Write-Output ($f -f "Version", [int]($raw -band 0xFF))
    Write-Output ($f -f "Upgrade", $(if ($Upgrade) { "Yes" } else { "No" }))
    Write-Output ($f -f "Key ID", ("{0} (0x{0:X})" -f $Serial))
    Write-Output ($f -f "Security", ("{0} (0x{0:X})" -f $Security))
    Write-Output ($f -f "Group ID", ("{0} (0x{0:X})" -f $Group))
    Write-Output ($f -f "Padding", ("0x{0:X}" -f [int](($raw -shr 59) -band 0x1F)))
    Write-Output ($f -f "HWID (Short)", $Hwid)
    Write-Output ($f -f "Unused", ("0x{0:X6}" -f [int]($raw -shr 128)))
}
if ($note) {
    Write-Color ($f -f "Note", $note) "BgGray"
}
if ($GetProductDetails -and $productDetails) {
    Write-Output ""
    Write-ProductDetails $productDetails $f
}
Write-Output ""

# ===============================================================================================================================
# Object return (PassThru)
# ===============================================================================================================================

if ($PassThru) {
    [pscustomobject]@{
        InstallationId = $InstallationId
        Format         = $Format
        Hwid           = $Hwid
        Group          = $Group
        Serial         = $Serial
        Security       = $Security
        Upgrade        = [bool]$Upgrade
        Note           = $note
        ProductDetails = $productDetails
    }
}

# ===============================================================================================================================
