<#
.SYNOPSIS
    Encodes and decodes Windows/Office Installation IDs (IIDs).

.DESCRIPTION
    Decodes any supported Installation ID without needing -Format by checking digit length,
    mod-7 checksums, Feistel decryption, version fields, bounds, and Office SHA-1 tags.
    Encodes licensing parameters back into any supported format.

    Supported formats: PKey2009 (63), PKey2005 (54), WinXpRtm (50), WinXpServ2003 (54),
    PlusDME (50), OfficeXP (50), Office2003 (54), Office2007 (54), and OfficeAcc (59).

.PARAMETER Encode
    Encodes parameters into an Installation ID of the specified -Format.

.PARAMETER Decode
    Auto-detects and decodes an Installation ID (50, 54, 59, or 63 digits; dashes/spaces optional).

.PARAMETER InstallationId
    The Installation ID string to decode (for -Decode).

.PARAMETER Format
    Encoding format (for -Encode): 'PKey2009', 'PKey2005', 'WinXpRtm', 'WinXpServ2003',
    'PlusDME', 'OfficeXP', 'Office2003', 'Office2007', or 'OfficeAcc'.

.PARAMETER Hwid
    64-bit Hardware ID (decimal or 0x hex) for all formats. Optional; defaults to 0.

.PARAMETER Group
    Group ID for PKey2005 (10-bit) and PKey2009 (20-bit).

.PARAMETER Serial
    30-bit product key serial number / Key ID for PKey2005 and PKey2009.

.PARAMETER Security
    Security/Auth value: 10-bit for PKey2005, OfficeAcc, Office2003, and Office2007;
    53-bit for PKey2009.

.PARAMETER Upgrade
    Upgrade flag ($true / $false) for PKey2005 and PKey2009. Optional.

.PARAMETER ProductId
    Numeric Product ID ('P0-P1-P2-P3', with P0 (MPC) >= 1) for WinXpRtm, WinXpServ2003, PlusDME,
    OfficeXP, Office2003, Office2007, and OfficeAcc.

.PARAMETER ProductKey
    25-character product key (dashes optional) for WinXpServ2003.

.PARAMETER MpcShort
    11-bit MPCShort value for Office2003 and Office2007.

.PARAMETER GetProductDetails
    Queries PKeyConfigsMap / PreVistaRanges for matching product details.
    Skipped for Office2003 and Office2007.

.PARAMETER PassThru
    Returns a custom PowerShell object instead of only writing to the console.

.NOTES
    Compatible with PowerShell 3.0 (.NET Framework 4.0) and later.
    Requires Libs\Common.psm1 for shared helper functions and Ids\ProductId.ps1 for -GetProductDetails (pre-Vista/OfficeAcc).

.EXAMPLE
    .\InstallationId.ps1 -Decode -InstallationId "0322561-1783143-4678074-2306023-1407452-3249126-3090840-4925314-2561841"
.EXAMPLE
    .\InstallationId.ps1 -Decode -InstallationId "006455-200206-563331-233810-915644-876562-761182-610392-648381-54516" -GetProductDetails
.EXAMPLE
    .\InstallationId.ps1 -Encode -Format "PKey2009" -Hwid "0xCBA7366804C7E00A" -Group 3312 -Serial 31048145 -Security 0
.EXAMPLE
    .\InstallationId.ps1 -Encode -Format "WinXpServ2003" -Hwid "0x7C203E0192D174DD" -ProductId "69712-045-9089727-44614" -ProductKey "GPGWP-3D4FW-PWMKD-98D33-QXVR3"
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
    [string]$ProductId,
    [string]$ProductKey,
    [int]$MpcShort = 0,
    [switch]$GetProductDetails,
    [switch]$PassThru
)

# ===============================================================================================================================
# Initialization & format definitions
# ===============================================================================================================================

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
if (-not $scriptDir) { $scriptDir = "." }
Import-Module "$scriptDir\..\Libs\Common.psm1"

$hwidMask64 = [bigint][uint64]::MaxValue
$mask32 = [bigint]0xFFFFFFFFL

[byte[]]$iidKeyPKey = @(
    0x6B, 0xC8, 0x5E, 0xD4, 0xF0, 0xF8, 0xD8, 0x84,
    0x77, 0x41, 0x2A, 0x2F, 0x7D, 0x93, 0x13, 0xF4,
    0x1B, 0x8A, 0x66, 0xE6, 0xA2, 0x15, 0x95, 0xBB,
    0x0E, 0x9D, 0xB0, 0x67, 0x83, 0x32, 0x2B, 0x97,
    0x49, 0xFE, 0xD9, 0xCD, 0x7C, 0x7D, 0xDC, 0xEE,
    0xB0, 0x07, 0x12, 0xDF, 0xE7, 0x0B, 0x3B, 0xEB,
    0x56, 0xBD, 0x98, 0xDF, 0xFD, 0x27, 0xA6, 0xCF,
    0x5D, 0x84, 0x36, 0xC2, 0xF8, 0x73, 0x3A, 0x57
)
[byte[]]$iidKeyWinXp = @(0x6A, 0xC8, 0x5E, 0xD4)
[byte[]]$iidKeyOffice = @(0x5A, 0x30, 0xB9, 0xF3)

function New-IidSpec($Name, $Label, $Length, $ByteLen, $MixLen, $Shift, $Rounds, $Key, $Prefix, $Layout, $Version) {
    $is63 = ($Length -eq 63)
    return @{
        Name       = $Name
        Label      = $Label
        Length     = $Length
        DataDigits = if ($is63) { 54 } else { $Length - [int][Math]::Ceiling($Length / 6) }
        GroupSize  = if ($is63) { 6 } else { 5 }
        ByteLen    = $ByteLen
        MixLen     = $MixLen
        Shift      = $Shift
        Rounds     = $Rounds
        Key        = $Key
        Prefix     = $Prefix
        Layout     = $Layout
        Version    = $Version
    }
}

$iidFormats = @(
    #             Name            Label                          Len Bytes Mix Shift Rnd Key           Prefix Layout       Ver
    (New-IidSpec "PKey2009"      "PKey2009"                      63  22    22  3     16  $iidKeyPKey   $true  "PKey2009"   $null)
    (New-IidSpec "PKey2005"      "PKey2005"                      54  19    19  0     16  $iidKeyPKey   $true  "PKey2005"   1)
    (New-IidSpec "Office2003"    "Office 2003"                   54  19    19  0     4   $iidKeyOffice $true  "OfficeNew"  3)
    (New-IidSpec "Office2007"    "Office 2007"                   54  19    19  0     4   $iidKeyOffice $true  "OfficeNew"  4)
    (New-IidSpec "WinXpServ2003" "Windows XP SP1+ / Server 2003" 54  19    19  0     4   $iidKeyWinXp  $false "PidClassic" 10)
    (New-IidSpec "WinXpRtm"      "Windows XP RTM"                50  17    17  0     4   $iidKeyWinXp  $false "PidClassic" 9)
    (New-IidSpec "PlusDME"       "Plus! Digital Media Edition"   50  17    17  0     4   $iidKeyWinXp  $false "PidClassic" 4)
    (New-IidSpec "OfficeXP"      "Office XP / 2002"              50  17    17  0     4   $iidKeyOffice $false "PidClassic" 1)
    (New-IidSpec "OfficeAcc"     "Office Accounting (2006-2009)" 59  20    19  0     4   $iidKeyWinXp  $true  "OfficeAcc"  11)
)

$passThruFields = @(
    "InstallationId", "Format", "Hwid", "Group", "Serial", "Security", "Upgrade", "Version",
    "ProductId", "KeySha1", "AppId", "MpcShort", "Variant", "Sha1Tag", "Sha1TagValid",
    "Note", "ProductDetails"
)

# ===============================================================================================================================
# Helper functions
# ===============================================================================================================================

function ConvertFrom-UnsignedBytes([byte[]]$Bytes) {
    $unsigned = New-Object byte[] ($Bytes.Length + 1)
    [Array]::Copy($Bytes, $unsigned, $Bytes.Length)
    return (New-Object System.Numerics.BigInteger (, $unsigned))
}

function ConvertTo-FixedBytes([System.Numerics.BigInteger]$Value, [int]$Length) {
    $buf = New-Object byte[] $Length
    $raw = $Value.ToByteArray()
    [Array]::Copy($raw, $buf, [Math]::Min($raw.Length, $Length))
    return , $buf
}

# ===============================================================================================================================

function Invoke-IidFeistel([byte[]]$Data, [byte[]]$Key, [int]$Rounds, [bool]$Prefix, [int]$MixLen, [switch]$Decrypt) {
    $half = [int][Math]::Floor($MixLen / 2)
    $halfDwords = $half - ($half % 4)
    # Match Windows/Office byte-order skip when the Feistel half is not a multiple of 4 bytes.
    $tailOffset = $halfDwords + 4 - ($half % 4)
    $tailLen = $half - $halfDwords
    $prefixLen = if ($Prefix) { 1 } else { 0 }
    $multiRoundKey = ($Key.Length -gt 4)

    $first = New-Object byte[] $half
    $second = New-Object byte[] $half
    [Array]::Copy($Data, 0, $first, 0, $half)
    [Array]::Copy($Data, $half, $second, 0, $half)

    $lastLen = $Data.Length - ($half * 2)
    $shaInput = New-Object byte[] ($prefixLen + $half + 4)
    if ($Prefix) { $shaInput[0] = 0x79 }

    $sha1 = [System.Security.Cryptography.SHA1]::Create()
    try {
        for ($i = 0; $i -lt $Rounds; $i++) {
            $keyOff = if (-not $multiRoundKey) { 0 } elseif ($Decrypt) { ($Rounds - 1 - $i) * 4 } else { $i * 4 }
            if ($Decrypt) { $source = $first; $target = $second } else { $source = $second; $target = $first }

            [Array]::Copy($source, 0, $shaInput, $prefixLen, $half)
            [Array]::Copy($Key, $keyOff, $shaInput, $prefixLen + $half, 4)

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

function Add-IidMod7Checksum([System.Numerics.BigInteger]$Value, [int]$DataDigits, [int]$GroupSize) {
    $digits = $Value.ToString([System.Globalization.CultureInfo]::InvariantCulture).PadLeft($DataDigits, '0')
    if ($digits.Length -gt $DataDigits) { return $null }

    $groups = for ($start = 0; $start -lt $DataDigits; $start += $GroupSize) {
        $len = [Math]::Min($GroupSize, $DataDigits - $start)
        $chunk = $digits.Substring($start, $len)
        $sum = 0
        for ($i = 0; $i -lt $len; $i++) {
            $d = [int]$chunk[$i] - 48
            $sum += if ($i -band 1) { $d * 2 } else { $d }
        }
        $chunk + ($sum % 7)
    }

    return ($groups -join '')
}

function Remove-IidMod7Checksum([string]$CleanIid) {
    $blockSize = if ($CleanIid.Length -eq 63) { 7 } else { 6 }
    $sb = New-Object System.Text.StringBuilder
    for ($start = 0; $start -lt $CleanIid.Length; $start += $blockSize) {
        $end = [Math]::Min($start + $blockSize, $CleanIid.Length)
        [void]$sb.Append($CleanIid.Substring($start, $end - $start - 1))
    }
    return $sb.ToString()
}

# ===============================================================================================================================

function Get-Sha1Bytes([byte[]]$Bytes, [int]$Count = $Bytes.Length) {
    $sha1 = [System.Security.Cryptography.SHA1]::Create()
    try { return , $sha1.ComputeHash($Bytes, 0, $Count) }
    finally { $sha1.Dispose() }
}

function Get-OfficeIidSha1Tag([byte[]]$PlainBytes) {
    return ([int]([BitConverter]::ToUInt32((Get-Sha1Bytes $PlainBytes 16), 0) -band 0x1FFFF))
}

function Get-ProductKeySha1([string]$Key) {
    $clean = ($Key -replace '[\s-]', '').ToUpper()
    if ($clean -notmatch '^[BCDFGHJKMPQRTVWXY2346789]{25}$') { return $null }
    $bytes = [System.Text.Encoding]::Unicode.GetBytes(($clean -replace '(.{5})(?!$)', '$1-') + "`0")
    return ([int]([BitConverter]::ToUInt16((Get-Sha1Bytes $bytes), 0) -band 0xFFF))
}

# ===============================================================================================================================

function Test-PidMod7([int]$Value) {
    $sum = 0
    while ($Value -gt 0) {
        $sum += ($Value % 10)
        $Value = [int][Math]::Floor($Value / 10)
    }
    return (($sum % 7) -eq 0)
}

function Test-IidPidBounds([int]$P0, [int]$P1, [int]$P2, [int]$P3) {
    return ($P0 -ge 1 -and $P0 -le 99999 -and $P1 -ge 0 -and $P1 -le 999 -and $P2 -ge 0 -and $P2 -le 9999999 -and $P3 -ge 0 -and $P3 -le 99999)
}

function Test-IidRange([long]$Value, [long]$Min, [long]$Max) {
    return ($Value -ge $Min -and $Value -le $Max)
}

function Test-IidUnmixedBytes([byte[]]$Bytes, [hashtable]$Spec) {
    switch ($Spec.Layout) {
        "PKey2005" { return ($Bytes[18] -eq 0) }
        "OfficeNew" { return ($Bytes[18] -le 0x03) }
        "PidClassic" {
            if ($Spec.ByteLen -eq 19) { return ($Bytes[18] -le 0x0F) }
            return ($Bytes[16] -le 0xC3)
        }
        "OfficeAcc" { return ($Bytes[19] -eq 0x0B) }
        default { return $true }
    }
}

# ===============================================================================================================================

function Write-IidDecodeError([string]$Id, [string]$Message) {
    if (-not [string]::IsNullOrEmpty($Id)) { Write-Color $Id "BgRed" }
    Write-Color $Message "BgRed"
}

function New-IidResult([hashtable]$Spec, [byte[]]$RawBytes, [hashtable]$Props) {
    $base = [ordered]@{
        Spec           = $Spec
        RawBytes       = $RawBytes
        PidOutput      = $null
        InstallationId = $null
        Format         = $Spec.Name
    }
    foreach ($name in $passThruFields) {
        if (-not $base.Contains($name)) { $base[$name] = $null }
    }
    foreach ($key in $Props.Keys) {
        $base[$key] = $Props[$key]
    }
    return [pscustomobject]$base
}

# ===============================================================================================================================
# Layout decoders & encoders
# ===============================================================================================================================

function ConvertFrom-IidBytes([byte[]]$RawBytes, [hashtable]$Spec) {
    if (-not (Test-IidUnmixedBytes $RawBytes $Spec)) { return $null }
    [bigint]$raw = ConvertFrom-UnsignedBytes $RawBytes
    $pidFmt = "{0:D5}-{1:D3}-{2:D7}-{3:D5}"

    switch ($Spec.Layout) {
        "PKey2009" {
            [int64]$secLow = $raw -band 0xFFFFFFF
            [int64]$secHigh = ($raw -shr 28) -band 0x1FFF
            return New-IidResult $Spec $RawBytes @{
                Security = ($secHigh -shl 40) -bor $secLow
                Group    = [int](($raw -shr 41) -band 0xFFFFF)
                Serial   = [int64](($raw -shr 61) -band 0x3FFFFFFF)
                Upgrade  = ((($raw -shr 91) -band 1) -eq 1)
                Hwid     = "0x{0:X16}" -f ([uint64](($raw -shr 92) -band $hwidMask64))
                Padding  = [int]($raw -shr 156)
                Note     = "Bits 28..39 of Security are not stored in PKey2009 IIDs."
            }
        }
        "PKey2005" {
            if ($RawBytes[0] -ne 1 -or $RawBytes[16] -ne 0 -or $RawBytes[17] -ne 0) { return $null }
            return New-IidResult $Spec $RawBytes @{
                Version  = [int]$RawBytes[0]
                Upgrade  = ((($raw -shr 8) -band 1) -eq 1)
                Serial   = [int64](($raw -shr 9) -band 0x3FFFFFFF)
                Security = [int64](($raw -shr 39) -band 0x3FF)
                Group    = [int](($raw -shr 49) -band 0x3FF)
                Padding  = [int](($raw -shr 59) -band 0x1F)
                Hwid     = "0x{0:X16}" -f ([uint64](($raw -shr 64) -band $hwidMask64))
                Unused   = [int]($raw -shr 128)
            }
        }
        "PidClassic" {
            [bigint]$pidLo = ($raw -shr 64) -band $hwidMask64
            $ver = [int](($pidLo -shr 51) -band 0xF)
            if ($ver -ne $Spec.Version) { return $null }

            $p0 = [int]($pidLo -band 0x1FFFF)
            $p1 = [int](($pidLo -shr 17) -band 0x3FF)
            $p2 = [int](($pidLo -shr 27) -band 0xFFFFFF)
            $p3 = [int](($pidLo -shr 55) -bor ([bigint]$RawBytes[16] -shl 9))
            if (-not (Test-IidPidBounds $p0 $p1 $p2 $p3) -or -not (Test-PidMod7 $p2)) { return $null }

            $props = @{
                Hwid      = "0x{0:X16}" -f ([uint64]($raw -band $hwidMask64))
                P0        = $p0
                P1        = $p1
                P2        = $p2
                P3        = $p3
                Version   = $ver
                ProductId = $pidFmt -f $p0, $p1, $p2, $p3
            }
            if ($Spec.ByteLen -eq 19) {
                $props.KeySha1 = [int](($raw -shr 136) -band 0xFFF)
                $props.Padding = [int](($raw -shr 148) -band 0xF)
            }
            return New-IidResult $Spec $RawBytes $props
        }
        "OfficeNew" {
            $ver = [int]($raw -band 7)
            $variant = [int](($raw -shr 3) -band 0xF)
            if ($ver -ne $Spec.Version -or $variant -ne 0) { return $null }

            $mpcShort = [int](($raw -shr 7) -band 0x7FF)
            $channel = [int](($raw -shr 18) -band 0x3FF)
            $sequence = [int](($raw -shr 28) -band 0xFFFFF)
            $p3 = [int](($raw -shr 48) -band 0x3FF)
            if ($channel -gt 999 -or $sequence -gt 999999 -or $p3 -gt 999) { return $null }

            $tag = [int](($raw -shr 129) -band 0x1FFFF)
            if ($tag -ne (Get-OfficeIidSha1Tag $RawBytes)) { return $null }

            [uint64]$hwidLo = [uint64](($raw -shr 67) -band $mask32)
            [uint64]$hwidHiMasked = [uint64]((($raw -shr 99) -band 0x1FFFFFFF) -shl 3)
            return New-IidResult $Spec $RawBytes @{
                Version      = $ver
                Variant      = $variant
                MpcShort     = $mpcShort
                ChannelId    = $channel
                Sequence     = $sequence
                Serial       = [int64]($channel * 1000000L + $sequence)
                P3           = $p3
                Security     = [int](($raw -shr 58) -band 0x3F) -bor ([int](($raw -shr 64) -band 0x7) -shl 6) -bor ([int](($raw -shr 128) -band 1) -shl 9)
                Hwid         = "0x{0:X16}" -f ((($hwidHiMasked -bor 2) -shl 32) -bor $hwidLo)
                Sha1Tag      = $tag
                Sha1TagValid = $true
                Padding      = [int](($raw -shr 146) -band 0x3F)
                Note         = "Bits 32..34 of HWID are not stored (filled with 0b010)."
            }
        }
        "OfficeAcc" {
            [bigint]$pidLo = ($raw -shr 64) -band $hwidMask64
            $p0 = [int]($pidLo -band 0x1FFFF)
            $p1 = [int](($pidLo -shr 17) -band 0x3FF)
            $p3 = [int](($pidLo -shr 27) -band 0x1FFFF)
            $p2 = [int](($raw -shr 128) -band 0xFFFFFF)
            if (-not (Test-IidPidBounds $p0 $p1 $p2 $p3) -or -not (Test-PidMod7 $p2)) { return $null }

            return New-IidResult $Spec $RawBytes @{
                Hwid      = "0x{0:X16}" -f ([uint64]($raw -band $hwidMask64))
                P0        = $p0
                P1        = $p1
                P2        = $p2
                P3        = $p3
                Security  = [int](($pidLo -shr 44) -band 0x3FF)
                AppId     = [int](($pidLo -shr 54) -band 0x3FF)
                Version   = [int]$RawBytes[19]
                ProductId = $pidFmt -f $p0, $p1, $p2, $p3
            }
        }
    }
}

# ===============================================================================================================================

function ConvertTo-IidBytes([hashtable]$Spec, [hashtable]$Fields) {
    [bigint]$hwidVal = $Fields.HwidVal
    $upgBit = if ($Fields.Upgrade) { [bigint]1 } else { [bigint]0 }

    switch ($Spec.Layout) {
        "PKey2009" {
            [bigint]$raw = ([bigint]($Fields.Security -band 0xFFFFFFF)) -bor
            (([bigint](($Fields.Security -shr 40) -band 0x1FFF)) -shl 28) -bor
            (([bigint]($Fields.Group -band 0xFFFFF)) -shl 41) -bor
            (([bigint]($Fields.Serial -band 0x3FFFFFFF)) -shl 61) -bor
            ($upgBit -shl 91) -bor
            ($hwidVal -shl 92)
        }
        "PKey2005" {
            [bigint]$raw = [bigint]1 -bor
            ($upgBit -shl 8) -bor
            (([bigint]($Fields.Serial -band 0x3FFFFFFF)) -shl 9) -bor
            (([bigint]($Fields.Security -band 0x3FF)) -shl 39) -bor
            (([bigint]($Fields.Group -band 0x3FF)) -shl 49) -bor
            ($hwidVal -shl 64)
        }
        "PidClassic" {
            $p0, $p1, $p2, $p3 = $Fields.PidParts
            [bigint]$pidLo = ([bigint]$p0) -bor
            (([bigint]$p1) -shl 17) -bor
            (([bigint]$p2) -shl 27) -bor
            (([bigint]$Spec.Version) -shl 51) -bor
            (([bigint]($p3 -band 0x1FF)) -shl 55)
            [bigint]$raw = $hwidVal -bor ($pidLo -shl 64) -bor (([bigint]($p3 -shr 9)) -shl 128)
            if ($Spec.ByteLen -eq 19) {
                $raw = $raw -bor (([bigint]($Fields.KeySha1 -band 0xFFF)) -shl 136)
            }
        }
        "OfficeNew" {
            $channel = $Fields.PidParts[1]
            $sequence = [int][Math]::Floor($Fields.PidParts[2] / 10)
            $p3 = $Fields.PidParts[3] % 1000
            [bigint]$hwidLo = $hwidVal -band $mask32
            [bigint]$hwidHiShr3 = ($hwidVal -shr 35) -band 0x1FFFFFFF
            [bigint]$raw = ([bigint]$Spec.Version) -bor
            (([bigint]($Fields.MpcShort -band 0x7FF)) -shl 7) -bor
            (([bigint]($channel -band 0x3FF)) -shl 18) -bor
            (([bigint]($sequence -band 0xFFFFF)) -shl 28) -bor
            (([bigint]($p3 -band 0x3FF)) -shl 48) -bor
            (([bigint]($Fields.Security -band 0x3F)) -shl 58) -bor
            (([bigint](($Fields.Security -shr 6) -band 0x7)) -shl 64) -bor
            ($hwidLo -shl 67) -bor
            ($hwidHiShr3 -shl 99) -bor
            (([bigint](($Fields.Security -shr 9) -band 0x1)) -shl 128)
            $tmpBytes = ConvertTo-FixedBytes $raw 19
            $raw = $raw -bor (([bigint](Get-OfficeIidSha1Tag $tmpBytes)) -shl 129)
        }
        "OfficeAcc" {
            $p0, $p1, $p2, $p3 = $Fields.PidParts
            [bigint]$pidLo = ([bigint]$p0) -bor
            (([bigint]$p1) -shl 17) -bor
            (([bigint]$p3) -shl 27) -bor
            (([bigint]($Fields.Security -band 0x3FF)) -shl 44) -bor
            (([bigint]2) -shl 54)
            [bigint]$raw = $hwidVal -bor ($pidLo -shl 64) -bor (([bigint]$p2) -shl 128) -bor (([bigint]0x0B) -shl 152)
        }
    }

    return , (ConvertTo-FixedBytes $raw $Spec.ByteLen)
}

# ===============================================================================================================================

function Write-IidResult($Result) {
    $f = "{0,-18}: {1}"
    $noteIndent = " " * ($f -f "", "").Length
    $sep = "________________________________________"
    $upgText = if ($Result.Upgrade) { "Yes" } else { "No" }
    $plainHex = ([BitConverter]::ToString($Result.RawBytes) -replace '-', ' ')

    function Out-Row($Label, $Value) { Write-Output ($f -f $Label, $Value) }
    function Format-HexDec($Value, [string]$DecFmt = "{0}", [string]$HexFmt = "X") {
        return ("$DecFmt (0x{0:$HexFmt})" -f $Value)
    }

    Write-Output ""
    Write-Color ($f -f "Installation ID", $Result.InstallationId) "BgGreen"
    Out-Row "Format" $Result.Spec.Label
    Out-Row "Decoded Bytes" $plainHex
    Write-Output $sep
    Write-Output ""
    Write-Color "Decoded fields..." "BgGray"
    Write-Output $sep
    Write-Output ""

    switch ($Result.Spec.Layout) {
        "PKey2009" {
            Out-Row "Security" (Format-HexDec $Result.Security)
            Out-Row "Group ID" (Format-HexDec $Result.Group)
            Out-Row "Key ID" (Format-HexDec $Result.Serial)
            Out-Row "Upgrade" $upgText
            Out-Row "HWID (Short)" $Result.Hwid
            Out-Row "Padding" ("0x{0:X5}" -f $Result.Padding)
        }
        "PKey2005" {
            Out-Row "Version" (Format-HexDec $Result.Version)
            Out-Row "Upgrade" $upgText
            Out-Row "Key ID" (Format-HexDec $Result.Serial)
            Out-Row "Security" (Format-HexDec $Result.Security)
            Out-Row "Group ID" (Format-HexDec $Result.Group)
            Out-Row "Padding" ("0x{0:X}" -f $Result.Padding)
            Out-Row "HWID (Short)" $Result.Hwid
            Out-Row "Unused" ("0x{0:X6}" -f $Result.Unused)
        }
        "PidClassic" {
            Out-Row "HWID" $Result.Hwid
            Out-Row "MPC (P0)" (Format-HexDec $Result.P0 "{0:D5}")
            Out-Row "Channel ID (P1)" (Format-HexDec $Result.P1 "{0:D3}")
            Out-Row "Seq + Mod7 (P2)" (Format-HexDec $Result.P2 "{0:D7}")
            Out-Row "Version" (Format-HexDec $Result.Version)
            Out-Row "Group + Rand (P3)" (Format-HexDec $Result.P3 "{0:D5}")
            if ($Result.Spec.ByteLen -eq 19) {
                Out-Row "Key SHA-1" (Format-HexDec $Result.KeySha1 "{0}" "X3")
                Out-Row "Padding" ("0x{0:X}" -f $Result.Padding)
            }
        }
        "OfficeNew" {
            Out-Row "Version" (Format-HexDec $Result.Version)
            Out-Row "Variant" $Result.Variant
            Out-Row "MPCShort" (Format-HexDec $Result.MpcShort)
            Out-Row "Channel ID" (Format-HexDec $Result.ChannelId "{0:D3}")
            Out-Row "Sequence" (Format-HexDec $Result.Sequence "{0:D6}")
            Out-Row "PID Random" (Format-HexDec $Result.P3 "{0:D3}")
            Out-Row "Security" (Format-HexDec $Result.Security "{0}" "X3")
            Out-Row "HWID" $Result.Hwid
            Out-Row "SHA-1 Tag" ("0x{0:X5} (Valid)" -f $Result.Sha1Tag)
            Out-Row "Padding" ("0x{0:X}" -f $Result.Padding)
        }
        "OfficeAcc" {
            Out-Row "HWID" $Result.Hwid
            Out-Row "MPC (P0)" (Format-HexDec $Result.P0 "{0:D5}")
            Out-Row "Channel ID (P1)" (Format-HexDec $Result.P1 "{0:D3}")
            Out-Row "Group + Rand (P3)" (Format-HexDec $Result.P3 "{0:D5}")
            Out-Row "Security" (Format-HexDec $Result.Security)
            Out-Row "Application ID" (Format-HexDec $Result.AppId)
            Out-Row "Seq + Mod7 (P2)" (Format-HexDec $Result.P2 "{0:D7}")
            Out-Row "Version" (Format-HexDec $Result.Version)
        }
    }

    if ($Result.Note) {
        $noteLines = $Result.Note -split "`n"
        for ($n = 0; $n -lt $noteLines.Count; $n++) {
            Write-Color $(if ($n -eq 0) { $f -f "Note", $noteLines[$n] } else { $noteIndent + $noteLines[$n] }) "BgGray"
        }
    }
    if (-not $Result.PidOutput -and $Result.ProductId) {
        Write-Output ""
        Out-Row "Product ID" $Result.ProductId
    }
    if ($Result.PidOutput -or ($GetProductDetails -and $Result.ProductDetails)) {
        Write-Output $sep
        Write-Output ""
        Write-Color "Product details..." "BgGray"
        Write-Output $sep
        if ($Result.PidOutput) { $Result.PidOutput }
        else { Write-Output ""; Write-ProductDetails $Result.ProductDetails $f }
    }
}

# ===============================================================================================================================
# Encode / Decode helpers
# ===============================================================================================================================

function Find-IidMatch([string]$CleanIid) {
    $payloadDigits = Remove-IidMod7Checksum $CleanIid
    [bigint]$iidEnc = [System.Numerics.BigInteger]::Parse($payloadDigits, [System.Globalization.CultureInfo]::InvariantCulture)
    $candidates = @()

    foreach ($spec in @($iidFormats | Where-Object { $_.Length -eq $CleanIid.Length })) {
        $encVal = if ($spec.Shift -gt 0) { $iidEnc -shr $spec.Shift } else { $iidEnc }
        $encBytes = ConvertTo-FixedBytes $encVal $spec.ByteLen
        $plainBytes = Invoke-IidFeistel -Data $encBytes -Key $spec.Key -Rounds $spec.Rounds -Prefix $spec.Prefix -MixLen $spec.MixLen -Decrypt
        $candidate = ConvertFrom-IidBytes $plainBytes $spec
        if ($candidate) {
            $candidates += $candidate
            # $iidFormats checks definitive 54-digit formats first (PKey2005 -> Office2003/2007 -> WinXpServ2003).
            if ($CleanIid.Length -ne 50) { break }
        }
    }

    if ($candidates.Count -eq 0) { return $null }
    if ($candidates.Count -eq 1) { return $candidates[0] }

    # Only 50-digit can tie (WinXpRtm/PlusDME vs OfficeXP); prefer OfficeXP only for BINK 0x20..0x25.
    $officeXp = $candidates | Where-Object { $_.Format -eq "OfficeXP" } | Select-Object -First 1
    if ($officeXp -and $officeXp.P3 -ge 16000 -and $officeXp.P3 -le 18999) { return $officeXp }
    return ($candidates | Where-Object { $_.Format -ne "OfficeXP" } | Select-Object -First 1)
}

# ===============================================================================================================================

function Get-IidEncodeError([hashtable]$Spec, [hashtable]$Fields, [System.Collections.IDictionary]$BoundParams) {
    $required = switch ($Spec.Layout) {
        { $_ -in @("PKey2009", "PKey2005") } { "Group", "Serial", "Security" }
        "OfficeNew" { "MpcShort", "Security" }
        "OfficeAcc" { "Security" }
        default { @() }
    }

    $missing = @($required | Where-Object { -not $BoundParams.ContainsKey($_) })
    if ($missing.Count -gt 0) {
        $list = ($missing | ForEach-Object { "-$_" }) -join ", "
        return "Please provide $list to encode $($Spec.Name)."
    }

    $limits = @{
        Group    = if ($Spec.Layout -eq "PKey2009") { 0xFFFFFL, 20 } else { 0x3FFL, 10 }
        Serial   = 0x3FFFFFFFL, 30
        Security = if ($Spec.Layout -eq "PKey2009") { 0x1FFFFFFFFFFFFFL, 53 } else { 0x3FFL, 10 }
        MpcShort = 0x7FFL, 11
    }
    foreach ($name in $required) {
        $max, $bits = $limits[$name]
        if (-not (Test-IidRange $Fields[$name] 0 $max)) {
            return "Please provide a valid $bits-bit -$name (0..$max)."
        }
    }
    return $null
}

# ===============================================================================================================================

function Add-IidProductDetails($Result) {
    switch ($Result.Spec.Layout) {
        { $_ -in @("PKey2005", "PKey2009") } {
            $Result.ProductDetails = Get-ProductDetails -GroupId $Result.Group -KeyId $Result.Serial -Algorithm $Result.Format
        }
        { $_ -in @("PidClassic", "OfficeAcc") } {
            $pidScript = Join-Path $scriptDir "ProductId.ps1"
            if (-not (Test-Path -LiteralPath $pidScript -PathType Leaf)) {
                $msg = "ProductId.ps1 not found; product details lookup skipped."
                $Result.Note = if ($Result.Note) { "$($Result.Note)`n$msg" } else { $msg }
                break
            }
            $pidFormat = if ([Math]::Floor($Result.P3 / 1000) -ge 32) { "PKey986" } else { "PKey980" }
            $pidRaw = @(& $pidScript -Decode -ProductId $Result.ProductId -Format $pidFormat -GetProductDetails -PassThru 2>$null)
            $chosen = $pidRaw | Where-Object { $_ -is [System.Management.Automation.PSCustomObject] } | Select-Object -First 1
            if ($chosen) {
                $Result.Group = $chosen.GroupId
                $Result.Serial = $chosen.Serial
                $Result.ProductDetails = $chosen.ProductDetails
                $pidLines = @($pidRaw | Where-Object { $_ -is [string] })
                $lastNonEmpty = $pidLines.Count - 1
                while ($lastNonEmpty -ge 0 -and $pidLines[$lastNonEmpty] -eq "") { $lastNonEmpty-- }
                $Result.PidOutput = if ($lastNonEmpty -ge 0) { @($pidLines[0..$lastNonEmpty]) } else { @() }
            }
        }
        "OfficeNew" {
            $Result.Note = "$($Result.Note)`nMPCShort is stored instead of Group ID and MPC."
        }
    }
}

# ===============================================================================================================================
# Main execution
# ===============================================================================================================================

if ($Decode -eq $Encode) {
    Write-Color $(if ($Encode) { "Please specify either -Encode or -Decode, not both." } else { "Please specify either -Encode or -Decode." }) "BgRed"
    return
}

if ($Decode) {
    $cleanIid = if ($InstallationId) { $InstallationId -replace '[\s-]', '' } else { '' }
    if ($cleanIid -notmatch '^(?:[0-9]{50}|[0-9]{54}|[0-9]{59}|[0-9]{63})$') {
        Write-IidDecodeError $InstallationId "This is not a valid 50, 54, 59, or 63-digit Installation ID."
        return
    }
    if (-not (Test-IidMod7 $cleanIid)) {
        Write-IidDecodeError $InstallationId "This failed mod-7 checksum verification."
        return
    }

    $result = Find-IidMatch $cleanIid
    if (-not $result) {
        Write-IidDecodeError $InstallationId "This does not appear to be a valid Installation ID for any supported format."
        return
    }
    $result.InstallationId = $cleanIid
}
else {
    $formatName = if ($Format -match '2005|2009') { "PKey$($Matches[0])" } else { $Format }
    $spec = $iidFormats | Where-Object { $_.Name -eq $formatName } | Select-Object -First 1
    if (-not $spec) {
        $validNames = ($iidFormats | ForEach-Object { $_.Name }) -join "', '"
        Write-Color "Please specify -Format ('$validNames') to encode an Installation ID." "BgRed"
        return
    }

    [bigint]$hwidVal = 0
    if (-not [string]::IsNullOrWhiteSpace($Hwid)) {
        try { $hwidVal = [bigint][uint64]$Hwid.Trim() }
        catch {
            Write-Color "Please provide a valid 64-bit -Hwid (decimal or 0x hex) to encode an Installation ID." "BgRed"
            return
        }
    }

    $fields = @{
        HwidVal  = $hwidVal
        Group    = $Group
        Serial   = $Serial
        Security = $Security
        Upgrade  = $Upgrade
        PidParts = $null
        KeySha1  = 0
        MpcShort = $MpcShort
    }

    if ($spec.Layout -in @("PidClassic", "OfficeNew", "OfficeAcc")) {
        if (-not $ProductId -or $ProductId.Trim() -notmatch '^([0-9]{1,5})-([0-9]{1,3})-([0-9]{1,7})-([0-9]{1,5})$') {
            Write-Color "Please provide a numeric -ProductId ('P0-P1-P2-P3') to encode $($spec.Name)." "BgRed"
            return
        }
        $p0, $p1, $p2, $p3 = [int]$Matches[1], [int]$Matches[2], [int]$Matches[3], [int]$Matches[4]
        if (-not (Test-IidPidBounds $p0 $p1 $p2 $p3)) {
            Write-Color "ProductId segment is out of range for $($spec.Name)." "BgRed"
            return
        }
        if (-not (Test-PidMod7 $p2)) {
            Write-Color "ProductId sequence mod-7 check digit is invalid for $($spec.Name)." "BgRed"
            return
        }
        $fields.PidParts = @($p0, $p1, $p2, $p3)
    }

    if ($spec.Layout -eq "PidClassic" -and $spec.ByteLen -eq 19) {
        $ksha = if (-not [string]::IsNullOrWhiteSpace($ProductKey)) { Get-ProductKeySha1 $ProductKey } else { $null }
        if ($null -eq $ksha) {
            Write-Color "Please provide a valid 25-character -ProductKey for $($spec.Name)." "BgRed"
            return
        }
        $fields.KeySha1 = $ksha
    }

    $err = Get-IidEncodeError $spec $fields $PSBoundParameters
    if ($err) {
        Write-Color $err "BgRed"
        return
    }

    $rawBytes = ConvertTo-IidBytes -Spec $spec -Fields $fields
    $encBytes = Invoke-IidFeistel -Data $rawBytes -Key $spec.Key -Rounds $spec.Rounds -Prefix $spec.Prefix -MixLen $spec.MixLen
    [bigint]$iidEnc = ConvertFrom-UnsignedBytes $encBytes
    if ($spec.Shift -gt 0) { $iidEnc = $iidEnc -shl $spec.Shift }

    $InstallationId = Add-IidMod7Checksum -Value $iidEnc -DataDigits $spec.DataDigits -GroupSize $spec.GroupSize
    if (-not $InstallationId) {
        Write-Color "Encoded value exceeds $($spec.DataDigits) decimal digits." "BgRed"
        return
    }

    $result = ConvertFrom-IidBytes $rawBytes $spec
    if (-not $result) {
        Write-Color "Internal error: encoded bytes failed validation for $($spec.Name)." "BgRed"
        return
    }
    $result.InstallationId = $InstallationId
}

if ($GetProductDetails) {
    Add-IidProductDetails $result
}

# ===============================================================================================================================

Write-IidResult $result
Write-Output ""

if ($PassThru) {
    $result | Select-Object -Property $passThruFields
}

# ===============================================================================================================================
