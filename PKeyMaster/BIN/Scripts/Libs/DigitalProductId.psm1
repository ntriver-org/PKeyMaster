<#
.SYNOPSIS
    Digital Product ID (DPID) parser and validator for PKeyMaster.

.DESCRIPTION
    PowerShell script module providing helper functions to extract binary data,
    convert raw key bytes to 5x5 product keys (Base24), verify CRC32 and SHA256
    integrity hashes, and parse the various DPID versions (v2, v3, v4) used across
    Windows and Office.
    This module is intended to be imported via Import-Module, not executed directly.

.NOTES
    Compatible with PowerShell 3.0 (.NET Framework 4.0) and later.
#>

# ===============================================================================================================================
# Binary extraction helpers
# ===============================================================================================================================

function Get-Bytes {
    # Extract a sub-array of bytes from a blob.
    param([byte[]]$Blob, [int]$Offset, [int]$Count)
    $bytes = New-Object byte[] $Count
    [Array]::Copy($Blob, $Offset, $bytes, 0, $Count)
    return $bytes
}

# ===============================================================================================================================

function Get-Ascii {
    # Decode a null-terminated ASCII string from bytes.
    param([byte[]]$Blob, [int]$Offset, [int]$MaxLen)
    return [System.Text.Encoding]::ASCII.GetString($Blob, $Offset, $MaxLen).Split("`0")[0].Trim()
}

# ===============================================================================================================================

function Get-Unicode {
    # Decode a null-terminated Unicode string from bytes.
    param([byte[]]$Blob, [int]$Offset, [int]$MaxLen)
    return [System.Text.Encoding]::Unicode.GetString($Blob, $Offset, $MaxLen).Split("`0")[0].Trim()
}

# ===============================================================================================================================

function Get-UInt16 {
    # 2 bytes to uint16.
    param([byte[]]$Blob, [int]$Offset)
    return [BitConverter]::ToUInt16($Blob, $Offset)
}

# ===============================================================================================================================

function Get-UInt32 {
    # 4 bytes to uint32.
    param([byte[]]$Blob, [int]$Offset)
    return [BitConverter]::ToUInt32($Blob, $Offset)
}

# ===============================================================================================================================
# Key conversion (Base24)
# ===============================================================================================================================

function ConvertFrom-DigitalProductId {
    # 15 bytes -> 25-char product key (handles PKey2009 'N' injection).
    [OutputType([string])]
    param([byte[]]$KeyBytes)

    if (-not $KeyBytes -or $KeyBytes.Length -lt 15) { return '' }

    # Copy 15 bytes into a 16-byte buffer so BigInteger treats the bytes as unsigned.
    $bytes = New-Object byte[] 16
    [Array]::Copy($KeyBytes, 0, $bytes, 0, 15)

    # Detect and clear PKey2009 'N' injection flag (bit 3 of byte 14)
    $injectN = ($bytes[14] -shr 3) -band 1
    $bytes[14] = $bytes[14] -band 0xF7

    [bigint]$num = New-Object System.Numerics.BigInteger (, $bytes)
    $alphabet = 'BCDFGHJKMPQRTVWXY2346789'
    $chars = New-Object char[] 25
    [bigint]$remainder = 0

    for ($i = 24; $i -ge 0; $i--) {
        $num = [System.Numerics.BigInteger]::DivRem($num, 24, [ref]$remainder)
        $chars[$i] = $alphabet[[int]$remainder]
    }

    $key = -join $chars
    if ($injectN -eq 1) {
        $key = $key.Substring(1).Insert([int]$remainder, 'N')
    }

    return $key.Insert(20, '-').Insert(15, '-').Insert(10, '-').Insert(5, '-')
}

# ===============================================================================================================================
# Integrity verification
# ===============================================================================================================================

function Get-CRC32 {
    # CRC-32/JAMCRC
    param([byte[]]$Bytes)
    $poly = [uint32]0xEDB88320L
    [uint32]$crc = 0xFFFFFFFFL
    foreach ($byte in $Bytes) {
        $crc = $crc -bxor $byte
        for ($bit = 0; $bit -lt 8; $bit++) {
            $lsbSet = ($crc -band 1) -ne 0
            $crc = $crc -shr 1
            if ($lsbSet) { $crc = $crc -bxor $poly }
        }
    }
    return $crc
}

# ===============================================================================================================================

function Test-CRC32 {
    # Check CRC32 in a DPID v3 blob.
    param([byte[]]$Blob)
    if ($Blob.Length -lt 164) { return 'N/A' }
    $d = Get-Bytes $Blob 0 160
    $computed = Get-CRC32 -Bytes $d
    $stored = [BitConverter]::ToUInt32($Blob, 160)
    return $(if ($computed -eq $stored) { 'Pass' } else { 'Fail' })
}

# ===============================================================================================================================

function Test-CDKey256Hash {
    # SHA256 of the CDKey bytes (offset 824) in a DPID v4 blob.
    param([byte[]]$Blob)
    if ($Blob.Length -lt 856) { return 'N/A' }
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $ckb = Get-Bytes $Blob 808 16
        $computed = $sha.ComputeHash($ckb)
    }
    finally {
        $sha.Dispose()
    }
    $stored = Get-Bytes $Blob 824 32
    if ([BitConverter]::ToString($computed) -eq [BitConverter]::ToString($stored)) { return 'Pass' }
    return 'Fail'
}

# ===============================================================================================================================

function Test-Hash256 {
    # SHA256 integrity hash (offset 856) in a DPID v4 blob.
    param([byte[]]$Blob)
    if ($Blob.Length -lt 888) { return 'N/A' }
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $copy = $Blob.Clone()
        # The hash field itself is zeroed out during computation
        [Array]::Clear($copy, 856, 32)
        $computed = $sha.ComputeHash($copy)
    }
    finally {
        $sha.Dispose()
    }
    $stored = Get-Bytes $Blob 856 32
    if ([BitConverter]::ToString($computed) -eq [BitConverter]::ToString($stored)) { return 'Pass' }
    return 'Fail'
}

# ===============================================================================================================================
# DPID parsing (v2/v3/v4)
# ===============================================================================================================================

function Get-DigitalProductId2 {
    # Parse a DPID v2 blob.
    param([byte[]]$Blob)
    if (-not $Blob -or $Blob.Length -lt 2) { return $null }

    $productId = Get-Unicode -Blob $Blob -Offset 0 -MaxLen $Blob.Length
    if ($productId.Split('-').Length -ne 4) { return $null }
    return [pscustomobject]@{
        BlobSize     = $Blob.Length
        ProductId    = $productId
        MajorVersion = 2
    }
}

# ===============================================================================================================================

function Get-DigitalProductIdV3 {
    # Parse a 164-byte DPID v3 blob.
    param([byte[]]$Blob, [switch]$VerifyHash)
    if (-not $Blob -or $Blob.Length -lt 164) { return $null }

    $uiSize = Get-UInt32 $Blob 0
    if ($uiSize -ne 164) { return $null }

    $cdKeyBytes = Get-Bytes $Blob 52 16
    $props = [ordered]@{
        BlobSize                 = $Blob.Length
        ProductKey               = ConvertFrom-DigitalProductId $cdKeyBytes
        UISize                   = $uiSize
        MajorVersion             = Get-UInt16 $Blob 4
        MinorVersion             = Get-UInt16 $Blob 6
        ProductId                = Get-Ascii $Blob 8 24
        KeyIndex                 = Get-UInt32 $Blob 32
        EditionId                = Get-Ascii $Blob 36 16
        CDKeyBytes               = [string]::Join(', ', $cdKeyBytes)
        CloneStatus              = Get-UInt32 $Blob 68
        Time                     = (New-Object System.DateTime -ArgumentList @(1970, 1, 1, 0, 0, 0, [System.DateTimeKind]::Utc)).AddSeconds((Get-UInt32 $Blob 72)).ToString('yyyy-MM-dd HH:mm:ss')
        Random                   = Get-UInt32 $Blob 76
        Lt                       = Get-UInt32 $Blob 80
        LicenseData0             = Get-UInt32 $Blob 84
        LicenseData1             = Get-UInt32 $Blob 88
        OemId                    = Get-Ascii $Blob 92 8
        BundleId                 = Get-UInt32 $Blob 100
        HardwareIdStatic         = Get-Ascii $Blob 104 8
        HardwareIdTypeStatic     = Get-UInt32 $Blob 112
        BiosChecksumStatic       = Get-UInt32 $Blob 116
        VolumeSerialStatic       = Get-UInt32 $Blob 120
        TotalRamStatic           = Get-UInt32 $Blob 124
        VideoBiosChecksumStatic  = Get-UInt32 $Blob 128
        HardwareIdDynamic        = Get-Ascii $Blob 132 8
        HardwareIdTypeDynamic    = Get-UInt32 $Blob 140
        BiosChecksumDynamic      = Get-UInt32 $Blob 144
        VolumeSerialDynamic      = Get-UInt32 $Blob 148
        TotalRamDynamic          = Get-UInt32 $Blob 152
        VideoBiosChecksumDynamic = Get-UInt32 $Blob 156
        CRC32                    = Get-UInt32 $Blob 160
    }
    if ($VerifyHash) {
        $props.Insert(2, 'CRC32Check', (Test-CRC32 $Blob))
    }
    return [pscustomobject]$props
}

# ===============================================================================================================================

function Get-DigitalProductIdV4 {
    # Parse a 1272-byte DPID v4 blob.
    param([byte[]]$Blob, [switch]$VerifyHash)
    if (-not $Blob -or $Blob.Length -lt 1272) { return $null }

    $uiSize = Get-UInt32 $Blob 0
    if ($uiSize -ne 1272) { return $null }

    $cdKeyBytes = Get-Bytes $Blob 808 16
    $props = [ordered]@{
        BlobSize      = $Blob.Length
        ProductKey    = ConvertFrom-DigitalProductId $cdKeyBytes
        UISize        = $uiSize
        MajorVersion  = Get-UInt16 $Blob 4
        MinorVersion  = Get-UInt16 $Blob 6
        AdvancedPid   = Get-Unicode $Blob 8 128
        ActivationId  = Get-Unicode $Blob 136 128
        OemId         = Get-Unicode $Blob 264 16
        EditionType   = Get-Unicode $Blob 280 520
        IsUpgrade     = [byte]$Blob[800]
        ReservedBytes = [string]::Join(', ', (Get-Bytes $Blob 801 7))
        CDKeyBytes    = [string]::Join(', ', $cdKeyBytes)
        CDKey256Hash  = [string]::Join(', ', (Get-Bytes $Blob 824 32))
        Hash256       = [string]::Join(', ', (Get-Bytes $Blob 856 32))
        EditionId     = Get-Unicode $Blob 888 128
        KeyType       = Get-Unicode $Blob 1016 128
        EULA          = Get-Unicode $Blob 1144 128
    }
    if ($VerifyHash) {
        $props.Insert(2, 'CDKey256HashCheck', (Test-CDKey256Hash $Blob))
        $props.Insert(3, 'Hash256Check', (Test-Hash256 $Blob))
    }
    return [pscustomobject]$props
}

# ===============================================================================================================================

function Get-DigitalProductId {
    # Auto-detect DPID version by blob size and parse it.
    param([byte[]]$Blob, [switch]$VerifyHash)
    if (-not $Blob) { return $null }

    if ($Blob.Length -ge 1272) {
        if ((Get-UInt32 $Blob 0) -eq 1272) { return Get-DigitalProductIdV4 -Blob $Blob -VerifyHash:$VerifyHash }
    }

    if ($Blob.Length -ge 164) {
        if ((Get-UInt32 $Blob 0) -eq 164) { return Get-DigitalProductIdV3 -Blob $Blob -VerifyHash:$VerifyHash }
    }

    if ($Blob.Length -eq 50) {
        return Get-DigitalProductId2 -Blob $Blob
    }
    
    return $null
}

# ===============================================================================================================================
# Formatting & display
# ===============================================================================================================================

function Get-DigitalProductIdFormatted {
    # Turns a parsed DPID object into a readable property:value listing.
    param([psobject]$Obj)
    if (-not $Obj) { return "" }

    $props = $Obj.psobject.properties

    # Calculate padding for alignment
    $maxPropLen = 24
    foreach ($p in $props) {
        if ($p.Name.Length -gt $maxPropLen) { $maxPropLen = $p.Name.Length }
    }

    # Generate formatted lines (foreach directly emits to array, avoiding slow += operations)
    $lines = foreach ($p in $props) {
        if ($p.Name -eq 'UISize' -or ($p.Name -eq 'ProductId' -and -not $Obj.UISize)) {
            ""
        }

        $line = "{0} : {1}" -f $p.Name.PadRight($maxPropLen), $p.Value

        if ($p.Name -eq 'ProductKey' -and $p.Value) {
            if (($p.Value -replace '-', '') -match '^B+$') {
                Write-Color $line "BgRed"
                Write-Color ("{0} : {1}" -f "Note".PadRight($maxPropLen), "Key has been cleared (MAK/OEM key or manually cleared)") "FgYellow"
            }
            else {
                Write-Color $line "BgGreen"
            }
        }
        elseif (@('CRC32Check', 'CDKey256HashCheck', 'Hash256Check') -contains $p.Name -and $p.Value -and $p.Value -ne 'Pass') {
            Write-Color $line "BgRed"
        }
        else {
            $line
        }
    }
    
    return ($lines -join "`r`n")
}

# ===============================================================================================================================

function Get-DigitalProductIdDisplay {
    # Parse a blob and return formatted output.
    param([byte[]]$Blob, [switch]$VerifyHash)
    if (-not $Blob) { return "" }
    
    $obj = Get-DigitalProductId -Blob $Blob -VerifyHash:$VerifyHash
    if (-not $obj) { return "" }
    
    return Get-DigitalProductIdFormatted -Obj $obj
}

# ===============================================================================================================================
