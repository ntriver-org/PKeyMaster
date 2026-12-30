<#
.SYNOPSIS
    Validates pre-Windows 98 era product keys (OEM, 10-digit, 11-digit formats).

.DESCRIPTION
    Validates pre-98 key formats (Windows 95, NT 4.0, Plus! 95/Kids/98, Office 95, 97, 98/2001 Mac)
    using digit-sum mod-7 checks, position constraints, and format-specific blacklists.

.PARAMETER Key
    The product key string to validate.

.NOTES
    Compatible with PowerShell 3.0 (.NET Framework 4.0) and later.
    Requires Libs\Common.psm1 for shared helper functions.

.EXAMPLE
    .\KeyCheckerPre98.ps1 -Key "123-4567890"
#>
param(
    [Parameter(Mandatory = $true, Position = 0)]
    [string]$Key
)

# ===============================================================================================================================
# Initialization & dependencies
# ===============================================================================================================================

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
if (-not $scriptDir) { $scriptDir = "." }

Import-Module "$scriptDir\Libs\Common.psm1"

# ===============================================================================================================================
# Helper functions
# ===============================================================================================================================

function Test-Mod7Sequence([string]$Sequence7) {
    if ($Sequence7.Length -ne 7) { return $false }
    $sum = 0
    foreach ($c in $Sequence7.ToCharArray()) {
        if ([int]$c -lt 48 -or [int]$c -gt 57) { return $false }
        $sum += [int]$c - 48
    }
    return (($sum % 7) -eq 0)
}

# ===============================================================================================================================

function Resolve-Pre98Key([string]$NormalizedKey) {
    $result = @{
        MPC             = $null
        ChannelId       = $null
        Sequence        = $null
        Sequence7       = $null
        MatchedProducts = @()
    }

    # 10-digit Retail Key (XXX-XXXXXXX)
    if ($NormalizedKey -match '^(.{3})-([0-9]{7})$') {
        $channelId = $matches[1]
        $sequence7 = $matches[2]
        if (-not (Test-Mod7Sequence $sequence7)) { return $result }

        $result.ChannelId = $channelId
        $result.Sequence = $sequence7.Substring(0, 6)
        $result.Sequence7 = $sequence7

        $isNumericChannel = ($channelId -match '^[0-9]{3}$')
        $isBlacklisted = (@('333', '444', '555', '666', '777', '888', '999') -contains $channelId)
        $lastDigit = [int][string]$sequence7[6]
        $validLast1To7 = ($lastDigit -ge 1 -and $lastDigit -le 7)

        if (-not $isBlacklisted) {
            $result.MatchedProducts += "Windows 95 (Retail)"
            if ($isNumericChannel -and $validLast1To7) {
                $result.MatchedProducts += if ($channelId -eq "270") { "Windows NT 4.0 (Select)" } else { "Windows NT 4.0 (Retail)" }
            }
        }
        if ($isNumericChannel) {
            $result.MatchedProducts += "Microsoft Plus! for Windows 95 (Retail)"
            $result.MatchedProducts += "Microsoft Plus! for Kids (Retail)"
            $result.MatchedProducts += "Office 95 (Retail)"
            if ($validLast1To7) {
                $result.MatchedProducts += "Microsoft Plus! 98 (Retail)"
                $result.MatchedProducts += "Office 98 (Mac) (Retail)"
                $result.MatchedProducts += "Office 2001 (Mac) (Retail)"
            }
        }
        return $result
    }

    # 11-digit Retail Key (XXXX-XXXXXXX)
    if ($NormalizedKey -match '^([0-9]{4})-([0-9]{7})$') {
        $prefix = $matches[1]
        $sequence7 = $matches[2]
        $digitDiff = ([int][string]$prefix[3] - [int][string]$prefix[2] + 10) % 10
        if (($digitDiff -eq 1 -or $digitDiff -eq 2) -and (Test-Mod7Sequence $sequence7)) {
            $result.ChannelId = $prefix.Substring(0, 3)
            $result.Sequence = $sequence7.Substring(0, 6)
            $result.Sequence7 = $sequence7
            $result.MatchedProducts += "Office 97 (Retail)"
        }
        return $result
    }

    # 23-character OEM Key (XXXXX-OEM-XXXXXXX-XXXXX)
    if ($NormalizedKey -match '^([0-9]{5})-OEM-([0-9]{7})-[0-9]{5}$') {
        $mpc = $matches[1]
        $sequence7 = $matches[2]
        if (-not (Test-Mod7Sequence $sequence7)) { return $result }

        $result.MPC = $mpc
        $result.Sequence = $sequence7.Substring(0, 6)

        $julian = [int]$mpc.Substring(0, 3)
        $year = [int]$mpc.Substring(3, 2)
        $lastDigit = [int][string]$sequence7[6]
        $validLast1To7 = ($lastDigit -ge 1 -and $lastDigit -le 7)
        $validOsSequence = ($sequence7[0] -eq '0' -and $validLast1To7)

        if ($julian -ge 1 -and $julian -le 366 -and $validOsSequence) {
            if ($year -ge 95 -or $year -le 2) { $result.MatchedProducts += "Windows 95 (OEM)" }
            if ($year -ge 95 -or $year -le 3) { $result.MatchedProducts += "Windows NT 4.0 (OEM)" }
        }
        $result.MatchedProducts += "Microsoft Plus! for Windows 95 (OEM)"
        $result.MatchedProducts += "Microsoft Plus! for Kids (OEM)"
        $result.MatchedProducts += "Microsoft Plus! 98 (OEM)"
        $result.MatchedProducts += "Office 95 (OEM)"
        $result.MatchedProducts += "Office 97 (OEM)"
        if ($validLast1To7) {
            $result.MatchedProducts += "Office 98 (Mac) (OEM)"
            $result.MatchedProducts += "Office 2001 (Mac) (OEM)"
        }
        return $result
    }

    return $result
}

# ===============================================================================================================================
# Key validation & Product ID resolution
# ===============================================================================================================================

$normalizedKey = $Key.ToUpper()
$parsed = Resolve-Pre98Key $normalizedKey

$productId = $null
if ($parsed.MatchedProducts.Count -gt 0) {
    $productId = if ($normalizedKey -match '-OEM-') {
        $normalizedKey
    }
    else {
        "00000-{0}-{1}-{2:D5}" -f $parsed.ChannelId, $parsed.Sequence7, (Get-Random -Minimum 10000 -Maximum 100000)
    }
}

# ===============================================================================================================================
# Console output
# ===============================================================================================================================

$f = "{0,-18}: {1}"

Write-Output ""
Write-Output ($f -f "Product Key", $Key)

if ($parsed.MatchedProducts.Count -gt 0) {
    foreach ($prod in $parsed.MatchedProducts) {
        Write-Color ($f -f "Product Match", $prod) "BgGreen"
    }

    Write-Output ""
    if ($null -ne $parsed.MPC) { Write-Output ($f -f "MPC", $parsed.MPC) }
    if ($null -ne $parsed.ChannelId) { Write-Output ($f -f "Channel ID", $parsed.ChannelId) }
    if ($null -ne $parsed.Sequence) { Write-Output ($f -f "Sequence", $parsed.Sequence) }
    if ($null -ne $productId) { Write-Output ($f -f "Product ID", $productId) }
}
else {
    Write-Color ($f -f "Result", "Invalid") "BgRed"
}

# ===============================================================================================================================
