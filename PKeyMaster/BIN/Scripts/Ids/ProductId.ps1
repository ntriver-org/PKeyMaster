<#
.SYNOPSIS
    Decodes or encodes Microsoft Product IDs across supported licensing formats.

.DESCRIPTION
    Encodes and decodes Microsoft Product IDs (PIDs) for pre-Windows 98 products
    as well as Windows 98, Office 2000, and all later products. This includes
    Pre-98, PKey980, PKey986, PKey2005, and PKey2009 formats.

.PARAMETER Encode
    Encodes the given licensing parameters into a Product ID.

.PARAMETER Decode
    Decodes the given Product ID string into licensing components.

.PARAMETER ProductId
    The Product ID string to decode.

.PARAMETER Format
    The Product ID format to use ('PKey2009', 'PKey2005', 'PKey980', 'PKey986', 'Pre-2009', 'Pre-98').

.PARAMETER GroupId
    The group / BINK ID (0 to 999999).

.PARAMETER Serial
    The product key serial number (Key ID).

.PARAMETER IsOem
    Indicates whether the key is an OEM key ($true / $false).

.PARAMETER LegacyOem
    Uses the legacy Pre-PKey2009 OEM format (MPC-OEM-00CCCSM-SSSSS) omitting Group ID instead of the newer MPC-OEM-GGCCCSM-SSSSS format.

.PARAMETER IsUpgrade
    Indicates whether the key is an upgrade key ($true / $false). Applicable to PKey2009.

.PARAMETER Pre98ChannelID
    3-character channel / site ID for Pre98 non-OEM encoding (alphanumeric, e.g. '123' or 'ABC').

.PARAMETER Pre98Sequence
    6-digit sequence number (0 to 999999) for Pre98 encoding.

.PARAMETER MPC
    Microsoft Product Code prefix (default: '00000').

.PARAMETER GetProductDetails
    Queries the PKeyConfigsMap and PreVistaRanges database to retrieve and display matching product details.

.PARAMETER PassThru
    Returns a custom PowerShell object with the Product ID properties instead of just writing to the console.

.NOTES
    Compatible with PowerShell 3.0 (.NET Framework 4.0) and later.
    Requires Libs\Common.psm1 for shared helper functions.

.EXAMPLE
    .\ProductId.ps1 -Encode -Format "Pre-98" -Pre98ChannelID "123" -Pre98Sequence 456789 -MPC "82979"
.EXAMPLE
    .\ProductId.ps1 -Encode -Format "Pre-98" -Pre98Sequence 123456 -MPC "00196" -IsOem $true
.EXAMPLE
    .\ProductId.ps1 -Encode -Format "PKey2009" -GroupId 1050 -Serial 123456789
.EXAMPLE
    .\ProductId.ps1 -Encode -Format "PKey2009" -GroupId 1050 -Serial 123456789 -IsOem $true -IsUpgrade $true
.EXAMPLE
    .\ProductId.ps1 -Decode -ProductId "00105-01234-56789-AA456"
.EXAMPLE
    .\ProductId.ps1 -Decode -ProductId "00105-01234-56789-AA456" -GetProductDetails
#>
param(
    [switch]$Encode,
    [switch]$Decode,

    [string]$ProductId,

    [string]$Format,
    [int]$GroupId = 0,
    [long]$Serial = 0,
    [bool]$IsOem = $false,
    [switch]$LegacyOem,
    [bool]$IsUpgrade = $false,
    [string]$MPC = "00000",
    [string]$Pre98ChannelID = "000",
    [int]$Pre98Sequence = 0,
    [switch]$GetProductDetails,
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

function Get-DigitSum([long]$Value) {
    $sum = 0
    $temp = $Value
    while ($temp -gt 0) {
        $sum += [int]($temp % 10)
        $temp = [Math]::Floor($temp / 10)
    }
    return $sum
}

function Add-Mod7CheckDigit([long]$Value) {
    return ($Value * 10) + (7 - ((Get-DigitSum $Value) % 7))
}

function Test-Mod7CheckDigit([long]$FullValue) {
    return ((Get-DigitSum $FullValue) % 7) -eq 0
}

function New-PidCandidate {
    param(
        [string]$Format,
        $GroupId = $null,
        $Serial = $null,
        $ChannelId = $null,
        $Sequence = $null,
        $Random = $null,
        $Note = $null,
        $IsOem = $null,
        $Sequence7 = $null
    )

    return @{
        Format    = $Format
        GroupId   = $GroupId
        Serial    = $Serial
        ChannelId = $ChannelId
        Sequence  = $Sequence
        Random    = $Random
        Note      = $Note
        IsOem     = $IsOem
        Sequence7 = $Sequence7
    }
}

function Get-Pre98ProductDetails {
    param(
        [string]$MPC,
        [string]$ChannelId,
        [string]$Sequence7,
        [bool]$IsOem,
        [bool]$Mod7Valid
    )

    if (-not $Mod7Valid -or -not $Sequence7 -or $Sequence7.Length -ne 7) { return $null }

    $matched = @()
    $lastDigit = [int][string]$Sequence7[6]
    $validLast1To7 = ($lastDigit -ge 1 -and $lastDigit -le 7)

    if ($IsOem) {
        $julian = [int]$MPC.Substring(0, 3)
        $year = [int]$MPC.Substring(3, 2)
        if ($julian -ge 1 -and $julian -le 366 -and $Sequence7[0] -eq '0' -and $validLast1To7) {
            if ($year -ge 95 -or $year -le 2) { $matched += "Windows 95 (OEM)" }
            if ($year -ge 95 -or $year -le 3) { $matched += "Windows NT 4.0 (OEM)" }
        }
        $matched += "Microsoft Plus! for Windows 95 (OEM)"
        $matched += "Microsoft Plus! for Kids (OEM)"
        $matched += "Microsoft Plus! 98 (OEM)"
        $matched += "Office 95 (OEM)"
        $matched += "Office 97 (OEM)"
        if ($validLast1To7) {
            $matched += "Office 98 (Mac) (OEM)"
            $matched += "Office 2001 (Mac) (OEM)"
        }
    }
    else {
        $isNumericChannel = ($ChannelId -match '^[0-9]{3}$')
        $isBlacklisted = (@('333', '444', '555', '666', '777', '888', '999') -contains $ChannelId)

        if (-not $isBlacklisted) {
            $matched += "Windows 95 (Retail)"
            if ($isNumericChannel -and $validLast1To7) {
                $matched += if ($ChannelId -eq "270") { "Windows NT 4.0 (Select)" } else { "Windows NT 4.0 (Retail)" }
            }
        }
        if ($isNumericChannel) {
            $matched += "Microsoft Plus! for Windows 95 (Retail)"
            $matched += "Microsoft Plus! for Kids (Retail)"
            $matched += "Office 95 (Retail)"
            $matched += "Office 97 (Retail)"
            if ($validLast1To7) {
                $matched += "Microsoft Plus! 98 (Retail)"
                $matched += "Office 98 (Mac) (Retail)"
                $matched += "Office 2001 (Mac) (Retail)"
            }
        }
    }

    if ($matched.Count -eq 0) { return $null }
    return [pscustomobject]@{ Matches = $matched }
}

# ===============================================================================================================================
# Encode / Decode processing
# ===============================================================================================================================

if (-not $Encode -and -not $Decode) {
    Write-Color "Please specify either -Encode or -Decode." "BgRed"
    return
}

if ($Decode) {
    if (-not $ProductId) {
        Write-Color "Please provide -ProductId to decode." "BgRed"
        return
    }
    $ProductId = $ProductId.Trim().ToUpper()

    # Pattern 1: PKey2009 (GGGGG-GSSSS-SSSSS-TAGTRAILER e.g. 00105-01234-56789-AA456 or 00105-01234-56789-AAOEM)
    if ($ProductId -match '^([0-9]{5})-([0-9])([0-9]{4})-([0-9]{5})-(A[AB])([0-9]{3}|OEM)$') {
        $is2009 = $true
        $GroupId = [int]($matches[1] + $matches[2])
        $Serial = [long]($matches[3] + $matches[4])
        $IsUpgrade = ($matches[5] -eq "AB")
        $IsOem = ($matches[6] -eq "OEM")
        $randomValue = if ($IsOem) { $null } else { [int]$matches[6] }
        $MPC = $null
        $cidNote = if (-not $IsOem -and $randomValue -eq 0) { "This PID likely came from the CID server or an IID." } else { $null }
        $candidates = @(
            New-PidCandidate -Format "PKey2009" -GroupId $GroupId -Serial $Serial -Random $randomValue -Note $cidNote -IsOem $IsOem
        )
    }
    # Pattern 2: Pre-PKey2009 OEM (MPC-OEM-GGCCCSM-SSSSS or MPC-OEM-00CCCSM-SSSSS) & Pre98 OEM (MPC-OEM-SSSSSSM-RRRRR)
    elseif ($ProductId -match '^([0-9]{5})-OEM-(([0-9]{2})([0-9]{3})([0-9])[0-9])-([0-9]{5})$') {
        $IsOem = $true
        $MPC = $matches[1]
        $mod7Valid = Test-Mod7CheckDigit ([long]$matches[2])
        $isLegacyOem = ($matches[3] -eq "00")
        $groupPart = if ($isLegacyOem) { $null } else { [int]$matches[3] }
        $channelId = [int]$matches[4]
        $sequence = [int]($matches[5] + $matches[6])
        $randomValue = $null
        $pre98Candidate = New-PidCandidate -Format "Pre-98" -Sequence ([int]$matches[2].Substring(0, 6)) -Random ([int]$matches[6]) -IsOem $true -Sequence7 $matches[2]
    }
    # Pattern 3: Pre-PKey2009 Non-OEM (MPC-CCC-SSSSSSM-GGRRR e.g. 00000-123-4567893-42456) & Pre98 Non-OEM (MPC-CCC-SSSSSSM-RRRRR)
    elseif ($ProductId -match '^([0-9]{5})-([0-9]{3})-(([0-9]{6})[0-9])-([0-9]{2})([0-9]{3})$') {
        $IsOem = $false
        $MPC = $matches[1]
        $channelId = [int]$matches[2]
        $mod7Valid = Test-Mod7CheckDigit ([long]$matches[3])
        $sequence = [int]$matches[4]
        $groupPart = [int]$matches[5]
        $randomValue = [int]$matches[6]
        $pre98Candidate = New-PidCandidate -Format "Pre-98" -ChannelId $matches[2] -Sequence $sequence -Random ([int]($matches[5] + $matches[6])) -IsOem $false -Sequence7 $matches[3]
    }
    # Pattern 4: Pre98 Retail with alphanumeric 3-char channel (MPC-CCC-SSSSSSM-RRRRR, Windows 95 Retail)
    elseif ($ProductId -match '^([0-9]{5})-([A-Za-z0-9]{3})-(([0-9]{6})[0-9])-([0-9]{5})$' -and $matches[2] -ne "OEM") {
        $isPre98Only = $true
        $MPC = $matches[1]
        $mod7Valid = Test-Mod7CheckDigit ([long]$matches[3])
        $candidates = @(
            New-PidCandidate -Format "Pre-98" -ChannelId $matches[2] -Sequence ([int]$matches[4]) -Random ([int]$matches[5]) -IsOem $false -Sequence7 $matches[3]
        )
    }
    else {
        Write-Color "'$ProductId' is not a valid Product ID." "BgRed"
        return
    }

    # Resolve Pre-PKey2009 and Pre98 candidates
    if (-not $is2009 -and -not $isPre98Only) {
        if ($Format -eq "Pre-98") {
            $candidates = @($pre98Candidate)
        }
        else {
            $Serial = [long]$channelId * 1000000 + $sequence

            if ($isLegacyOem) {
                $candidates = @(
                    New-PidCandidate -Format "PKey980" -Serial $Serial -ChannelId $channelId -Sequence $sequence -Random $randomValue -IsOem $true -Note "Legacy OEM format - Group ID is not encoded."
                )
            }
            else {
                $baseGroup = $groupPart * 2
                $fromCidServer = ($randomValue -eq 0 -and $MPC -ne "00000")
                $cidNote = if ($fromCidServer) { "This PID likely came from the CID server or an IID." } else { $null }

                $cand980 = New-PidCandidate `
                    -Format $(if ($baseGroup -ge 0x40) { "PKey986" } else { "PKey980" }) `
                    -GroupId $(if ($IsOem -or $fromCidServer) { $baseGroup + 1 } else { $baseGroup }) `
                    -Serial $Serial `
                    -ChannelId $channelId `
                    -Sequence $sequence `
                    -Random $randomValue `
                    -IsOem ($IsOem -or $fromCidServer) `
                    -Note $cidNote

                $cand2005 = New-PidCandidate `
                    -Format "PKey2005" `
                    -GroupId $(if ($baseGroup -eq 2) { 2 } elseif (@(4, 6, 8, 12) -contains $baseGroup) { $baseGroup + 200 } else { $baseGroup }) `
                    -Serial $Serial `
                    -ChannelId $channelId `
                    -Sequence $sequence `
                    -Random $randomValue `
                    -Note $cidNote

                $doubtful = @(2, 4, 6, 8, 12)
                if ($doubtful -contains $baseGroup) {
                    $candidates = @($cand980, $cand2005)
                }
                else {
                    $isP2005 = ($baseGroup -ge 138)
                    if (-not $isP2005) {
                        $configsMap = Get-PKeyConfigsMap
                        if ($configsMap) {
                            $gStr = [string]$baseGroup
                            foreach ($entry in $configsMap) {
                                if ($entry.Algorithms -and $entry.Algorithms.ContainsKey("PKey2005")) {
                                    if ($entry.Algorithms["PKey2005"].ContainsKey($gStr)) {
                                        $isP2005 = $true
                                        break
                                    }
                                }
                            }
                        }
                    }
                    if ($isP2005) {
                        $candidates = @($cand2005)
                    }
                    else {
                        $candidates = @($cand980)
                    }
                }
            }

            if (-not $Format -and $pre98Candidate) {
                $candidates = @($candidates) + @($pre98Candidate)
            }
        }
    }

    if ($Format) {
        $candidates = @(foreach ($c in $candidates) {
                if ($Format -match "^Pre-?2009$" -and $c.Format -match "980|986|2005") { $c }
                elseif ($c.Format -eq $Format) { $c }
            })
        if ($candidates.Count -eq 0) {
            Write-Color "'$ProductId' is not a valid $Format Product ID." "BgRed"
            return
        }
    }
}
else {
    if (-not $Format) {
        Write-Color "Please specify -Format ('PKey2009', 'PKey2005', 'PKey980', 'PKey986', 'Pre-2009', 'Pre-98') to encode a Product ID." "BgRed"
        return
    }

    $MPC = if ($MPC) { $MPC.Trim() } else { "" }
    $Pre98ChannelID = if ($Pre98ChannelID) { $Pre98ChannelID.Trim() } else { "" }

    if ($Format -eq "Pre-98") {
        if ($MPC -notmatch '^[0-9]{5}$') {
            Write-Color "MPC must be a 5-digit numeric string." "BgRed"
            return
        }
        if ($Pre98Sequence -lt 0 -or $Pre98Sequence -gt 999999) {
            Write-Color "Pre98Sequence must be between 0 and 999999." "BgRed"
            return
        }
        if (-not $IsOem -and ($Pre98ChannelID -notmatch '^[A-Za-z0-9]{3}$' -or $Pre98ChannelID -eq "OEM")) {
            Write-Color "Pre98ChannelID must be a 3-character alphanumeric string (not 'OEM')." "BgRed"
            return
        }

        $mod7Valid = $true
        $seq7Str = "{0:D7}" -f (Add-Mod7CheckDigit $Pre98Sequence)
        $randVal5 = [int](Get-Random -Minimum 10000 -Maximum 100000)
        $pre98Chan = if ($IsOem) { $null } else { $Pre98ChannelID.ToUpper() }
        if ($IsOem) {
            $ProductId = "{0}-OEM-{1}-{2:D5}" -f $MPC, $seq7Str, $randVal5
        }
        else {
            $ProductId = "{0}-{1}-{2}-{3:D5}" -f $MPC, $pre98Chan, $seq7Str, $randVal5
        }
        $candidates = @(
            New-PidCandidate -Format "Pre-98" -ChannelId $pre98Chan -Sequence $Pre98Sequence -Random $randVal5 -IsOem ([bool]$IsOem) -Sequence7 $seq7Str
        )
    }
    elseif ($Format -match "Pre-?2009|2005|980|986|2009") {
        if ($Serial -lt 0 -or $Serial -gt 999999999) {
            Write-Color "Serial must be between 0 and 999999999." "BgRed"
            return
        }
        if ($GroupId -lt 0 -or $GroupId -gt 999999) {
            Write-Color "Group ID must be between 0 and 999999." "BgRed"
            return
        }
        if ($Format -match "Pre-?2009|2005|980|986" -and $MPC -notmatch '^[0-9]{5}$') {
            Write-Color "MPC must be a 5-digit numeric string." "BgRed"
            return
        }

        $randVal = [int]([Math]::Abs([Environment]::TickCount / 10) % 1000)

        if ($Format -match "Pre-?2009|2005|980|986") {
            $groupPart = [int]([Math]::Floor($GroupId / 2) % 100)
            $channelId = [int]([Math]::Floor($Serial / 1000000) % 1000)
            $sequence = [int]($Serial % 1000000)
            $mod7Valid = $true

            if ($IsOem) {
                # Layout: MPC-OEM-GGCCCSM-SSSSS (or MPC-OEM-00CCCSM-SSSSS if LegacyOem)
                $seqStr = "{0:D6}" -f $sequence
                $oemGroup = if ($LegacyOem) { 0 } else { $groupPart }
                $baseNumber = [long]("{0:D2}{1:D3}{2}" -f $oemGroup, $channelId, $seqStr.Substring(0, 1))
                $baseWithCheck = Add-Mod7CheckDigit $baseNumber

                $ProductId = "{0}-OEM-{1:D7}-{2}" -f $MPC, $baseWithCheck, $seqStr.Substring(1, 5)
            }
            else {
                # Layout: MPC-CCC-SSSSSSM-GGRRR
                $seqWithCheck = Add-Mod7CheckDigit $sequence
                $ProductId = "{0}-{1:D3}-{2:D7}-{3:D2}{4:D3}" -f $MPC, $channelId, $seqWithCheck, $groupPart, $randVal
            }
        }
        elseif ($Format -match "2009") {
            $is2009 = $true
            $grpStr = "{0:D6}" -f $GroupId
            $serStr = "{0:D9}" -f $Serial
            $tag = if ($IsUpgrade) { "AB" } else { "AA" }
            $trailer = if ($IsOem) { "OEM" } else { "{0:D3}" -f $randVal }

            # Layout: GGGGG-GSSSS-SSSSS-TAGTRAILER
            $ProductId = "{0}-{1}{2}-{3}-{4}{5}" -f $grpStr.Substring(0, 5), $grpStr.Substring(5, 1), $serStr.Substring(0, 4), $serStr.Substring(4, 5), $tag, $trailer
        }

        $randomValue = if ($IsOem) { $null } else { $randVal }
        $candidates = @(
            New-PidCandidate -Format $Format -GroupId $GroupId -Serial $Serial -ChannelId $channelId -Sequence $sequence -Random $randomValue -IsOem ([bool]$IsOem)
        )
    }
    else {
        Write-Color "'$Format' is not a recognized format ('PKey2009', 'PKey2005', 'PKey980', 'PKey986', 'Pre-2009', 'Pre-98')." "BgRed"
        return
    }
}

# Product Details retrieval
foreach ($c in $candidates) {
    $c.ProductDetails = if ($GetProductDetails) {
        if ($c.Format -eq "Pre-98") {
            Get-Pre98ProductDetails -MPC $MPC -ChannelId $c.ChannelId -Sequence7 $c.Sequence7 -IsOem ([bool]$c.IsOem) -Mod7Valid ([bool]$mod7Valid)
        }
        else {
            Get-ProductDetails -GroupId $c.GroupId -KeyId $c.Serial -Algorithm $c.Format
        }
    }
    else { $null }
}

# ===============================================================================================================================
# Console output
# ===============================================================================================================================

$f = "{0,-18}: {1}"
$lineSeparator = @(
    "______________________________________________________________"
)

for ($i = 0; $i -lt $candidates.Count; $i++) {
    $c = $candidates[$i]

    if ($i -gt 0) {
        Write-Output $lineSeparator
    }

    Write-Output ""
    if ($candidates.Count -gt 1) {
        $formatLabel = if ($c.Format -eq "Pre-98") { "Pre-Windows 98" } else { $c.Format }
        Write-Color "[$($i + 1)/$($candidates.Count)] $formatLabel Format" "FgYellow"
    }
    Write-Color ($f -f "Product ID", $ProductId) "BgGreen"
    if ($MPC -and -not $is2009) { Write-Output ($f -f "MPC", $MPC) }
    if ($null -ne $c.GroupId) { Write-Output ($f -f "Group ID", ("{0} (0x{0:X})" -f $c.GroupId)) }
    if ($null -ne $c.Serial) { Write-Output ($f -f "Key ID", ("{0} (0x{0:X})" -f $c.Serial)) }
    if ($c.Format -notmatch "2005|2009") {
        if ($null -ne $c.ChannelId) {
            if ($c.ChannelId -is [int] -or $c.ChannelId -match '^[0-9]+$') { Write-Output ($f -f "Channel ID", ("{0} (0x{1:X})" -f $c.ChannelId, [int]$c.ChannelId)) }
            else { Write-Output ($f -f "Channel ID", $c.ChannelId) }
        }
        if ($null -ne $c.Sequence) { Write-Output ($f -f "Sequence", ("{0} (0x{0:X})" -f $c.Sequence)) }
    }
    if ($null -ne $c.IsOem) {
        Write-Output ($f -f "OEM", $(if ($c.IsOem) { "Yes" } else { "No" }))
    }
    if ($is2009) {
        Write-Output ($f -f "Upgrade", $(if ($IsUpgrade) { "Yes" } else { "No" }))
    }
    if ($null -ne $c.Random) { Write-Output ($f -f "Random", $c.Random) }
    if ($null -ne $mod7Valid) {
        if ($mod7Valid) { Write-Output ($f -f "Mod7 Check", "Valid") } else { Write-Color ($f -f "Mod7 Check", "Invalid") "BgRed" }
    }
    if ($c.Note) {
        Write-Color ($f -f "Note", $c.Note) "BgGray"
    }
    if ($c.ProductDetails) {
        Write-Output ""
        Write-ProductDetails $c.ProductDetails $f -Exclude "ChannelId", "Sequence"
    }
}
Write-Output ""

# ===============================================================================================================================
# Object return (PassThru)
# ===============================================================================================================================

if ($PassThru) {
    $results = @()
    foreach ($c in $candidates) {
        $results += [pscustomobject]@{
            ProductId      = $ProductId
            Format         = $c.Format
            GroupId        = $c.GroupId
            Serial         = $c.Serial
            ChannelId      = if ($c.Format -notmatch "2005|2009") { $c.ChannelId } else { $null }
            Sequence       = if ($c.Format -notmatch "2005|2009") { $c.Sequence } else { $null }
            IsOEM          = $c.IsOem
            IsUpgrade      = if ($is2009) { [bool]$IsUpgrade } else { $null }
            Random         = $c.Random
            Mod7Valid      = $mod7Valid
            Note           = $c.Note
            ProductDetails = $c.ProductDetails
        }
    }
    if ($results.Count -eq 1) { $results[0] } else { $results }
}

# ===============================================================================================================================
