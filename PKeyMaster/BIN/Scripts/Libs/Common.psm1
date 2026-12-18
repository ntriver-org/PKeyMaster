<#
.SYNOPSIS
    Common helper functions and shared caches for PKeyMaster.

.DESCRIPTION
    PowerShell script module providing shared utilities across PKeyMaster scripts,
    including ANSI/VT and GUI color formatting (Write-Color), binary key extraction
    (Find-KeysInFile), native SPP/WMI error message resolution, PKeyConfig metadata
    resolution (Get-PKeyConfigInfo), and global data caches.
    This module is intended to be imported via Import-Module, not executed directly.

.NOTES
    Compatible with PowerShell 3.0 (.NET Framework 4.0) and later.
#>

# ===============================================================================================================================
# ANSI / VT support detection & color configuration
# ===============================================================================================================================

$AnsiSupported = $false
$colorLineBuffer = @{ Value = "" }

if ($Host.Name -ne 'Windows PowerShell ISE Host' -and [System.Environment]::OSVersion.Version.Build -ge 10586) {
    $forceV2 = (Get-ItemProperty -Path 'HKCU:\Console' -Name 'ForceV2' -ErrorAction SilentlyContinue).ForceV2
    if ($null -eq $forceV2 -or $forceV2 -ne 0) {
        $AnsiSupported = $true
    }
}

# Color name -> @(AnsiCode, GUI-ForegroundColor, GUI-BackgroundColor)
$colorMap = @{
    'BgRed'    = @("41;97", "White", "DarkRed")
    'BgGray'   = @("100;97", "White", "Gray")
    'BgGreen'  = @("42;97", "White", "Green")
    'BgBlue'   = @("44;97", "White", "Blue")
    'BgWhite'  = @("107;91", "Red", "White")
    'FgRed'    = @("40;91", "Red", "Black")
    'FgWhite'  = @("40;37", "Gray", "Black")
    'FgGreen'  = @("40;92", "Green", "Black")
    'FgYellow' = @("40;93", "Yellow", "Black")
}

# ===============================================================================================================================
# Write-Color
# Usage:  Write-Color "text" "BgRed"
#         Write-Color "label: " "BgGray" -NoNewline; Write-Color "value" "FgGreen"
# ===============================================================================================================================

function Write-Color {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true, Position = 0)]
        [string]$Text,

        [Parameter(Mandatory = $true, Position = 1)]
        [ValidateSet('BgRed', 'BgGray', 'BgGreen', 'BgBlue', 'BgWhite', 'FgRed', 'FgWhite', 'FgGreen', 'FgYellow')]
        [string]$Color,

        [Parameter(Mandatory = $false)]
        [switch]$NoNewline
    )

    $colorData = $colorMap[$Color]
    $piece = ""

    if ($IsGuiRunspace) {
        $piece = "[c:$($colorData[1]):$($colorData[2])]$Text"
    }
    elseif ($AnsiSupported) {
        $piece = "$([char]27)[$($colorData[0])m$Text$([char]27)[0m"
    }
    else {
        $piece = $Text
    }

    if ($NoNewline) {
        $colorLineBuffer.Value += $piece
        return
    }

    if ($colorLineBuffer.Value) {
        $fullLine = $colorLineBuffer.Value + $piece
        $colorLineBuffer.Value = ""
        Write-Output $fullLine
    }
    else {
        Write-Output $piece
    }
}

# ===============================================================================================================================
# Find-KeysInFile
# Read file in chunks and extract unique keys matching a regex across multiple encodings (ASCII, UTF-8, Unicode, BigEndianUnicode).
# ===============================================================================================================================

function Find-KeysInFile {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true, Position = 0)]
        [string]$FilePath,

        [Parameter(Mandatory = $true, Position = 1)]
        [string]$Pattern
    )

    $keys = @()
    $fs = $null
    try { 
        $fileInfo = New-Object System.IO.FileInfo($FilePath)
        if ($fileInfo.Length -eq 0) { return $keys }
        $fs = New-Object System.IO.FileStream($FilePath, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, ([System.IO.FileShare]::ReadWrite -bor [System.IO.FileShare]::Delete))
    }
    catch {
        if ($fs) { $fs.Dispose() }
        return @()
    }

    $chunkSize = 8MB
    $overlapSize = 256
    $buffer = New-Object byte[] ($chunkSize + $overlapSize)
    $carry = 0
    $seen = @{}

    try {
        while ($true) {
            $hadCarry = ($carry -gt 0)
            $read = 0
            while ($read -lt $chunkSize) {
                $n = $fs.Read($buffer, $carry + $read, $chunkSize - $read)
                if ($n -eq 0) { break }
                $read += $n
            }
            if ($read -eq 0 -and $carry -eq 0) { break }
            $totalBytes = $carry + $read
            $hasMore = ($read -eq $chunkSize)

            # By reading as ASCII and removing null characters, we can scan UTF-8, Unicode, and BigEndianUnicode in a single pass
            $text = [System.Text.Encoding]::ASCII.GetString($buffer, 0, $totalBytes).Replace("`0", "")
            # Treat chunks with only printable ASCII / whitespace (after null stripping) as text; non-text requires strict dashed 5x5 keys
            $isText = $text -match '^[\r\n\t\x20-\x7E]+$'
            foreach ($m in [regex]::Matches($text.ToUpper(), $Pattern)) {
                if ($hadCarry -and $m.Index -eq 0) { continue }
                if ($hasMore -and ($m.Index + $m.Length) -eq $text.Length) { continue }

                $val = $m.Value
                $raw5x5 = $val -replace '[^A-Z0-9]', ''
                $is5x5 = ($raw5x5.Length -eq 25)
                if ($is5x5) {
                    if (-not $isText -and $val -notmatch '^([A-Z0-9]{5}-){4}[A-Z0-9]{5}$') { continue }
                    $val = $raw5x5 -replace '(.{5})(?=.)', '$1-'
                }
                if (-not $seen.ContainsKey($val)) {
                    $seen[$val] = $true
                    # Minimum distinct characters rule applies only to 5x5 keys (5 if 'N' is present, else 10) to filter out binary dummy/padding sequences
                    if ($is5x5) {
                        $hash = @{}
                        foreach ($c in $raw5x5.ToCharArray()) { $hash[$c] = $true }
                        $minUnique = if ($raw5x5.Contains('N')) { 5 } else { 10 }
                        if ($hash.Count -ge $minUnique) { $keys += $val }
                    }
                    else {
                        $keys += $val
                    }
                }
            }

            if ($read -lt $chunkSize) { break }

            # Retain overlap bytes to catch keys spanning chunk boundaries (UTF-16 key is 58 bytes)
            $carry = [Math]::Min($overlapSize, $totalBytes)
            [System.Buffer]::BlockCopy($buffer, $totalBytes - $carry, $buffer, 0, $carry)
        }
    }
    catch { }
    finally {
        if ($fs) { $fs.Dispose() }
    }

    return $keys
}

# ===============================================================================================================================
# WMI / SPP Error Resolution
# ===============================================================================================================================

function Get-WmiSppError {
    [CmdletBinding()]
    param(
        [int]$ErrorCode = 0,
        [Exception]$Exception = $null
    )

    if ($ErrorCode -eq 0 -and -not $Exception) { return $null }

    # Resolve HRESULT from exception if provided
    $hres = $ErrorCode
    if ($Exception) {
        $ex = if ($Exception.InnerException) { $Exception.InnerException } else { $Exception }
        $hres = [System.Runtime.InteropServices.Marshal]::GetHRForException($ex)
    }

    $msg = ''

    if ($hres -ne 0) {
        # Build interop type once per session to avoid recompiling
        $typeName = 'SPPInterop'
        $interopType = $null
        foreach ($a in [AppDomain]::CurrentDomain.GetAssemblies()) {
            $interopType = $a.GetType($typeName, $false)
            if ($interopType) { break }
        }

        if (-not $interopType) {
            $TB = $(if ($PSEdition -eq 'Core') { [System.Reflection.Emit.AssemblyBuilder]::DefineDynamicAssembly((New-Object System.Reflection.AssemblyName('SPPInteropAssembly')), 1) } else { [AppDomain]::CurrentDomain.DefineDynamicAssembly((New-Object System.Reflection.AssemblyName('SPPInteropAssembly')), 1) }).DefineDynamicModule('SPPInteropModule').DefineType($typeName)
            [void]$TB.DefinePInvokeMethod('LoadLibrary', 'kernel32.dll', 22, 1, [IntPtr], @([string]), 1, 4).SetImplementationFlags(128)
            [void]$TB.DefinePInvokeMethod('FreeLibrary', 'kernel32.dll', 22, 1, [bool], @([IntPtr]), 1, 4).SetImplementationFlags(128)
            [void]$TB.DefinePInvokeMethod('FormatMessage', 'kernel32.dll', 22, 1, [int], @([int], [IntPtr], [int], [int], [System.Text.StringBuilder], [int], [IntPtr]), 1, 4).SetImplementationFlags(128)
            $interopType = $TB.CreateType()
        }

        # Walk licensing and system DLLs to find the error description
        $searchDlls = @('slc.dll', 'sppc.dll', 'wmiutils.dll', 'KernelBase.dll')
        foreach ($dll in $searchDlls) {
            $hMod = $interopType::LoadLibrary($dll)
            if ($hMod -eq [IntPtr]::Zero) { continue }

            $sb = New-Object System.Text.StringBuilder 1024
            # Flags: FORMAT_MESSAGE_FROM_HMODULE (0x800) | FORMAT_MESSAGE_IGNORE_INSERTS (0x200)
            $res = $interopType::FormatMessage(0x00000A00, $hMod, $hres, 0, $sb, $sb.Capacity, [IntPtr]::Zero)
            $interopType::FreeLibrary($hMod) | Out-Null

            if ($res -gt 0) {
                $msg = $sb.ToString().Trim()
                break
            }
        }
    }

    # Fallback to raw exception message if native resolution failed
    if (-not $msg -and $Exception) {
        $ex = if ($Exception.InnerException) { $Exception.InnerException } else { $Exception }
        $msg = $ex.Message
    }

    return New-Object PSObject -Property @{
        ErrorCode    = $hres
        ErrorMessage = $msg
    }
}

# ===============================================================================================================================

function Write-WmiSppError {
    [CmdletBinding()]
    param(
        [int]$ErrorCode = 0,
        [Exception]$Exception = $null
    )

    $errObj = Get-WmiSppError -ErrorCode $ErrorCode -Exception $Exception
    if (-not $errObj) { return }

    $f = '{0,-18}: {1}'
    Write-Color ($f -f 'Error Code', ('0x{0:X8}' -f $errObj.ErrorCode)) "BgRed"
    Write-Color ($f -f 'Error Message', $errObj.ErrorMessage) "BgRed"
    Write-Output ""
}

# ===============================================================================================================================
# PKeyConfig XML & Metadata helpers
# ===============================================================================================================================

function Read-PKeyConfigXml {
    param([string]$FilePath)

    if (-not (Test-Path -LiteralPath $FilePath)) {
        return $null
    }

    $xr = $null
    try {
        $xr = [System.Xml.XmlReader]::Create($FilePath)
        $base64 = $null
        while ($xr.Read()) {
            if ($xr.NodeType -eq [System.Xml.XmlNodeType]::Element -and 
                $xr.LocalName -eq 'infoBin' -and 
                $xr.GetAttribute('name') -eq 'pkeyConfigData') {
                $base64 = $xr.ReadElementContentAsString()
                break
            }
        }

        if (-not $base64) {
            return $null
        }

        $bytes = [Convert]::FromBase64String($base64.Trim())
        $xmlStr = [System.Text.Encoding]::UTF8.GetString($bytes).TrimStart([char]0xFEFF)
        return [xml]$xmlStr
    }
    catch {
        return $null
    }
    finally {
        if ($xr) { $xr.Close() }
    }
}

function Get-NodeText($Node, $LocalName) {
    $n = $Node.SelectSingleNode("*[local-name()='$LocalName']")
    if ($n) { return $n.InnerText.Trim() }
    return ''
}

function Get-PKeyConfigInfo {
    [CmdletBinding(DefaultParameterSetName = 'ByKeyId')]
    param(
        [Parameter(Mandatory = $true, Position = 0)]
        [string]$FilePath,

        [Parameter(ParameterSetName = 'ByKeyId', Mandatory = $true)]
        [uint32]$GroupId,

        [Parameter(ParameterSetName = 'ByKeyId', Mandatory = $true)]
        [int64]$KeyId,

        [Parameter(ParameterSetName = 'ByActId', Mandatory = $true)]
        [string]$ActivationId,

        [Parameter(ParameterSetName = 'ByPartNumber', Mandatory = $true)]
        [string]$PartNumber
    )

    $xml = Read-PKeyConfigXml $FilePath
    if (-not $xml) { return $null }

    $matchedCfg = $null
    $eula = ''
    $partNum = ''
    $isValid = ''

    if ($PsCmdlet.ParameterSetName -eq 'ByActId') {
        $target = $ActivationId.Trim().Trim('{', '}').ToLower()
        if (-not $target) { return $null }

        foreach ($cfg in @($xml.SelectNodes("//*[local-name()='Configuration']"))) {
            if ((Get-NodeText $cfg 'ActConfigId').Trim().Trim('{', '}').ToLower() -eq $target) {
                $matchedCfg = $cfg
                break
            }
        }
    }
    elseif ($PsCmdlet.ParameterSetName -eq 'ByPartNumber') {
        $target = ($PartNumber.Trim() -replace '^\[[^\]]*\]\s*' -split ':')[0].Trim().ToLower()
        if (-not $target) { return $null }

        $refActId = ''
        foreach ($kr in @($xml.SelectNodes("//*[local-name()='KeyRange']"))) {
            $pn = ((Get-NodeText $kr 'PartNumber').Trim() -replace '^\[[^\]]*\]\s*' -split ':')[0].Trim().ToLower()
            if ($pn -eq $target) {
                $refActId = (Get-NodeText $kr 'RefActConfigId').Trim().Trim('{', '}').ToLower()
                $eula = Get-NodeText $kr 'EulaType'
                $partNum = Get-NodeText $kr 'PartNumber'
                $isValid = Get-NodeText $kr 'IsValid'
                break
            }
        }

        if (-not $refActId) { return $null }

        foreach ($cfg in @($xml.SelectNodes("//*[local-name()='Configuration']"))) {
            if ((Get-NodeText $cfg 'ActConfigId').Trim().Trim('{', '}').ToLower() -eq $refActId) {
                $matchedCfg = $cfg
                break
            }
        }
    }
    else {
        $gStr = [string]$GroupId
        $cfgs = @($xml.SelectNodes("//*[local-name()='Configuration'][normalize-space(*[local-name()='RefGroupId'])='$gStr']"))
        if ($cfgs.Count -eq 0) { return $null }

        $krs = @($xml.SelectNodes("//*[local-name()='KeyRange'][*[local-name()='Start']<=$KeyId and *[local-name()='End']>=$KeyId]"))
        if ($krs.Count -eq 0) { return $null }

        $rangesByAct = @{}
        foreach ($kr in $krs) {
            $refAct = (Get-NodeText $kr 'RefActConfigId').Trim('{', '}').ToLower()
            if (-not $rangesByAct.ContainsKey($refAct)) {
                $rangesByAct[$refAct] = New-Object System.Collections.ArrayList
            }
            [void]$rangesByAct[$refAct].Add($kr)
        }

        foreach ($cfg in $cfgs) {
            $actId = (Get-NodeText $cfg 'ActConfigId').Trim('{', '}').ToLower()
            if (-not $rangesByAct.ContainsKey($actId)) { continue }

            foreach ($kr in $rangesByAct[$actId]) {
                $matchedCfg = $cfg
                $eula = Get-NodeText $kr 'EulaType'
                $partNum = Get-NodeText $kr 'PartNumber'
                $isValid = Get-NodeText $kr 'IsValid'
                # Revoked keys take precedence in overlapping ranges; stop immediately so a broader 'true' cannot override it.
                if ($isValid -eq 'false') { break }
            }
            if ($matchedCfg) { break }
        }
    }

    if (-not $matchedCfg) { return $null }

    $refGroupId = Get-NodeText $matchedCfg 'RefGroupId'
    $algId = ''
    if ($refGroupId) {
        $pkNode = $xml.SelectSingleNode("//*[local-name()='PublicKey'][normalize-space(*[local-name()='GroupId'])='$refGroupId']/*[local-name()='AlgorithmId']")
        if ($pkNode) { $algId = $pkNode.InnerText.Trim() }
    }

    return New-Object PSObject -Property @{
        Description  = Get-NodeText $matchedCfg 'ProductDescription'
        Edition      = Get-NodeText $matchedCfg 'EditionId'
        EULA         = $eula
        KeyType      = Get-NodeText $matchedCfg 'ProductKeyType'
        PartNumber   = $partNum
        AlgorithmId  = $algId
        ActivationId = Get-NodeText $matchedCfg 'ActConfigId'
        IsValid      = $isValid
        IsRandomized = Get-NodeText $matchedCfg 'IsRandomized'
    }
}

# ===============================================================================================================================
# JSON Serializer Cache
# ===============================================================================================================================

$jsonSerializer = $null
if ($PSEdition -ne 'Core') {
    try {
        Add-Type -AssemblyName System.Web.Extensions -ErrorAction SilentlyContinue | Out-Null
        $jsonSerializer = New-Object System.Web.Script.Serialization.JavaScriptSerializer
        $jsonSerializer.MaxJsonLength = [int]::MaxValue
    }
    catch { }
}

function Read-Json([string]$JsonText) {
    if (-not $JsonText) { return $null }

    if ($jsonSerializer) {
        return $jsonSerializer.DeserializeObject($JsonText)
    }

    if ($PSEdition -eq 'Core') {
        return ($JsonText | ConvertFrom-Json -AsHashtable)
    }

    return $null
}

# ===============================================================================================================================
# PKeyConfigsMap JSON Cache
# ===============================================================================================================================

$pKeyConfigsMap = $null
$jsonPath = Join-Path $PSScriptRoot "..\..\PKeyConfigsMap.json"

if (Test-Path $jsonPath) {
    $pKeyConfigsMap = Read-Json ([System.IO.File]::ReadAllText($jsonPath))
}

function Get-PKeyConfigsMap {
    return $pKeyConfigsMap
}

# ===============================================================================================================================
# PreVistaRanges CSV Cache
# ===============================================================================================================================

$preVistaRanges = $null
$preVistaCsvPath = Join-Path $PSScriptRoot "..\..\PreVistaRanges.csv"

if (Test-Path $preVistaCsvPath) {
    $preVistaRanges = @((Get-Content -LiteralPath $preVistaCsvPath) | Where-Object { $_ -notmatch '^\s*sep\s*=' } | ConvertFrom-Csv)
}

function Get-PreVistaRanges {
    return $preVistaRanges
}

# ===============================================================================================================================
# PreVista Product Match Query
# ===============================================================================================================================

# Look up Group ID + Key ID in PreVistaRanges.csv for product editions and return an array of matched descriptions.

function Get-PreVistaProductMatch($GroupId, $KeyId) {

    $ranges = Get-PreVistaRanges
    if ($null -eq $GroupId -or $null -eq $KeyId -or -not $ranges) { return @() }

    $gStr = [string][int]$GroupId
    $kId = [int64]$KeyId
    $editionMatches = @{}

    foreach ($row in $ranges) {
        if ($row.BinkID_Dec -ne $gStr) { continue }

        $min = ([int64]$row.Channel_Min * 1000000) + [int64]$row.Sequence_Min
        $max = ([int64]$row.Channel_Max * 1000000) + [int64]$row.Sequence_Max

        if ($kId -ge $min -and $kId -le $max) {
            $ed = $row.Edition.Trim()
            if (-not $editionMatches.ContainsKey($ed)) {
                $editionMatches[$ed] = @{ Licenses = @(); Stages = @() }
            }
            if ($row.License -and $row.License -ne "N/A" -and $editionMatches[$ed].Licenses -notcontains $row.License) {
                $editionMatches[$ed].Licenses += $row.License
            }
            if ($row.Stage -and $row.Stage -ne "N/A" -and $editionMatches[$ed].Stages -notcontains $row.Stage) {
                $editionMatches[$ed].Stages += $row.Stage
            }
        }
    }

    return @(foreach ($ed in ($editionMatches.Keys | Sort-Object)) {
            $tags = @($editionMatches[$ed].Licenses | Sort-Object) + @($editionMatches[$ed].Stages | Sort-Object)
            if ($tags) { "$ed (" + ($tags -join ") (") + ")" } else { $ed }
        })
}

# ===============================================================================================================================
# PreVista Blocked Key Range & Randomization Query
# ===============================================================================================================================

# Checks whether a pre-Vista key-range falls into a blocked/excluded or a randomized PID range.

function Get-PreVistaKeyRangeStatus($GroupId, $KeyId, $ProductDetails = @()) {

    if ($null -eq $GroupId -or $null -eq $KeyId) { return @($false, $false) }

    $gId = [int]$GroupId
    $kId = [int64]$KeyId
    $channel = [int64][Math]::Floor($kId / 1000000)

    # Randomization Check
    $isRandomized = (@(270, 335, 980, 981, 982, 983) -contains $channel) -or ($kId -eq 460000000)

    # Blocked / Excluded Check
    $isBlocked = ($ProductDetails -match "Windows XP") -and (
        ($gId -eq 46 -and ($kId -eq 640200176 -or $kId -eq 640000035)) -or # Mexico VL & Intel VL Key (devils0wn)
        (($gId -eq 42 -or $gId -eq 44) -and ($kId -ge 2000000 -and $kId -le 2999999)) -or # XP Home & Pro Beta (Retail)
        (($gId -eq 43 -or $gId -eq 45) -and ($kId -ge 3000000 -and $kId -le 3999999))     # XP Home & Pro Beta (OEM)
    )

    return @($isBlocked, $isRandomized)
}

# ===============================================================================================================================
# Product Details Lookup
# ===============================================================================================================================

# Searches PreVistaRanges.csv and PKeyConfigsMap for product details using Group ID and Key ID (or a specific PKeyConfig path).

function Get-ProductDetails {
    param(
        $GroupId,
        $KeyId,
        [string]$Algorithm = "",
        [string]$PKeyConfigPath = "",
        [string]$ProfileName = "",
        [switch]$IncludeCustom
    )

    if ($null -eq $GroupId -or $null -eq $KeyId) { return $null }

    $gId = [int]$GroupId
    $kId = [int64]$KeyId
    $channel = [int64][Math]::Floor($kId / 1000000)
    $seq = [int64]($kId % 1000000)
    $labelId = "{0:00000}-{1:000-000-000}" -f ($gId % 100000), $kId
    $algoTag = if ($Algorithm -match "2009|2005|986|980") { $Matches[0] } else { "" }

    $createPreVistaObj = {
        param($productMatches = @(), $profileName = $null, $configPath = $null, $algoId = $null)
        $isBlocked, $isRandomized = Get-PreVistaKeyRangeStatus -GroupId $gId -KeyId $kId -ProductDetails $productMatches
        $is2002 = if ($algoId) { $algoId -match "986" } else { $gId -ge 0x40 }
        return New-Object PSObject -Property @{
            Profile      = $profileName
            ConfigPath   = $configPath
            Matches      = $productMatches
            Bink         = if ($is2002) { "Bink2002" } else { "Bink1998" }
            ChannelId    = $channel
            Sequence     = $seq
            AlgorithmId  = if ($is2002) { "msft:rm/algorithm/pkey/986" } else { "msft:rm/algorithm/pkey/980" }
            LabelId      = $labelId
            IsValid      = if ($isBlocked) { "false" } else { "true" }
            IsRandomized = if ($isRandomized) { "true" } else { "false" }
        }
    }

    $buildPKeyConfigObj = {
        param($info, [string]$cfgPath, $profileName, [bool]$allowCustom, [bool]$checkCsv)
        if (-not $info -or -not $info.Description) { return $null }
        if ($algoTag -and $info.AlgorithmId -notmatch $algoTag) { return $null }

        if ($info.Description -eq "CustomMade") {
            if (-not $allowCustom) { return $null }
            if ($info.AlgorithmId -match "980|986") {
                $csv = if ($checkCsv) { @(Get-PreVistaProductMatch $gId $kId) } else { @() }
                return (& $createPreVistaObj $csv $profileName $cfgPath $info.AlgorithmId)
            }
            return New-Object PSObject -Property @{
                Profile     = $profileName
                ConfigPath  = $cfgPath
                AlgorithmId = $info.AlgorithmId
                LabelId     = $labelId
            }
        }

        $isPreVistaAlgo = $info.AlgorithmId -match "980|986"
        return New-Object PSObject -Property @{
            Profile      = $profileName
            ConfigPath   = $cfgPath
            Description  = $info.Description
            Edition      = $info.Edition
            KeyType      = $info.KeyType
            EULA         = $info.EULA
            Bink         = if ($isPreVistaAlgo) { if ($info.AlgorithmId -match "980") { "Bink1998" } else { "Bink2002" } } else { $null }
            ChannelId    = if ($isPreVistaAlgo) { $channel } else { $null }
            Sequence     = if ($isPreVistaAlgo) { $seq } else { $null }
            PartNumber   = $info.PartNumber
            AlgorithmId  = $info.AlgorithmId
            ActivationId = if ($info.ActivationId) { $info.ActivationId.Trim('{', '}').ToLower() } else { '' }
            LabelId      = $labelId
            IsValid      = $info.IsValid
            IsRandomized = $info.IsRandomized
        }
    }

    if ($PKeyConfigPath) {
        $info = Get-PKeyConfigInfo -FilePath $PKeyConfigPath -GroupId $gId -KeyId $kId
        $cfgResult = & $buildPKeyConfigObj $info $PKeyConfigPath $ProfileName $true $true
        if ($cfgResult) { return $cfgResult }
        return New-Object PSObject -Property @{ LabelId = $labelId }
    }

    # 1. Search PreVistaRanges.csv first for stable pre-Vista products (BinkID_Dec 0..137)
    if ($gId -le 137 -and ($algoTag -notmatch "2005|2009")) {
        $csvMatches = @(Get-PreVistaProductMatch $gId $kId)
        if ($csvMatches.Count -gt 0) {
            return (& $createPreVistaObj $csvMatches)
        }
    }

    # 2. Fallback to PKeyConfigs (for post-Vista, beta Longhorn, or optional custom fallback)
    $pkeyConfigsDir = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot "..\..\PKeyConfigs"))
    $configsMap = Get-PKeyConfigsMap
    if ($configsMap -and (Test-Path -LiteralPath $pkeyConfigsDir)) {
        $gStr = [string]$gId

        # Search standard configs first, then custom configs if IncludeCustom is set
        $passes = if ($IncludeCustom) { $false, $true } else { @($false) }
        foreach ($isCustomPass in $passes) {
            foreach ($entry in $configsMap) {
                if (-not $entry.Algorithms -or ($entry.Profile -match "custom") -ne $isCustomPass) { continue }

                $matched = $false
                foreach ($algoKey in $entry.Algorithms.Keys) {
                    if ($algoTag -and $algoKey -notmatch $algoTag) { continue }
                    $ranges = $entry.Algorithms[$algoKey][$gStr]
                    if (-not $ranges) { continue }
                    foreach ($range in $ranges) {
                        if ($kId -ge $range[0] -and $kId -le $range[1]) { $matched = $true; break }
                    }
                    if ($matched) { break }
                }
                if (-not $matched) { continue }

                $cfgPath = Join-Path $pkeyConfigsDir $entry.Path.TrimStart('\')
                if (-not (Test-Path -LiteralPath $cfgPath)) { continue }

                $info = Get-PKeyConfigInfo -FilePath $cfgPath -GroupId $gId -KeyId $kId
                $cfgResult = & $buildPKeyConfigObj $info $cfgPath $entry.Profile $IncludeCustom $false
                if ($cfgResult) { return $cfgResult }
            }
        }
    }

    # 3. Pre-Vista generic details fallback when neither CSV nor PKeyConfig matched a product
    if (($gId -le 137 -or ($algoTag -match "980|986")) -and ($algoTag -notmatch "2005|2009")) {
        return (& $createPreVistaObj @())
    }

    # 4. Fallback for unmapped / post-Vista keys
    return New-Object PSObject -Property @{
        LabelId = $labelId
    }
}

# ===============================================================================================================================
# Product Details Display
# ===============================================================================================================================

# Formats and writes retrieved product details to the console output.

function Write-ProductDetails($ProductDetails, $f, [string[]]$Exclude = @()) {

    if (-not $ProductDetails) { return }

    if ($ProductDetails.Profile -and ($Exclude -notcontains "Profile")) { Write-Output ($f -f "Profile", $ProductDetails.Profile) }
    if ("$($ProductDetails.IsValid)" -eq "false" -and ($Exclude -notcontains "IsValid")) { Write-Color ($f -f "Result", "Blocked") "BgRed" }
    if ("$($ProductDetails.IsRandomized)" -eq "true" -and ($Exclude -notcontains "IsRandomized")) { Write-Color ($f -f "Randomized PID", "Yes") "FgYellow" }

    if ($ProductDetails.Matches -and ($Exclude -notcontains "Matches")) {
        foreach ($m in $ProductDetails.Matches) {
            Write-Color ($f -f "Product Match", $m) "BgGreen"
        }
    }
    if ($ProductDetails.Description -and ($Exclude -notcontains "Description")) { Write-Color ($f -f "Description", $ProductDetails.Description) "BgGreen" }
    if ($ProductDetails.Edition -and ($Exclude -notcontains "Edition")) { Write-Output ($f -f "Edition", $ProductDetails.Edition) }
    if ($ProductDetails.KeyType -and ($Exclude -notcontains "KeyType")) { Write-Output ($f -f "Key Type", $ProductDetails.KeyType) }
    if ($ProductDetails.EULA -and ($Exclude -notcontains "EULA")) { Write-Output ($f -f "EULA", $ProductDetails.EULA) }
    if ($ProductDetails.Bink -and ($Exclude -notcontains "Bink")) { Write-Output ($f -f "Bink", $ProductDetails.Bink) }
    if ($null -ne $ProductDetails.ChannelId -and ($Exclude -notcontains "ChannelId")) { Write-Output ($f -f "Channel ID", ("{0} (0x{0:X})" -f $ProductDetails.ChannelId)) }
    if ($null -ne $ProductDetails.Sequence -and ($Exclude -notcontains "Sequence")) { Write-Output ($f -f "Sequence", ("{0} (0x{0:X})" -f $ProductDetails.Sequence)) }
    if ($ProductDetails.PartNumber -and ($Exclude -notcontains "PartNumber")) { Write-Output ($f -f "Part number", $ProductDetails.PartNumber) }
    if ($ProductDetails.LabelId -and ($Exclude -notcontains "LabelId")) { Write-Output ($f -f "Label ID", $ProductDetails.LabelId) }
    if ($ProductDetails.AlgorithmId -and ($Exclude -notcontains "AlgorithmId")) { Write-Output ($f -f "Algorithm ID", $ProductDetails.AlgorithmId) }
    if ($ProductDetails.ActivationId -and ($Exclude -notcontains "ActivationId")) { Write-Output ($f -f "Activation ID", $ProductDetails.ActivationId) }
}

# ===============================================================================================================================
# Script Execution Helpers
# ===============================================================================================================================

# Run a script with PassThru and return the result object.

function Invoke-PassThruScript([string]$ScriptPath, [hashtable]$Params = @{}) {
    $path = Join-Path (Split-Path -Parent $PSScriptRoot) $ScriptPath
    if (-not (Test-Path $path)) {
        if (Test-Path $ScriptPath) { $path = $ScriptPath } else { return $null }
    }

    & $path @Params -PassThru 2>$null | Where-Object { $_ -is [System.Management.Automation.PSCustomObject] }
}

# ===============================================================================================================================
# Installation ID (IID) Mod-7 Verification
# ===============================================================================================================================

function Test-IidMod7([string]$IID) {
    if (-not $IID -or $IID -notmatch '^([0-9]{50}|[0-9]{54}|[0-9]{63})$' -or $IID -match '^0+$') { return $false }

    $len = $IID.Length
    $blockSize = if ($len -eq 63) { 7 } else { 6 }
    for ($start = 0; $start -lt $len; $start += $blockSize) {
        $end = [Math]::Min($start + $blockSize, $len)
        $sum = 0
        for ($i = 0; $i -lt ($end - $start - 1); $i++) {
            $d = [int]$IID[$start + $i] - 48
            $sum += if ($i -band 1) { $d * 2 } else { $d }
        }
        if (($sum % 7) -ne ([int]$IID[$end - 1] - 48)) { return $false }
    }
    return $true
}

# ===============================================================================================================================
# Output Markup & CSV Export Helpers
# ===============================================================================================================================

function Remove-OutputMarkup([string]$Line) {
    if ($null -eq $Line) { return "" }
    return ($Line -replace '\x1b\[[0-9;]*m', '' -replace '\[c:[^\]]+\]', '')
}

# ===============================================================================================================================

function Add-OutputToCsv([string[]]$OutputLines, [string[]]$Columns, [string]$CsvPath) {
    # Parse "Key : Value" output lines into a CSV row.
    # Write the header on first call.

    $writeHeader = -not (Test-Path $CsvPath)
    if ($writeHeader) {
        $headerLine = ($Columns | ForEach-Object { '"{0}"' -f ($_ -replace '"', '""') }) -join ","
        @("sep=,", $headerLine) | Out-File $CsvPath -Encoding UTF8
    }

    $obj = @{}
    foreach ($col in $Columns) { $obj[$col] = "" }

    foreach ($line in $OutputLines) {
        $line = Remove-OutputMarkup $line
        if ($line -match "^(.+?)\s*:\s*(.*)$") {
            $key = $matches[1].Trim()
            $val = $matches[2].Trim()

            if ($obj.ContainsKey($key)) {
                if ($obj[$key] -eq "") {
                    $obj[$key] = $val
                }
                else {
                    $obj[$key] += " | " + $val
                }
            }
        }
    }

    $rowValues = @()
    foreach ($col in $Columns) {
        $val = $obj[$col]
        if ($null -eq $val) { $val = "" }
        $escaped = $val -replace '"', '""'
        if ($val -match '^[0-9]{12,}$') {
            $rowValues += '="{0}"' -f $escaped
        }
        else {
            $rowValues += '"{0}"' -f $escaped
        }
    }
    $rowLine = $rowValues -join ","
    $rowLine | Out-File $CsvPath -Encoding UTF8 -Append
}

# ===============================================================================================================================
