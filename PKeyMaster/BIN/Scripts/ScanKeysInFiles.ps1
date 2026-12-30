<#
.SYNOPSIS
    Scans files for 5x5 product keys.

.DESCRIPTION
    Searches a file, folder, or predefined list of known Windows/Office key
    files for 5x5 product keys by reading raw bytes as UTF-8, Unicode, and
    Big-Endian Unicode, or by decrypting SPP trusted store files.
    Unique keys are extracted per source file. When -Logs is enabled and
    pkeyhelper.dll is scanned, an additional CSV with parsed edition and key
    metadata is exported alongside the text log.

.PARAMETER File
    Path to a single file to scan.

.PARAMETER Folder
    Path to a folder to scan.

.PARAMETER KnownFiles
    Scans the predefined list of live Windows and Microsoft Office files known
    to contain product keys.

.PARAMETER TrustedStore
    Scans files as SPP trusted store files (e.g. data.dat).

.PARAMETER Recurse
    Recursively scan subdirectories when using -Folder.

.PARAMETER IncludeExtensions
    Filter files by wildcard pattern (e.g., "*.txt", "*.reg").

.PARAMETER Logs
    Enables saving of found keys to disk.

.NOTES
    Compatible with PowerShell 3.0 (.NET Framework 4.0) and later.
    Requires Libs\Common.psm1 for shared helper functions.

.EXAMPLE
    .\ScanKeysInFiles.ps1 -Folder "C:\Backups" -Recurse -Logs

.EXAMPLE
    .\ScanKeysInFiles.ps1 -File "C:\Windows\System32\spp\store\2.0\data.dat" -TrustedStore -Logs

.EXAMPLE
    .\ScanKeysInFiles.ps1 -Folder "C:\Backups\spp" -TrustedStore -Recurse -Logs

.EXAMPLE
    .\ScanKeysInFiles.ps1 -KnownFiles -Logs
#>
[CmdletBinding()]
param(
    [string]   $File,
    [string]   $Folder,
    [switch]   $KnownFiles,
    [switch]   $TrustedStore,
    [switch]   $Recurse,
    [string[]] $IncludeExtensions,
    [switch]   $Logs
)

# ===============================================================================================================================
# Initialization & dependencies
# ===============================================================================================================================

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
if (-not $scriptDir) { $scriptDir = "." }
Import-Module "$scriptDir\Libs\Common.psm1"

# ===============================================================================================================================
# Constants & helpers
# ===============================================================================================================================

$lineSeparator = "________________________________________________________________________________`r`n"

# 5x5 key regex (case-insensitive, includes N for PKey2009, Z for redeem keys)
$KeyChars = 'BCDFGHJKMPQRTVWXY2346789N'
$KEY_PATTERN = "(?i)[$KeyChars]{5}(?<sep>[^A-Z0-9\r\n]{1,8})[$KeyChars]{5}\k<sep>[$KeyChars]{5}\k<sep>[$KeyChars]{5}\k<sep>[$KeyChars]{4}[${KeyChars}Z]|(?<![A-Z0-9])[$KeyChars]{24}[${KeyChars}Z](?![A-Z0-9])"

function Get-KnownKeyFiles {
    # Returns live Windows and Office files known to contain product keys.
    # Windows ISO files (\sources\*) are not included; scan those with -Folder or -File.
    $sysPath = if (Test-Path "$env:SystemRoot\Sysnative\reg.exe") {
        "$env:SystemRoot\Sysnative"
    }
    else {
        "$env:SystemRoot\System32"
    }

    $programFilesDirs = @($env:ProgramW6432, ${env:ProgramFiles(x86)}, $env:ProgramFiles) |
    Where-Object { $_ } |
    Select-Object -Unique

    $candidates = @(
        # Windows installation
        "$sysPath\reseteng.dll"
        "$sysPath\secinit.exe"
        "$sysPath\EditionUpgradeHelper.dll"
        "$sysPath\EditionUpgradeManagerObj.dll"
        "$sysPath\sppwinob.dll"
        "$sysPath\ClipUp.exe"
        "$sysPath\clipwinrt.dll"
        "$sysPath\Dism\TransmogProvider.dll"
        "$sysPath\LicensingWinRT.dll"
        "$sysPath\oobe\winsetup.dll"
        "$sysPath\pkeyhelper.dll"
    )

    # Office installation
    # Keys (other than the default KMS installation key) started appearing from Office 2013.
    foreach ($pf in $programFilesDirs) {
        $candidates += @(
            # Office 2013 MSI
            "$pf\Common Files\microsoft shared\OFFICE15\MSO.DLL"

            # Office 2016 MSI
            "$pf\Common Files\microsoft shared\OFFICE16\Mso30win32client.dll"

            # Office 2013 C2R
            "$pf\Microsoft Office 15\ClientX64\integratedoffice.exe"
            "$pf\Microsoft Office 15\ClientX86\integratedoffice.exe"
            "$pf\Microsoft Office 15\root\flattener\Flattener.exe"
            "$pf\Microsoft Office 15\root\vfs\ProgramFilesCommonX64\Microsoft Shared\OFFICE15\MSO.DLL"
            "$pf\Microsoft Office 15\root\vfs\ProgramFilesCommonX86\Microsoft Shared\OFFICE15\MSO.DLL"

            # Office 2016 and later C2R (latest)
            "$pf\Common Files\microsoft shared\ClickToRun\OfficeClickToRun.exe"
            "$pf\Microsoft Office\root\Office16\capture.exe"
            "$pf\Microsoft Office\root\Office16\protocolhandler.exe"
            "$pf\Microsoft Office\root\Office16\WritingAssistant\WritingAssistant.exe"
            "$pf\Microsoft Office\root\vfs\ProgramFilesCommonX64\Microsoft Shared\Office16\ActionsServer\ActionsServer.exe"
            "$pf\Microsoft Office\root\vfs\ProgramFilesCommonX86\Microsoft Shared\Office16\ActionsServer\ActionsServer.exe"
            "$pf\Microsoft Office\root\vfs\ProgramFilesCommonX64\Microsoft Shared\Office16\Mso20win32client.dll"
            "$pf\Microsoft Office\root\vfs\ProgramFilesCommonX86\Microsoft Shared\Office16\Mso20win32client.dll"
            "$pf\Microsoft Office\root\vfs\ProgramFilesCommonX64\Microsoft Shared\Office16\Mso98win32client.dll"
            "$pf\Microsoft Office\root\vfs\ProgramFilesCommonX86\Microsoft Shared\Office16\Mso98win32client.dll"
        )
    }

    return @($candidates | Where-Object { Test-Path -LiteralPath $_ -PathType Leaf -ErrorAction SilentlyContinue })
}

# ===============================================================================================================================

function Export-PKeyHelperCsv {
    # Dynamically parse PE32+ .rdata tables (no hardcoded offsets) from pkeyhelper.dll and export to CSV.
    param([string]$FilePath, [string[]]$Keys, [string]$CsvPath)

    $b = [System.IO.File]::ReadAllBytes($FilePath)
    $keyRx = "^[$KeyChars]{5}-[$KeyChars]{5}-[$KeyChars]{5}-[$KeyChars]{5}-[$KeyChars]{4}[${KeyChars}Z]$"
    $cidRx = '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
    $pfnRx = '^Microsoft\.Windows\.(\d+)\.([^_]+)_8wekyb3d8bbwe$'
    $channelMap = @{ 0 = 'Default'; 1 = 'Retail'; 2 = 'OEM'; 3 = 'Volume:GVLK'; 4 = 'Volume:MAK'; 5 = 'Eval'; 6 = 'Paygo' }
    $subTypeMap = @{ 1 = 'qihoo'; 2 = 'tencent'; 3 = 'mstest' }

    $newRow = {
        param($Key = '', $EdId = '', $EdName = '', $Part = '', $Pfn = '', $Cid = '', $IsDef = '', $Src = '')
        [PSCustomObject]@{
            ProductKey = $Key; EditionId = $EdId; EditionName = $EdName; PartNumber = $Part; PFN = $Pfn
            ContentId = $Cid; Channel = ''; SubType = ''; IsDefault = $IsDef; Source = $Src
        }
    }

    $t1 = @{}; $extraRows = @{}; $seenKeys = @{}
    $rows = New-Object 'System.Collections.Generic.List[object]'

    $pe = if ($b.Length -ge 0x40) { [BitConverter]::ToInt32($b, 0x3C) } else { 0 }
    $rdRp = -1; $rdRs = 0; $rdMin = [uint64]0; $rdMax = [uint64]0; $rdBias = [uint64]0
    if ($pe -gt 0 -and ($pe + 56) -le $b.Length -and [BitConverter]::ToUInt32($b, $pe) -eq 0x4550 -and [BitConverter]::ToUInt16($b, $pe + 24) -eq 0x20B) {
        $base = [BitConverter]::ToUInt64($b, $pe + 48)
        $secOff = $pe + 24 + [BitConverter]::ToUInt16($b, $pe + 20)
        for ($i = 0; $i -lt [BitConverter]::ToUInt16($b, $pe + 6); $i++) {
            $s = $secOff + $i * 40
            if (($s + 40) -gt $b.Length) { break }
            if ([Text.Encoding]::ASCII.GetString($b, $s, 8).TrimEnd([char]0) -eq '.rdata') {
                $rdVa = [uint64][BitConverter]::ToUInt32($b, $s + 12)
                $rdRs = [int][BitConverter]::ToUInt32($b, $s + 16)
                $rdRp = [int][BitConverter]::ToUInt32($b, $s + 20)
                $rdMin = $base + $rdVa; $rdMax = $rdMin + [uint64]$rdRs; $rdBias = $rdMin - [uint64]$rdRp
                break
            }
        }
    }

    $readW = {
        param([uint64]$Va, [int]$Max = 128)
        if ($Va -lt $rdMin -or $Va -ge $rdMax) { return '' }
        $o = [int]($Va - $rdBias)
        $chars = [Math]::Min($Max, ($b.Length - $o) -shr 1)
        if ($chars -le 0) { return '' }
        $s = [Text.Encoding]::Unicode.GetString($b, $o, $chars * 2)
        $z = $s.IndexOf([char]0)
        if ($z -gt 0) { return $s.Substring(0, $z) }
        return ''
    }

    if ($rdRp -ge 0) {
        $rdEnd = [Math]::Min($b.Length, $rdRp + $rdRs)

        # Table 1: { LPWSTR Name; uint32 Id; uint32 Pad; } (16 B)
        $run = New-Object 'System.Collections.Generic.List[hashtable]'
        for ($o = $rdRp; $o -le ($rdEnd - 16); $o += 8) {
            $id = [BitConverter]::ToUInt32($b, $o + 8); $pad = [BitConverter]::ToUInt32($b, $o + 12); $np = [BitConverter]::ToUInt64($b, $o)
            if ($id -le 2000 -and $pad -eq 0 -and $np -ge $rdMin -and $np -lt $rdMax) {
                $name = & $readW $np 64
                if ($name -cmatch '^[a-z0-9_]+$') { $run.Add(@{ Id = [string]$id; Name = $name }); $o += 8; continue }
            }
            if ($run.Count -ge 50) { break }
            $run.Clear()
        }
        if ($run.Count -ge 50) {
            foreach ($e in $run) { if (-not $t1.ContainsKey($e.Id)) { $t1[$e.Id] = $e.Name } }
        }

        # Table 2: { LPWSTR PFN; LPWSTR ContentId; LPWSTR ProductKey; } (24 B)
        for ($o = $rdRp; $o -le ($rdEnd - 24); $o += 8) {
            $pp = [BitConverter]::ToUInt64($b, $o)
            if ($pp -ge $rdMin -and $pp -lt $rdMax -and (& $readW $pp 80) -match $pfnRx) {
                $edId = $Matches[1]; $part = $Matches[2]; $pfn = $Matches[0]
                $cid = & $readW ([BitConverter]::ToUInt64($b, $o + 8)) 40
                $key = & $readW ([BitConverter]::ToUInt64($b, $o + 16)) 32
                if ($cid -match $cidRx -and $key -match $keyRx) {
                    $rows.Add((& $newRow -Key $key -EdId $edId -Part $part -Pfn $pfn -Cid $cid -Src 'PfnTable'))
                    $seenKeys[$key] = $true; $o += 16; continue
                }
            }
            if ($rows.Count -gt 0) { break }
        }

        # Table 3: { uint32 EdId; uint32 Ch; uint32 SubType; uint32 T2Idx; LPWSTR Key; uint32 IsDef; uint32 Pad; } (32 B)
        $t2Count = $rows.Count
        if ($t2Count -gt 0) {
            $t3 = New-Object 'System.Collections.Generic.List[hashtable]'
            for ($o = $rdRp; $o -le ($rdEnd - 32); $o += 8) {
                $edId = [BitConverter]::ToUInt32($b, $o); $ch = [BitConverter]::ToUInt32($b, $o + 4)
                $sub = [BitConverter]::ToUInt32($b, $o + 8); $idx = [BitConverter]::ToUInt32($b, $o + 12)
                $kp = [BitConverter]::ToUInt64($b, $o + 16); $def = [BitConverter]::ToUInt32($b, $o + 24); $pad = [BitConverter]::ToUInt32($b, $o + 28)
                if ($edId -ge 1 -and $edId -le 2000 -and $ch -le 10 -and $sub -le 10 -and ($idx -lt $t2Count -or $idx -eq 9999) -and $def -le 1 -and $pad -eq 0 -and ($kp -eq 0 -or ($kp -ge $rdMin -and $kp -lt $rdMax))) {
                    $ks = if ($kp -eq 0) { '' } else { & $readW $kp 32 }
                    if ($ks -eq '' -or $ks -match $keyRx) {
                        $t3.Add(@{ EdId = [string]$edId; Ch = [int]$ch; Sub = [int]$sub; Idx = [int]$idx; Key = $ks; IsDef = [bool]$def })
                        $o += 24; continue
                    }
                }
                if ($t3.Count -ge 10) { break }
                $t3.Clear()
            }

            if ($t3.Count -ge 10) {
                foreach ($e in $t3) {
                    $chName = if ($channelMap.ContainsKey($e.Ch)) { $channelMap[$e.Ch] } else { [string]$e.Ch }
                    $subName = if ($subTypeMap.ContainsKey($e.Sub)) { $subTypeMap[$e.Sub] } else { '' }
                    $ref = if ($e.Idx -lt $t2Count) { $rows[$e.Idx] } else { $null }
                    $row = if (-not $e.Key) { $ref } else {
                        $id = "$($e.EdId)|$($e.Key)"
                        if (-not $extraRows.ContainsKey($id)) {
                            $extraRows[$id] = & $newRow -Key $e.Key -EdId $e.EdId -Part $(if ($ref) { $ref.PartNumber } else { '' }) -Pfn $(if ($ref) { $ref.PFN } else { '' }) -Cid $(if ($ref) { $ref.ContentId } else { '' }) -IsDef $e.IsDef -Src 'SkuTable'
                            $rows.Add($extraRows[$id]); $seenKeys[$e.Key] = $true
                        }
                        $extraRows[$id]
                    }
                    if (-not $row) { continue }
                    if (-not $row.Channel) { $row.Channel = $chName } elseif (($row.Channel -split '; ') -notcontains $chName) { $row.Channel += "; $chName" }
                    if ($subName -and -not $row.SubType) { $row.SubType = $subName }
                    if ($e.IsDef) { $row.IsDefault = $true } elseif ($row.IsDefault -eq '') { $row.IsDefault = $false }
                }
            }
        }
    }

    $seenEdIds = @{}
    foreach ($r in $rows) {
        if ($r.EditionId) { $seenEdIds[$r.EditionId] = $true; if ($t1.ContainsKey($r.EditionId)) { $r.EditionName = $t1[$r.EditionId] } }
    }
    foreach ($k in $Keys) { if (-not $seenKeys.ContainsKey($k)) { $rows.Add((& $newRow -Key $k -Src 'RawBinary')) } }
    foreach ($id in $t1.Keys) { if (-not $seenEdIds.ContainsKey($id)) { $rows.Add((& $newRow -EdId $id -EdName $t1[$id] -Src 'EditionTable')) } }

    $sorted = @($rows | Sort-Object @{ Expression = { if ($_.EditionId) { [int]$_.EditionId } else { [int]::MaxValue } } }, PFN, Channel, ProductKey)
    @('sep=,') + @($sorted | ConvertTo-Csv -NoTypeInformation) | Out-File -LiteralPath $CsvPath -Encoding UTF8
    return $sorted.Count
}

# ===============================================================================================================================

function Invoke-FileKeyScan {
    # Scan a file for keys, print them, and optionally save them.
    param(
        [string]$FilePath,
        [hashtable]$Tracker,
        [string]$LogRoot = ''
    )

    if ($TrustedStore) {
        $results = @(Invoke-PassThruScript "ScanKeysInTrustedStore.ps1" @{ StorePath = $FilePath })
        $Keys = @($results | ForEach-Object { $_.ProductKey } | Where-Object { $_ } | Select-Object -Unique)
    }
    else {
        $Keys = @(Find-KeysInFile -FilePath $FilePath -Pattern $KEY_PATTERN)
    }
    if ($Keys.Count -eq 0) { return }

    $Tracker.Files++
    $Tracker.Total += $Keys.Count
    $isPKeyHelper = [System.IO.Path]::GetFileName($FilePath) -ieq 'pkeyhelper.dll'
    if ($isPKeyHelper) { $Tracker.SawPKeyHelper = $true }

    $countLabel = if ($Keys.Count -eq 1) { "1 key" } else { "$($Keys.Count) keys" }
    Write-Color "[$FilePath] ($countLabel)" "BgGreen"
    $newKeys = @()
    foreach ($k in $Keys) {
        Write-Output $k
        if (-not $Tracker.Unique.ContainsKey($k)) {
            $Tracker.Unique[$k] = $true
            $newKeys += $k
        }
    }
    Write-Output $lineSeparator

    if ($Logs -and $LogRoot) {
        if (-not (Test-Path -LiteralPath $LogRoot)) { New-Item -ItemType Directory -Path $LogRoot -Force | Out-Null }
        $fullPath = [System.IO.Path]::GetFullPath($FilePath)
        $safeName = $fullPath -replace '[:\\/]', '-'
        $outPath = Join-Path $LogRoot "$safeName.txt"
        ($Keys -join "`r`n") | Out-File -LiteralPath $outPath -Encoding UTF8
        if ($isPKeyHelper) {
            $csvPath = Join-Path $LogRoot "$safeName.csv"
            $csvCount = Export-PKeyHelperCsv -FilePath $fullPath -Keys $Keys -CsvPath $csvPath
            Write-Output ($f -f "PKeyHelper CSV", "$csvPath ($csvCount rows)")
            Write-Output $lineSeparator
        }
        if ($KnownFiles -or $isFolder) {
            if ($KnownFiles) {
                $category = if ($fullPath -like '*office*') { 'Office' } else { 'Windows' }
                $catSuffix = "_$category"
                $catUnique = if ($category -eq 'Office') { $Tracker.UniqueOffice } else { $Tracker.UniqueWindows }
                $uniqueToWrite = @()
                foreach ($k in $Keys) {
                    if (-not $catUnique.ContainsKey($k)) {
                        $catUnique[$k] = $true
                        $uniqueToWrite += $k
                    }
                }
            }
            else {
                $catSuffix = ''
                $uniqueToWrite = $newKeys
            }
            (@(('=' * 80), "$fullPath ($countLabel)", ('=' * 80)) + $Keys + @("")) -join "`r`n" | Out-File -LiteralPath (Join-Path $LogRoot "_AllKeys$catSuffix.txt") -Encoding UTF8 -Append
            if ($uniqueToWrite) { ($uniqueToWrite -join "`r`n") | Out-File -LiteralPath (Join-Path $LogRoot "_UniqueKeys$catSuffix.txt") -Encoding UTF8 -Append }
        }
        $Tracker.SavedFiles++
    }
}

# ===============================================================================================================================
# Main execution
# ===============================================================================================================================

$sw = [System.Diagnostics.Stopwatch]::StartNew()
$f = "{0,-18}: {1}"

$tracker = @{
    Total         = 0
    Files         = 0
    SavedFiles    = 0
    Unique        = @{}
    UniqueWindows = @{}
    UniqueOffice  = @{}
    SawPKeyHelper = $false
}
$logRoot = if ($Logs) {
    Join-Path ([Environment]::GetFolderPath("Desktop")) ("PKeyMaster-Logs\ScanKeys\" + (Get-Date -Format "yyyy-MM-dd_HH-mm-ss_fff"))
}
else { '' }

$modeCount = @($File, $Folder, $KnownFiles | Where-Object { $_ }).Count
if ($modeCount -eq 0) {
    Write-Color "Error: Specify -File, -Folder, or -KnownFiles." "BgRed"; return
}
if ($modeCount -gt 1) {
    Write-Color "Error: Specify only one of -File, -Folder, or -KnownFiles." "BgRed"; return
}
if ($KnownFiles -and $TrustedStore) {
    Write-Color "Error: -TrustedStore cannot be used with -KnownFiles." "BgRed"; return
}

$isFolder = [bool]$Folder
$targetPath = ''

if ($KnownFiles) {
    $knownFilesList = Get-KnownKeyFiles
    Write-Output ($f -f "Mode", "Known Files")
}
else {
    $target = if ($isFolder) { $Folder } else { $File }
    $pathType = if ($isFolder) { 'Container' } else { 'Leaf' }

    if (-not (Test-Path -LiteralPath $target -PathType $pathType -ErrorAction SilentlyContinue)) {
        Write-Color ("Error: {0} does not exist: {1}" -f $(if ($isFolder) { 'Folder' } else { 'File' }), $target) "BgRed"; return
    }

    $targetPath = (Resolve-Path -LiteralPath $target).ProviderPath

    if ($isFolder) {
        if ($TrustedStore -and (-not $PSBoundParameters.ContainsKey('IncludeExtensions'))) {
            $IncludeExtensions = @('*.dat', '*.C7483456-A289-439d-8115-601632D005A0')
        }
        $folderSummary = @(
            ($f -f "Folder", $Folder),
            ($f -f "Recurse", $(if ($Recurse) { 'Yes' } else { 'No' })),
            ($f -f "Filter", $(if ($IncludeExtensions) { $IncludeExtensions -join ', ' } else { '(all files)' }))
        )
        $folderSummary
    }
    else {
        Write-Output ($f -f "File", $([System.IO.Path]::GetFileName($targetPath)))
    }

    if ($TrustedStore -and ($targetPath -like "$env:SystemRoot\System32*" -or $targetPath -like "$env:SystemRoot\Sysnative*")) {
        Write-Color ($f -f "Note", "Store files on the live system may be locked.") "FgYellow"
        Write-Color ((" " * 20) + "Use 'Get Installed Windows/Office Keys' option instead.") "FgYellow"
    }
}

Write-Output ""
Write-Output "Scanning, please wait..."
Write-Output $lineSeparator

if ($KnownFiles) {
    foreach ($knownPath in $knownFilesList) {
        Invoke-FileKeyScan -FilePath $knownPath -Tracker $tracker -LogRoot $logRoot
    }

    $sw.Stop()
    Write-Color "Scan Summary" "BgGray"
    Write-Output $lineSeparator
    Write-Output ($f -f "Mode", "Known Files")
    if ($tracker.Total -gt 0) { Write-Color ($f -f "Keys Found", "Yes") "BgGreen" } else { Write-Color ($f -f "Keys Found", "No") "BgRed" }
    Write-Output ($f -f "Files Scanned", $knownFilesList.Count)
    Write-Output ($f -f "Files With Keys", $tracker.Files)
    Write-Output ($f -f "Total Keys", $tracker.Total)
    Write-Output ($f -f "Unique Keys", $tracker.Unique.Count)
    Write-Output ($f -f "Time", ("{0:N3} s" -f $sw.Elapsed.TotalSeconds))
}
elseif (-not $isFolder) {
    Invoke-FileKeyScan -FilePath $targetPath -Tracker $tracker -LogRoot $logRoot

    $sw.Stop()
    Write-Color "Scan Summary" "BgGray"
    Write-Output $lineSeparator
    Write-Output ($f -f "File", $([System.IO.Path]::GetFileName($targetPath)))
    if ($tracker.Total -gt 0) { Write-Color ($f -f "Keys Found", "Yes") "BgGreen" } else { Write-Color ($f -f "Keys Found", "No") "BgRed" }
    Write-Output ($f -f "Keys", $tracker.Total)
    Write-Output ($f -f "Time", ("{0:N3} s" -f $sw.Elapsed.TotalSeconds))
}
else {
    $patterns = @($IncludeExtensions | ForEach-Object { $_ -split '[,;]+' } | Where-Object { $_ -and $_.Trim() } | ForEach-Object { $_.Trim() })
    $fileCount = 0

    $stack = New-Object 'System.Collections.Generic.Stack[string]'
    $stack.Push($targetPath)

    while ($stack.Count -gt 0) {
        $currentDir = $stack.Pop()

        try {
            foreach ($file in [System.IO.Directory]::GetFiles($currentDir)) {
                $name = [System.IO.Path]::GetFileName($file)

                if ($patterns.Count -gt 0) {
                    $matched = $false
                    foreach ($p in $patterns) { if ($name -like $p) { $matched = $true; break } }
                    if (-not $matched) { continue }
                }

                $fileCount++
                Invoke-FileKeyScan -FilePath $file -Tracker $tracker -LogRoot $logRoot
            }
        }
        catch { }

        if ($Recurse) {
            try {
                foreach ($sub in [System.IO.Directory]::GetDirectories($currentDir)) { $stack.Push($sub) }
            }
            catch { }
        }
    }

    $sw.Stop()
    Write-Color "Scan Summary" "BgGray"
    Write-Output $lineSeparator
    $folderSummary
    if ($tracker.Total -gt 0) { Write-Color ($f -f "Keys Found", "Yes") "BgGreen" } else { Write-Color ($f -f "Keys Found", "No") "BgRed" }
    Write-Output ($f -f "Files Scanned", $fileCount)
    Write-Output ($f -f "Files With Keys", $tracker.Files)
    Write-Output ($f -f "Total Keys", $tracker.Total)
    Write-Output ($f -f "Unique Keys", $tracker.Unique.Count)
    Write-Output ($f -f "Time", ("{0:N3} s" -f $sw.Elapsed.TotalSeconds))
}

# ===============================================================================================================================
# Log summary
# ===============================================================================================================================

if ($tracker.SavedFiles -gt 0) {
    Write-Output ($f -f "Logs", $logRoot)
    if (Test-Path -LiteralPath $logRoot -PathType Container) {
        Invoke-Item -LiteralPath $logRoot
    }
}
elseif ($tracker.SawPKeyHelper -and -not $Logs) {
    Write-Color ($f -f "Tip", "Enable Logs to export pkeyhelper.dll metadata as CSV.") "FgYellow"
}

Write-Output ""

# ===============================================================================================================================
