<#
.SYNOPSIS
    Scans files for 5x5 product keys.

.DESCRIPTION
    Searches a file or folder for 5x5 product keys by reading raw bytes as
    UTF-8, Unicode, and Big-Endian Unicode, or by decrypting SPP trusted store files.
    Unique keys are extracted per source file.

.PARAMETER File
    Path to a single file to scan.

.PARAMETER Folder
    Path to a folder to scan.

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
#>
[CmdletBinding()]
param(
    [string]   $File,
    [string]   $Folder,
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
$KEY_PATTERN = "(?i)([$KeyChars]{5}[^A-Z0-9\r\n]{1,8}){4}[$KeyChars]{4}[${KeyChars}Z]|(?<![A-Z0-9])[$KeyChars]{24}[${KeyChars}Z](?![A-Z0-9])"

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
        if ($isFolder) {
            (@(('=' * 80), "$fullPath ($countLabel)", ('=' * 80)) + $Keys + @("")) -join "`r`n" | Out-File -LiteralPath (Join-Path $LogRoot "_AllKeys.txt") -Encoding UTF8 -Append
            if ($newKeys) { ($newKeys -join "`r`n") | Out-File -LiteralPath (Join-Path $LogRoot "_UniqueKeys.txt") -Encoding UTF8 -Append }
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
    Total      = 0
    Files      = 0
    SavedFiles = 0
    Unique     = @{}
}
$logRoot = if ($Logs) {
    Join-Path ([Environment]::GetFolderPath("Desktop")) ("PKeyMaster-Logs\ScanKeys\" + (Get-Date -Format "yyyy-MM-dd_HH-mm-ss_fff"))
} else { '' }

if ($File -and $Folder) {
    Write-Color "Error: Specify either -File or -Folder, not both." "BgRed"; return
}
if (-not $File -and -not $Folder) {
    Write-Color "Error: Specify -File or -Folder." "BgRed"; return
}

$isFolder = [bool]$Folder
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

Write-Output ""
Write-Output "Scanning, please wait..."
Write-Output $lineSeparator

if (-not $isFolder) {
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

Write-Output ""

# ===============================================================================================================================
