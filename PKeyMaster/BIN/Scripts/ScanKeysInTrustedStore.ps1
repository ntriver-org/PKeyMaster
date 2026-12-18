<#
.SYNOPSIS
    Decodes the SPP and OSPP trusted stores to find installed keys.

.DESCRIPTION
    Locates and decrypts the Windows SPP trusted store (data.dat) and the
    Office OSPP trusted store (registry), scans for 5x5 product keys,
    and matches them against local WMI classes (SoftwareLicensingProduct and
    OfficeSoftwareProtectionProduct) to show names, descriptions, and IIDs.

.PARAMETER StorePath
    Optional path to an SPP trusted store file (e.g. data.dat).
    If specified, only this store file is scanned (skipping WMI matching and OSPP).
    If omitted, the active system SPP and OSPP stores are automatically detected.

.PARAMETER PassThru
    Returns structured PSObjects for each discovered product key.

.NOTES
    Compatible with PowerShell 3.0 (.NET Framework 4.0) and later.
    Requires Administrator rights to stop the Software licensing service if the store is locked.
    Requires Libs\Common.psm1 for shared helper functions.

.EXAMPLE
    .\ScanKeysInTrustedStore.ps1

.EXAMPLE
    .\ScanKeysInTrustedStore.ps1 -StorePath "D:\Windows.old\Windows\System32\spp\store\2.0\data.dat"

.EXAMPLE
    .\ScanKeysInTrustedStore.ps1 -PassThru
#>
[CmdletBinding()]
param(
    [string]$StorePath = '',
    [switch]$PassThru
)

$PROD_KEY_BYTES = [byte[]](
    0x07, 0x02, 0x00, 0x00, 0x00, 0xA4, 0x00, 0x00, 0x52, 0x53, 0x41, 0x32, 0x00, 0x04, 0x00, 0x00,
    0x01, 0x00, 0x01, 0x00, 0x29, 0x87, 0xBA, 0x3F, 0x52, 0x90, 0x57, 0xD8, 0x12, 0x26, 0x6B, 0x38,
    0xB2, 0x3B, 0xF9, 0x67, 0x08, 0x4F, 0xDD, 0x8B, 0xF5, 0xE3, 0x11, 0xB8, 0x61, 0x3A, 0x33, 0x42,
    0x51, 0x65, 0x05, 0x86, 0x1E, 0x00, 0x41, 0xDE, 0xC5, 0xDD, 0x44, 0x60, 0x56, 0x3D, 0x14, 0x39,
    0xB7, 0x43, 0x65, 0xE9, 0xF7, 0x2B, 0xA5, 0xF0, 0xA3, 0x65, 0x68, 0xE9, 0xE4, 0x8B, 0x5C, 0x03,
    0x2D, 0x36, 0xFE, 0x28, 0x4C, 0xD1, 0x3C, 0x3D, 0xC1, 0x90, 0x75, 0xF9, 0x6E, 0x02, 0xE0, 0x58,
    0x97, 0x6A, 0xCA, 0x80, 0x02, 0x42, 0x3F, 0x6C, 0x15, 0x85, 0x4D, 0x83, 0x23, 0x6A, 0x95, 0x9E,
    0x38, 0x52, 0x59, 0x38, 0x6A, 0x99, 0xF0, 0xB5, 0xCD, 0x53, 0x7E, 0x08, 0x7C, 0xB5, 0x51, 0xD3,
    0x8F, 0xA3, 0x0D, 0xA0, 0xFA, 0x8D, 0x87, 0x3C, 0xFC, 0x59, 0x21, 0xD8, 0x2E, 0xD9, 0x97, 0x8B,
    0x40, 0x60, 0xB1, 0xD7, 0x2B, 0x0A, 0x6E, 0x60, 0xB5, 0x50, 0xCC, 0x3C, 0xB1, 0x57, 0xE4, 0xB7,
    0xDC, 0x5A, 0x4D, 0xE1, 0x5C, 0xE0, 0x94, 0x4C, 0x5E, 0x28, 0xFF, 0xFA, 0x80, 0x6A, 0x13, 0x53,
    0x52, 0xDB, 0xF3, 0x04, 0x92, 0x43, 0x38, 0xB9, 0x1B, 0xD9, 0x85, 0x54, 0x7B, 0x14, 0xC7, 0x89,
    0x16, 0x8A, 0x4B, 0x82, 0xA1, 0x08, 0x02, 0x99, 0x23, 0x48, 0xDD, 0x75, 0x9C, 0xC8, 0xC1, 0xCE,
    0xB0, 0xD7, 0x1B, 0xD8, 0xFB, 0x2D, 0xA7, 0x2E, 0x47, 0xA7, 0x18, 0x4B, 0xF6, 0x29, 0x69, 0x44,
    0x30, 0x33, 0xBA, 0xA7, 0x1F, 0xCE, 0x96, 0x9E, 0x40, 0xE1, 0x43, 0xF0, 0xE0, 0x0D, 0x0A, 0x32,
    0xB4, 0xEE, 0xA1, 0xC3, 0x5E, 0x9B, 0xC7, 0x7F, 0xF5, 0x9D, 0xD8, 0xF2, 0x0F, 0xD9, 0x8F, 0xAD,
    0x75, 0x0A, 0x00, 0xD5, 0x25, 0x43, 0xF7, 0xAE, 0x51, 0x7F, 0xB7, 0xDE, 0xB7, 0xAD, 0xFB, 0xCE,
    0x83, 0xE1, 0x81, 0xFF, 0xDD, 0xA2, 0x77, 0xFE, 0xEB, 0x27, 0x1F, 0x10, 0xFA, 0x82, 0x37, 0xF4,
    0x7E, 0xCC, 0xE2, 0xA1, 0x58, 0xC8, 0xAF, 0x1D, 0x1A, 0x81, 0x31, 0x6E, 0xF4, 0x8B, 0x63, 0x34,
    0xF3, 0x05, 0x0F, 0xE1, 0xCC, 0x15, 0xDC, 0xA4, 0x28, 0x7A, 0x9E, 0xEB, 0x62, 0xD8, 0xD8, 0x8C,
    0x85, 0xD7, 0x07, 0x87, 0x90, 0x2F, 0xF7, 0x1C, 0x56, 0x85, 0x2F, 0xEF, 0x32, 0x37, 0x07, 0xAB,
    0xB0, 0xE6, 0xB5, 0x02, 0x19, 0x35, 0xAF, 0xDB, 0xD4, 0xA2, 0x9C, 0x36, 0x80, 0xC6, 0xDC, 0x82,
    0x08, 0xE0, 0xC0, 0x5F, 0x3C, 0x59, 0xAA, 0x4E, 0x26, 0x03, 0x29, 0xB3, 0x62, 0x58, 0x41, 0x59,
    0x3A, 0x37, 0x43, 0x35, 0xE3, 0x9F, 0x34, 0xE2, 0xA1, 0x04, 0x97, 0x12, 0x9D, 0x8C, 0xAD, 0xF7,
    0xFB, 0x8C, 0xA1, 0xA2, 0xE9, 0xE4, 0xEF, 0xD9, 0xC5, 0xE5, 0xDF, 0x0E, 0xBF, 0x4A, 0xE0, 0x7A,
    0x1E, 0x10, 0x50, 0x58, 0x63, 0x51, 0xE1, 0xD4, 0xFE, 0x57, 0xB0, 0x9E, 0xD7, 0xDA, 0x8C, 0xED,
    0x7D, 0x82, 0xAC, 0x2F, 0x25, 0x58, 0x0A, 0x58, 0xE6, 0xA4, 0xF4, 0x57, 0x4B, 0xA4, 0x1B, 0x65,
    0xB9, 0x4A, 0x87, 0x46, 0xEB, 0x8C, 0x0F, 0x9A, 0x48, 0x90, 0xF9, 0x9F, 0x76, 0x69, 0x03, 0x72,
    0x77, 0xEC, 0xC1, 0x42, 0x4C, 0x87, 0xDB, 0x0B, 0x3C, 0xD4, 0x74, 0xEF, 0xE5, 0x34, 0xE0, 0x32,
    0x45, 0xB0, 0xF8, 0xAB, 0xD5, 0x26, 0x21, 0xD7, 0xD2, 0x98, 0x54, 0x8F, 0x64, 0x88, 0x20, 0x2B,
    0x14, 0xE3, 0x82, 0xD5, 0x2A, 0x4B, 0x8F, 0x4E, 0x35, 0x20, 0x82, 0x7E, 0x1B, 0xFE, 0xFA, 0x2C,
    0x79, 0x6C, 0x6E, 0x66, 0x94, 0xBB, 0x0A, 0xEB, 0xBA, 0xD9, 0x70, 0x61, 0xE9, 0x47, 0xB5, 0x82,
    0xFC, 0x18, 0x3C, 0x66, 0x3A, 0x09, 0x2E, 0x1F, 0x61, 0x74, 0xCA, 0xCB, 0xF6, 0x7A, 0x52, 0x37,
    0x1D, 0xAC, 0x8D, 0x63, 0x69, 0x84, 0x8E, 0xC7, 0x70, 0x59, 0xDD, 0x2D, 0x91, 0x1E, 0xF7, 0xB1,
    0x56, 0xED, 0x7A, 0x06, 0x9D, 0x5B, 0x33, 0x15, 0xDD, 0x31, 0xD0, 0xE6, 0x16, 0x07, 0x9B, 0xA5,
    0x94, 0x06, 0x7D, 0xC1, 0xE9, 0xD6, 0xC8, 0xAF, 0xB4, 0x1E, 0x2D, 0x88, 0x06, 0xA7, 0x63, 0xB8,
    0xCF, 0xC8, 0xA2, 0x6E, 0x84, 0xB3, 0x8D, 0xE5, 0x47, 0xE6, 0x13, 0x63, 0x8E, 0xD1, 0x7F, 0xD4,
    0x81, 0x44, 0x38, 0xBF
)

$TEST_KEY_BYTES = [byte[]](
    0x07, 0x02, 0x00, 0x00, 0x00, 0xA4, 0x00, 0x00, 0x52, 0x53, 0x41, 0x32, 0x00, 0x04, 0x00, 0x00,
    0x01, 0x00, 0x01, 0x00, 0x0F, 0xBE, 0x77, 0xB8, 0xDD, 0x54, 0x36, 0xDD, 0x67, 0xD4, 0x17, 0x66,
    0xC4, 0x13, 0xD1, 0x3F, 0x1E, 0x16, 0x0C, 0x16, 0x35, 0xAB, 0x6D, 0x3D, 0x34, 0x51, 0xED, 0x3F,
    0x57, 0x14, 0xB6, 0xB7, 0x08, 0xE9, 0xD9, 0x7A, 0x80, 0xB3, 0x5F, 0x9B, 0x3A, 0xFD, 0x9E, 0x37,
    0x3A, 0x53, 0x72, 0x67, 0x92, 0x60, 0xC3, 0xEF, 0xB5, 0x8E, 0x1E, 0xCF, 0x9D, 0x9C, 0xD3, 0x90,
    0xE5, 0xDD, 0xF4, 0xDB, 0xF3, 0xD6, 0x65, 0xB3, 0xC1, 0xBD, 0x69, 0xE1, 0x76, 0x95, 0xD9, 0x37,
    0xB8, 0x5E, 0xCA, 0x3D, 0x98, 0xFC, 0x50, 0x5C, 0x98, 0xAE, 0xE3, 0x7C, 0x4C, 0x27, 0xC3, 0xD0,
    0xCE, 0x78, 0x06, 0x51, 0x68, 0x23, 0xE6, 0x70, 0xF8, 0x7C, 0xAE, 0x36, 0xBE, 0x41, 0x57, 0xE2,
    0xC3, 0x2D, 0xAF, 0x21, 0xB1, 0xB3, 0x15, 0x81, 0x19, 0x26, 0x6B, 0x10, 0xB3, 0xE9, 0xD1, 0x45,
    0x21, 0x77, 0x9C, 0xF6, 0xE1, 0xDD, 0xB6, 0x78, 0x9D, 0x1D, 0x32, 0x61, 0xBC, 0x2B, 0xDB, 0x86,
    0xFB, 0x07, 0x24, 0x10, 0x19, 0x4F, 0x09, 0x6D, 0x03, 0x90, 0xD4, 0x5E, 0x30, 0x85, 0xC5, 0x58,
    0x7E, 0x5D, 0xAE, 0x9F, 0x64, 0x93, 0x04, 0x82, 0x09, 0x0E, 0x1C, 0x66, 0xA8, 0x95, 0x91, 0x51,
    0xB2, 0xED, 0x9A, 0x75, 0x04, 0x87, 0x50, 0xAC, 0xCC, 0x20, 0x06, 0x45, 0xB9, 0x7B, 0x42, 0x53,
    0x9A, 0xD1, 0x29, 0xFC, 0xEF, 0xB9, 0x47, 0x16, 0x75, 0x69, 0x05, 0x87, 0x2B, 0xCB, 0x54, 0x9C,
    0x21, 0x2D, 0x50, 0x8E, 0x12, 0xDE, 0xD3, 0x6B, 0xEC, 0x92, 0xA1, 0xB1, 0xE9, 0x4B, 0xBF, 0x6B,
    0x9A, 0x38, 0xC7, 0x13, 0xFA, 0x78, 0xA1, 0x3C, 0x1E, 0xBB, 0x38, 0x31, 0xBB, 0x0C, 0x9F, 0x70,
    0x1A, 0x31, 0x00, 0xD7, 0x5A, 0xA5, 0x84, 0x24, 0x89, 0x80, 0xF5, 0x88, 0xC2, 0x31, 0x18, 0xDC,
    0x53, 0x05, 0x5D, 0xFA, 0x81, 0xDC, 0xE1, 0xCE, 0xA4, 0xAA, 0xBA, 0x07, 0xDA, 0x28, 0x4F, 0x64,
    0x0E, 0x84, 0x9B, 0x06, 0xDE, 0xC8, 0x78, 0x66, 0x2F, 0x17, 0x25, 0xA8, 0x9C, 0x99, 0xFC, 0xBC,
    0x7D, 0x01, 0x42, 0xD7, 0x35, 0xBF, 0x19, 0xF6, 0x3F, 0x20, 0xD9, 0x98, 0x9B, 0x5D, 0xDD, 0x39,
    0xBE, 0x81, 0x00, 0x0B, 0xDE, 0x6F, 0x14, 0xCA, 0x7E, 0xF8, 0xC0, 0x26, 0xA8, 0x1D, 0xD1, 0x16,
    0x88, 0x64, 0x87, 0x36, 0x45, 0x37, 0x50, 0xDA, 0x6C, 0xEB, 0x85, 0xB5, 0x43, 0x29, 0x88, 0x6F,
    0x2F, 0xFE, 0x8D, 0x12, 0x8B, 0x72, 0xB7, 0x5A, 0xCB, 0x66, 0xC2, 0x2E, 0x1D, 0x7D, 0x42, 0xA6,
    0xF4, 0xFE, 0x26, 0x5D, 0x54, 0x9E, 0x77, 0x1D, 0x97, 0xC2, 0xF3, 0xFD, 0x60, 0xB3, 0x22, 0x88,
    0xCA, 0x27, 0x99, 0xDF, 0xC8, 0xB1, 0xD7, 0xC6, 0x54, 0xA6, 0x50, 0xB9, 0x54, 0xF5, 0xDE, 0xFE,
    0xE1, 0x81, 0xA2, 0xBE, 0x81, 0x9F, 0x48, 0xFF, 0x2F, 0xB8, 0xA4, 0xB3, 0x17, 0xD8, 0xC1, 0xB9,
    0x5D, 0x21, 0x3D, 0xA2, 0xED, 0x1C, 0x96, 0x66, 0xEE, 0x1F, 0x47, 0xCF, 0x62, 0xFA, 0xD6, 0xC1,
    0x87, 0x5B, 0xC4, 0xE5, 0xD9, 0x08, 0x38, 0x22, 0xFA, 0x21, 0xBD, 0xF2, 0x88, 0xDA, 0xE2, 0x24,
    0x25, 0x1F, 0xF1, 0x0B, 0x2D, 0xAE, 0x04, 0xBE, 0xA6, 0x7F, 0x75, 0x8C, 0xD9, 0x97, 0xE1, 0xCA,
    0x35, 0xB9, 0xFC, 0x6F, 0x01, 0x68, 0x11, 0xD3, 0x68, 0x32, 0xD0, 0xC1, 0x69, 0xA3, 0xCF, 0x9B,
    0x10, 0xE4, 0x69, 0xA7, 0xCF, 0xE1, 0xFE, 0x2A, 0x07, 0x9E, 0xC1, 0x37, 0x84, 0x68, 0xE5, 0xC5,
    0xAB, 0x25, 0xEC, 0x7D, 0x7D, 0x74, 0x6A, 0xD1, 0xD5, 0x4D, 0xD7, 0xE1, 0x7D, 0xDE, 0x30, 0x4B,
    0xE6, 0x5D, 0xCD, 0x91, 0x59, 0xF6, 0x80, 0xFD, 0xC6, 0x3C, 0xDD, 0x94, 0x7F, 0x15, 0x9D, 0xEF,
    0x2F, 0x00, 0x62, 0xD7, 0xDA, 0xB9, 0xB3, 0xD9, 0x8D, 0xE8, 0xD7, 0x3C, 0x96, 0x45, 0x5D, 0x1E,
    0x50, 0xFB, 0xAA, 0x43, 0xD3, 0x47, 0x77, 0x81, 0xE9, 0x67, 0xE4, 0xFE, 0xDF, 0x42, 0x79, 0xCB,
    0xA7, 0xAD, 0x5D, 0x48, 0xF5, 0xB7, 0x74, 0x96, 0x12, 0x23, 0x06, 0x70, 0x42, 0x68, 0x7A, 0x44,
    0xFC, 0xA0, 0x31, 0x7F, 0x68, 0xCA, 0xA2, 0x14, 0x5D, 0xA3, 0xCF, 0x42, 0x23, 0xAB, 0x47, 0xF6,
    0xB2, 0xFC, 0x6D, 0xF1
)

$OSPP_AES_KEY = [byte[]](
    0x3E, 0x08, 0xF0, 0xFF, 0x16, 0x82, 0x88, 0x66,
    0x43, 0xBE, 0x79, 0x4E, 0x70, 0xF9, 0x93, 0x7B
)

# ===============================================================================================================================
# Initialization & dependencies
# ===============================================================================================================================

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
if (-not $scriptDir) { $scriptDir = "." }
Import-Module "$scriptDir\Libs\Common.psm1"

$sysPath = "$env:SystemRoot\System32"
if (Test-Path "$env:SystemRoot\Sysnative\reg.exe") {
    $sysPath = "$env:SystemRoot\Sysnative"
}
$build = [System.Environment]::OSVersion.Version.Build
$isVista = $build -lt 7600 -and (Test-Path (Join-Path $sysPath 'slsvc.exe'))
$svcName = if ($isVista) { 'slsvc' } else { 'sppsvc' }
$wmiErrors = New-Object System.Collections.Generic.List[object]
$foundKeys = New-Object System.Collections.ArrayList

# ===============================================================================================================================
# Helper functions
# ===============================================================================================================================

function Get-StorePath {
    # Find the active data.dat or trusted store path based on Windows version.
    param([string]$SystemPath = $sysPath)

    foreach ($relativePath in @('spp\store\2.0', 'spp\store_test\2.0', 'spp\store', 'spp\store_test')) {
        $path = Join-Path (Join-Path $SystemPath $relativePath) 'data.dat'
        if (Test-Path -LiteralPath $path) {
            return $path
        }
    }

    try {
        $files = [System.IO.Directory]::GetFiles($SystemPath, '7B296FB0-376B-497e-B012-9C450E1B7327-*.C7483456-A289-439d-8115-601632D005A0')
        foreach ($file in $files) {
            if ($file -like '*-0.*') { return $file }
        }
        if ($files.Length -gt 0) { return $files[0] }
    }
    catch {}

    return $null
}

# ===============================================================================================================================

function Read-StoreBytes {
    # Read raw trusted store bytes with a shared-read file stream.
    param([string]$Path)

    if (-not (Test-Path -LiteralPath $Path)) {
        return $null
    }

    $stream = $null
    try {
        $stream = [System.IO.File]::Open(
            $Path,
            [System.IO.FileMode]::Open,
            [System.IO.FileAccess]::Read,
            [System.IO.FileShare]::ReadWrite
        )

        if ($stream.Length -le 0) {
            return $null
        }

        $bytes = New-Object byte[] ([int]$stream.Length)
        $offset = 0

        while ($offset -lt $bytes.Length) {
            $read = $stream.Read($bytes, $offset, $bytes.Length - $offset)
            if ($read -le 0) {
                break
            }
            $offset += $read
        }

        if ($offset -ne $bytes.Length) {
            return $null
        }

        return , $bytes
    }
    catch {
        return $null
    }
    finally {
        if ($stream) {
            $stream.Close()
        }
    }
}

# ===============================================================================================================================

function Invoke-SpSysControl {
    # https://github.com/InvoxiPlayGames/vistaspctl 
    # On Windows Vista / Server 2008, token store files are locked by the spsys kernel driver, so we need to unlock them.
    param([bool]$Start)

    if (-not ('SpSysHelper' -as [type])) {
        Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

public class SpSysHelper {
    [DllImport("kernel32.dll", CharSet = CharSet.Auto, SetLastError = true)]
    private static extern IntPtr CreateFile(string lpFileName, uint dwDesiredAccess, uint dwShareMode, IntPtr lpSecurityAttributes, uint dwCreationDisposition, uint dwFlagsAndAttributes, IntPtr hTemplateFile);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool DeviceIoControl(SafeFileHandle hDevice, uint dwIoControlCode, IntPtr lpInBuffer, int nInBufferSize, IntPtr lpOutBuffer, int nOutBufferSize, out int lpBytesReturned, IntPtr lpOverlapped);

    private static SafeFileHandle OpenDevice() {
        return new SafeFileHandle(CreateFile(@"\\.\SpDevice", 0xC0000000, 0, IntPtr.Zero, 3, 0, IntPtr.Zero), true);
    }

    public static void ControlSpSys(bool start) {
        using (SafeFileHandle file = OpenDevice()) {
            IntPtr buf = Marshal.AllocHGlobal(4);
            int ret;
            DeviceIoControl(file, start ? 0x8000a000u : 0x8000a004u, IntPtr.Zero, 0, buf, 4, out ret, IntPtr.Zero);
            Marshal.FreeHGlobal(buf);
        }
    }
}
'@
    }

    [SpSysHelper]::ControlSpSys($Start)
}

# ===============================================================================================================================

function ConvertFrom-EncryptedTrustedStore {
    # Decrypt the store blob with the given RSA key + AES-CBC; returns $null on failure.
    param(
        [byte[]]$Raw,
        [byte[]]$RsaKey
    )

    if (-not $Raw -or $Raw.Length -lt 0x110 -or -not $RsaKey) {
        return $null
    }

    $signature = New-Object byte[] 0x80
    $encryptedAesKey = New-Object byte[] 0x80

    [System.Buffer]::BlockCopy($Raw, 0x10, $signature, 0, $signature.Length)
    [System.Buffer]::BlockCopy($Raw, 0x90, $encryptedAesKey, 0, $encryptedAesKey.Length)

    $rsa = $null
    $sha1 = $null
    $aes = $null

    try {
        $rsa = New-Object System.Security.Cryptography.RSACryptoServiceProvider
        $rsa.PersistKeyInCsp = $false
        $rsa.ImportCspBlob($RsaKey)

        $sha1 = [System.Security.Cryptography.SHA1]::Create()
        $deformatter = New-Object System.Security.Cryptography.RSAPKCS1SignatureDeformatter -ArgumentList $rsa
        $deformatter.SetHashAlgorithm('SHA1')

        if (-not $deformatter.VerifySignature($sha1.ComputeHash($encryptedAesKey), $signature)) {
            return $null
        }

        $aesKey = $rsa.Decrypt($encryptedAesKey, $false)

        $cipherText = New-Object byte[] ($Raw.Length - 0x110)
        [System.Buffer]::BlockCopy($Raw, 0x110, $cipherText, 0, $cipherText.Length)

        $aes = New-Object System.Security.Cryptography.RijndaelManaged
        $aes.Key = $aesKey
        $aes.IV = New-Object byte[] 16
        $aes.Mode = [System.Security.Cryptography.CipherMode]::CBC
        $aes.Padding = [System.Security.Cryptography.PaddingMode]::PKCS7

        $plain = $aes.CreateDecryptor().TransformFinalBlock($cipherText, 0, $cipherText.Length)
        if ($plain.Length -le 0x28) {
            return $null
        }

        $store = New-Object byte[] ($plain.Length - 0x28)
        [System.Buffer]::BlockCopy($plain, 0x28, $store, 0, $store.Length)
        return , $store
    }
    catch {
        return $null
    }
    finally {
        if ($aes) {
            $aes.Clear()
        }
        if ($sha1) {
            $sha1.Clear()
        }
        if ($rsa) {
            $rsa.Clear()
        }
    }
}

# ===============================================================================================================================

function ConvertFrom-EncryptedOsppPage {
    # Decrypt an OSPP registry page blob using AES-128-CBC.
    # First 16 bytes is IV, remainder is ciphertext.
    param(
        [byte[]]$Raw,
        [byte[]]$AesKey
    )

    if (-not $Raw -or $Raw.Length -lt 32 -or -not $AesKey) {
        return $null
    }

    $iv = New-Object byte[] 16
    [System.Buffer]::BlockCopy($Raw, 0, $iv, 0, 16)

    $ctLen = ($Raw.Length - 16) - (($Raw.Length - 16) % 16)
    if ($ctLen -le 0) {
        return $null
    }

    $cipherText = New-Object byte[] $ctLen
    [System.Buffer]::BlockCopy($Raw, 16, $cipherText, 0, $ctLen)

    $aes = $null
    try {
        $aes = New-Object System.Security.Cryptography.RijndaelManaged
        $aes.Key = $AesKey
        $aes.IV = $iv
        $aes.Mode = [System.Security.Cryptography.CipherMode]::CBC
        $aes.Padding = [System.Security.Cryptography.PaddingMode]::None

        $plain = $aes.CreateDecryptor().TransformFinalBlock($cipherText, 0, $cipherText.Length)
        return , $plain
    }
    catch {
        return $null
    }
    finally {
        if ($aes) {
            $aes.Clear()
        }
    }
}

# ===============================================================================================================================

function Get-OsppStorePages {
    # Retrieves all raw binary pages from the OSPP trusted store in the registry.
    # Opens a 64-bit registry view to support 32-bit PowerShell on 64-bit/ARM Windows.
    $viewType = 'Microsoft.Win32.RegistryView' -as [type]
    $baseKey = $null

    if ($viewType) {
        try {
            $registry64 = [Enum]::Parse($viewType, 'Registry64')
            $baseKey = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, $registry64)
        }
        catch {}
    }
    if (-not $baseKey) {
        $baseKey = [Microsoft.Win32.Registry]::LocalMachine
    }

    $pages = New-Object System.Collections.ArrayList

    try {
        $dataKey = $baseKey.OpenSubKey('SOFTWARE\Microsoft\OfficeSoftwareProtectionPlatform\data', $false)
        if ($dataKey) {
            try {
                $dirGuid = [string]$dataKey.GetValue('Directory', $null)
                if ($dirGuid) {
                    $subKey = $dataKey.OpenSubKey($dirGuid, $false)
                    if ($subKey) {
                        try {
                            foreach ($valName in $subKey.GetValueNames()) {
                                $val = $subKey.GetValue($valName, $null)
                                if ($val -is [byte[]]) {
                                    [void]$pages.Add($val)
                                }
                            }
                        }
                        finally {
                            $subKey.Close()
                        }
                    }
                }
            }
            finally {
                $dataKey.Close()
            }
        }
    }
    finally {
        if ($baseKey -and $baseKey -ne [Microsoft.Win32.Registry]::LocalMachine) {
            $baseKey.Close()
        }
    }

    if ($pages.Count -gt 0) {
        return , $pages
    }
    return $null
}

# ===============================================================================================================================

function Resolve-StoreKeys {
    # Extract unique 5x5 product keys and match against local WMI products.
    param(
        [System.Collections.ICollection]$DecryptedTexts,
        [string]$WmiClass,
        [string]$ServiceName,
        [System.Collections.IList]$Errors = $null,
        [string]$UnmatchedLabel = 'Previously Installed Keys:',
        [string]$StoreType = 'SPP',
        [System.Collections.IList]$CollectedKeys = $null,
        [switch]$SkipWmi
    )

    $keys = @(
        @(
            foreach ($text in $DecryptedTexts) {
                if ($text) {
                    foreach ($m in [regex]::Matches($text, '(?i)[BCDFGHJKMPQRTVWXY2346789N]{5}(-[BCDFGHJKMPQRTVWXY2346789N]{5}){4}')) {
                        $m.Value.ToUpper()
                    }
                }
            }
        ) | Select-Object -Unique
    )

    if (-not $keys -or $keys.Count -eq 0) {
        Write-Color 'No keys found in trusted store.' "BgRed"
        return
    }

    if ($SkipWmi -or -not $WmiClass) {
        Write-Color $UnmatchedLabel "BgGray"
        Write-Output $keys
        Write-Output ''

        if ($null -ne $CollectedKeys) {
            foreach ($key in $keys) {
                [void]$CollectedKeys.Add((New-Object PSObject -Property @{
                            ProductKey     = $key
                            ProductName    = $null
                            Description    = $null
                            KeyType        = $null
                            InstallationId = $null
                            StoreType      = $StoreType
                            ClassName      = $null
                            Status         = 'Found'
                        }))
            }
        }
        return
    }

    if ($ServiceName) {
        $svc = Get-Service $ServiceName -ErrorAction SilentlyContinue
        if ($svc -and $svc.Status -ne 'Running') {
            Start-Service $ServiceName -ErrorAction SilentlyContinue
        }
    }

    # Query local WMI products by PartialProductKey
    $productMap = @{}
    try {
        $searcher = [wmisearcher]"SELECT * FROM $WmiClass WHERE PartialProductKey IS NOT NULL"
        foreach ($item in $searcher.Get()) {
            $partial = [string]$item.PartialProductKey
            if ($partial -and -not $productMap.ContainsKey($partial)) {
                $productMap[$partial] = @(
                    [string]$item.Name,
                    [string]$item.Description,
                    [string]$item.ProductKeyChannel,
                    [string]$item.OfflineInstallationId
                )
            }
        }
    }
    catch {
        $errObj = Get-WmiSppError -Exception $_.Exception
        if ($errObj -and $null -ne $Errors) {
            $Errors.Add((New-Object PSObject -Property @{
                        ClassName    = $WmiClass
                        ErrorCode    = $errObj.ErrorCode
                        ErrorMessage = $errObj.ErrorMessage
                    }))
        }
    }

    # Format and display active matches, collect previously installed / unmatched keys
    $f = "{0,-18}: {1}"
    $previous = New-Object System.Collections.ArrayList

    foreach ($key in $keys) {
        $product = $productMap[$key.Substring($key.Length - 5)]

        if (-not $product) {
            [void]$previous.Add($key)
            continue
        }

        Write-Output ($f -f 'Product Name', $product[0])
        Write-Output ($f -f 'Description', $product[1])
        if ($product[2]) {
            Write-Output ($f -f 'Key Type', $product[2])
        }
        Write-Output ($f -f 'Installation ID', $product[3])
        Write-Color ($f -f 'Installed Key', $key) "BgGreen"
        Write-Output ''

        if ($null -ne $CollectedKeys) {
            [void]$CollectedKeys.Add((New-Object PSObject -Property @{
                        ProductKey     = $key
                        ProductName    = $product[0]
                        Description    = $product[1]
                        KeyType        = $product[2]
                        InstallationId = $product[3]
                        StoreType      = $StoreType
                        ClassName      = $WmiClass
                        Status         = 'Installed'
                    }))
        }
    }

    if ($previous.Count -gt 0) {
        Write-Color $UnmatchedLabel "BgGray"
        Write-Output $previous
        Write-Output ''

        if ($null -ne $CollectedKeys) {
            $unmatchedStatus = if ($UnmatchedLabel -match 'Previously') { 'Previously Installed' } else { 'Unmatched' }
            foreach ($prevKey in $previous) {
                [void]$CollectedKeys.Add((New-Object PSObject -Property @{
                            ProductKey     = $prevKey
                            ProductName    = $null
                            Description    = $null
                            KeyType        = $null
                            InstallationId = $null
                            StoreType      = $StoreType
                            ClassName      = $WmiClass
                            Status         = $unmatchedStatus
                        }))
            }
        }
    }
}

# ===============================================================================================================================
# SPP trusted store scan
# ===============================================================================================================================

Write-Output "________________________________________"
Write-Output ""
Write-Output "Checking keys in SPP trusted store..."
Write-Output "________________________________________"
Write-Output ""

$targetStorePath = $null
$isActiveSystemStore = $false
$cleanStorePath = if ($StorePath) { $StorePath.Trim(" `'`"") } else { '' }

if ($cleanStorePath) {
    if (Test-Path -LiteralPath $cleanStorePath -PathType Leaf) {
        $resolved = Resolve-Path -LiteralPath $cleanStorePath
        $targetStorePath = if ($resolved.ProviderPath) { $resolved.ProviderPath } else { $resolved.Path }
        Write-Output "Store Path: $targetStorePath"
        Write-Output ""
    }
    else {
        Write-Color "Specified store file does not exist or is invalid: $StorePath" "BgRed"
    }
}
else {
    $targetStorePath = Get-StorePath -SystemPath $sysPath
    if (-not $targetStorePath) {
        Write-Color "Failed to locate trusted store (Build - $build)." "BgRed"
    }
    else {
        $isActiveSystemStore = $true
    }
}

if ($targetStorePath) {
    $storeBytes = Read-StoreBytes -Path $targetStorePath

    if ($null -eq $storeBytes -or $storeBytes.Length -eq 0) {
        if ($isActiveSystemStore) {
            $isAdmin = (New-Object System.Security.Principal.WindowsPrincipal(
                    [System.Security.Principal.WindowsIdentity]::GetCurrent()
                )).IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)

            if (-not $isAdmin) {
                Write-Color 'Software licensing service needs to stop. Please run the script with admin rights.' "BgRed"
            }
            else {
                Stop-Service $svcName -Force -ErrorAction SilentlyContinue
                if ($isVista) { Invoke-SpSysControl $false }

                try {
                    $storeBytes = Read-StoreBytes -Path $targetStorePath
                }
                finally {
                    if ($isVista) { Invoke-SpSysControl $true }
                    Start-Service $svcName -ErrorAction SilentlyContinue
                }

                if ($null -eq $storeBytes -or $storeBytes.Length -eq 0) {
                    Write-Color 'Failed to read trusted store.' "BgRed"
                }
            }
        }
        else {
            Write-Color "Failed to read trusted store: $targetStorePath" "BgRed"
        }
    }

    if ($storeBytes -and $storeBytes.Length -gt 0) {
        $store = $null
        foreach ($rsaKey in @($PROD_KEY_BYTES, $TEST_KEY_BYTES)) {
            $store = ConvertFrom-EncryptedTrustedStore -Raw $storeBytes -RsaKey $rsaKey
            if ($store) { break }
        }

        if (-not $store) {
            Write-Color 'Failed to decrypt trusted store.' "BgRed"
        }
        else {
            $unmatchedLabel = if ($isActiveSystemStore) { 'Previously Installed Keys:' } else { 'Keys in Store:' }
            Resolve-StoreKeys `
                -DecryptedTexts @([System.Text.Encoding]::Unicode.GetString($store)) `
                -WmiClass 'SoftwareLicensingProduct' `
                -ServiceName $svcName `
                -Errors $wmiErrors `
                -UnmatchedLabel $unmatchedLabel `
                -StoreType 'SPP' `
                -CollectedKeys $foundKeys `
                -SkipWmi:(-not $isActiveSystemStore)
        }
    }
}

# ===============================================================================================================================
# OSPP trusted store scan
# ===============================================================================================================================

if (-not $cleanStorePath) {
    Write-Output "________________________________________"
    Write-Output ""
    Write-Output "Checking keys in OSPP trusted store..."
    Write-Output "________________________________________"
    Write-Output ""

    $osppPages = Get-OsppStorePages

    if (-not $osppPages -or $osppPages.Count -eq 0) {
        if (-not (Get-Service 'osppsvc' -ErrorAction SilentlyContinue)) {
            Write-Color "OSPP based Office is not installed." "BgGray"
        }
        else {
            Write-Color "OSPP trusted store not found." "BgRed"
        }
    }
    else {
        $decryptedTexts = New-Object System.Collections.ArrayList
        foreach ($page in $osppPages) {
            $plain = ConvertFrom-EncryptedOsppPage -Raw $page -AesKey $OSPP_AES_KEY
            if ($plain) {
                [void]$decryptedTexts.Add([System.Text.Encoding]::Unicode.GetString($plain))
            }
        }

        Resolve-StoreKeys `
            -DecryptedTexts $decryptedTexts `
            -WmiClass 'OfficeSoftwareProtectionProduct' `
            -ServiceName 'osppsvc' `
            -Errors $wmiErrors `
            -StoreType 'OSPP' `
            -CollectedKeys $foundKeys
    }
}

# ===============================================================================================================================
# Query errors
# ===============================================================================================================================

if ($wmiErrors.Count -gt 0) {
    Write-Output ""
    Write-Color "--- Query Errors ---" "BgRed"
    foreach ($err in $wmiErrors) {
        Write-Color ("{0,-18}: 0x{1:X8} - {2}" -f $err.ClassName, $err.ErrorCode, $err.ErrorMessage) "BgRed"
    }
}

Write-Output ""

# ===============================================================================================================================
# Object return (PassThru)
# ===============================================================================================================================

if ($PassThru) {
    return $foundKeys
}

# ===============================================================================================================================
