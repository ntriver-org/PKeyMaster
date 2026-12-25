<#
.SYNOPSIS
    Performs online product key activation against the Microsoft SL activation service.

.DESCRIPTION
    Builds a SOAP request to Microsoft's SLActivateProduct endpoint to consume
    an activation slot. Uses randomized hardware binding, a PublishLicense.xml
    template, and the key's ActConfigId.

.PARAMETER ProductKey
    The 25-character product key to activate.

.PARAMETER ActConfigId
    The Activation Configuration ID associated with the product key.

.PARAMETER ConfigExt
    The configuration extension appended to the activation URL.
    Defaults to "Retail".

.PARAMETER LogPath
    Optional folder path where this script saves activation request/response payloads.

.PARAMETER PassThru
    Returns a structured PSObject with the activation result and raw SOAP payloads.

.NOTES
    Compatible with PowerShell 3.0 (.NET Framework 4.0) and later.
    Requires Libs\Network.psm1 for HTTP communication.
    Requires BIN\PublishLicense.xml for the activation request template.
    Requires Libs\Common.psm1 for shared helper functions.

.EXAMPLE
    .\KeyActivation.ps1 -ProductKey "XXXXX-XXXXX-XXXXX-XXXXX-XXXXX" -ActConfigId "msft2009:..."
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true, Position = 0)]
    [string]$ProductKey,
    [Parameter(Mandatory = $true, Position = 1)]
    [string]$ActConfigId,
    [string]$ConfigExt = "Retail",
    [string]$LogPath,
    [switch]$PassThru
)

# ===============================================================================================================================
# Initialization & dependencies
# ===============================================================================================================================

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
if (-not $scriptDir) { $scriptDir = "." }
Import-Module "$scriptDir\Libs\Common.psm1"
Import-Module "$scriptDir\Libs\Network.psm1"

# ===============================================================================================================================
# Helper functions
# ===============================================================================================================================

function HtmlEncode([string]$s) {
    # Escape XML special chars for SOAP.
    if (-not $s) { return "" }
    return $s -replace '&', '&amp;' -replace '"', '&quot;' -replace '<', '&lt;' -replace '>', '&gt;'
}

# ===============================================================================================================================

function New-Binding {
    # Random hardware binding blob (msft:rm/algorithm/hwid/4.0).
    # Layout: uint32 total size (LE) + 10x uint16 counts + 2 bytes per entry + 2-byte trailer.
    [uint16[]]$slots = 1, 1, 1, 1, 0, 0, 0, 1, 1, 1
    [byte[]]$span = 1, 3, 2, 2, 2, 2, 2, 2, 1, 1

    $count = $slots.Length
    $rand = New-Object byte[] $count
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try {
        $rng.GetBytes($rand)
        $entries = 0
        for ($i = 0; $i -lt $count; $i++) {
            $slots[$i] += $rand[$i] % $span[$i]
            $entries += $slots[$i]
        }

        $len = 4 + ($count * 2) + ($entries * 2) + 2
        $blob = New-Object byte[] $len
        $rng.GetBytes($blob)
    }
    finally {
        $rng.Dispose()
    }

    # Clear bit 0 of every 2-byte entry to avoid false server-side HWID matches.
    $headerSize = 4 + ($count * 2)
    for ($i = $headerSize; $i -lt $len; $i += 2) {
        $blob[$i] = $blob[$i] -band 0xFE
    }

    [Buffer]::BlockCopy([BitConverter]::GetBytes([uint32]$len), 0, $blob, 0, 4)
    [Buffer]::BlockCopy($slots, 0, $blob, 4, $count * 2)
    return [Convert]::ToBase64String($blob)
}

# ===============================================================================================================================

function Get-PublishLicenseXml {
    # Read PublishLicense.xml from BIN.
    $path = Join-Path (Split-Path $scriptDir) "PublishLicense.xml"
    if (Test-Path $path) {
        return [System.IO.File]::ReadAllText($path, [System.Text.Encoding]::UTF8).Trim()
    }
    return $null
}

# ===============================================================================================================================

function New-ResponseObject {
    # Standard activation response object.
    return @{
        Status         = "Failed"
        ErrorCode      = $null
        ErrorMessage   = $null
        RequestInner   = ""
        ResponseInner  = ""
        RequestFull    = ""
        ResponseFull   = ""
        RequestDetails = ""
    }
}

# ===============================================================================================================================

function Submit-KeyActivationRequest([string]$RequestFull, [string]$RequestInner, [string]$ConfigExt) {
    # Send SOAP and parse the response.
    $out = New-ResponseObject
    $out.RequestInner = $RequestInner
    $out.RequestFull = $RequestFull

    $url = "https://activation.sls.microsoft.com/SLActivateProduct/SLActivateProduct.asmx?configextension=$ConfigExt"
    $action = "http://microsoft.com/SL/ProductActivationService/IssueToken"
    $userAgent = "SLSSoapClient"
    $contentType = "text/xml; charset=utf-8"
    $headers = @{ SOAPAction = $action }
    $out.RequestDetails = Format-RequestDetails "POST" $url $RequestFull $headers $contentType $userAgent

    $res = Invoke-PostTextRequest $url $RequestFull $headers $contentType $userAgent "xml"
    
    $ResponseFull = $res.Body.Trim()
    $msg = $res.Error.Trim()

    if (-not $ResponseFull) {
        $out.ErrorMessage = if ($msg) { "$msg" } else { "No server response" }
        return $out
    }
    
    $out.ResponseFull = $ResponseFull
    
    if (-not (Test-Xml $ResponseFull)) {
        $out.ErrorMessage = if ($msg) { "$msg" } else { "Unrecognized response format from server" }
        return $out
    }
    try {
        [xml]$doc = $ResponseFull
        $fault = $doc.SelectSingleNode("//*[local-name()='Body']/*[local-name()='Fault']")
        if ($fault) {
            $hr = $fault.SelectSingleNode("*[local-name()='detail']/*[local-name()='HRESULT']")
            $msgNode = $fault.SelectSingleNode("*[local-name()='detail']/*[local-name()='Messages']/*[local-name()='Message']")
            $out.ErrorCode = if ($hr) { $hr.InnerText } else { $null }
            $out.ErrorMessage = if ($msgNode) { $msgNode.InnerText } else { $null }
            return $out
        }

        $valNode = $doc.SelectSingleNode("//*[local-name()='Body']/*[local-name()='RequestSecurityTokenResponse']/*[local-name()='RequestedSecurityToken']/*[local-name()='TmsResponseToken']/*[local-name()='Values']/*[local-name()='TokenEntry']/*[local-name()='Value']")
        if ($valNode) {
            $valText = $valNode.InnerText.Trim()
            $out.ResponseInner = $valText
            
            if (Test-Xml $valText) {
                $out.Status = "Succeeded"
                return $out
            }
            if ($valText -match "^0x") {
                $out.ErrorCode = $valText
                $out.ErrorMessage = "Blocked"
                return $out
            }
        }

        $out.ErrorMessage = "Unexpected SOAP response format"
        return $out
    }
    catch {
        $exMsg = if ($_.Exception.InnerException) { $_.Exception.InnerException.Message } else { $_.Exception.Message }
        $out.ErrorMessage = "XML parse error: $exMsg"
        return $out
    }
}

# ===============================================================================================================================

function Invoke-KeyActivationRequest($ProductKey, $ActConfigId, $ConfigExt) {
    # Assemble and send the activation SOAP envelope.
    $out = New-ResponseObject

    $requestInner = Get-PublishLicenseXml
    if (-not $requestInner) {
        $out.ErrorMessage = "PublishLicense.xml not found in BIN directory"
        return $out
    }
    
    $cleanKey = $ProductKey.ToUpper()
    
    # Detect algorithm from prefix (msft2005 vs msft2009)
    $algorithm = "2009"
    if ($ActConfigId -match "msft2005") { $algorithm = "2005" }

    $encodedPl = HtmlEncode $requestInner
    $binding = New-Binding
    $encodedActConfigId = HtmlEncode $ActConfigId
    $localNow = [DateTime]::Now.ToString('yyyy-MM-ddTHH:mm:ssZ')
    $utcNow = [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')
    $storeId = [guid]::NewGuid().ToString()

    $requestFull = @"
<?xml version="1.0" encoding="utf-8"?>
<soap:Envelope xmlns:soapenc="http://schemas.xmlsoap.org/soap/encoding/" xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/" xmlns:xsd="http://www.w3.org/2001/XMLSchema" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">
    <soap:Body>
        <RequestSecurityToken xmlns="http://schemas.xmlsoap.org/ws/2004/04/security/trust">
            <TokenType>ProductActivation</TokenType>
            <RequestType>http://schemas.xmlsoap.org/ws/2004/04/security/trust/Issue</RequestType>
            <UseKey>
                <Values xmlns:q1="http://schemas.xmlsoap.org/ws/2004/04/security/trust" soapenc:arrayType="q1:TokenEntry[1]">
                    <TokenEntry><Name>PublishLicense</Name><Value>$encodedPl</Value></TokenEntry>
                </Values>
            </UseKey>
            <Claims>
                <Values xmlns:q1="http://schemas.xmlsoap.org/ws/2004/04/security/trust" soapenc:arrayType="q1:TokenEntry[14]">
                    <TokenEntry><Name>BindingType</Name><Value>msft:rm/algorithm/hwid/4.0</Value></TokenEntry>
                    <TokenEntry><Name>Binding</Name><Value>$binding</Value></TokenEntry>
                    <TokenEntry><Name>ProductKey</Name><Value>$cleanKey</Value></TokenEntry>
                    <TokenEntry><Name>ProductKeyType</Name><Value>msft:rm/algorithm/pkey/$algorithm</Value></TokenEntry>
                    <TokenEntry><Name>ProductKeyActConfigId</Name><Value>$encodedActConfigId</Value></TokenEntry>
                    <TokenEntry><Name>otherInfoPublic.licenseCategory</Name><Value>msft:sl/EUL/ACTIVATED/PUBLIC</Value></TokenEntry>
                    <TokenEntry><Name>otherInfoPrivate.licenseCategory</Name><Value>msft:sl/EUL/ACTIVATED/PRIVATE</Value></TokenEntry>
                    <TokenEntry><Name>otherInfoPublic.sysprepAction</Name><Value>rearm</Value></TokenEntry>
                    <TokenEntry><Name>otherInfoPrivate.sysprepAction</Name><Value>rearm</Value></TokenEntry>
                    <TokenEntry><Name>ClientInformation</Name><Value>SystemUILanguageId=1033;UserUILanguageId=1033;GeoId=244</Value></TokenEntry>
                    <TokenEntry><Name>ClientSystemTime</Name><Value>$localNow</Value></TokenEntry>
                    <TokenEntry><Name>ClientSystemTimeUtc</Name><Value>$utcNow</Value></TokenEntry>
                    <TokenEntry><Name>otherInfoPublic.secureStoreId</Name><Value>$storeId</Value></TokenEntry>
                    <TokenEntry><Name>otherInfoPrivate.secureStoreId</Name><Value>$storeId</Value></TokenEntry>
                </Values>
            </Claims>
        </RequestSecurityToken>
    </soap:Body>
</soap:Envelope>
"@

    return Submit-KeyActivationRequest $requestFull $requestInner $ConfigExt
}

# ===============================================================================================================================
# Main execution
# ===============================================================================================================================

if (-not (Get-Command Invoke-PostTextRequest -ErrorAction SilentlyContinue)) {
    $res = New-ResponseObject
    $res.ErrorMessage = "Network module not loaded"
}
else {
    $res = Invoke-KeyActivationRequest $ProductKey $ActConfigId $ConfigExt
}
if ($res.ErrorCode -eq "0xC004C00D") { $res.Status = "Failed (Unsupported product key)" }
if (-not $res.ErrorCode) { $res.ErrorCode = "N/A" }
if (-not $res.ErrorMessage) { $res.ErrorMessage = "N/A" }
$logStatus = Write-ApiLogs $LogPath "KeyActivation" $res

# ===============================================================================================================================
# Console output
# ===============================================================================================================================

$f = "{0,-18}: {1}"
Write-Output ""
Write-Output ($f -f "Product Key", $ProductKey)
Write-Output ($f -f "ActConfigId", $ActConfigId)
if ($res.Status -eq "Succeeded") {
    Write-Color ($f -f "Result", $res.Status) "BgGreen"
}
else {
    Write-Color ($f -f "Result", $res.Status) "BgRed"
    Write-Color ($f -f "Error Code", $res.ErrorCode) "BgRed"
    Write-Color ($f -f "Error Msg", $res.ErrorMessage) "BgRed"
}
if ($logStatus) {
    if ($logStatus -match '^Failed') {
        Write-Color ($f -f "Log Status", $logStatus) "BgRed"
    }
    else {
        Write-Output ($f -f "Log Status", $logStatus)
    }
}
Write-Output ""

# ===============================================================================================================================
# Object return (PassThru)
# ===============================================================================================================================

if ($PassThru) {
    [pscustomobject]@{
        ProductKey     = $ProductKey
        ActConfigId    = $ActConfigId
        ConfigExt      = $ConfigExt
        Status         = $res.Status
        LogPath        = $LogPath
        LogStatus      = $logStatus
        ErrorCode      = $res.ErrorCode
        ErrorDetail    = $res.ErrorMessage
        RequestInner   = $res.RequestInner
        ResponseInner  = $res.ResponseInner
        RequestFull    = $res.RequestFull
        ResponseFull   = $res.ResponseFull
        RequestDetails = $res.RequestDetails
    }
}

# ===============================================================================================================================
