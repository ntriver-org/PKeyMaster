<#
.SYNOPSIS
    WinForms graphical user interface for the PKeyMaster suite.

.DESCRIPTION
    Tabbed WinForms front-end for the PKeyMaster tools:
    key validation, IID/CID retrieval, PKeyConfig export, and key scanning.

    Long-running tools run via background PowerShell pipelines to keep the UI responsive.

.NOTES
    Compatible with PowerShell 3.0 (.NET Framework 4.0) and later.
    The launcher dot-sources this file and supplies Version.
    Requires the full PKeyMaster file layout with all BIN\Scripts\ files and
    supporting libraries in place.
    Requires Libs\Common.psm1 for shared helper functions.
#>
[CmdletBinding()]
param()

# ===============================================================================================================================
# Initialization & setup
# ===============================================================================================================================

$Script:GuiScriptRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
if (-not $Script:GuiScriptRoot) { $Script:GuiScriptRoot = "." }
$Script:ApplicationRoot = Split-Path -Parent $Script:GuiScriptRoot
$BaseUrl = 'https://ntriver.org'
$GitUrl = 'https://github.com/ntriver-org/PKeyMaster'

Import-Module "$Script:GuiScriptRoot\Libs\Common.psm1"

Add-Type -AssemblyName System.Windows.Forms | Out-Null
Add-Type -AssemblyName System.Drawing | Out-Null

function Get-HostValue {
    param(
        [string]$Name,
        [object]$DefaultValue
    )

    try {
        $variable = Get-Variable -Name $Name -ErrorAction SilentlyContinue
        if ($variable -and $null -ne $variable.Value -and ([string]$variable.Value).Trim() -ne '') {
            return $variable.Value
        }
    }
    catch { }

    return $DefaultValue
}

# ===============================================================================================================================

function Initialize-WinForms {
    try {
        $TB = $(if ($PSEdition -eq 'Core') { [System.Reflection.Emit.AssemblyBuilder]::DefineDynamicAssembly((Get-Random), 1) } else { [AppDomain]::CurrentDomain.DefineDynamicAssembly((Get-Random), 1) }).DefineDynamicModule((Get-Random)).DefineType((Get-Random))

        [void]$TB.DefinePInvokeMethod('SetProcessDPIAware', 'user32.dll', 22, 1, [bool], @(), 1, 4).SetImplementationFlags(128)
        [void]$TB.DefinePInvokeMethod('ShowWindow', 'user32.dll', 22, 1, [bool], @([IntPtr], [int]), 1, 4).SetImplementationFlags(128)
        [void]$TB.DefinePInvokeMethod('SetThreadExecutionState', 'kernel32.dll', 22, 1, [int], @([int]), 1, 4).SetImplementationFlags(128)

        $Script:NativeUiMethods = $TB.CreateType()
        [void]$Script:NativeUiMethods::SetProcessDPIAware()
    }
    catch { }

    [System.Windows.Forms.Application]::EnableVisualStyles()
    try {
        [System.Windows.Forms.Application]::SetCompatibleTextRenderingDefault($false)
    }
    catch { }
}

# ===============================================================================================================================

function Add-OutputLines {
    param(
        $Box,
        [string[]]$Lines,
        [string]$PendingText = 'Checking, please wait...'
    )

    if ($null -eq $Box -or $null -eq $Lines -or $Lines.Count -eq 0) {
        return
    }

    if ($PendingText -and $Box.Text -eq $PendingText) {
        $Box.Clear()
    }

    try {
        foreach ($line in $Lines) {
            # Prepend a newline for every line except the very first one
            if ($Box.TextLength -gt 0) {
                $Box.AppendText([Environment]::NewLine)
            }

            $currentColor = $Box.ForeColor
            $currentBackColor = $Box.BackColor

            if ($line -match '\[c:') {
                $colorMatches = [regex]::Matches($line, '\[c:(?<f>[^:\]]+):(?<b>[^:\]]+)\]')
                $lastIndex = 0

                foreach ($m in $colorMatches) {
                    $chunk = $line.Substring($lastIndex, $m.Index - $lastIndex)
                    if ($chunk.Length -gt 0) {
                        $start = $Box.TextLength
                        $Box.AppendText($chunk)
                        $Box.Select($start, $Box.TextLength - $start)
                        $Box.SelectionColor = $currentColor
                        $Box.SelectionBackColor = $currentBackColor
                    }

                    # Set new colors for subsequent text
                    $f = $m.Groups['f'].Value
                    $b = $m.Groups['b'].Value
                    if ($f -ne '-') {
                        try {
                            if ($f -match '^#([0-9a-fA-F]{3}|[0-9a-fA-F]{6})$') {
                                $currentColor = [System.Drawing.ColorTranslator]::FromHtml($f)
                            }
                            elseif (-not $f.StartsWith('#')) {
                                $parsed = [System.Drawing.Color]::FromName($f)
                                if ($parsed.IsKnownColor) { $currentColor = $parsed }
                            }
                        }
                        catch { }
                    }
                    if ($b -ne '-') {
                        try {
                            if ($b -match '^#([0-9a-fA-F]{3}|[0-9a-fA-F]{6})$') {
                                $currentBackColor = [System.Drawing.ColorTranslator]::FromHtml($b)
                            }
                            elseif (-not $b.StartsWith('#')) {
                                $parsed = [System.Drawing.Color]::FromName($b)
                                if ($parsed.IsKnownColor) { $currentBackColor = $parsed }
                            }
                        }
                        catch { }
                    }

                    $lastIndex = $m.Index + $m.Length
                }

                $line = $line.Substring($lastIndex)
            }

            if ($line.Length -gt 0) {
                $start = $Box.TextLength
                $Box.AppendText($line)
                $Box.Select($start, $Box.TextLength - $start)
                $Box.SelectionColor = $currentColor
                $Box.SelectionBackColor = $currentBackColor
            }

            # Clear selection to avoid highlighting and ensure correct scrolling
            $Box.Select($Box.TextLength, 0)
        }

        $Box.SelectionStart = $Box.TextLength
        $Box.ScrollToCaret()
    }
    catch { }
}

# ===============================================================================================================================
# Main GUI entry point
# ===============================================================================================================================

function Show-PKeyMasterGui {
    $applicationVersion = [string](Get-HostValue -Name 'Version' -DefaultValue '')
    $homePageUrl = [string]$BaseUrl
    $repositoryUrl = [string]$GitUrl
    $windowTitle = 'PKeyMaster'
    if ($applicationVersion) {
        $windowTitle = "$windowTitle $applicationVersion"
    }
    $browsePlaceholder = 'Click to browse...'
    $Script:CreatedBatchFiles = New-Object 'System.Collections.Generic.List[string]'
    $Script:TaskRunspaces = @{}
    $Script:ActiveTaskScopes = @{}
    $Script:InitializedIntroBoxes = @{}
    $Script:RunningTasks = New-Object 'System.Collections.Generic.List[object]'
    $Script:BatchState = @{ ActiveCount = 0 }
    $Script:UiState = @{ IsClosing = $false }
    $Script:WarmupPipeline = $null
    $Script:WarmupAsyncResult = $null

    $setSleepPrevention = {
        param([bool]$Enable)

        if ($Script:NativeUiMethods) {
            try {
                # ES_CONTINUOUS (0x80000000) keeps execution state active until cleared.
                # ES_SYSTEM_REQUIRED (0x00000001) prevents the computer from sleeping (monitor may still turn off).
                $executionState = if ($Enable) { 0x80000001 } else { 0x80000000 }
                [void]$Script:NativeUiMethods::SetThreadExecutionState($executionState)
            }
            catch { }
        }
    }

    $dpiScale = 1.0
    try {
        $graphics = [System.Drawing.Graphics]::FromHwnd([IntPtr]::Zero)
        $dpiScale = [double]$graphics.DpiX / 96.0
        $graphics.Dispose()
    }
    catch { }
    if ($dpiScale -lt 1.0) { $dpiScale = 1.0 }

    function Get-ScaledDpi([double]$value) {
        return [int][Math]::Round($value * $dpiScale)
    }

    function Resolve-ToolScriptPath {
        param([string]$ScriptName)

        $scriptPath = Join-Path $Script:GuiScriptRoot $ScriptName
        if (Test-Path -LiteralPath $scriptPath) {
            return $scriptPath
        }

        return $null
    }

    # ===============================================================================================================================

    function Resolve-BinaryPath {
        param([string]$FileName)

        $binaryPath = Join-Path $Script:ApplicationRoot $FileName
        if (Test-Path -LiteralPath $binaryPath) {
            return $binaryPath
        }

        return $null
    }

    # ===============================================================================================================================

    function Get-DefaultConfigRoot {
        $configRoot = Join-Path $Script:ApplicationRoot 'PKeyConfigs'
        if (Test-Path -LiteralPath $configRoot) {
            return $configRoot
        }

        return $Script:GuiScriptRoot
    }

    # ===============================================================================================================================

    function Show-ErrorMessage {
        param([object]$ErrorObject)

        $message = if ($ErrorObject -and $ErrorObject.Exception) {
            $ErrorObject.Exception.Message
        }
        else {
            [string]$ErrorObject
        }

        if (-not $message) {
            $message = 'An unexpected error occurred.'
        }

        [System.Windows.Forms.MessageBox]::Show(
            $message,
            'Error',
            [System.Windows.Forms.MessageBoxButtons]::OK,
            [System.Windows.Forms.MessageBoxIcon]::Error
        ) | Out-Null
    }

    # ===============================================================================================================================

    function Invoke-UiAction {
        param([scriptblock]$Action)

        try {
            & $Action
        }
        catch {
            Show-ErrorMessage -ErrorObject $_
        }
    }

    # ===============================================================================================================================

    function Confirm-ActivationSlotUse {
        param([string]$Action)

        $result = [System.Windows.Forms.MessageBox]::Show(
            "$Action consumes an activation slot.`n`nContinue anyway?",
            'PKeyMaster',
            [System.Windows.Forms.MessageBoxButtons]::YesNo,
            [System.Windows.Forms.MessageBoxIcon]::Warning
        )

        return ($result -eq [System.Windows.Forms.DialogResult]::Yes)
    }

    # ===============================================================================================================================

    function Show-OwnedDialog {
        param(
            $Dialog,
            $OwnerWindow = $null
        )

        if (-not $Dialog) {
            return [System.Windows.Forms.DialogResult]::Cancel
        }

        if ($OwnerWindow -and $OwnerWindow.IsHandleCreated) {
            return $Dialog.ShowDialog($OwnerWindow)
        }

        return $Dialog.ShowDialog()
    }

    # ===============================================================================================================================

    function Select-FolderDialog {
        param(
            [string]$Title = 'Select Folder',
            [string]$InitialDirectory = '',
            $OwnerWindow = $null
        )

        $dialog = New-Object System.Windows.Forms.OpenFileDialog
        $dialog.Title = $Title
        if ($InitialDirectory -and (Test-Path -LiteralPath $InitialDirectory)) {
            $dialog.InitialDirectory = $InitialDirectory
        }
        $dialog.ValidateNames = $false
        $dialog.CheckFileExists = $false
        $dialog.CheckPathExists = $true
        $dialog.FileName = 'Select Folder'
        $dialog.Filter = 'All files (*.*)|*.*'

        if ((Show-OwnedDialog -Dialog $dialog -OwnerWindow $OwnerWindow) -eq [System.Windows.Forms.DialogResult]::OK) {
            $selectedPath = if (Test-Path -LiteralPath $dialog.FileName -PathType Container) {
                $dialog.FileName
            }
            else {
                [System.IO.Path]::GetDirectoryName($dialog.FileName)
            }

            if ($selectedPath -and (Test-Path -LiteralPath $selectedPath)) {
                return [System.IO.Path]::GetFullPath($selectedPath)
            }
        }

        return $null
    }

    # ===============================================================================================================================

    function Test-SelectedPathText {
        param([string]$PathText)

        $trimmedPath = if ($PathText) { $PathText.Trim() } else { '' }
        return [bool]($trimmedPath -and $trimmedPath -ne $browsePlaceholder)
    }

    # ===============================================================================================================================
    # Background task runner & persistent runspace
    # ===============================================================================================================================

    function Get-TaskRunspace {
        param([object]$ScopeKey = $keyCheckerOutputBox)

        if ([object]::ReferenceEquals($ScopeKey, $keyCheckerOutputBox) -and $Script:WarmupPipeline -and $Script:WarmupAsyncResult) {
            if (-not $Script:WarmupAsyncResult.IsCompleted) {
                if (-not $Script:WarmupAsyncResult.AsyncWaitHandle.WaitOne(3000)) {
                    try { $Script:WarmupPipeline.Stop() } catch { }
                }
            }
            try { [void]$Script:WarmupPipeline.EndInvoke($Script:WarmupAsyncResult) } catch { }
            try { $Script:WarmupPipeline.Dispose() } catch { }
            $Script:WarmupPipeline = $null
            $Script:WarmupAsyncResult = $null
        }

        $rs = $Script:TaskRunspaces[$ScopeKey]
        if ($null -eq $rs -or $rs.RunspaceStateInfo.State -ne [System.Management.Automation.Runspaces.RunspaceState]::Opened) {
            if ($rs) {
                try { $rs.Dispose() } catch { }
            }
            $rs = [System.Management.Automation.Runspaces.RunspaceFactory]::CreateRunspace()
            $rs.Open()
            $rs.SessionStateProxy.SetVariable('IsGuiRunspace', $true)
            $Script:TaskRunspaces[$ScopeKey] = $rs
        }
        return $rs
    }

    function Start-WarmupTask {
        if ($Script:WarmupPipeline -or $Script:TaskRunspaces.ContainsKey($keyCheckerOutputBox)) { return }

        $Script:WarmupPipeline = [PowerShell]::Create()
        $Script:WarmupPipeline.Runspace = Get-TaskRunspace $keyCheckerOutputBox

        $initScript = @"
# Warm up KeyChecker to pre-compile scriptblocks and preload modules, PidGenX DLL, and caches into the runspace
`$kc = Join-Path '$($Script:GuiScriptRoot -replace "'", "''")' 'KeyChecker.ps1'
if (Test-Path -LiteralPath `$kc) {
    try {
        & `$kc -ProductKey 'VK7JG-NPHTM-C97JM-9MPGT-3V66T' | Out-Null
        & `$kc -ProductKey 'XCYBK-2B3KV-G8T8F-WXJM7-WCTYT' | Out-Null
    } catch { }
}
"@
        [void]$Script:WarmupPipeline.AddScript($initScript)
        $Script:WarmupAsyncResult = $Script:WarmupPipeline.BeginInvoke()
    }

    function Test-IsBatchTask {
        param([hashtable]$Arguments)

        if (-not $Arguments) { return $false }

        return [bool](
            $Arguments['KeyFile'] -or
            $Arguments['IidFile'] -or
            (Test-SelectedPathText -PathText $Arguments['Folder'])
        )
    }

    function Start-ToolTask {
        param(
            [string]$ScriptName,
            [hashtable]$Arguments,
            $OutputBox,
            [object[]]$ControlsToDisable,
            [scriptblock]$Completed,
            [switch]$CollectObjects,
            $CancelButton = $null,
            [string]$PendingText = ''
        )

        if ($Script:UiState.IsClosing) {
            return
        }

        if ($OutputBox -and $Script:ActiveTaskScopes.ContainsKey($OutputBox)) {
            Show-ErrorMessage -ErrorObject 'Another operation is already running. Please wait for it to finish.'
            return
        }

        $toolScriptPath = Resolve-ToolScriptPath -ScriptName $ScriptName
        if (-not $toolScriptPath) {
            Show-ErrorMessage -ErrorObject "Script not found: $ScriptName"
            return
        }

        if ($null -eq $Arguments) {
            $Arguments = @{}
        }

        $isBatchTask = Test-IsBatchTask -Arguments $Arguments
        if ($CancelButton -and -not $isBatchTask) {
            $CancelButton = $null
        }
        $sleepPrevention = $setSleepPrevention
        $batchState = $Script:BatchState
        $uiState = $Script:UiState
        $runningTasks = $Script:RunningTasks
        $activeTaskScopes = $Script:ActiveTaskScopes
        $initializedIntroBoxes = $Script:InitializedIntroBoxes
        $updateClearButton = ${function:Update-ClearTabButtonState}
        $origCancelText = if ($CancelButton) { $CancelButton.Text } else { $null }

        $setControlsEnabled = {
            param([bool]$Enabled)

            foreach ($control in @($ControlsToDisable)) {
                if ($control) {
                    $control.Enabled = $Enabled
                }
            }
        }.GetNewClosure()

        $controlsDisabled = $false
        $scopeRegistered = $false
        $batchIncremented = $false
        $powerShellPipeline = $null
        $pollTimer = $null
        $taskEntry = $null

        try {
            & $setControlsEnabled $false
            $controlsDisabled = $true
            if ($OutputBox) {
                $activeTaskScopes[$OutputBox] = $true
                $initializedIntroBoxes[$OutputBox] = $true
                $scopeRegistered = $true
                $OutputBox.Clear()
            }
            if ($updateClearButton) {
                & $updateClearButton
            }

            $taskRunspace = Get-TaskRunspace $(if ($OutputBox) { $OutputBox } else { 'Default' })
            $powerShellPipeline = [PowerShell]::Create()
            $powerShellPipeline.Runspace = $taskRunspace
            $textQueue = [System.Collections.Queue]::Synchronized((New-Object System.Collections.Queue))
            $objectQueue = [System.Collections.Queue]::Synchronized((New-Object System.Collections.Queue))

            $runner = {
                param($ToolScriptPath, $ToolArguments, $TextQueue, $ObjectQueue, $ShouldCollectObjects)

                if ($ShouldCollectObjects) {
                    & $ToolScriptPath @ToolArguments 2>&1 | ForEach-Object {
                        $outputItem = $_
                        $baseObject = if ($outputItem -is [System.Management.Automation.PSObject] -and $null -ne $outputItem.psobject.BaseObject) {
                            $outputItem.psobject.BaseObject
                        }
                        else {
                            $outputItem
                        }

                        if ($baseObject -is [string] -or $outputItem -is [System.Management.Automation.ErrorRecord]) {
                            $TextQueue.Enqueue([string]$outputItem)
                        }
                        elseif ($null -ne $outputItem) {
                            $ObjectQueue.Enqueue($outputItem)
                        }
                    }
                }
                else {
                    & $ToolScriptPath @ToolArguments 2>&1 | Out-String -Stream | ForEach-Object {
                        $TextQueue.Enqueue($_)
                    }
                }
            }

            [void]$powerShellPipeline.AddScript($runner.ToString())
            [void]$powerShellPipeline.AddArgument($toolScriptPath)
            [void]$powerShellPipeline.AddArgument($Arguments)
            [void]$powerShellPipeline.AddArgument($textQueue)
            [void]$powerShellPipeline.AddArgument($objectQueue)
            [void]$powerShellPipeline.AddArgument([bool]$CollectObjects)

            $asyncResult = $powerShellPipeline.BeginInvoke()
            $cancelState = @{ Cancelled = $false }
            if ($CancelButton) {
                $CancelButton.Text = 'Cancel'
                $CancelButton.Enabled = $true
                $CancelButton.Tag = {
                    if (-not $cancelState.Cancelled) {
                        $cancelState.Cancelled = $true
                        $CancelButton.Enabled = $false
                        [void]$powerShellPipeline.BeginStop($null, $null)
                    }
                }.GetNewClosure()
            }
            if ($isBatchTask) {
                # Prevent computer from sleeping while any batch operation is active
                $batchState.ActiveCount++
                $batchIncremented = $true
                if ($batchState.ActiveCount -eq 1) {
                    & $sleepPrevention $true
                }
            }
            $errorState = @{ Index = 0 }
            $taskSucceeded = $false
            $resultObjects = New-Object 'System.Collections.Generic.List[object]'

            $addLines = ${function:Add-OutputLines}
            $appendOutput = {
                param([string[]]$Lines)
                & $addLines -Box $OutputBox -Lines $Lines -PendingText $PendingText
            }.GetNewClosure()

            $pollTimer = New-Object System.Windows.Forms.Timer
            $pollTimer.Interval = 100
            $taskEntry = @{
                Pipeline = $powerShellPipeline
                Timer    = $pollTimer
            }
            $pollTimer.Add_Tick({
                    if ($uiState.IsClosing) {
                        $pollTimer.Stop()
                        $pollTimer.Dispose()
                        if ($taskEntry) {
                            [void]$runningTasks.Remove($taskEntry)
                        }
                        return
                    }

                    $queuedText = New-Object 'System.Collections.Generic.List[string]'
                    while ($textQueue.Count -gt 0 -and $queuedText.Count -lt 200) {
                        [void]$queuedText.Add([string]$textQueue.Dequeue())
                    }
                    & $appendOutput $queuedText.ToArray()

                    while ($objectQueue.Count -gt 0) {
                        [void]$resultObjects.Add($objectQueue.Dequeue())
                    }

                    $queuedErrors = New-Object 'System.Collections.Generic.List[string]'
                    while ($errorState.Index -lt $powerShellPipeline.Streams.Error.Count -and $queuedErrors.Count -lt 200) {
                        [void]$queuedErrors.Add($powerShellPipeline.Streams.Error[$errorState.Index].ToString())
                        $errorState.Index++
                    }
                    & $appendOutput $queuedErrors.ToArray()

                    $isComplete = (
                        $asyncResult.IsCompleted -and
                        $textQueue.Count -eq 0 -and
                        $objectQueue.Count -eq 0 -and
                        $errorState.Index -ge $powerShellPipeline.Streams.Error.Count
                    )

                    if ($isComplete) {
                        $pollTimer.Stop()
                        $pollTimer.Dispose()

                        try {
                            [void]$powerShellPipeline.EndInvoke($asyncResult)
                            $taskSucceeded = $true
                        }
                        catch {
                            if ($cancelState.Cancelled -or $_.Exception.InnerException -is [System.Management.Automation.PipelineStoppedException]) {
                                & $appendOutput @('', '[c:White:DarkRed]The operation was canceled by the user.')
                            }
                            else {
                                $message = if ($_.Exception.InnerException) {
                                    $_.Exception.InnerException.Message
                                }
                                else {
                                    $_.Exception.Message
                                }
                                if ($message -like '*pipeline is already running*') {
                                    $message = 'Another operation is already running. Please wait for it to finish.'
                                }
                                & $appendOutput @("[c:White:DarkRed]$message")
                            }
                        }
                        finally {
                            if ($taskEntry) {
                                [void]$runningTasks.Remove($taskEntry)
                            }
                            if ($isBatchTask) {
                                $batchState.ActiveCount = [Math]::Max(0, $batchState.ActiveCount - 1)
                                if ($batchState.ActiveCount -eq 0) {
                                    # Restore default computer sleep behavior
                                    & $sleepPrevention $false
                                }
                            }

                            $powerShellPipeline.Dispose()

                            if ($CancelButton) {
                                $CancelButton.Tag = $null
                                $CancelButton.Text = $origCancelText
                            }

                            if ($OutputBox -and $PendingText -and $OutputBox.Text -eq $PendingText) {
                                $OutputBox.Clear()
                            }

                            if ($OutputBox -and $OutputBox.TextLength -gt 0 -and -not $OutputBox.Text.EndsWith("`n")) {
                                $OutputBox.AppendText([Environment]::NewLine)
                                $OutputBox.ScrollToCaret()
                            }

                            & $setControlsEnabled $true
                            if ($OutputBox) {
                                $activeTaskScopes.Remove($OutputBox)
                            }
                            if ($updateClearButton) {
                                & $updateClearButton
                            }

                            if ($Completed) {
                                if ($CollectObjects) {
                                    if ($taskSucceeded) {
                                        & $Completed $resultObjects.ToArray()
                                    }
                                    else {
                                        & $Completed @()
                                    }
                                }
                                else {
                                    & $Completed
                                }
                            }
                        }
                    }
                }.GetNewClosure())
            [void]$runningTasks.Add($taskEntry)
            if ($OutputBox -and $PendingText) {
                $OutputBox.Text = $PendingText
            }
            $pollTimer.Start()
        }
        catch {
            if ($taskEntry) {
                [void]$runningTasks.Remove($taskEntry)
            }
            if ($pollTimer) {
                try { $pollTimer.Stop() } catch { }
                try { $pollTimer.Dispose() } catch { }
            }
            if ($powerShellPipeline) {
                try { $powerShellPipeline.Stop() } catch { }
                try { $powerShellPipeline.Dispose() } catch { }
            }
            if ($batchIncremented) {
                $batchState.ActiveCount = [Math]::Max(0, $batchState.ActiveCount - 1)
                if ($batchState.ActiveCount -eq 0) {
                    & $sleepPrevention $false
                }
            }
            if ($CancelButton) {
                $CancelButton.Tag = $null
                $CancelButton.Text = $origCancelText
            }
            if ($controlsDisabled) {
                & $setControlsEnabled $true
                if (-not $activeTaskScopes.ContainsKey($iidCidOutputBox)) {
                    Update-DepositCidState
                }
            }
            if ($scopeRegistered -and $OutputBox) {
                $activeTaskScopes.Remove($OutputBox)
            }
            if ($updateClearButton) {
                & $updateClearButton
            }
            throw
        }
    }

    # ===============================================================================================================================
    # UI factory helpers
    # ===============================================================================================================================

    function New-Size {
        param(
            [int]$Width,
            [int]$Height
        )

        return New-Object System.Drawing.Size($Width, $Height)
    }

    # ===============================================================================================================================

    function New-Point {
        param(
            [int]$X,
            [int]$Y
        )

        return New-Object System.Drawing.Point($X, $Y)
    }

    # ===============================================================================================================================

    function New-Padding {
        param(
            [int]$Left,
            [int]$Top,
            [int]$Right,
            [int]$Bottom
        )

        return New-Object System.Windows.Forms.Padding($Left, $Top, $Right, $Bottom)
    }

    # ===============================================================================================================================

    function New-UiFont {
        param(
            [string[]]$FontNames,
            [float]$Size,
            [System.Drawing.FontStyle]$Style = [System.Drawing.FontStyle]::Regular
        )

        foreach ($fontName in $FontNames) {
            try {
                $fontFamily = New-Object System.Drawing.FontFamily($fontName)
                if ($fontFamily.Name -eq $fontName) {
                    return New-Object System.Drawing.Font($fontName, $Size, $Style)
                }
            }
            catch { }
        }

        return New-Object System.Drawing.Font('Microsoft Sans Serif', $Size, $Style)
    }

    # ===============================================================================================================================

    function New-WinFormsControl {
        param(
            [string]$TypeName,
            [hashtable]$Properties
        )

        $control = New-Object "System.Windows.Forms.$TypeName"
        if ($Properties) {
            foreach ($propertyName in $Properties.Keys) {
                $control.$propertyName = $Properties[$propertyName]
            }
        }

        return $control
    }

    # ===============================================================================================================================

    function Add-ControlTooltip {
        param(
            $Control,
            [string]$Text
        )

        if (-not $Text) {
            return
        }

        $mainToolTip.SetToolTip($Control, $Text)
    }

    # ===============================================================================================================================
    # Form control constructors
    # ===============================================================================================================================

    function New-FormLabel {
        param(
            [string]$Text,
            [string]$TextAlign = 'MiddleRight'
        )

        return New-WinFormsControl -TypeName 'Label' -Properties @{
            Text      = $Text
            AutoSize  = $false
            Font      = $uiFont
            TextAlign = $TextAlign
        }
    }

    # ===============================================================================================================================

    function New-FormButton {
        param(
            [string]$Text,
            [string]$Tooltip = '',
            [int]$Width = 114,
            [int]$Height = 26
        )

        $button = New-WinFormsControl -TypeName 'Button' -Properties @{
            Text      = $Text
            Font      = $uiFont
            FlatStyle = 'System'
            Enabled   = $true
            Size      = New-Size -Width $Width -Height $Height
        }
        Add-ControlTooltip -Control $button -Text $Tooltip

        return $button
    }

    # ===============================================================================================================================

    function New-FormCheckBox {
        param(
            [string]$Text,
            [string]$Tooltip = '',
            [bool]$AutoSize = $true
        )

        $checkBox = New-WinFormsControl -TypeName 'CheckBox' -Properties @{
            Text         = $Text
            AutoSize     = $AutoSize
            AutoEllipsis = $true
            Font         = $uiFont
            FlatStyle    = 'System'
            TextAlign    = 'MiddleLeft'
        }
        Add-ControlTooltip -Control $checkBox -Text $Tooltip

        return $checkBox
    }

    # ===============================================================================================================================

    function New-FormTextBox {
        param(
            [bool]$ReadOnly = $false,
            [string]$Tooltip = '',
            [string]$Placeholder = '',
            [bool]$UseMonospaceFont = $false
        )

        $selectedFont = if ($UseMonospaceFont) { $inputFont } else { $uiFont }
        $textBox = New-WinFormsControl -TypeName 'TextBox' -Properties @{
            ReadOnly = $ReadOnly
            Font     = $selectedFont
        }

        if ($Placeholder) {
            $textBox.Text = $Placeholder
            $textBox.BackColor = [System.Drawing.SystemColors]::Window
            $textBox.Cursor = [System.Windows.Forms.Cursors]::Hand
        }

        Add-ControlTooltip -Control $textBox -Text $Tooltip
        return $textBox
    }

    # ===============================================================================================================================

    function New-FormComboBox {
        param(
            [string]$DisplayMember = 'Label',
            [string]$Tooltip = ''
        )

        $comboBox = New-WinFormsControl -TypeName 'ComboBox' -Properties @{
            Font           = $uiFont
            DropDownStyle  = 'DropDownList'
            DisplayMember  = $DisplayMember
            FlatStyle      = 'Standard'
            IntegralHeight = $false
        }
        Add-ControlTooltip -Control $comboBox -Text $Tooltip

        return $comboBox
    }

    # ===============================================================================================================================

    function New-FormPanel {
        param([int]$Height = 0)

        $dockStyle = if ($Height) { 'Top' } else { 'Fill' }
        $panel = New-WinFormsControl -TypeName 'Panel' -Properties @{
            BackColor = $mainWindow.BackColor
            Dock      = $dockStyle
        }

        if ($Height) {
            $panel.Height = $Height
        }
        else {
            $panel.Padding = New-Padding -Left $uiPadding -Top 0 -Right $uiPadding -Bottom $uiPadding
        }

        return $panel
    }

    # ===============================================================================================================================

    function New-OutputBox {
        return New-WinFormsControl -TypeName 'RichTextBox' -Properties @{
            Multiline   = $true
            ScrollBars  = 'Both'
            Dock        = 'Fill'
            Font        = $outputFont
            ReadOnly    = $true
            WordWrap    = $false
            BorderStyle = 'FixedSingle'
            BackColor   = [System.Drawing.Color]::FromArgb(1, 36, 86)
            ForeColor   = [System.Drawing.Color]::White
        }
    }

    # ===============================================================================================================================

    function New-UrlLinkLabel {
        param([string]$Url)

        $linkLabel = New-WinFormsControl -TypeName 'LinkLabel' -Properties @{
            Text      = $Url
            AutoSize  = $true
            TextAlign = 'MiddleCenter'
            Font      = $uiFont
            Anchor    = 'Top'
        }
        [void]$linkLabel.Links.Add(0, $Url.Length, $Url)
        $linkLabel.Add_LinkClicked({
                try {
                    Start-Process ([string]$_.Link.LinkData)
                }
                catch { }
            }.GetNewClosure())

        return $linkLabel
    }

    # ===============================================================================================================================
    # Layout measurement utilities
    # ===============================================================================================================================

    function Get-TextWidth {
        param([string]$Text)

        return [int]([System.Windows.Forms.TextRenderer]::MeasureText($Text, $uiFont).Width)
    }

    # ===============================================================================================================================

    function Get-MaxTextWidth {
        param(
            [object[]]$Controls,
            [int]$Minimum = 0,
            [int]$Extra = 0
        )

        $maxWidth = $Minimum
        foreach ($control in @($Controls)) {
            if ($control) {
                $measuredWidth = (Get-TextWidth -Text ([string]$control.Text)) + $Extra
                if ($measuredWidth -gt $maxWidth) {
                    $maxWidth = $measuredWidth
                }
            }
        }

        return $maxWidth
    }

    # ===============================================================================================================================

    function Get-ActionWidth {
        param([object[]]$Controls)

        return (Get-MaxTextWidth -Controls $Controls -Minimum $minimumActionWidth -Extra (Get-ScaledDpi 28))
    }

    # ===============================================================================================================================

    function Set-LabeledControlBounds {
        param(
            $Label,
            $Control,
            [int]$Top,
            [int]$LabelWidth,
            [int]$ControlLeft,
            [int]$ControlWidth
        )

        $Label.SetBounds($uiPadding, $Top, $LabelWidth, $controlHeight)
        $Control.SetBounds($ControlLeft, $Top, $ControlWidth, $controlHeight)
    }

    # ===============================================================================================================================

    function Set-CheckboxRowBounds {
        param(
            [object[]]$CheckBoxes,
            [int]$Left,
            [int]$Top,
            [int]$Width,
            [int]$Gap = 2
        )

        $items = @()
        foreach ($checkBox in @($CheckBoxes)) {
            if ($checkBox) {
                $items += $checkBox
            }
        }

        if ($items.Count -eq 0) {
            return
        }

        $preferredWidths = @()
        $totalPreferredWidth = 0
        foreach ($checkBox in $items) {
            $preferredWidth = [Math]::Max((Get-ScaledDpi 36), $checkBox.PreferredSize.Width)
            $preferredWidths += $preferredWidth
            $totalPreferredWidth += $preferredWidth
        }

        if (($totalPreferredWidth + ($Gap * ([Math]::Max(0, $items.Count - 1)))) -gt $Width) {
            $Gap = 0
            $scale = [double]$Width / [double]([Math]::Max(1, $totalPreferredWidth))
        }
        else {
            $scale = 1.0
        }

        $currentLeft = $Left
        for ($index = 0; $index -lt $items.Count; $index++) {
            if ($scale -lt 1.0) {
                $checkBoxWidth = [int][Math]::Floor($preferredWidths[$index] * $scale)
            }
            else {
                $checkBoxWidth = $preferredWidths[$index]
            }

            if ($index -eq ($items.Count - 1)) {
                $checkBoxWidth = ($Left + $Width) - $currentLeft
            }
            if ($checkBoxWidth -lt 1) {
                $checkBoxWidth = 1
            }

            $items[$index].SetBounds($currentLeft, $Top, $checkBoxWidth, $controlHeight)
            $currentLeft += ($checkBoxWidth + $Gap)
        }
    }

    # ===============================================================================================================================

    function Get-CurrentLayoutWidth {
        $layoutWidth = 0

        try {
            if ($mainTabControl -and $mainTabControl.DisplayRectangle.Width -gt 0) {
                $layoutWidth = $mainTabControl.DisplayRectangle.Width
            }
        }
        catch { }

        if ($layoutWidth -le 0) {
            try {
                if ($mainTabControl -and $mainTabControl.ClientSize.Width -gt 0) {
                    $layoutWidth = $mainTabControl.ClientSize.Width
                }
            }
            catch { }
        }

        if ($layoutWidth -le 0) {
            $layoutWidth = $mainWindow.ClientSize.Width
        }

        return [Math]::Max(1, $layoutWidth)
    }

    # ===============================================================================================================================

    function Register-OutputLinks {
        param($OutputBox)

        if (-not $OutputBox) {
            return
        }

        $OutputBox.DetectUrls = $true
        $OutputBox.Add_LinkClicked({
                try {
                    $uri = $null
                    if ([System.Uri]::TryCreate($_.LinkText, [System.UriKind]::Absolute, [ref]$uri) -and ($uri.Scheme -eq 'http' -or $uri.Scheme -eq 'https')) {
                        Start-Process -FilePath $uri.AbsoluteUri
                    }
                }
                catch {
                    Show-ErrorMessage -ErrorObject $_
                }
            })
    }

    # ===============================================================================================================================

    function Set-IntroText {
        param(
            $OutputBox,
            [string]$Text
        )

        $Script:InitializedIntroBoxes[$OutputBox] = $true
        $OutputBox.Clear()
        Add-OutputLines -Box $OutputBox -Lines ($Text -split "`r?`n")

        $searchIndex = 0
        while ($true) {
            $urlStartIndex = $OutputBox.Text.IndexOf('http', $searchIndex)
            if ($urlStartIndex -eq -1) { break }
            
            $urlEndIndex = $OutputBox.Text.IndexOfAny([char[]]@("`r", "`n", ' ', "`t"), $urlStartIndex)
            if ($urlEndIndex -eq -1) { $urlEndIndex = $OutputBox.Text.Length }
            
            $OutputBox.Select($urlStartIndex, $urlEndIndex - $urlStartIndex)
            $OutputBox.SelectionBackColor = [System.Drawing.ColorTranslator]::FromHtml('#01162C')
            
            $searchIndex = $urlEndIndex
        }
        $OutputBox.Select(0, 0)
        $OutputBox.ScrollToCaret()
    }

    # ===============================================================================================================================

    function Restore-IntroText {
        param($TargetOutputBox = $null)

        $restoreBox = {
            param($Box, [string]$Text)
            if (-not $TargetOutputBox -or [object]::ReferenceEquals($TargetOutputBox, $Box)) {
                Set-IntroText -OutputBox $Box -Text $Text
            }
        }

        $keyCheckerText = "[c:White:#2B6CB0] Key Checker `r`n" +
        "`r`n [c:Gainsboro:-]Validates Microsoft keys (Windows, Office, VS, etc.) from Windows 95 era to present.`r`n" +
        "`r`n[c:White:#2B6CB0] Available options: " +
        "`r`n  [c:White:-]Certification [c:Gainsboro:-]- Checks the key certification status via SLCertifyProduct API." +
        "`r`n  [c:White:-]Activation    [c:Gainsboro:-]- Activates the key via SLActivateProduct API (consumes activation slot)." +
        "`r`n  [c:White:-]MAK Count     [c:Gainsboro:-]- Checks the remaining MAK activation count via Batch API." +
        "`r`n  [c:White:-]Redeem Status [c:Gainsboro:-]- Checks the status of a redeem key via the OLSC API." +
        "`r`n  [c:White:-]CID           [c:Gainsboro:-]- Retrieves the CID via Visual/Batch API (consumes activation slot)." +
        "`r`n  [c:White:-]Logs          [c:Gainsboro:-]- Saves the results to the Desktop.`r`n" +
        "`r`n [c:Gainsboro:-]Enter a key (e.g., [c:#B2E8AD:-]NJCF7-PW8QT-3324D-688JX-2YV66[c:Gainsboro:-]) and click Check.`r`n" +
        "`r`n [c:Gainsboro:-]For more information: $repositoryUrl`r`n"
        & $restoreBox $keyCheckerOutputBox $keyCheckerText

        $iidCidText = "[c:White:#2B6CB0] IID/CID Retrieval & Deposit `r`n" +
        "`r`n[c:White:#2B6CB0] Upper Section: Manual CID Retrieval " +
        "`r`n  [c:Gainsboro:-]Retrieves the CID via VisualApi, with BatchApi fallback." +
        "`r`n  [c:Gainsboro:-]Enter a 50, 54, or 63-digit IID, or select an IID file." +
        "`r`n  [c:Gainsboro:-]Example: [c:#B2E8AD:-]442875505090948411270215934376216135091582729253066826014283446`r`n" +
        "`r`n[c:White:#2B6CB0] Lower Section: Installed Product Activation " +
        "`r`n  [c:White:-]1. [c:Gainsboro:-]Click 'Get IID/CID...' to scan for products." +
        "`r`n  [c:White:-]2. [c:Gainsboro:-]Select a product from the list." +
        "`r`n  [c:White:-]3. [c:Gainsboro:-]Click 'Deposit CID' to activate it.`r`n" +
        "`r`n [c:White:-]Logs: [c:Gainsboro:-]Saves API payloads to the Desktop.`r`n"
        & $restoreBox $iidCidOutputBox $iidCidText

        $idCheckerText = "[c:White:#2B6CB0] ID Checker `r`n" +
        "`r`n [c:Gainsboro:-]Decodes ID strings to reveal product licensing details.`r`n" +
        "`r`n[c:White:#2B6CB0] Available options: " +
        "`r`n  [c:White:-]ActConfig ID        [c:Gainsboro:-]- Decodes ActConfig ID." +
        "`r`n  [c:White:-]Activation ID       [c:Gainsboro:-]- Looks up Activation ID in PKeyConfigs with Store API fallback." +
        "`r`n  [c:White:-]Part Number         [c:Gainsboro:-]- Looks up Part Number in PKeyConfigs with Store API fallback." +
        "`r`n  [c:White:-]Installation ID     [c:Gainsboro:-]- Decodes 50, 54, 59, or 63-digit Installation ID (IID)." +
        "`r`n  [c:White:-]Label ID            [c:Gainsboro:-]- Decodes Label ID." +
        "`r`n  [c:White:-]Product ID          [c:Gainsboro:-]- Decodes 20-digit Product ID (PID)." +
        "`r`n  [c:White:-]Extended Product ID [c:Gainsboro:-]- Decodes Extended Product ID (EPID).`r`n" +
        "`r`n [c:Gainsboro:-]Enter an ID above and click the corresponding button." +
        "`r`n [c:Gainsboro:-]Example (Product ID): [c:#B2E8AD:-]00389-20000-00001-AA747`r`n"
        & $restoreBox $idCheckerOutputBox $idCheckerText

        $readerText = "[c:White:#2B6CB0] PKeyConfig Reader `r`n" +
        "`r`n [c:Gainsboro:-]Extracts metadata from .xrm-ms, .xml, and .xrm catalogs.`r`n" +
        "`r`n[c:White:#2B6CB0] Features: " +
        "`r`n  [c:White:-]Batch Export     [c:Gainsboro:-]- Processes files or directories." +
        "`r`n  [c:White:-]CSV Output       [c:Gainsboro:-]- Generates product spreadsheets." +
        "`r`n  [c:White:-]Merged CSV       [c:Gainsboro:-]- Combines catalogs into a single spreadsheet (folders only)." +
        "`r`n  [c:White:-]Recursive Search [c:Gainsboro:-]- Finds catalogs in subfolders.`r`n" +
        "`r`n [c:Gainsboro:-]Select a source path and click Export CSV or Export Merged CSV to begin.`r`n"
        & $restoreBox $readerOutputBox $readerText

        $scanKeysText = "[c:White:#2B6CB0] Key Scanner `r`n" +
        "`r`n [c:Gainsboro:-]Scans files or the system for license metadata.`r`n" +
        "`r`n[c:White:#2B6CB0] Available Scanner Actions: " +
        "`r`n  [c:White:-]Scan Files     [c:Gainsboro:-]- Searches for 5x5 keys, SPP trusted stores (TS), and DPID blobs." +
        "`r`n  [c:White:-]Installed Keys [c:Gainsboro:-]- Extracts keys from the trusted store." +
        "`r`n  [c:White:-]System Files   [c:Gainsboro:-]- Scans known Windows/Office files (saves logs & CSV)." +
        "`r`n  [c:White:-]Registry       [c:Gainsboro:-]- Scans for DPID blobs of Microsoft products." +
        "`r`n  [c:White:-]BIOS/UEFI MSDM [c:Gainsboro:-]- Reads the OEM keys from the firmware.`r`n"
        & $restoreBox $scanKeysOutputBox $scanKeysText
    }

    # ===============================================================================================================================

    function New-ProfileItem {
        param(
            [string]$Label,
            [string]$Mode,
            [string]$Path
        )

        return [pscustomobject]@{
            Label = $Label
            Mode  = $Mode
            Path  = $Path
        }
    }

    # ===============================================================================================================================

    function Get-ProfileItems {
        param([string]$CustomProfilePath = '')

        $items = New-Object System.Collections.ArrayList
        [void]$items.Add((New-ProfileItem -Label 'Automatic detection' -Mode 'Automatic' -Path ''))

        $customLabel = if ($CustomProfilePath) {
            "Custom ... ($([System.IO.Path]::GetFileName($CustomProfilePath)))"
        }
        else {
            'Custom ...'
        }
        [void]$items.Add((New-ProfileItem -Label $customLabel -Mode 'Custom' -Path $CustomProfilePath))

        $systemDirectory = if (Test-Path "$env:SystemRoot\Sysnative\reg.exe") {
            "$env:SystemRoot\Sysnative"
        }
        else {
            "$env:SystemRoot\System32"
        }

        $sppConfig = "$systemDirectory\spp\tokens\pkeyconfig\pkeyconfig.xrm-ms"
        $licensingConfig = "$systemDirectory\licensing\pkeyconfig\pkeyconfig.xrm-ms"
        $systemConfig = if (Test-Path -LiteralPath $sppConfig) {
            $sppConfig
        }
        elseif (Test-Path -LiteralPath $licensingConfig) {
            $licensingConfig
        }
        else {
            ''
        }

        if ($systemConfig) {
            [void]$items.Add((New-ProfileItem -Label 'System' -Mode 'System' -Path $systemConfig))
        }

        [void]$items.Add((New-ProfileItem -Label 'Automatic detection (5x5 keys)' -Mode 'PidGenX' -Path ''))
        [void]$items.Add((New-ProfileItem -Label 'Pre-98 (Windows 95 - NT 4.0 - Office 95-97 - etc)' -Mode 'Pre-98' -Path ''))

        $configsMap = Get-PKeyConfigsMap
        if ($configsMap) {
            foreach ($entry in $configsMap) {
                try {
                    if ($entry.Path -and $entry.Path.Trim() -and $entry.Profile -and $entry.Profile.Trim()) {
                        $relativePath = $entry.Path.TrimStart('\')
                        $configPath = Join-Path $Script:ApplicationRoot ("PKeyConfigs\" + $relativePath)
                        [void]$items.Add((New-ProfileItem -Label $entry.Profile.Trim() -Mode 'Catalog' -Path $configPath))
                    }
                }
                catch { }
            }
        }

        return $items.ToArray()
    }

    # ===============================================================================================================================

    function Update-ProfileList {
        param(
            [string]$TargetMode = 'Automatic',
            [string]$TargetPath = ''
        )

        $profileState['IsReloading'] = $true
        $profileComboBox.BeginUpdate()

        try {
            $profileComboBox.Items.Clear()
            $profiles = Get-ProfileItems -CustomProfilePath $profileState['CustomPath']
            $maxDropDownWidth = 0
            foreach ($profileItem in $profiles) {
                if ($profileItem) {
                    [void]$profileComboBox.Items.Add($profileItem)
                    $itemWidth = [int]([System.Windows.Forms.TextRenderer]::MeasureText([string]$profileItem.Label, $profileComboBox.Font).Width)
                    if ($itemWidth -gt $maxDropDownWidth) { $maxDropDownWidth = $itemWidth }
                }
            }
            $profileState['DropDownWidth'] = $maxDropDownWidth + [System.Windows.Forms.SystemInformation]::VerticalScrollBarWidth + (Get-ScaledDpi 12)

            $selectedIndex = 0
            for ($index = 0; $index -lt $profileComboBox.Items.Count; $index++) {
                $item = $profileComboBox.Items[$index]
                $isMatch = switch ($TargetMode) {
                    'Custom' { ($item.Mode -eq 'Custom') }
                    'Automatic' { ($item.Mode -eq 'Automatic') }
                    'System' { ($item.Mode -eq 'System') }
                    default { ($item.Mode -eq $TargetMode -and $item.Path -eq $TargetPath) }
                }

                if ($isMatch) {
                    $selectedIndex = $index
                    break
                }
            }

            if ($selectedIndex -lt 0 -or $selectedIndex -ge $profileComboBox.Items.Count) {
                $selectedIndex = 0
            }
            if ($profileComboBox.Items.Count -gt 0) {
                $profileComboBox.SelectedIndex = $selectedIndex
            }
        }
        finally {
            $profileComboBox.EndUpdate()
            $profileState['IsReloading'] = $false
        }

        Update-Layout
    }

    # ===============================================================================================================================

    function Update-DepositCidState {
        $selectedProduct = $installedProductsComboBox.SelectedItem
        $confirmationId = if ($selectedProduct) {
            [string]$selectedProduct.CID
        }
        else {
            ''
        }

        $installedProductState['ConfirmationId'] = $confirmationId
        $depositCidButton.Enabled = ($confirmationId -and (($confirmationId -replace '[^0-9]', '') -match '^[0-9]{48}$'))
    }

    # ===============================================================================================================================

    function Set-InstalledProducts {
        param($Products)

        $installedProductsComboBox.BeginUpdate()
        try {
            $installedProductsComboBox.Items.Clear()
            foreach ($product in @($Products)) {
                if ($null -ne $product) {
                    [void]$installedProductsComboBox.Items.Add($product)
                }
            }
        }
        finally {
            $installedProductsComboBox.EndUpdate()
        }

        if ($installedProductsComboBox.Items.Count -gt 0) {
            $installedProductsComboBox.SelectedIndex = 0
        }
        else {
            $installedProductState['ConfirmationId'] = ''
        }

        Update-DepositCidState
    }

    # ===============================================================================================================================
    # UI constants
    # ===============================================================================================================================

    $uiFont = New-UiFont -FontNames @('Segoe UI', 'Tahoma') -Size 10.25
    $inputFont = New-UiFont -FontNames @('Consolas', 'Lucida Console', 'Courier New') -Size 10.25
    $outputFont = New-UiFont -FontNames @('Consolas', 'Lucida Console', 'Courier New') -Size 11
    $titleFont = New-UiFont -FontNames @('Segoe UI', 'Tahoma') -Size 18 -Style ([System.Drawing.FontStyle]::Bold)

    $uiPadding = Get-ScaledDpi 11
    $labelGap = Get-ScaledDpi 6
    $actionGap = Get-ScaledDpi 8
    $controlHeight = Get-ScaledDpi 26
    $rowGap = Get-ScaledDpi 6
    $rowStep = $controlHeight + $rowGap
    $minimumInputWidth = Get-ScaledDpi 130
    $minimumActionWidth = Get-ScaledDpi 114

    $defaultKeyFilter = '*.ini,*.txt,*.xml,*.exe,*.dll'
    $defaultTsFilter = '*.dat,*.C7483456-A289-439d-8115-601632D005A0'
    $defaultDpidFilter = '*.reg,*.bin'

    # ===============================================================================================================================
    # Main window & tab control
    # ===============================================================================================================================

    $mainWindow = New-Object System.Windows.Forms.Form
    $mainWindow.Text = $windowTitle
    $mainWindow.StartPosition = 'CenterScreen'
    $mainWindow.Size = New-Size -Width (Get-ScaledDpi 768) -Height (Get-ScaledDpi 755)
    $mainWindow.MinimumSize = New-Size -Width (Get-ScaledDpi 715) -Height (Get-ScaledDpi 550)
    $mainWindow.Font = $uiFont
    $mainWindow.KeyPreview = $true
    $mainWindow.BackColor = [System.Drawing.SystemColors]::Control
    $mainWindow.AutoScaleMode = 'None'
    $mainWindow.SuspendLayout()

    $screen = [System.Windows.Forms.Screen]::PrimaryScreen
    if ($screen -and $screen.WorkingArea.Height -gt 0) {
        if ($mainWindow.Height -gt $screen.WorkingArea.Height) {
            $targetHeight = [Math]::Min($screen.WorkingArea.Height, [Math]::Max((Get-ScaledDpi 530), [int]($screen.WorkingArea.Height * 0.95)))
            if ($targetHeight -lt $mainWindow.MinimumSize.Height) {
                $mainWindow.MinimumSize = New-Size -Width $mainWindow.MinimumSize.Width -Height $targetHeight
            }
            $mainWindow.Height = $targetHeight
        }
        if ($mainWindow.Width -gt $screen.WorkingArea.Width) {
            $targetWidth = [Math]::Min($screen.WorkingArea.Width, [Math]::Max((Get-ScaledDpi 660), [int]($screen.WorkingArea.Width * 0.95)))
            if ($targetWidth -lt $mainWindow.MinimumSize.Width) {
                $mainWindow.MinimumSize = New-Size -Width $targetWidth -Height $mainWindow.MinimumSize.Height
            }
            $mainWindow.Width = $targetWidth
        }
    }

    $applicationIconPath = Resolve-BinaryPath -FileName 'icon.ico'
    if ($applicationIconPath) {
        try {
            $mainWindow.Icon = New-Object System.Drawing.Icon($applicationIconPath)
        }
        catch { }
    }

    $mainToolTip = New-Object System.Windows.Forms.ToolTip
    $mainToolTip.AutoPopDelay = 12000
    $mainToolTip.InitialDelay = 250
    $mainToolTip.ReshowDelay = 150
    $mainToolTip.ShowAlways = $true

    $mainTabControl = New-WinFormsControl -TypeName 'TabControl' -Properties @{
        Dock       = 'Fill'
        Appearance = 'FlatButtons'
        SizeMode   = 'Fixed'
        ItemSize   = New-Size -Width 0 -Height 1
        TabStop    = $false
    }

    $keyCheckerTabPage = New-WinFormsControl -TypeName 'TabPage' -Properties @{
        Text      = 'Key Checker'
        BackColor = $mainWindow.BackColor
    }
    $idCheckerTabPage = New-WinFormsControl -TypeName 'TabPage' -Properties @{
        Text      = 'ID Checker'
        BackColor = $mainWindow.BackColor
    }
    $iidCidTabPage = New-WinFormsControl -TypeName 'TabPage' -Properties @{
        Text      = 'CID Tool'
        BackColor = $mainWindow.BackColor
    }
    $readerTabPage = New-WinFormsControl -TypeName 'TabPage' -Properties @{
        Text      = 'PKeyConfig Reader'
        BackColor = $mainWindow.BackColor
    }
    $scanKeysTabPage = New-WinFormsControl -TypeName 'TabPage' -Properties @{
        Text      = 'Key Scanner'
        BackColor = $mainWindow.BackColor
    }
    $aboutTabPage = New-WinFormsControl -TypeName 'TabPage' -Properties @{
        Text      = 'About'
        BackColor = $mainWindow.BackColor
    }
    $mainTabControl.TabPages.AddRange(@($keyCheckerTabPage, $idCheckerTabPage, $iidCidTabPage, $readerTabPage, $scanKeysTabPage, $aboutTabPage))

    $topNavPanel = New-WinFormsControl -TypeName 'Panel' -Properties @{
        Dock    = 'Top'
        Height  = (Get-ScaledDpi 32)
        Padding = New-Padding -Left 0 -Top 0 -Right (Get-ScaledDpi 6) -Bottom (Get-ScaledDpi 2)
    }

    $tabStripPanel = New-WinFormsControl -TypeName 'FlowLayoutPanel' -Properties @{
        Dock         = 'Left'
        WrapContents = $false
        AutoSize     = $true
        Padding      = New-Padding -Left (Get-ScaledDpi 6) -Top 0 -Right (Get-ScaledDpi 6) -Bottom 0
    }
    $rightNavPanel = New-WinFormsControl -TypeName 'FlowLayoutPanel' -Properties @{
        Dock         = 'Right'
        WrapContents = $false
        AutoSize     = $true
        Padding      = New-Padding -Left 0 -Top 0 -Right 0 -Bottom 0
    }
    $navButtonHeight = Get-ScaledDpi 30
    $navIconFont = New-UiFont -FontNames @('Segoe UI', 'Tahoma') -Size 13
    $clearTabButton = New-FormButton -Text ([string][char]0x21BB) -Tooltip 'Clear output and reset the active tab to its default state.' -Width $navButtonHeight -Height $navButtonHeight
    $clearTabButton.Font = $navIconFont
    $clearTabButton.Margin = New-Padding -Left 0 -Top 0 -Right (Get-ScaledDpi 4) -Bottom 0
    $clearTabButton.TabStop = $false

    $tabButtons = New-Object 'System.Collections.Generic.List[System.Windows.Forms.RadioButton]'
    $aboutTabButton = $null
    for ($tabIndex = 0; $tabIndex -lt $mainTabControl.TabPages.Count; $tabIndex++) {
        $tabPage = $mainTabControl.TabPages[$tabIndex]
        $isAboutTab = ($tabPage -eq $aboutTabPage)
        $tabButtonWidth = if ($isAboutTab) { $navButtonHeight } else { [Math]::Max((Get-ScaledDpi 88), ((Get-TextWidth -Text $tabPage.Text) + (Get-ScaledDpi 22))) }
        $tabButtonText = if ($isAboutTab) { [string][char]0x24D8 } else { $tabPage.Text }
        $tabRightMargin = if ($isAboutTab) { 0 } else { Get-ScaledDpi 2 }
        $tabButton = New-WinFormsControl -TypeName 'RadioButton' -Properties @{
            Text       = $tabButtonText
            Appearance = 'Button'
            AutoCheck  = $false
            FlatStyle  = 'System'
            TextAlign  = 'MiddleCenter'
            Size       = New-Size -Width $tabButtonWidth -Height $navButtonHeight
            Margin     = New-Padding -Left 0 -Top 0 -Right $tabRightMargin -Bottom 0
            TabStop    = $false
            Checked    = ($tabIndex -eq 0)
        }
        $selectedTabIndex = $tabIndex
        $tabButton.Add_Click({
                $mainTabControl.SelectedIndex = $selectedTabIndex
            }.GetNewClosure())
        $tabButtons.Add($tabButton)
        if ($isAboutTab) {
            $tabButton.Font = $navIconFont
            Add-ControlTooltip -Control $tabButton -Text 'About PKeyMaster'
            $aboutTabButton = $tabButton
        }
        else {
            $tabStripPanel.Controls.Add($tabButton)
        }
    }

    $rightNavPanel.Controls.AddRange(@($clearTabButton, $aboutTabButton))
    $topNavPanel.Controls.AddRange(@($tabStripPanel, $rightNavPanel))

    $keyCheckerTopPanel = New-FormPanel -Height (Get-ScaledDpi 144)
    $keyLabel = New-FormLabel -Text 'Key(s)'
    $keyTextBox = New-FormTextBox -Tooltip 'Enter a Microsoft product key, or paste multiple keys from clipboard.' -UseMonospaceFont $true
    $keyTextBox.Multiline = $true
    $keyTextBox.AcceptsReturn = $false
    $keyTextBox.WordWrap = $false
    $keyTextBox.MaxLength = [int]::MaxValue
    $keyFileLabel = New-FormLabel -Text 'Key File'
    $keyFileTextBox = New-FormTextBox -ReadOnly $true -Tooltip 'Select a file that contains one or more product keys.' -Placeholder $browsePlaceholder
    $profileLabel = New-FormLabel -Text 'Profile'
    $profileComboBox = New-FormComboBox -DisplayMember 'Label' -Tooltip 'Select a PKeyConfig profile to use for validating the key.'
    $certificationCheckBox = New-FormCheckBox -Text 'Certification' -Tooltip 'Checks the key certification status via SLCertifyProduct API (does not consume activation slot). Works with Windows Vista / Office 2010 and later keys.' -AutoSize $false
    $activationCheckBox = New-FormCheckBox -Text 'Activation' -Tooltip 'Activates the key via SLActivateProduct API (consumes activation slot). Works with Windows Vista / Office 2010 and later keys.' -AutoSize $false
    $makCountCheckBox = New-FormCheckBox -Text 'MAK Count' -Tooltip 'Checks the remaining MAK activation count via Batch API. Works with Windows Vista / Office 2010 and later Volume:MAK keys. The MAK count does not guarantee a key is valid for activation. Check the certification status to verify.' -AutoSize $false
    $redeemStatusCheckBox = New-FormCheckBox -Text 'Redeem Status' -Tooltip 'Checks the status of a redeem key via the OLSC API.' -AutoSize $false
    $confirmationIdCheckBox = New-FormCheckBox -Text 'CID' -Tooltip 'Retrieves the CID via Visual/Batch API (consumes activation slot). Works with Windows Vista / Office 2010 and later keys.' -AutoSize $false
    $keyLogsCheckBox = New-FormCheckBox -Text 'Logs' -Tooltip 'Saves the result files and the request and response logs to the PKeyMaster-Logs folder on the Desktop.' -AutoSize $false
    $checkKeyButton = New-FormButton -Text 'Check' -Tooltip 'Checks the key using the selected profile and options.'
    $keyCheckerTopPanel.Controls.AddRange(@($keyLabel, $keyTextBox, $keyFileLabel, $keyFileTextBox, $profileLabel, $profileComboBox, $certificationCheckBox, $activationCheckBox, $makCountCheckBox, $redeemStatusCheckBox, $confirmationIdCheckBox, $keyLogsCheckBox, $checkKeyButton))

    $keyCheckerBottomPanel = New-FormPanel
    $keyCheckerOutputBox = New-OutputBox
    $keyCheckerBottomPanel.Controls.Add($keyCheckerOutputBox)
    $keyCheckerTabPage.Controls.AddRange(@($keyCheckerBottomPanel, $keyCheckerTopPanel))
    $keyCheckerTopPanel.TabIndex = 0
    $keyCheckerBottomPanel.TabIndex = 1

    $iidCidTopPanel = New-FormPanel -Height (Get-ScaledDpi 189)
    $installationIdLabel = New-FormLabel -Text 'IID(s)'
    $installationIdTextBox = New-FormTextBox -Tooltip 'Enter a 50, 54, or 63-digit Installation ID, or paste multiple IIDs from clipboard.' -UseMonospaceFont $true
    $installationIdTextBox.Multiline = $true
    $installationIdTextBox.AcceptsReturn = $false
    $installationIdTextBox.WordWrap = $false
    $installationIdTextBox.MaxLength = [int]::MaxValue
    $installationIdFileLabel = New-FormLabel -Text 'IID File'
    $installationIdFileTextBox = New-FormTextBox -ReadOnly $true -Tooltip 'Select a text file that contains one or more 50, 54, or 63-digit Installation IDs.' -Placeholder $browsePlaceholder
    $manualCidLogsCheckBox = New-FormCheckBox -Text 'CID Logs' -Tooltip 'Saves the result files and the request and response logs to the PKeyMaster-Logs folder on the Desktop.' -AutoSize $false
    $installedProductLogsCheckBox = New-FormCheckBox -Text 'CID Logs' -Tooltip 'Saves the result files and the request and response logs to the PKeyMaster-Logs folder on the Desktop.' -AutoSize $false
    $getCidButton = New-FormButton -Text 'Get CID' -Tooltip 'Retrieves the Confirmation ID using the Microsoft VisualApi, fallbacks to BatchApi. This consumes an activation slot. Works with all kinds of CID supported Windows and Office products.'
    $iidCidSeparator = New-WinFormsControl -TypeName 'Label' -Properties @{ AutoSize = $false; BorderStyle = 'Fixed3D' }
    $installedProductListLabel = New-FormLabel -Text 'List'
    $installedProductsComboBox = New-FormComboBox -DisplayMember 'DisplayName' -Tooltip 'Shows installed, unactivated Windows and Office products where the installed key supports phone (CID) activation.'
    $populateInstalledProductsButton = New-FormButton -Text 'Get IID/CID of Unactivated Products' -Tooltip 'Retrieves the IID/CID of installed, unactivated Windows and Office products where the installed keys support phone (CID) activation. This consumes an activation slot.' -Width (Get-ScaledDpi 264)
    $depositCidButton = New-FormButton -Text 'Deposit CID' -Tooltip 'Deposits the current Confirmation ID into the selected installed Windows or Office product.'
    $depositCidButton.Enabled = $false
    $iidCidTopPanel.Controls.AddRange(@($installationIdLabel, $installationIdTextBox, $installationIdFileLabel, $installationIdFileTextBox, $manualCidLogsCheckBox, $getCidButton, $iidCidSeparator, $installedProductListLabel, $installedProductsComboBox, $installedProductLogsCheckBox, $populateInstalledProductsButton, $depositCidButton))

    $iidCidBottomPanel = New-FormPanel
    $iidCidOutputBox = New-OutputBox
    $iidCidBottomPanel.Controls.Add($iidCidOutputBox)
    $iidCidTabPage.Controls.AddRange(@($iidCidBottomPanel, $iidCidTopPanel))
    $iidCidTopPanel.TabIndex = 0
    $iidCidBottomPanel.TabIndex = 1

    $idCheckerTopPanel = New-FormPanel -Height (Get-ScaledDpi 176)
    $idCheckerIdLabel = New-FormLabel -Text 'ID'
    $idCheckerIdTextBox = New-FormTextBox -Tooltip 'Enter or paste an ID string (Label ID, Product ID, Extended PID, ActConfig ID, Activation ID, Part Number, or Installation ID).' -UseMonospaceFont $true
    $checkLabelIdButton = New-FormButton -Text 'Check Label ID' -Tooltip 'Checks a Label ID string.'
    $checkProductIdButton = New-FormButton -Text 'Check Product ID' -Tooltip 'Checks a Product ID string (Windows 95, Office 95, and all newer versions).'
    $checkExtendedProductIdButton = New-FormButton -Text 'Check Extended Product ID' -Tooltip 'Checks an Extended Product ID string.'
    $checkActConfigIdButton = New-FormButton -Text 'Check ActConfig ID' -Tooltip 'Checks an ActConfig ID string (Windows Vista, Office 2010, and all newer versions).'
    $checkActivationIdButton = New-FormButton -Text 'Check Activation ID' -Tooltip 'Looks up an Activation ID GUID in PKeyConfigs with Store API fallback (Windows Vista, Office 2010, and all newer versions).'
    $checkPartNumberButton = New-FormButton -Text 'Check Part Number' -Tooltip 'Looks up a product part number in PKeyConfigs with Store API fallback (Windows Vista, Office 2010, and all newer versions).'
    $checkInstallationIdButton = New-FormButton -Text 'Check Installation ID' -Tooltip 'Checks a 50, 54, 59, or 63-digit Installation ID (PKey2005/2009, Windows XP/Server 2003, Plus! DME, Office XP/2003/2007/Accounting).'
    $idCheckerSeparator = New-WinFormsControl -TypeName 'Label' -Properties @{ AutoSize = $false; BorderStyle = 'Fixed3D' }
    $idCheckerTopPanel.Controls.AddRange(@(
            $idCheckerIdLabel, $idCheckerIdTextBox,
            $checkActConfigIdButton, $checkActivationIdButton, $checkPartNumberButton, $checkInstallationIdButton,
            $checkLabelIdButton, $checkProductIdButton, $checkExtendedProductIdButton,
            $idCheckerSeparator
        ))

    $idCheckerBottomPanel = New-FormPanel
    $idCheckerOutputBox = New-OutputBox
    $idCheckerBottomPanel.Controls.Add($idCheckerOutputBox)
    $idCheckerTabPage.Controls.AddRange(@($idCheckerBottomPanel, $idCheckerTopPanel))
    $idCheckerTopPanel.TabIndex = 0
    $idCheckerBottomPanel.TabIndex = 1

    $readerTopPanel = New-FormPanel -Height (Get-ScaledDpi 112)
    $readerFileLabel = New-FormLabel -Text 'File'
    $readerFileTextBox = New-FormTextBox -ReadOnly $true -Tooltip 'Select a PKeyConfig file (.xrm-ms, .xml, or .xrm) to export as CSV.' -Placeholder $browsePlaceholder
    $readerFolderLabel = New-FormLabel -Text 'Folder'
    $readerFolderTextBox = New-FormTextBox -ReadOnly $true -Tooltip 'Select a folder containing PKeyConfig files to export as CSV.' -Placeholder $browsePlaceholder
    $readerRecurseCheckBox = New-FormCheckBox -Text 'Recurse' -Tooltip 'When checked, searches subfolders recursively for PKeyConfig files.' -AutoSize $false
    $readerRecurseCheckBox.Checked = $true
    $exportMergedCsvButton = New-FormButton -Text 'Export Merged CSV' -Tooltip 'Exports all PKeyConfig files found in the selected folder into a single merged CSV under the PKeyMaster-Logs folder on the Desktop.'
    $exportCsvButton = New-FormButton -Text 'Export CSV' -Tooltip 'Exports the selected PKeyConfig files to CSV format under the PKeyMaster-Logs folder on the Desktop.'
    $readerTopPanel.Controls.AddRange(@($readerFileLabel, $readerFileTextBox, $readerFolderLabel, $readerFolderTextBox, $readerRecurseCheckBox, $exportMergedCsvButton, $exportCsvButton))

    $readerBottomPanel = New-FormPanel
    $readerOutputBox = New-OutputBox
    $readerBottomPanel.Controls.Add($readerOutputBox)
    $readerTabPage.Controls.AddRange(@($readerBottomPanel, $readerTopPanel))
    $readerTopPanel.TabIndex = 0
    $readerBottomPanel.TabIndex = 1

    $scanKeysTopPanel = New-FormPanel -Height (Get-ScaledDpi 176)
    $scanFileLabel = New-FormLabel -Text 'File'
    $scanFileTextBox = New-FormTextBox -ReadOnly $true -Tooltip 'Select a file to scan for product keys or Digital Product IDs.' -Placeholder $browsePlaceholder
    $scanFolderLabel = New-FormLabel -Text 'Folder'
    $scanFolderTextBox = New-FormTextBox -ReadOnly $true -Tooltip 'Select a folder to scan for product keys or Digital Product IDs.' -Placeholder $browsePlaceholder
    $scanFilterLabel = New-FormLabel -Text 'Filter'
    $scanFilterTextBox = New-FormTextBox -Tooltip 'Comma-separated list of wildcard file patterns to include when scanning a folder. Clear to scan all files.'
    $scanFilterTextBox.Text = $defaultKeyFilter
    $scanFilterTextBox.BackColor = [System.Drawing.SystemColors]::Window
    $scanRecurseCheckBox = New-FormCheckBox -Text 'Recurse' -Tooltip 'When checked, searches subfolders recursively.' -AutoSize $false
    $scanKeyCheckBox = New-FormCheckBox -Text 'Key' -Tooltip 'Scans files for product keys.' -AutoSize $false
    $scanKeyCheckBox.Checked = $true
    $scanTsCheckBox = New-FormCheckBox -Text 'TS' -Tooltip 'Scans files for product keys in SPP trusted stores (e.g. data.dat).' -AutoSize $false
    $scanDpidCheckBox = New-FormCheckBox -Text 'DPID' -Tooltip 'Scans files for Digital Product ID (DPID) blobs.' -AutoSize $false
    $scanLogsCheckBox = New-FormCheckBox -Text 'Logs' -Tooltip 'Saves the scan results to log files on the Desktop.' -AutoSize $false
    $scanButton = New-FormButton -Text 'Scan' -Tooltip 'Scans the selected file or folder for product keys or Digital Product IDs.'
    $scanKeysSeparator = New-WinFormsControl -TypeName 'Label' -Properties @{ AutoSize = $false; BorderStyle = 'Fixed3D' }
    $scanInstalledKeysButton = New-FormButton -Text 'Get Installed Windows/Office Keys' -Tooltip 'Retrieves the installed Windows and Office product keys from the trusted store.' -Width (Get-ScaledDpi 210)
    $scanSystemFilesButton = New-FormButton -Text 'Get Windows/Office Keys From System Files' -Tooltip 'Scans known live Windows and Office system files for product keys and saves logs to the Desktop.' -Width (Get-ScaledDpi 210)
    $scanWindowsOfficeRegistryButton = New-FormButton -Text 'Get Windows/Office Keys From Registry' -Tooltip 'Extracts the Windows and Office (MSI version) product keys from the registry Digital Product ID blobs.' -Width (Get-ScaledDpi 210)
    $scanOtherRegistryButton = New-FormButton -Text 'Get Other Product Keys From Registry' -Tooltip 'Scans the registry for product keys from other Microsoft products.' -Width (Get-ScaledDpi 210)
    $scanMsdmButton = New-FormButton -Text 'Get MSDM (BIOS/UEFI) Key' -Tooltip 'Reads the OEM product key embedded in the BIOS/UEFI MSDM table.' -Width (Get-ScaledDpi 210)
    $scanKeysTopPanel.Controls.AddRange(@($scanFileLabel, $scanFileTextBox, $scanFolderLabel, $scanFolderTextBox, $scanFilterLabel, $scanFilterTextBox, $scanRecurseCheckBox, $scanKeyCheckBox, $scanTsCheckBox, $scanDpidCheckBox, $scanLogsCheckBox, $scanButton, $scanKeysSeparator, $scanInstalledKeysButton, $scanSystemFilesButton, $scanWindowsOfficeRegistryButton, $scanOtherRegistryButton, $scanMsdmButton))

    $scanKeysBottomPanel = New-FormPanel
    $scanKeysOutputBox = New-OutputBox
    $scanKeysBottomPanel.Controls.Add($scanKeysOutputBox)
    $scanKeysTabPage.Controls.AddRange(@($scanKeysBottomPanel, $scanKeysTopPanel))
    $scanKeysTopPanel.TabIndex = 0
    $scanKeysBottomPanel.TabIndex = 1

    $aboutLayout = New-WinFormsControl -TypeName 'TableLayoutPanel' -Properties @{
        Dock        = 'Fill'
        ColumnCount = 3
        RowCount    = 7
    }
    [void]$aboutLayout.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle([System.Windows.Forms.SizeType]::Percent, 50)))
    [void]$aboutLayout.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle([System.Windows.Forms.SizeType]::AutoSize)))
    [void]$aboutLayout.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle([System.Windows.Forms.SizeType]::Percent, 50)))
    [void]$aboutLayout.RowStyles.Add((New-Object System.Windows.Forms.RowStyle([System.Windows.Forms.SizeType]::Percent, 50)))
    [void]$aboutLayout.RowStyles.Add((New-Object System.Windows.Forms.RowStyle([System.Windows.Forms.SizeType]::AutoSize)))
    [void]$aboutLayout.RowStyles.Add((New-Object System.Windows.Forms.RowStyle([System.Windows.Forms.SizeType]::AutoSize)))
    [void]$aboutLayout.RowStyles.Add((New-Object System.Windows.Forms.RowStyle([System.Windows.Forms.SizeType]::AutoSize)))
    [void]$aboutLayout.RowStyles.Add((New-Object System.Windows.Forms.RowStyle([System.Windows.Forms.SizeType]::AutoSize)))
    [void]$aboutLayout.RowStyles.Add((New-Object System.Windows.Forms.RowStyle([System.Windows.Forms.SizeType]::AutoSize)))
    [void]$aboutLayout.RowStyles.Add((New-Object System.Windows.Forms.RowStyle([System.Windows.Forms.SizeType]::Percent, 50)))

    $aboutIconBox = New-WinFormsControl -TypeName 'PictureBox' -Properties @{
        SizeMode = 'AutoSize'
        Anchor   = 'Bottom'
        Margin   = New-Padding -Left 0 -Top 0 -Right 0 -Bottom 10
    }
    if ($applicationIconPath) {
        try {
            $largeIcon = New-Object System.Drawing.Icon($applicationIconPath, (Get-ScaledDpi 64), (Get-ScaledDpi 64))
            $aboutIconBox.Image = $largeIcon.ToBitmap()
        }
        catch {
            try {
                $aboutIconBox.Image = [System.Drawing.Icon]::ExtractAssociatedIcon($applicationIconPath).ToBitmap()
            }
            catch { }
        }
    }

    $aboutTitleLabel = New-WinFormsControl -TypeName 'Label' -Properties @{
        Text      = 'PKeyMaster'
        Font      = $titleFont
        AutoSize  = $true
        TextAlign = 'MiddleCenter'
        Anchor    = 'Bottom'
        Margin    = New-Padding -Left 0 -Top 0 -Right 0 -Bottom 5
    }
    $aboutDescriptionLabel = New-WinFormsControl -TypeName 'Label' -Properties @{
        Text      = 'An open-source toolkit for Microsoft product key validation, CID retrieval, and advanced key scanning.'
        Font      = $uiFont
        AutoSize  = $true
        TextAlign = 'MiddleCenter'
        Anchor    = 'Bottom'
        Margin    = New-Padding -Left 0 -Top 0 -Right 0 -Bottom 15
    }
    $repositoryLinkLabel = New-UrlLinkLabel -Url $repositoryUrl
    $homePageLinkLabel = New-UrlLinkLabel -Url $homePageUrl

    $aboutLayout.Controls.Add($aboutIconBox, 1, 1)
    $aboutLayout.Controls.Add($aboutTitleLabel, 1, 2)
    $aboutLayout.Controls.Add($aboutDescriptionLabel, 1, 3)
    $aboutLayout.Controls.Add($repositoryLinkLabel, 1, 4)
    $aboutLayout.Controls.Add($homePageLinkLabel, 1, 5)
    $aboutTabPage.Controls.Add($aboutLayout)

    $mainWindow.Controls.Add($mainTabControl)
    $mainWindow.Controls.Add($topNavPanel)
    $mainWindow.ResumeLayout($false)

    $tabOutputMap = @{
        $keyCheckerTabPage = $keyCheckerOutputBox
        $idCheckerTabPage  = $idCheckerOutputBox
        $iidCidTabPage     = $iidCidOutputBox
        $readerTabPage     = $readerOutputBox
        $scanKeysTabPage   = $scanKeysOutputBox
    }

    function Update-ClearTabButtonState {
        $tab = $mainTabControl.SelectedTab
        $outputBox = if ($tab) { $tabOutputMap[$tab] } else { $null }
        $clearTabButton.Enabled = ($null -ne $outputBox) -and (-not $Script:ActiveTaskScopes.ContainsKey($outputBox))
    }

    function Clear-ActiveTab {
        $tab = $mainTabControl.SelectedTab
        if (-not $tab) { return }
        $outputBox = $tabOutputMap[$tab]
        if (-not $outputBox -or $Script:ActiveTaskScopes.ContainsKey($outputBox)) { return }

        switch ($tab) {
            $keyCheckerTabPage {
                $keyTextBox.Text = ''
                $keyFileTextBox.Text = $browsePlaceholder
                foreach ($cb in @($certificationCheckBox, $activationCheckBox, $makCountCheckBox, $redeemStatusCheckBox, $confirmationIdCheckBox, $keyLogsCheckBox)) {
                    $cb.Checked = $false
                }
                $profileState['CustomPath'] = ''
                $profileState['LastMode'] = 'Automatic'
                $profileState['LastPath'] = ''
                Update-ProfileList -TargetMode 'Automatic'
            }
            $idCheckerTabPage {
                $idCheckerIdTextBox.Text = ''
            }
            $iidCidTabPage {
                $installationIdTextBox.Text = ''
                $installationIdFileTextBox.Text = $browsePlaceholder
                $manualCidLogsCheckBox.Checked = $false
                $installedProductLogsCheckBox.Checked = $false
                Set-InstalledProducts -Products @()
            }
            $readerTabPage {
                $readerFileTextBox.Text = $browsePlaceholder
                $readerFolderTextBox.Text = $browsePlaceholder
                $readerRecurseCheckBox.Checked = $true
            }
            $scanKeysTabPage {
                $scanFileTextBox.Text = $browsePlaceholder
                $scanFolderTextBox.Text = $browsePlaceholder
                $scanRecurseCheckBox.Checked = $false
                $scanKeyCheckBox.Checked = $true
                $scanTsCheckBox.Checked = $false
                $scanDpidCheckBox.Checked = $false
                $scanLogsCheckBox.Checked = $false
                & $updateScanModeUi
            }
        }

        Restore-IntroText -TargetOutputBox $outputBox
    }

    $clearTabButton.Add_Click({
            Invoke-UiAction { Clear-ActiveTab }
        })

    # ===============================================================================================================================
    # Dynamic layout
    # ===============================================================================================================================

    function Update-Layout {
        $layoutWidth = Get-CurrentLayoutWidth

        $keyRow1Top = $uiPadding
        $keyRow2Top = $keyRow1Top + $rowStep
        $keyRow3Top = $keyRow2Top + $rowStep
        $keyRow4Top = $keyRow3Top + $rowStep
        $keyLabelWidth = Get-MaxTextWidth -Controls @($keyLabel, $keyFileLabel, $profileLabel) -Minimum (Get-ScaledDpi 60) -Extra (Get-ScaledDpi 6)
        $checkKeyButtonWidth = Get-ActionWidth -Controls @($checkKeyButton)
        $keyInputLeft = $uiPadding + $keyLabelWidth + $labelGap
        $checkKeyButtonLeft = $layoutWidth - $uiPadding - $checkKeyButtonWidth
        $keyInputWidth = [Math]::Max($minimumInputWidth, ($checkKeyButtonLeft - $keyInputLeft - $actionGap))

        Set-LabeledControlBounds -Label $keyLabel -Control $keyTextBox -Top $keyRow1Top -LabelWidth $keyLabelWidth -ControlLeft $keyInputLeft -ControlWidth $keyInputWidth
        Set-LabeledControlBounds -Label $keyFileLabel -Control $keyFileTextBox -Top $keyRow2Top -LabelWidth $keyLabelWidth -ControlLeft $keyInputLeft -ControlWidth $keyInputWidth
        Set-LabeledControlBounds -Label $profileLabel -Control $profileComboBox -Top $keyRow3Top -LabelWidth $keyLabelWidth -ControlLeft $keyInputLeft -ControlWidth $keyInputWidth
        $checkKeyButton.SetBounds($checkKeyButtonLeft, $keyRow3Top, $checkKeyButtonWidth, $controlHeight)
        Set-CheckboxRowBounds -CheckBoxes @($certificationCheckBox, $activationCheckBox, $makCountCheckBox, $redeemStatusCheckBox, $confirmationIdCheckBox) -Left $keyInputLeft -Top $keyRow4Top -Width $keyInputWidth -Gap 2
        $logsPreferredWidth = [Math]::Min($checkKeyButtonWidth, $keyLogsCheckBox.PreferredSize.Width)
        $logsLeft = $checkKeyButtonLeft + [int][Math]::Round(($checkKeyButtonWidth - $logsPreferredWidth) / 2)
        $keyLogsCheckBox.SetBounds($logsLeft, $keyRow4Top, $logsPreferredWidth, $controlHeight)

        $iidRow1Top = $uiPadding
        $iidRow2Top = $iidRow1Top + $rowStep
        $iidRow3Top = $iidRow2Top + $rowStep
        $iidSeparatorTop = $iidRow3Top + $controlHeight + $actionGap
        $iidRow4Top = $iidSeparatorTop + $uiPadding
        $iidRow5Top = $iidRow4Top + $rowStep
        $iidLabelWidth = Get-MaxTextWidth -Controls @($installationIdLabel, $installationIdFileLabel, $installedProductListLabel) -Minimum (Get-ScaledDpi 60) -Extra (Get-ScaledDpi 6)
        $iidInputLeft = $uiPadding + $iidLabelWidth + $labelGap
        $getCidButtonWidth = Get-ActionWidth -Controls @($getCidButton, $depositCidButton)
        $populateButtonWidth = Get-ActionWidth -Controls @($populateInstalledProductsButton)
        $depositButtonLeft = $layoutWidth - $uiPadding - $getCidButtonWidth
        $populateButtonLeft = $depositButtonLeft - $actionGap - $populateButtonWidth
        $iidInputWidth = [Math]::Max($minimumInputWidth, ($layoutWidth - $uiPadding - $iidInputLeft))

        Set-LabeledControlBounds -Label $installationIdLabel -Control $installationIdTextBox -Top $iidRow1Top -LabelWidth $iidLabelWidth -ControlLeft $iidInputLeft -ControlWidth $iidInputWidth
        Set-LabeledControlBounds -Label $installationIdFileLabel -Control $installationIdFileTextBox -Top $iidRow2Top -LabelWidth $iidLabelWidth -ControlLeft $iidInputLeft -ControlWidth $iidInputWidth
        $manualLogWidth = (Get-TextWidth -Text $manualCidLogsCheckBox.Text) + (Get-ScaledDpi 22)
        $manualCidLogsCheckBox.SetBounds(($depositButtonLeft - $actionGap - $manualLogWidth), $iidRow3Top, $manualLogWidth, $controlHeight)
        $getCidButton.SetBounds($depositButtonLeft, $iidRow3Top, $getCidButtonWidth, $controlHeight)
        $iidCidSeparator.SetBounds($uiPadding, $iidSeparatorTop, ([Math]::Max($minimumInputWidth, ($layoutWidth - ($uiPadding * 2)))), 2)
        Set-LabeledControlBounds -Label $installedProductListLabel -Control $installedProductsComboBox -Top $iidRow4Top -LabelWidth $iidLabelWidth -ControlLeft $iidInputLeft -ControlWidth $iidInputWidth
        $installedLogWidth = (Get-TextWidth -Text $installedProductLogsCheckBox.Text) + (Get-ScaledDpi 22)
        $installedProductLogsCheckBox.SetBounds(($populateButtonLeft - $actionGap - $installedLogWidth), $iidRow5Top, $installedLogWidth, $controlHeight)
        $populateInstalledProductsButton.SetBounds($populateButtonLeft, $iidRow5Top, $populateButtonWidth, $controlHeight)
        $depositCidButton.SetBounds($depositButtonLeft, $iidRow5Top, $getCidButtonWidth, $controlHeight)

        $idCheckerRow1Top = $uiPadding
        $idCheckerRow2Top = $idCheckerRow1Top + $rowStep
        $idCheckerRow3Top = $idCheckerRow2Top + $rowStep
        $idCheckerRow4Top = $idCheckerRow3Top + $rowStep
        $idCheckerRow5Top = $idCheckerRow4Top + $rowStep

        $idCheckerLabelWidth = Get-MaxTextWidth -Controls @($idCheckerIdLabel) -Minimum (Get-ScaledDpi 60) -Extra (Get-ScaledDpi 6)
        $idCheckerInputLeft = $uiPadding + $idCheckerLabelWidth + $labelGap
        $idCheckerInputWidth = [Math]::Max($minimumInputWidth, ($layoutWidth - $uiPadding - $idCheckerInputLeft))

        Set-LabeledControlBounds -Label $idCheckerIdLabel -Control $idCheckerIdTextBox -Top $idCheckerRow1Top -LabelWidth $idCheckerLabelWidth -ControlLeft $idCheckerInputLeft -ControlWidth $idCheckerInputWidth

        $idCheckerSeparatorLeft = $idCheckerInputLeft + [int][Math]::Floor($idCheckerInputWidth / 2) - 1
        $idCheckerCol1Left = $idCheckerInputLeft
        $idCheckerCol1Width = ($idCheckerSeparatorLeft - $actionGap) - $idCheckerCol1Left
        $idCheckerCol2Left = $idCheckerSeparatorLeft + (Get-ScaledDpi 2) + $actionGap
        $idCheckerCol2Width = ($idCheckerInputLeft + $idCheckerInputWidth) - $idCheckerCol2Left

        $idCheckerSeparatorTop = $idCheckerRow2Top
        $idCheckerSeparatorHeight = ($idCheckerRow5Top + $controlHeight) - $idCheckerRow2Top

        $checkActConfigIdButton.SetBounds($idCheckerCol1Left, $idCheckerRow2Top, $idCheckerCol1Width, $controlHeight)
        $checkLabelIdButton.SetBounds($idCheckerCol2Left, $idCheckerRow2Top, $idCheckerCol2Width, $controlHeight)
        $checkActivationIdButton.SetBounds($idCheckerCol1Left, $idCheckerRow3Top, $idCheckerCol1Width, $controlHeight)
        $checkProductIdButton.SetBounds($idCheckerCol2Left, $idCheckerRow3Top, $idCheckerCol2Width, $controlHeight)
        $checkPartNumberButton.SetBounds($idCheckerCol1Left, $idCheckerRow4Top, $idCheckerCol1Width, $controlHeight)
        $checkExtendedProductIdButton.SetBounds($idCheckerCol2Left, $idCheckerRow4Top, $idCheckerCol2Width, $controlHeight)
        $checkInstallationIdButton.SetBounds($idCheckerCol1Left, $idCheckerRow5Top, $idCheckerCol1Width, $controlHeight)
        $idCheckerSeparator.SetBounds($idCheckerSeparatorLeft, $idCheckerSeparatorTop, (Get-ScaledDpi 2), $idCheckerSeparatorHeight)

        $readerRow1Top = $uiPadding
        $readerRow2Top = $readerRow1Top + $rowStep
        $readerRow3Top = $readerRow2Top + $rowStep
        $readerLabelWidth = Get-MaxTextWidth -Controls @($readerFileLabel, $readerFolderLabel) -Minimum (Get-ScaledDpi 60) -Extra (Get-ScaledDpi 6)
        $readerInputLeft = $uiPadding + $readerLabelWidth + $labelGap
        $readerInputWidth = [Math]::Max($minimumInputWidth, ($layoutWidth - $uiPadding - $readerInputLeft))

        Set-LabeledControlBounds -Label $readerFileLabel -Control $readerFileTextBox -Top $readerRow1Top -LabelWidth $readerLabelWidth -ControlLeft $readerInputLeft -ControlWidth $readerInputWidth
        Set-LabeledControlBounds -Label $readerFolderLabel -Control $readerFolderTextBox -Top $readerRow2Top -LabelWidth $readerLabelWidth -ControlLeft $readerInputLeft -ControlWidth $readerInputWidth

        $exportCsvButtonWidth = Get-ActionWidth -Controls @($exportCsvButton)
        $exportMergedCsvButtonWidth = Get-ActionWidth -Controls @($exportMergedCsvButton)
        $exportCsvButtonLeft = $layoutWidth - $uiPadding - $exportCsvButtonWidth
        $exportMergedCsvButtonLeft = $exportCsvButtonLeft - $actionGap - $exportMergedCsvButtonWidth
        $readerRecurseWidth = (Get-TextWidth -Text $readerRecurseCheckBox.Text) + (Get-ScaledDpi 22)
        $readerRecurseLeft = $exportMergedCsvButtonLeft - $actionGap - $readerRecurseWidth

        $readerRecurseCheckBox.SetBounds($readerRecurseLeft, $readerRow3Top, $readerRecurseWidth, $controlHeight)
        $exportMergedCsvButton.SetBounds($exportMergedCsvButtonLeft, $readerRow3Top, $exportMergedCsvButtonWidth, $controlHeight)
        $exportCsvButton.SetBounds($exportCsvButtonLeft, $readerRow3Top, $exportCsvButtonWidth, $controlHeight)

        $scanPanelWidth = $layoutWidth
        $scanPanelHeight = $scanKeysTopPanel.Height
        $scanSeparatorLeft = [int][Math]::Floor($scanPanelWidth / 2) - 1
        $scanKeysSeparator.SetBounds($scanSeparatorLeft, $uiPadding, (Get-ScaledDpi 2), ([Math]::Max(2, ($scanPanelHeight - ($uiPadding * 2)))))

        $scanRightColumnLeft = $scanSeparatorLeft + (Get-ScaledDpi 2) + $actionGap
        $scanRightColumnWidth = [Math]::Max(1, ($scanPanelWidth - $uiPadding - $scanRightColumnLeft))
        $scanRow1Top = $uiPadding
        $scanRow2Top = $scanRow1Top + $rowStep
        $scanRow3Top = $scanRow2Top + $rowStep
        $scanRow4Top = $scanRow3Top + $rowStep
        $scanRow5Top = $scanRow4Top + $rowStep

        $scanInstalledKeysButton.SetBounds($scanRightColumnLeft, $scanRow1Top, $scanRightColumnWidth, $controlHeight)
        $scanSystemFilesButton.SetBounds($scanRightColumnLeft, $scanRow2Top, $scanRightColumnWidth, $controlHeight)
        $scanWindowsOfficeRegistryButton.SetBounds($scanRightColumnLeft, $scanRow3Top, $scanRightColumnWidth, $controlHeight)
        $scanOtherRegistryButton.SetBounds($scanRightColumnLeft, $scanRow4Top, $scanRightColumnWidth, $controlHeight)
        $scanMsdmButton.SetBounds($scanRightColumnLeft, $scanRow5Top, $scanRightColumnWidth, $controlHeight)

        $scanLabelWidth = Get-MaxTextWidth -Controls @($scanFileLabel, $scanFolderLabel, $scanFilterLabel) -Minimum (Get-ScaledDpi 60) -Extra (Get-ScaledDpi 6)
        $scanInputLeft = $uiPadding + $scanLabelWidth + $labelGap
        $scanInputWidth = [Math]::Max($minimumInputWidth, (($scanSeparatorLeft - $actionGap) - $scanInputLeft))
        Set-LabeledControlBounds -Label $scanFileLabel -Control $scanFileTextBox -Top $scanRow1Top -LabelWidth $scanLabelWidth -ControlLeft $scanInputLeft -ControlWidth $scanInputWidth
        Set-LabeledControlBounds -Label $scanFolderLabel -Control $scanFolderTextBox -Top $scanRow2Top -LabelWidth $scanLabelWidth -ControlLeft $scanInputLeft -ControlWidth $scanInputWidth
        Set-LabeledControlBounds -Label $scanFilterLabel -Control $scanFilterTextBox -Top $scanRow3Top -LabelWidth $scanLabelWidth -ControlLeft $scanInputLeft -ControlWidth $scanInputWidth
        Set-CheckboxRowBounds -CheckBoxes @($scanKeyCheckBox, $scanTsCheckBox, $scanDpidCheckBox, $scanRecurseCheckBox, $scanLogsCheckBox) -Left $scanInputLeft -Top $scanRow4Top -Width $scanInputWidth -Gap 2
        $scanButton.SetBounds($scanInputLeft, $scanRow5Top, $scanInputWidth, $controlHeight)

        $visibleProfiles = [Math]::Min(25, ([Math]::Max(1, $profileComboBox.Items.Count)))
        $profileComboBox.DropDownHeight = [Math]::Min((Get-ScaledDpi 660), ([Math]::Max((Get-ScaledDpi 154), (($visibleProfiles * ([Math]::Max((Get-ScaledDpi 20), $profileComboBox.ItemHeight))) + (Get-ScaledDpi 14)))))
        $profileComboBox.MaxDropDownItems = $visibleProfiles
        $profileComboBox.DropDownWidth = [Math]::Max($profileComboBox.Width, [int]$profileState['DropDownWidth'])
    }

    # ===============================================================================================================================
    # Output links & state
    # ===============================================================================================================================

    Register-OutputLinks -OutputBox $keyCheckerOutputBox
    Register-OutputLinks -OutputBox $iidCidOutputBox
    Register-OutputLinks -OutputBox $idCheckerOutputBox
    Register-OutputLinks -OutputBox $readerOutputBox
    Register-OutputLinks -OutputBox $scanKeysOutputBox

    $profileState = @{
        CustomPath  = ''
        LastMode    = 'Automatic'
        LastPath    = ''
        IsReloading = $false
    }
    $installedProductState = @{
        ConfirmationId = ''
    }

    # ===============================================================================================================================
    # Review prompt
    # ===============================================================================================================================

    function Show-ItemReviewPrompt {
        param([string]$InitialText = '')

        $displayText = $InitialText -replace "(?<!`r)`n", "`r`n"

        $promptForm = New-Object System.Windows.Forms.Form
        $promptForm.Text = 'PKeyMaster - Batch Processing'
        $promptForm.StartPosition = 'CenterParent'
        $promptForm.FormBorderStyle = 'Sizable'
        $promptForm.SizeGripStyle = 'Show'
        $promptForm.MaximizeBox = $false
        $promptForm.MinimizeBox = $false
        $promptForm.ShowInTaskbar = $false
        $promptForm.ShowIcon = $false
        $promptMinW = Get-ScaledDpi 450
        $promptMinH = Get-ScaledDpi 300
        $promptW = Get-ScaledDpi 700
        $promptH = Get-ScaledDpi 480
        $promptScreen = [System.Windows.Forms.Screen]::FromControl($mainWindow)
        if ($promptScreen -and $promptScreen.WorkingArea.Width -gt 0 -and $promptScreen.WorkingArea.Height -gt 0) {
            $promptW = [Math]::Min($promptW, $promptScreen.WorkingArea.Width)
            $promptH = [Math]::Min($promptH, $promptScreen.WorkingArea.Height)
            $promptMinW = [Math]::Min($promptMinW, $promptW)
            $promptMinH = [Math]::Min($promptMinH, $promptH)
        }
        $promptForm.MinimumSize = New-Size -Width $promptMinW -Height $promptMinH
        $promptForm.Size = New-Size -Width $promptW -Height $promptH
        $promptForm.Font = $uiFont
        $promptForm.AutoScaleMode = 'None'

        $buttonWidth = Get-ScaledDpi 88
        $buttonHeight = $controlHeight
        $buttonTop = $promptForm.ClientSize.Height - $buttonHeight - $uiPadding

        $promptTextBox = New-WinFormsControl -TypeName 'TextBox' -Properties @{
            ReadOnly      = $false
            Multiline     = $true
            AcceptsReturn = $true
            ScrollBars    = 'Both'
            WordWrap      = $false
            MaxLength     = [int]::MaxValue
            BackColor     = [System.Drawing.SystemColors]::Window
            Font          = $inputFont
            Text          = $displayText
            Location      = New-Object System.Drawing.Point($uiPadding, $uiPadding)
            Size          = New-Size -Width ($promptForm.ClientSize.Width - ($uiPadding * 2)) -Height ($buttonTop - $uiPadding - (Get-ScaledDpi 8))
            Anchor        = 'Top, Bottom, Left, Right'
        }
        $promptTextBox.SelectionStart = 0
        $promptTextBox.SelectionLength = 0
        $promptTextBox.Add_KeyDown({
                if ($_.Control -and $_.KeyCode -eq 'A') {
                    $promptTextBox.SelectAll()
                    $_.SuppressKeyPress = $true
                }
            })

        $okButton = New-WinFormsControl -TypeName 'Button' -Properties @{
            Text         = 'OK'
            Font         = $uiFont
            FlatStyle    = 'System'
            Size         = New-Size -Width $buttonWidth -Height $buttonHeight
            Location     = New-Object System.Drawing.Point(($promptForm.ClientSize.Width - $uiPadding - ($buttonWidth * 2) - (Get-ScaledDpi 6)), $buttonTop)
            Anchor       = 'Bottom, Right'
            DialogResult = [System.Windows.Forms.DialogResult]::OK
        }

        $cancelButton = New-WinFormsControl -TypeName 'Button' -Properties @{
            Text         = 'Cancel'
            Font         = $uiFont
            FlatStyle    = 'System'
            Size         = New-Size -Width $buttonWidth -Height $buttonHeight
            Location     = New-Object System.Drawing.Point(($promptForm.ClientSize.Width - $uiPadding - $buttonWidth), $buttonTop)
            Anchor       = 'Bottom, Right'
            DialogResult = [System.Windows.Forms.DialogResult]::Cancel
        }

        $promptForm.AcceptButton = $okButton
        $promptForm.CancelButton = $cancelButton
        $promptForm.Controls.AddRange(@($promptTextBox, $okButton, $cancelButton))
        $promptForm.Add_Shown({
                $promptTextBox.Select(0, 0)
                $promptTextBox.ScrollToCaret()
            })

        try {
            if ((Show-OwnedDialog -Dialog $promptForm -OwnerWindow $mainWindow) -eq [System.Windows.Forms.DialogResult]::OK) {
                return $promptTextBox.Text
            }
        }
        finally {
            $promptForm.Dispose()
        }

        return $null
    }

    function Test-MultiItemText {
        param(
            [string]$Text,
            [int]$SingleItemMaxLength = 35
        )

        if (-not $Text -or $Text -notmatch '[\r\n\s]') { return $false }
        if ($Text -match '\S[\r\n]+\s*\S') { return $true }
        $trimmed = $Text.Trim()
        return ($trimmed -match '\s+' -and $trimmed.Length -gt $SingleItemMaxLength)
    }

    function New-BatchFileFromText {
        param([string]$Text)

        $confirmedText = Show-ItemReviewPrompt -InitialText $Text
        if ($confirmedText -and $confirmedText.Trim() -ne '') {
            $tempFile = Join-Path ([System.IO.Path]::GetTempPath()) "PKeyMaster_Batch_$([Guid]::NewGuid().ToString('N')).txt"
            $confirmedText | Out-File -LiteralPath $tempFile -Encoding UTF8
            $Script:CreatedBatchFiles.Add($tempFile)
            return $tempFile
        }
        return $null
    }

    function Invoke-BatchTextInputChange {
        param(
            $InputTextBox,
            $FileTextBox,
            $LogsCheckBox,
            [int]$SingleItemMaxLength
        )

        $rawText = $InputTextBox.Text
        if (Test-MultiItemText -Text $rawText -SingleItemMaxLength $SingleItemMaxLength) {
            $InputTextBox.Text = ''
            $batchAction = [System.Action[string, object, object]] {
                param($textToReview, $fBox, $lBox)
                try {
                    $batchFile = New-BatchFileFromText -Text $textToReview
                    if ($batchFile) {
                        $fBox.Text = $batchFile
                        $lBox.Checked = $true
                    }
                }
                catch {
                    Show-ErrorMessage -ErrorObject $_
                }
            }
            [void]$mainWindow.BeginInvoke($batchAction, @($rawText, $FileTextBox, $LogsCheckBox))
            return
        }

        if ($rawText -match '[\r\n]') {
            $trimmed = $rawText.Trim()
            if ($trimmed -ne $rawText) {
                $InputTextBox.Text = $trimmed
                $InputTextBox.SelectionStart = $trimmed.Length
                return
            }
        }

        if ($InputTextBox.Text.Length -gt 0 -and (Test-SelectedPathText -PathText $FileTextBox.Text)) {
            $FileTextBox.Text = $browsePlaceholder
        }
    }

    function Resolve-BatchOrSingleInput {
        param(
            $InputTextBox,
            $FileTextBox,
            $LogsCheckBox,
            [int]$SingleItemMaxLength,
            [string]$FileArgumentKey,
            [string]$SingleArgumentKey,
            [hashtable]$Arguments
        )

        if (Test-SelectedPathText -PathText $FileTextBox.Text) {
            $Arguments[$FileArgumentKey] = [System.IO.Path]::GetFullPath($FileTextBox.Text)
            return $true
        }

        if (Test-MultiItemText -Text $InputTextBox.Text -SingleItemMaxLength $SingleItemMaxLength) {
            $batchFile = New-BatchFileFromText -Text $InputTextBox.Text
            if ($batchFile) {
                $FileTextBox.Text = $batchFile
                $InputTextBox.Text = ''
                $LogsCheckBox.Checked = $true
                $Arguments[$FileArgumentKey] = $batchFile
                return $true
            }
            return $false
        }

        $Arguments[$SingleArgumentKey] = $InputTextBox.Text.Trim()
        return $true
    }

    # ===============================================================================================================================
    # Form event handlers
    # ===============================================================================================================================

    $mainWindow.Add_Load({
            $mainWindow.PerformLayout()
            Update-ProfileList -TargetMode 'Automatic'
            Restore-IntroText -TargetOutputBox $keyCheckerOutputBox
            Update-ClearTabButtonState
        })
    $mainWindow.Add_Shown({
            $mainWindow.Update()
            [void]$mainWindow.BeginInvoke([System.Windows.Forms.MethodInvoker] {
                    try {
                        $mainWindow.TopMost = $true
                        $mainWindow.TopMost = $false
                        $mainWindow.Activate()
                    }
                    catch { }
                    [void]$keyTextBox.Focus()
                    Start-WarmupTask
                    if ($Launcher) {
                        try {
                            $p = Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.MainWindowTitle -like '*PKeyMaster-Launcher' } | Select-Object -First 1
                            if ($p -and $p.MainWindowHandle -ne [IntPtr]::Zero -and $Script:NativeUiMethods) {
                                [void]$Script:NativeUiMethods::ShowWindow($p.MainWindowHandle, 7)
                            }
                        }
                        catch { }
                    }
                })
        })
    $mainWindow.Add_Resize({
            Update-Layout
        })
    $mainTabControl.Add_SelectedIndexChanged({
            for ($i = 0; $i -lt $tabButtons.Count; $i++) {
                $tabButtons[$i].Checked = ($i -eq $mainTabControl.SelectedIndex)
            }
            $selectedTab = $mainTabControl.SelectedTab
            $selectedOutputBox = if ($selectedTab) { $tabOutputMap[$selectedTab] } else { $null }
            if ($selectedOutputBox -and -not $Script:InitializedIntroBoxes.ContainsKey($selectedOutputBox) -and -not $Script:ActiveTaskScopes.ContainsKey($selectedOutputBox) -and $selectedOutputBox.TextLength -eq 0) {
                Restore-IntroText -TargetOutputBox $selectedOutputBox
            }
            Update-Layout
            Update-ClearTabButtonState
        })
    $mainWindow.Add_FormClosing({
            $Script:UiState.IsClosing = $true
            foreach ($task in $Script:RunningTasks.ToArray()) {
                if ($task.Timer) {
                    try { $task.Timer.Stop() } catch { }
                    try { $task.Timer.Dispose() } catch { }
                }
                if ($task.Pipeline) {
                    try { [void]$task.Pipeline.BeginStop($null, $null) } catch { }
                }
            }
        })
    $mainWindow.Add_KeyDown({
            if ($_.KeyCode -eq 'Enter' -and -not $_.Alt -and -not $_.Control) {
                if ($profileComboBox.DroppedDown -or $installedProductsComboBox.DroppedDown) {
                    return
                }
                if ($mainTabControl.SelectedTab -eq $iidCidTabPage -and $installationIdTextBox.Focused -and $getCidButton.Enabled -and $null -eq $getCidButton.Tag) {
                    $getCidButton.PerformClick()
                    $_.SuppressKeyPress = $true
                }
                elseif ($mainTabControl.SelectedTab -eq $keyCheckerTabPage -and $keyTextBox.Focused -and $checkKeyButton.Enabled -and $null -eq $checkKeyButton.Tag) {
                    $checkKeyButton.PerformClick()
                    $_.SuppressKeyPress = $true
                }
            }
        })

    $activationCheckBox.Add_Click({
            if ($activationCheckBox.Checked -and -not (Confirm-ActivationSlotUse -Action 'Key Activation')) {
                $activationCheckBox.Checked = $false
            }
        })
    $confirmationIdCheckBox.Add_Click({
            if ($confirmationIdCheckBox.Checked -and -not (Confirm-ActivationSlotUse -Action 'Getting a CID')) {
                $confirmationIdCheckBox.Checked = $false
            }
        })

    $keyFileTextBox.Add_MouseDown({
            if ($_.Button -ne 'Left') { return }
            Invoke-UiAction {
                $dialog = New-Object System.Windows.Forms.OpenFileDialog
                $dialog.Filter = 'Key files (*.ini;*.txt;*.xml;*.exe;*.dll)|*.ini;*.txt;*.xml;*.exe;*.dll|All files (*.*)|*.*'
                if ((Show-OwnedDialog -Dialog $dialog -OwnerWindow $mainWindow) -eq [System.Windows.Forms.DialogResult]::OK) {
                    $keyFileTextBox.Text = $dialog.FileName
                    $keyTextBox.Text = ''
                    $keyLogsCheckBox.Checked = $true
                }
            }
        })
    $keyTextBox.Add_TextChanged({
            Invoke-UiAction {
                Invoke-BatchTextInputChange -InputTextBox $keyTextBox -FileTextBox $keyFileTextBox -LogsCheckBox $keyLogsCheckBox -SingleItemMaxLength 49
            }
        })
    $profileComboBox.Add_SelectionChangeCommitted({
            Invoke-UiAction {
                if ($profileState['IsReloading']) {
                    return
                }

                $selectedProfile = $profileComboBox.SelectedItem
                if (-not $selectedProfile) {
                    return
                }

                if ($selectedProfile.Mode -eq 'Custom') {
                    if (-not $profileComboBox.DroppedDown) {
                        return
                    }
                    $dialog = New-Object System.Windows.Forms.OpenFileDialog
                    $dialog.Filter = 'Pkeyconfig files (*.xrm-ms;*.xml;*.xrm)|*.xrm-ms;*.xml;*.xrm|All files (*.*)|*.*'
                    $dialog.InitialDirectory = if ($profileState['CustomPath']) {
                        Split-Path -Parent $profileState['CustomPath']
                    }
                    else {
                        Get-DefaultConfigRoot
                    }

                    if ((Show-OwnedDialog -Dialog $dialog -OwnerWindow $mainWindow) -eq [System.Windows.Forms.DialogResult]::OK) {
                        $profileState['CustomPath'] = [System.IO.Path]::GetFullPath($dialog.FileName)
                        $profileState['LastMode'] = 'Custom'
                        $profileState['LastPath'] = $profileState['CustomPath']
                        Update-ProfileList -TargetMode 'Custom' -TargetPath $profileState['CustomPath']
                    }
                    elseif ($profileState['CustomPath']) {
                        $profileState['LastMode'] = 'Custom'
                        $profileState['LastPath'] = $profileState['CustomPath']
                        return
                    }
                    else {
                        Update-ProfileList -TargetMode $profileState['LastMode'] -TargetPath $profileState['LastPath']
                    }
                    return
                }

                $profileState['LastMode'] = $selectedProfile.Mode
                $profileState['LastPath'] = $selectedProfile.Path
            }
        })

    $checkKeyButton.Add_Click({
            if ($this.Tag -is [scriptblock]) { & $this.Tag; return }
            Invoke-UiAction {
                $arguments = @{}

                if (-not (Resolve-BatchOrSingleInput -InputTextBox $keyTextBox -FileTextBox $keyFileTextBox -LogsCheckBox $keyLogsCheckBox -SingleItemMaxLength 49 -FileArgumentKey 'KeyFile' -SingleArgumentKey 'ProductKey' -Arguments $arguments)) {
                    return
                }

                if ($profileComboBox.SelectedItem) {
                    $selectedProfile = $profileComboBox.SelectedItem
                    if ($selectedProfile.Mode -eq 'Catalog' -or $selectedProfile.Mode -eq 'Custom' -or $selectedProfile.Mode -eq 'System') {
                        $arguments['KeyCheckMode'] = 'PidGenX'
                        if ($selectedProfile.Path) {
                            $arguments['PKeyConfigPath'] = $selectedProfile.Path
                            if ($selectedProfile.Mode -eq 'Catalog' -or $selectedProfile.Mode -eq 'System') {
                                $arguments['ProfileName'] = $selectedProfile.Label
                            }
                        }
                    }
                    else {
                        $arguments['KeyCheckMode'] = $selectedProfile.Mode
                    }
                }

                if ($certificationCheckBox.Checked) { $arguments['KeyCertification'] = $true }
                if ($activationCheckBox.Checked) { $arguments['KeyActivation'] = $true }
                if ($makCountCheckBox.Checked) { $arguments['MAKCount'] = $true }
                if ($redeemStatusCheckBox.Checked) { $arguments['RedeemStatus'] = $true }
                if ($confirmationIdCheckBox.Checked) { $arguments['GetConfirmationId'] = $true }
                if ($keyLogsCheckBox.Checked) { $arguments['ExportLogs'] = $true }

                $keyCheckerControls = @(
                    $keyTextBox,
                    $keyFileTextBox,
                    $profileComboBox,
                    $certificationCheckBox,
                    $activationCheckBox,
                    $makCountCheckBox,
                    $redeemStatusCheckBox,
                    $confirmationIdCheckBox,
                    $keyLogsCheckBox,
                    $checkKeyButton
                )
                Start-ToolTask -ScriptName 'KeyChecker.ps1' -Arguments $arguments -OutputBox $keyCheckerOutputBox -ControlsToDisable $keyCheckerControls -Completed $null -CancelButton $checkKeyButton -PendingText 'Checking, please wait...'
            }
        })

    $installationIdFileTextBox.Add_MouseDown({
            if ($_.Button -ne 'Left') { return }
            Invoke-UiAction {
                $dialog = New-Object System.Windows.Forms.OpenFileDialog
                $dialog.Filter = 'Text files (*.txt)|*.txt|All files (*.*)|*.*'
                if ((Show-OwnedDialog -Dialog $dialog -OwnerWindow $mainWindow) -eq [System.Windows.Forms.DialogResult]::OK) {
                    $installationIdFileTextBox.Text = $dialog.FileName
                    $installationIdTextBox.Text = ''
                    $manualCidLogsCheckBox.Checked = $true
                }
            }
        })
    $installationIdTextBox.Add_TextChanged({
            Invoke-UiAction {
                Invoke-BatchTextInputChange -InputTextBox $installationIdTextBox -FileTextBox $installationIdFileTextBox -LogsCheckBox $manualCidLogsCheckBox -SingleItemMaxLength 99
            }
        })
    $installedProductsComboBox.Add_SelectedIndexChanged({
            Update-DepositCidState
        })

    $iidCidTaskControls = @(
        $installationIdTextBox,
        $installationIdFileTextBox,
        $manualCidLogsCheckBox,
        $getCidButton,
        $populateInstalledProductsButton,
        $installedProductsComboBox,
        $installedProductLogsCheckBox,
        $depositCidButton
    )

    $getCidButton.Add_Click({
            if ($this.Tag -is [scriptblock]) { & $this.Tag; return }
            Invoke-UiAction {
                $arguments = @{}
                if (-not (Resolve-BatchOrSingleInput -InputTextBox $installationIdTextBox -FileTextBox $installationIdFileTextBox -LogsCheckBox $manualCidLogsCheckBox -SingleItemMaxLength 99 -FileArgumentKey 'IidFile' -SingleArgumentKey 'InstallationId' -Arguments $arguments)) {
                    return
                }
                if (($arguments['IidFile'] -or $arguments['InstallationId']) -and -not (Confirm-ActivationSlotUse -Action 'Getting a CID')) {
                    return
                }
                if ($manualCidLogsCheckBox.Checked) {
                    $arguments['ExportLogs'] = $true
                }

                Start-ToolTask -ScriptName 'GetCID.ps1' -Arguments $arguments -OutputBox $iidCidOutputBox -ControlsToDisable $iidCidTaskControls -Completed { Update-DepositCidState } -CancelButton $getCidButton -PendingText 'Checking, please wait...'
            }
        })

    $populateInstalledProductsButton.Add_Click({
            Invoke-UiAction {
                if (-not (Confirm-ActivationSlotUse -Action 'Getting a CID')) {
                    return
                }

                $arguments = @{ PassThru = $true }
                if ($installedProductLogsCheckBox.Checked) {
                    $arguments['ExportLogs'] = $true
                }

                $completed = {
                    param($Products)
                    Set-InstalledProducts -Products $Products
                }
                Start-ToolTask -ScriptName 'GetIidCid.ps1' -Arguments $arguments -OutputBox $iidCidOutputBox -ControlsToDisable $iidCidTaskControls -Completed $completed -CollectObjects
            }
        })

    $depositCidButton.Add_Click({
            Invoke-UiAction {
                $selectedProduct = $installedProductsComboBox.SelectedItem
                $arguments = @{
                    ClassName      = if ($selectedProduct) { [string]$selectedProduct.ClassName } else { '' }
                    ActivationId   = if ($selectedProduct) { [string]$selectedProduct.Id } else { '' }
                    InstallationId = if ($selectedProduct) { [string]$selectedProduct.InstallationId } else { '' }
                    ConfirmationId = [string]$installedProductState['ConfirmationId']
                }

                Start-ToolTask -ScriptName 'DepositCID.ps1' -Arguments $arguments -OutputBox $iidCidOutputBox -ControlsToDisable $iidCidTaskControls -Completed { Update-DepositCidState }
            }
        })

    $keyTextBox.Add_KeyDown({
            if ($_.Control -and $_.KeyCode -eq 'A') {
                $keyTextBox.SelectAll()
                $_.SuppressKeyPress = $true
            }
        })
    $installationIdTextBox.Add_KeyDown({
            if ($_.Control -and $_.KeyCode -eq 'A') {
                $installationIdTextBox.SelectAll()
                $_.SuppressKeyPress = $true
            }
        })
    $idCheckerIdTextBox.Add_KeyDown({
            if ($_.Control -and $_.KeyCode -eq 'A') {
                $idCheckerIdTextBox.SelectAll()
                $_.SuppressKeyPress = $true
            }
        })

    $idCheckerTaskControls = @(
        $idCheckerIdTextBox,
        $checkActConfigIdButton,
        $checkActivationIdButton,
        $checkPartNumberButton,
        $checkInstallationIdButton,
        $checkLabelIdButton,
        $checkProductIdButton,
        $checkExtendedProductIdButton
    )

    function Start-IdCheckTask {
        param(
            [string]$ScriptName,
            [string]$ArgumentKey,
            [switch]$Decode
        )

        $id = $idCheckerIdTextBox.Text.Trim().Trim('"').Trim("'")
        if (-not $id) {
            $idCheckerOutputBox.Text = 'Please enter an ID to check.'
            return
        }

        $arguments = @{ $ArgumentKey = $id }
        if ($Decode) {
            $arguments['Decode'] = $true
            $arguments['GetProductDetails'] = $true
        }

        Start-ToolTask -ScriptName $ScriptName -Arguments $arguments -OutputBox $idCheckerOutputBox -ControlsToDisable $idCheckerTaskControls -Completed $null -PendingText 'Checking, please wait...'
    }

    $checkActConfigIdButton.Add_Click({
            Invoke-UiAction {
                Start-IdCheckTask -ScriptName 'Ids\ActConfigId.ps1' -ArgumentKey 'ActConfigId' -Decode
            }
        })

    $checkActivationIdButton.Add_Click({
            Invoke-UiAction {
                Start-IdCheckTask -ScriptName 'Ids\ActivationId-PartNumber.ps1' -ArgumentKey 'ActivationId'
            }
        })

    $checkPartNumberButton.Add_Click({
            Invoke-UiAction {
                Start-IdCheckTask -ScriptName 'Ids\ActivationId-PartNumber.ps1' -ArgumentKey 'PartNumber'
            }
        })

    $checkInstallationIdButton.Add_Click({
            Invoke-UiAction {
                Start-IdCheckTask -ScriptName 'Ids\InstallationId.ps1' -ArgumentKey 'InstallationId' -Decode
            }
        })

    $checkLabelIdButton.Add_Click({
            Invoke-UiAction {
                Start-IdCheckTask -ScriptName 'Ids\LabelId.ps1' -ArgumentKey 'LabelId' -Decode
            }
        })

    $checkProductIdButton.Add_Click({
            Invoke-UiAction {
                Start-IdCheckTask -ScriptName 'Ids\ProductId.ps1' -ArgumentKey 'ProductId' -Decode
            }
        })

    $checkExtendedProductIdButton.Add_Click({
            Invoke-UiAction {
                Start-IdCheckTask -ScriptName 'Ids\ExtendedProductId.ps1' -ArgumentKey 'ExtendedProductId' -Decode
            }
        })

    $readerFileTextBox.Add_MouseDown({
            if ($_.Button -ne 'Left') { return }
            Invoke-UiAction {
                $dialog = New-Object System.Windows.Forms.OpenFileDialog
                $dialog.Filter = 'Pkeyconfig files (*.xrm-ms;*.xml;*.xrm)|*.xrm-ms;*.xml;*.xrm|All files (*.*)|*.*'
                $dialog.InitialDirectory = Get-DefaultConfigRoot
                if ((Show-OwnedDialog -Dialog $dialog -OwnerWindow $mainWindow) -eq [System.Windows.Forms.DialogResult]::OK) {
                    $readerFileTextBox.Text = [System.IO.Path]::GetFullPath($dialog.FileName)
                    $readerFolderTextBox.Text = $browsePlaceholder
                }
            }
        })
    $readerFolderTextBox.Add_MouseDown({
            if ($_.Button -ne 'Left') { return }
            Invoke-UiAction {
                $selectedPath = Select-FolderDialog -Title 'Select a folder containing PKeyConfig files' -InitialDirectory (Get-DefaultConfigRoot) -OwnerWindow $mainWindow
                if ($selectedPath) {
                    $readerFolderTextBox.Text = $selectedPath
                    $readerFileTextBox.Text = $browsePlaceholder
                }
            }
        })
    function Start-PKeyConfigExport([bool]$Merged = $false) {
        $arguments = @{}
        $filePath = $readerFileTextBox.Text.Trim()
        $folderPath = $readerFolderTextBox.Text.Trim()

        if (Test-SelectedPathText -PathText $filePath) {
            $arguments['File'] = $filePath
        }
        elseif (Test-SelectedPathText -PathText $folderPath) {
            $arguments['Folder'] = $folderPath
        }
        if ($readerRecurseCheckBox.Checked) {
            $arguments['Recurse'] = $true
        }
        if ($Merged) {
            $arguments['Merged'] = $true
        }

        $readerTaskControls = @($readerFileTextBox, $readerFolderTextBox, $readerRecurseCheckBox, $exportMergedCsvButton, $exportCsvButton)
        Start-ToolTask -ScriptName 'PKeyConfigReader.ps1' -Arguments $arguments -OutputBox $readerOutputBox -ControlsToDisable $readerTaskControls -Completed $null
    }

    $exportMergedCsvButton.Add_Click({
            Invoke-UiAction {
                Start-PKeyConfigExport -Merged $true
            }
        })

    $exportCsvButton.Add_Click({
            Invoke-UiAction {
                Start-PKeyConfigExport -Merged $false
            }
        })

    $updateScanModeUi = {
        if ($scanTsCheckBox.Checked) {
            $scanFilterTextBox.Text = $defaultTsFilter
        }
        elseif ($scanDpidCheckBox.Checked) {
            $scanFilterTextBox.Text = $defaultDpidFilter
        }
        else {
            $scanFilterTextBox.Text = $defaultKeyFilter
        }
    }

    $scanKeyCheckBox.Add_Click({
            if (-not $scanTsCheckBox.Checked -and -not $scanDpidCheckBox.Checked) {
                $scanKeyCheckBox.Checked = $true
                return
            }
            $scanKeyCheckBox.Checked = $true
            $scanTsCheckBox.Checked = $false
            $scanDpidCheckBox.Checked = $false
            & $updateScanModeUi
        })
    $scanTsCheckBox.Add_Click({
            if (-not $scanKeyCheckBox.Checked -and -not $scanDpidCheckBox.Checked) {
                $scanTsCheckBox.Checked = $true
                return
            }
            $scanTsCheckBox.Checked = $true
            $scanKeyCheckBox.Checked = $false
            $scanDpidCheckBox.Checked = $false
            & $updateScanModeUi
        })
    $scanDpidCheckBox.Add_Click({
            if (-not $scanKeyCheckBox.Checked -and -not $scanTsCheckBox.Checked) {
                $scanDpidCheckBox.Checked = $true
                return
            }
            $scanDpidCheckBox.Checked = $true
            $scanKeyCheckBox.Checked = $false
            $scanTsCheckBox.Checked = $false
            & $updateScanModeUi
        })

    $scanFileTextBox.Add_MouseDown({
            if ($_.Button -ne 'Left') { return }
            Invoke-UiAction {
                $dialog = New-Object System.Windows.Forms.OpenFileDialog
                $patterns = @($scanFilterTextBox.Text -split '[,;| ]+' | Where-Object { $_.Trim() } | ForEach-Object { $_.Trim() })
                if ($patterns) {
                    $patternText = $patterns -join ';'
                    $dialog.Filter = "Matching files ($patternText)|$patternText|All files (*.*)|*.*"
                }
                else {
                    $dialog.Filter = 'All files (*.*)|*.*'
                }
                $dialog.InitialDirectory = if (Test-Path "$env:SystemRoot\Sysnative\reg.exe") { "$env:SystemRoot\Sysnative" } else { "$env:SystemRoot\System32" }
                if ((Show-OwnedDialog -Dialog $dialog -OwnerWindow $mainWindow) -eq [System.Windows.Forms.DialogResult]::OK) {
                    $scanFileTextBox.Text = [System.IO.Path]::GetFullPath($dialog.FileName)
                    $scanFolderTextBox.Text = $browsePlaceholder
                }
            }
        })
    $scanFolderTextBox.Add_MouseDown({
            if ($_.Button -ne 'Left') { return }
            Invoke-UiAction {
                $scanInitialDir = if (Test-Path "$env:SystemRoot\Sysnative\reg.exe") { "$env:SystemRoot\Sysnative" } else { "$env:SystemRoot\System32" }
                $selectedPath = Select-FolderDialog -Title 'Select a folder to scan for product keys' -InitialDirectory $scanInitialDir -OwnerWindow $mainWindow
                if ($selectedPath) {
                    $scanFolderTextBox.Text = $selectedPath
                    $scanFileTextBox.Text = $browsePlaceholder
                    $scanLogsCheckBox.Checked = $true
                }
            }
        })

    $scanTaskControls = @(
        $scanFileTextBox,
        $scanFolderTextBox,
        $scanFilterTextBox,
        $scanRecurseCheckBox,
        $scanKeyCheckBox,
        $scanTsCheckBox,
        $scanDpidCheckBox,
        $scanLogsCheckBox,
        $scanButton,
        $scanInstalledKeysButton,
        $scanSystemFilesButton,
        $scanWindowsOfficeRegistryButton,
        $scanOtherRegistryButton,
        $scanMsdmButton
    )

    $scanButton.Add_Click({
            if ($this.Tag -is [scriptblock]) { & $this.Tag; return }
            Invoke-UiAction {
                $patterns = @($scanFilterTextBox.Text.Trim() -split '[,;| ]+' | Where-Object { $_ } | ForEach-Object { $_.Trim().ToLower() })
                $filePath = $scanFileTextBox.Text.Trim()
                $folderPath = $scanFolderTextBox.Text.Trim()

                $arguments = @{
                    IncludeExtensions = $patterns
                    Recurse           = $scanRecurseCheckBox.Checked
                    Logs              = $scanLogsCheckBox.Checked
                    File              = if (Test-SelectedPathText -PathText $filePath) { $filePath } else { '' }
                    Folder            = if (Test-SelectedPathText -PathText $folderPath) { $folderPath } else { '' }
                }

                if ($scanTsCheckBox.Checked) {
                    $arguments['TrustedStore'] = $true
                    $scriptName = 'ScanKeysInFiles.ps1'
                }
                elseif ($scanKeyCheckBox.Checked) {
                    $scriptName = 'ScanKeysInFiles.ps1'
                }
                else {
                    $scriptName = 'ScanKeysInDPID.ps1'
                }

                Start-ToolTask -ScriptName $scriptName -Arguments $arguments -OutputBox $scanKeysOutputBox -ControlsToDisable $scanTaskControls -Completed $null -CancelButton $scanButton
            }
        })

    $scanInstalledKeysButton.Add_Click({
            Invoke-UiAction {
                Start-ToolTask `
                    -ScriptName 'ScanKeysInTrustedStore.ps1' `
                    -Arguments @{} `
                    -OutputBox $scanKeysOutputBox `
                    -ControlsToDisable $scanTaskControls `
                    -Completed $null
            }
        })
    $scanSystemFilesButton.Add_Click({
            Invoke-UiAction {
                Start-ToolTask `
                    -ScriptName 'ScanKeysInFiles.ps1' `
                    -Arguments @{ KnownFiles = $true; Logs = $true } `
                    -OutputBox $scanKeysOutputBox `
                    -ControlsToDisable $scanTaskControls `
                    -Completed $null
            }
        })
    $scanWindowsOfficeRegistryButton.Add_Click({
            Invoke-UiAction {
                Start-ToolTask `
                    -ScriptName 'ScanKeysInRegistry.ps1' `
                    -Arguments @{ Windows = $true; Office = $true } `
                    -OutputBox $scanKeysOutputBox `
                    -ControlsToDisable $scanTaskControls `
                    -Completed $null
            }
        })
    $scanOtherRegistryButton.Add_Click({
            Invoke-UiAction {
                Start-ToolTask `
                    -ScriptName 'ScanKeysInRegistry.ps1' `
                    -Arguments @{ Other = $true } `
                    -OutputBox $scanKeysOutputBox `
                    -ControlsToDisable $scanTaskControls `
                    -Completed $null
            }
        })
    $scanMsdmButton.Add_Click({
            Invoke-UiAction {
                Start-ToolTask `
                    -ScriptName 'GetMSDMKey.ps1' `
                    -Arguments @{} `
                    -OutputBox $scanKeysOutputBox `
                    -ControlsToDisable $scanTaskControls `
                    -Completed $null
            }
        })

    try {
        $mainWindow.ShowDialog() | Out-Null
    }
    finally {
        $Script:UiState.IsClosing = $true
        # Restore default computer sleep behavior on application exit
        & $setSleepPrevention $false
        $Script:BatchState.ActiveCount = 0
        foreach ($task in $Script:RunningTasks.ToArray()) {
            if ($task.Timer) {
                try { $task.Timer.Stop() } catch { }
                try { $task.Timer.Dispose() } catch { }
            }
            if ($task.Pipeline) {
                try { $task.Pipeline.Stop() } catch { }
                try { $task.Pipeline.Dispose() } catch { }
            }
        }
        $Script:RunningTasks.Clear()
        if ($Script:WarmupPipeline) {
            try { $Script:WarmupPipeline.Stop() } catch { }
            try { $Script:WarmupPipeline.Dispose() } catch { }
            $Script:WarmupPipeline = $null
        }
        foreach ($rs in @($Script:TaskRunspaces.Values)) {
            if ($rs) {
                try {
                    $rs.Close()
                    $rs.Dispose()
                }
                catch { }
            }
        }
        $Script:TaskRunspaces.Clear()
        foreach ($tempFile in $Script:CreatedBatchFiles) {
            if ($tempFile -and (Test-Path -LiteralPath $tempFile)) {
                try { [System.IO.File]::Delete($tempFile) } catch { }
            }
        }
    }
}

# ===============================================================================================================================
# Application entry point
# ===============================================================================================================================

Initialize-WinForms
Show-PKeyMasterGui
