[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Setup,
    [string[]]$PreviousSetup = @(),
    [string]$ExpectedVersion,
    [string[]]$PreviousVersion = @('3.1.6')
)

$ErrorActionPreference = 'Stop'
$Setup = (Resolve-Path -LiteralPath $Setup).Path
if ($PreviousSetup.Count -gt 0 -and $PreviousSetup.Count -ne $PreviousVersion.Count) {
    throw 'Supply one expected previous version for each previous installer.'
}
$PreviousSetup = @($PreviousSetup | ForEach-Object { (Resolve-Path -LiteralPath $_).Path })
$previewName = 'Titanyung Task WebView2 Preview'
$installDir = Join-Path $env:LOCALAPPDATA "Programs/$previewName"
$profilePath = Join-Path $env:LOCALAPPDATA "$previewName/WebView2Profile"
$app = Join-Path $installDir 'TaskWebView2Preview.exe'
$uninstaller = Join-Path $installDir 'Uninstall Titanyung Task WebView2 Preview.exe'
$shortcutName = '任务管理系统.lnk'
$previousShortcutName = '任务管理系统 WebView2 预览.lnk'
$desktopLink = Join-Path ([Environment]::GetFolderPath('Desktop')) $shortcutName
$previousDesktopLink = Join-Path ([Environment]::GetFolderPath('Desktop')) $previousShortcutName
$publicDesktopLink = Join-Path ([Environment]::GetFolderPath('CommonDesktopDirectory')) $shortcutName
$startFolder = Join-Path ([Environment]::GetFolderPath('Programs')) $previewName
$startLink = Join-Path $startFolder $shortcutName
$removeLink = Join-Path $startFolder '卸载任务管理系统.lnk'
$previousStartLink = Join-Path $startFolder $previousShortcutName
$previousRemoveLink = Join-Path $startFolder '卸载 WebView2 预览.lnk'
$arp = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\TitanyungTaskWebView2Preview'

Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text;

public static class PreviewInstallTestWindows
{
    private delegate bool EnumWindowProc(IntPtr window, IntPtr parameter);

    [DllImport("user32.dll")]
    private static extern bool EnumWindows(EnumWindowProc callback, IntPtr parameter);
    [DllImport("user32.dll")]
    private static extern uint GetWindowThreadProcessId(IntPtr window, out uint processId);
    [DllImport("user32.dll")]
    private static extern bool IsWindowVisible(IntPtr window);
    [DllImport("user32.dll")]
    private static extern bool ShowWindowAsync(IntPtr window, int command);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern int GetClassName(IntPtr window, StringBuilder className, int size);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern int GetWindowTextLength(IntPtr window);

    public static IntPtr[] List(int processId)
    {
        var windows = new List<IntPtr>();
        EnumWindows((window, parameter) => {
            uint owner;
            GetWindowThreadProcessId(window, out owner);
            if (owner == (uint)processId && IsWindowVisible(window) && GetWindowTextLength(window) > 0)
            {
                var className = new StringBuilder(128);
                GetClassName(window, className, className.Capacity);
                if (className.ToString().StartsWith("WindowsForms10.Window.", StringComparison.Ordinal))
                    windows.Add(window);
            }
            return true;
        }, IntPtr.Zero);
        return windows.ToArray();
    }

    public static bool Hide(IntPtr window, int processId)
    {
        uint owner;
        GetWindowThreadProcessId(window, out owner);
        return owner == (uint)processId && ShowWindowAsync(window, 0);
    }
}
'@

function Invoke-CheckedProcess {
    param([string]$Path, [string]$Arguments, [int]$TimeoutMs)
    $process = Start-Process -FilePath $Path -ArgumentList $Arguments -PassThru
    if (-not $process.WaitForExit($TimeoutMs)) {
        Stop-Process -Id $process.Id -Force -ErrorAction SilentlyContinue
        throw "Timed out running $(Split-Path -Leaf $Path)"
    }
    if ($process.ExitCode -ne 0) {
        throw "$(Split-Path -Leaf $Path) exited with $($process.ExitCode)"
    }
}

function Assert-Shortcut {
    param([string]$Link, [string]$Target)
    if (-not (Test-Path -LiteralPath $Link)) { throw "Missing shortcut $Link" }
    if (-not (Test-Path -LiteralPath $Target -PathType Leaf)) { throw "Expected shortcut target is missing at '$Target'" }
    $shell = New-Object -ComObject Shell.Application
    $folder = $shell.Namespace([string](Split-Path -Parent $Link))
    $entry = $folder.ParseName([string](Split-Path -Leaf $Link))
    $actual = $entry.ExtendedProperty('System.Link.TargetParsingPath')
    if (-not $actual) { $actual = $entry.GetLink.Path }
    if (-not $actual -or [IO.Path]::GetFullPath($actual) -ne [IO.Path]::GetFullPath($Target)) {
        throw "Shortcut '$Link' targets '$actual', expected '$Target'"
    }
    if (-not (Test-Path -LiteralPath $actual -PathType Leaf)) { throw "Shortcut target does not exist at '$actual'" }
}

function Assert-Version {
    param([Parameter(Mandatory)][string]$Version)
    $registration = Get-ItemProperty -LiteralPath $arp
    $versionInfo = (Get-Item -LiteralPath $app).VersionInfo
    if ($registration.DisplayVersion -ne $Version -or
        [IO.Path]::GetFullPath($registration.InstallLocation) -ne [IO.Path]::GetFullPath($installDir) -or
        "$($versionInfo.FileMajorPart).$($versionInfo.FileMinorPart).$($versionInfo.FileBuildPart)" -ne $Version) {
        throw "Installed app and its registration must both be version $Version in the preview directory"
    }
}

function Wait-PreviewWindow {
    param([System.Diagnostics.Process]$Process)
    for ($attempt = 0; $attempt -lt 60 -and -not $Process.HasExited; $attempt++) {
        $windows = [PreviewInstallTestWindows]::List($Process.Id)
        if ($windows.Count -gt 0) { return $windows[0] }
        Start-Sleep -Milliseconds 250
    }
    throw 'The installed preview did not open a native window'
}

function Open-DashboardWindow {
    param([System.Diagnostics.Process]$Process, [IntPtr]$Window)
    # Use the Windows desktop UI Automation client on this specific workbench window.
    # Only the public dashboard hyperlink can be invoked. A provider failure is bounded externally.
    $uiaScript = @'
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName UIAutomationClient
Add-Type -AssemblyName UIAutomationTypes
$root = [System.Windows.Automation.AutomationElement]::FromHandle([IntPtr]__WINDOW__)
if ($root.Current.ProcessId -ne __PROCESS__) { exit 1 }
$condition = New-Object System.Windows.Automation.PropertyCondition(
    [System.Windows.Automation.AutomationElement]::ControlTypeProperty,
    [System.Windows.Automation.ControlType]::Hyperlink)
for ($attempt = 0; $attempt -lt 35; $attempt++) {
    try {
        $links = $root.FindAll([System.Windows.Automation.TreeScope]::Descendants, $condition)
        foreach ($link in $links) {
            $accessibleValue = $null
            $isDashboard = $link.TryGetCurrentPattern([System.Windows.Automation.ValuePattern]::Pattern, [ref]$accessibleValue) -and
                $accessibleValue.Current.Value -eq 'https://nav.titanyung.top/'
            if (-not $isDashboard -and $link.Current.Name -notmatch '\u5bfc\u822a\u770b\u677f|\u5c0f[\u94b1\u9322]\u888b') { continue }
            $invoker = $null
            if ($link.TryGetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern, [ref]$invoker)) {
                $invoker.Invoke()
                exit 0
            }
        }
    } catch [System.Windows.Automation.ElementNotAvailableException] {
        # The workbench document can still be loading.
    }
    Start-Sleep -Milliseconds 400
}
exit 1
'@
    $uiaScript = $uiaScript.Replace('__WINDOW__', [string]$Window.ToInt64()).Replace('__PROCESS__', [string]$Process.Id)
    $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($uiaScript))
    $desktopPowerShell = Join-Path $env:SystemRoot 'System32/WindowsPowerShell/v1.0/powershell.exe'
    $uia = Start-Process -FilePath $desktopPowerShell -ArgumentList @('-NoProfile', '-NonInteractive', '-MTA', '-EncodedCommand', $encoded) -WindowStyle Hidden -PassThru
    try {
        if (-not $uia.WaitForExit(18000) -or $uia.ExitCode -ne 0) { return $false }
        for ($attempt = 0; $attempt -lt 20 -and -not $Process.HasExited; $attempt++) {
            $windows = [PreviewInstallTestWindows]::List($Process.Id)
            if ($windows -contains $Window -and $windows.Count -ge 2) { return $true }
            Start-Sleep -Milliseconds 250
        }
        return $false
    } finally {
        if (-not $uia.HasExited) { $uia.Kill() }
        $uia.Dispose()
    }
}

function Stop-TestProcess {
    param([System.Diagnostics.Process]$Process)
    if ($null -eq $Process) { return }
    if (-not $Process.HasExited) {
        $Process.Kill()
        $null = $Process.WaitForExit(5000)
    }
    $Process.Dispose()
}

function Remove-PreviewAndWait {
    param([string]$OwnedDesktopLink = $desktopLink)
    Invoke-CheckedProcess $uninstaller '/S' 90000
    # The NSIS child cleans shortcuts and registry entries after removing the original executable.
    $entries = @($app, $uninstaller, $OwnedDesktopLink, $startLink, $removeLink, $arp)
    $deadline = [DateTime]::UtcNow.AddSeconds(45)
    $remaining = @($entries | Where-Object { Test-Path -LiteralPath $_ })
    while ($remaining.Count -gt 0 -and [DateTime]::UtcNow -lt $deadline) {
        Start-Sleep -Milliseconds 250
        $remaining = @($entries | Where-Object { Test-Path -LiteralPath $_ })
    }
    if ($remaining.Count -gt 0) { throw "Uninstall left these items: $($remaining -join ', ')" }
}

foreach ($path in @($installDir, $profilePath, $desktopLink, $previousDesktopLink, $publicDesktopLink, $startFolder, $arp)) {
    if (Test-Path -LiteralPath $path) { throw "The installer check needs a fresh Windows user. Found $path" }
}

$productionPaths = @(
    (Join-Path $env:ProgramFiles 'Titanyung Task'),
    (Join-Path $env:LOCALAPPDATA 'Programs/Titanyung Task'),
    (Join-Path $env:LOCALAPPDATA 'Titanyung Task'),
    (Join-Path $env:APPDATA 'Titanyung Task')
)
$productionBefore = @($productionPaths | ForEach-Object { Test-Path -LiteralPath $_ })

Invoke-CheckedProcess $Setup '/S' 180000
Assert-Shortcut $desktopLink $app
Assert-Shortcut $startLink $app
Assert-Shortcut $removeLink $uninstaller
if (-not (Test-Path -LiteralPath $arp)) { throw 'Missing preview entry in Apps & features' }
$registration = Get-ItemProperty -LiteralPath $arp
if ($ExpectedVersion) { Assert-Version $ExpectedVersion }
if ($registration.DisplayName -ne '任务管理系统' -or $registration.DesktopShortcut -ne $shortcutName -or
    $registration.DisplayIcon -ne "$app,0" -or (Get-Item -LiteralPath $app).VersionInfo.ProductName -ne '任务管理系统') {
    throw 'The installed application name, shortcut or icon registration did not match'
}

$env:TASK_WEBVIEW2_SMOKE_REPORT = Join-Path $env:RUNNER_TEMP "task-webview2-smoke-$([guid]::NewGuid()).json"
$smoke = $null
try {
    Invoke-CheckedProcess $app '--smoke-test' 120000
} finally {
    if (Test-Path -LiteralPath $env:TASK_WEBVIEW2_SMOKE_REPORT) {
        $smoke = Get-Content -LiteralPath $env:TASK_WEBVIEW2_SMOKE_REPORT -Raw | ConvertFrom-Json
        Write-Output ('WEBVIEW2_INSTALLED_SMOKE ' + ($smoke | ConvertTo-Json -Depth 8 -Compress))
    }
}
if (-not $smoke.passed -or -not $smoke.runtimeVersion) { throw 'Installed app smoke test did not pass' }
foreach ($check in @(
    'controlInitialized', 'secureOrigin', 'workbenchAuthentication',
    'linksOpenInNewTab', 'scriptPopupOpensInNewTab', 'directLinkOpensInNewTab',
    'nativeBackNavigation', 'reloadNavigation', 'televisionFromDashboard',
    'jadeAddressFromDashboard', 'televisionTrackingProfileIsolated', 'jadeGuestRetryIsolated',
    'brandingRestored', 'workbenchTabPreserved', 'narrowChromeFits', 'splitView', 'bwhWorkbenchButton', 'sameTabRoundTrip',
    'tabDragReorder', 'crossColumnDrag', 'dragPreservesPage', 'splitTabHeaders',
    'isolatedWindowDataSeparated', 'isolatedWindowTabsStayLocal'
)) {
    if ($smoke.checks.$check -ne $true) { throw "Missing installed app check $check" }
}

if ($env:TASK_WEBVIEW2_SMOKE_LIVE_BWH -eq '1' -and
    ($smoke.checks.bwhPort -ne 7890 -or -not $smoke.checks.emptyRelayFallback)) {
    throw "Windows did not verify the loopback hop and empty-response fallback"
}

Start-Process -FilePath $desktopLink
$previewProcess = $null
$launchDeadline = [DateTime]::UtcNow.AddSeconds(15)
while (-not $previewProcess -and [DateTime]::UtcNow -lt $launchDeadline) {
    $previewProcess = Get-Process -Name 'TaskWebView2Preview' -ErrorAction SilentlyContinue |
        Where-Object { $_.Path -eq $app } | Select-Object -First 1
    if (-not $previewProcess) { Start-Sleep -Milliseconds 250 }
}
if (-not $previewProcess) { throw 'Opening the desktop shortcut did not launch the installed app' }
New-Item -ItemType Directory -Path $profilePath -Force | Out-Null
$profileMarker = Join-Path $profilePath 'verification-marker.txt'
Set-Content -LiteralPath $profileMarker -Value 'preserve this profile'
$profileHash = (Get-FileHash -LiteralPath $profileMarker).Hash
$appAssembly = [IO.Path]::ChangeExtension($app, '.dll')
$appHash = (Get-FileHash -LiteralPath $app).Hash
$assemblyHash = (Get-FileHash -LiteralPath $appAssembly).Hash
try {
    $null = Wait-PreviewWindow $previewProcess
    # Retain the handle to read the exit code after this shortcut-launched process stops.
    $null = $previewProcess.SafeHandle
    Invoke-CheckedProcess $Setup '/S' 180000
    if (-not $previewProcess.WaitForExit(5000) -or $previewProcess.ExitCode -ne 0) {
        throw 'Reinstall did not close the running preview gracefully'
    }
} finally {
    Stop-TestProcess $previewProcess
}
Assert-Shortcut $desktopLink $app
if ((Get-FileHash -LiteralPath $app).Hash -ne $appHash -or
    (Get-FileHash -LiteralPath $appAssembly).Hash -ne $assemblyHash) { throw 'Reinstall changed the installed app binaries' }
if ((Get-FileHash -LiteralPath $profileMarker).Hash -ne $profileHash) { throw 'Reinstall changed the app profile marker' }

Remove-PreviewAndWait
if ((Get-FileHash -LiteralPath $profileMarker).Hash -ne $profileHash) { throw 'Uninstall changed the app profile marker' }

for ($index = 0; $index -lt $PreviousSetup.Count; $index++) {
    $upgradeFrom = $PreviousVersion[$index]
    Invoke-CheckedProcess $PreviousSetup[$index] '/S' 180000
    Assert-Version $upgradeFrom
    Assert-Shortcut $desktopLink $app
    Assert-Shortcut $startLink $app
    Assert-Shortcut $removeLink $uninstaller

    $workbench = $null
    $secondInstance = $null
    $unrelatedProcess = $null
    $unrelatedDirectory = Join-Path $env:RUNNER_TEMP "preview-process-fixture-$([Guid]::NewGuid())"
    try {
        New-Item -ItemType Directory -Path $unrelatedDirectory | Out-Null
        $unrelatedApp = Join-Path $unrelatedDirectory (Split-Path -Leaf $app)
        $fixtureSource = Join-Path $unrelatedDirectory 'Fixture.cs'
        @'
using System;
using System.Windows.Forms;

internal static class Fixture
{
    [STAThread]
    public static void Main()
    {
        using (var window = new Form { Text = "Unrelated installer test fixture" })
            Application.Run(window);
    }
}
'@ | Set-Content -LiteralPath $fixtureSource -Encoding ascii
        $compiler = Join-Path $env:SystemRoot 'Microsoft.NET/Framework64/v4.0.30319/csc.exe'
        & $compiler /nologo /target:winexe /reference:System.Windows.Forms.dll "/out:$unrelatedApp" $fixtureSource
        if ($LASTEXITCODE -ne 0) { throw 'Could not compile the unrelated process fixture' }
        $unrelatedProcess = Start-Process -FilePath $unrelatedApp -PassThru
        $null = Wait-PreviewWindow $unrelatedProcess
        if ($unrelatedProcess.Path -ne $unrelatedApp) {
            throw 'The unrelated same-name process fixture could not start'
        }

        $workbench = Start-Process -FilePath $app -PassThru
        $workbenchWindow = Wait-PreviewWindow $workbench
        $secondWindow = [IntPtr]::Zero
        if (Open-DashboardWindow $workbench $workbenchWindow) {
            Write-Output "VERIFIED Previous $upgradeFrom workbench and its dashboard popup have distinct native windows in one process"
        } else {
            $secondInstance = Start-Process -FilePath $app -PassThru
            $secondWindow = Wait-PreviewWindow $secondInstance
        }
        $previousProcesses = @($workbench, $secondInstance) | Where-Object { $null -ne $_ }
        foreach ($process in $previousProcesses) {
            if ($process.HasExited -or $process.Path -ne $app -or [PreviewInstallTestWindows]::List($process.Id).Count -lt 1) {
                throw 'Previous preview window was no longer running before the upgrade'
            }
        }
        if ($secondInstance) {
            if (-not [PreviewInstallTestWindows]::Hide($secondWindow, $secondInstance.Id)) {
                throw 'Could not hide the second installed preview window for the upgrade fixture'
            }
            for ($attempt = 0; $attempt -lt 20 -and [PreviewInstallTestWindows]::List($secondInstance.Id).Count -gt 0; $attempt++) {
                Start-Sleep -Milliseconds 100
            }
            if ($secondInstance.HasExited -or [PreviewInstallTestWindows]::List($secondInstance.Id).Count -ne 0) {
                throw 'The second preview was expected to be running with a hidden native window'
            }
            Write-Output "VERIFIED Two separate installed $upgradeFrom instances are running, with one native window hidden"
        }
        Invoke-CheckedProcess $Setup '/S' 180000
        foreach ($process in $previousProcesses) {
            if (-not $process.WaitForExit(5000) -or $process.ExitCode -ne 0) {
                throw 'The upgrade did not close every old preview process gracefully'
            }
        }
        if ($unrelatedProcess.HasExited) { throw 'Upgrade closed a same-name process outside the preview directory' }
        if ($ExpectedVersion) { Assert-Version $ExpectedVersion }
        Assert-Shortcut $desktopLink $app
        Assert-Shortcut $startLink $app
        Assert-Shortcut $removeLink $uninstaller
        foreach ($path in @($previousDesktopLink, $previousStartLink, $previousRemoveLink)) {
            if (Test-Path -LiteralPath $path) { throw "Upgrade left an obsolete preview shortcut: $path" }
        }
        if ((Get-FileHash -LiteralPath $app).Hash -ne $appHash -or
            (Get-FileHash -LiteralPath $appAssembly).Hash -ne $assemblyHash) {
            throw 'Upgrade failed to install the binaries verified in the fresh installation'
        }
        if ((Get-FileHash -LiteralPath $profileMarker).Hash -ne $profileHash) { throw 'Upgrade changed the existing WebView2 profile marker' }

        $workbench.Dispose()
        $workbench = Start-Process -FilePath $app -PassThru
        $null = Wait-PreviewWindow $workbench
        Remove-PreviewAndWait
        if (-not $workbench.WaitForExit(5000) -or $workbench.ExitCode -ne 0 -or $unrelatedProcess.HasExited) {
            throw 'Uninstall did not gracefully close only the running installed preview'
        }
        if ((Get-FileHash -LiteralPath $profileMarker).Hash -ne $profileHash) { throw 'Uninstall after upgrade changed the WebView2 profile marker' }
    } finally {
        Stop-TestProcess $workbench
        Stop-TestProcess $secondInstance
        Stop-TestProcess $unrelatedProcess
        Remove-Item -LiteralPath $unrelatedDirectory -Recurse -Force -ErrorAction SilentlyContinue
    }
    Write-Output "VERIFIED Upgrade from $upgradeFrom and uninstall closed only the running preview, with shortcuts and WebView2 profile checked"
}

$fixtureLink = Join-Path $env:RUNNER_TEMP 'unowned-task-shortcut.lnk'
$fixture = (New-Object -ComObject WScript.Shell).CreateShortcut($fixtureLink)
$fixture.TargetPath = Join-Path $env:SystemRoot 'System32/where.exe'
$fixture.Save()
Copy-Item -LiteralPath $fixtureLink -Destination $desktopLink
Copy-Item -LiteralPath $fixtureLink -Destination $publicDesktopLink
$fixtureHash = (Get-FileHash -LiteralPath $fixtureLink).Hash
Invoke-CheckedProcess $Setup '/S' 180000
Assert-Shortcut $previousDesktopLink $app
Assert-Shortcut $startLink $app
if ((Get-ItemProperty -LiteralPath $arp).DesktopShortcut -ne $previousShortcutName) {
    throw 'Installer did not record its own desktop alias when the old name was occupied'
}
Remove-PreviewAndWait -OwnedDesktopLink $previousDesktopLink
foreach ($path in @($desktopLink, $publicDesktopLink)) {
    if ((Get-FileHash -LiteralPath $path).Hash -ne $fixtureHash) { throw "A pre-existing shortcut changed at $path" }
}
Write-Output 'VERIFIED Existing same-name desktop shortcuts were preserved in both scopes'

$productionAfter = @($productionPaths | ForEach-Object { Test-Path -LiteralPath $_ })
if (Compare-Object $productionBefore $productionAfter -SyncWindow 0) { throw 'Preview touched a production app path' }
Write-Output 'VERIFIED Fresh install, shortcuts, embedded WebView2, running-app shutdown, reinstall, uninstall and profile preservation'
