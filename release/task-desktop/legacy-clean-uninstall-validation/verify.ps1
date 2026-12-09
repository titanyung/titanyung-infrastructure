[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_OS -ne 'Windows' -or
    $env:RUNNER_ENVIRONMENT -ne 'github-hosted' -or -not [Environment]::Is64BitProcess) {
    throw 'This installation fixture must run on an ephemeral x64 Windows GitHub-hosted runner.'
}

# UI Automation is available from the Windows .NET Framework desktop host.
if ($PSVersionTable.PSEdition -ne 'Desktop') {
    $desktopPowerShell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    & $desktopPowerShell -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $PSCommandPath
    exit $LASTEXITCODE
}

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'The Windows runner account is not elevated for the test fixture.'
}

Add-Type -AssemblyName UIAutomationClient
Add-Type -AssemblyName UIAutomationTypes

Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text;

public static class LegacyTestWindows
{
    private delegate bool WindowCallback(IntPtr window, IntPtr parameter);

    [DllImport("user32.dll")]
    private static extern bool EnumWindows(WindowCallback callback, IntPtr parameter);
    [DllImport("user32.dll")]
    private static extern bool EnumChildWindows(IntPtr window, WindowCallback callback, IntPtr parameter);
    [DllImport("user32.dll")]
    private static extern uint GetWindowThreadProcessId(IntPtr window, out uint processId);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern int GetClassName(IntPtr window, StringBuilder name, int size);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern IntPtr SendMessageTimeout(IntPtr window, uint message, UIntPtr wParam,
        StringBuilder lParam, uint flags, uint timeout, out UIntPtr result);
    [DllImport("user32.dll")]
    private static extern bool IsWindowVisible(IntPtr window);
    [DllImport("user32.dll")]
    private static extern bool IsWindowEnabled(IntPtr window);
    [DllImport("user32.dll")]
    private static extern int GetDlgCtrlID(IntPtr window);
    [DllImport("user32.dll")]
    private static extern bool PostMessage(IntPtr window, uint message, IntPtr wParam, IntPtr lParam);

    public sealed class ControlInfo
    {
        public long Handle { get; set; }
        public string Class { get; set; }
        public string Text { get; set; }
        public bool Visible { get; set; }
        public bool Enabled { get; set; }
        public bool TopLevel { get; set; }
        public int Id { get; set; }
    }

    private static ControlInfo Describe(IntPtr window, bool topLevel)
    {
        var name = new StringBuilder(96);
        GetClassName(window, name, name.Capacity);
        var windowClass = name.ToString();
        var text = new StringBuilder(180);
        UIntPtr ignored;
        if (topLevel || windowClass == "Button" || windowClass == "Static")
            SendMessageTimeout(window, 0x000D, new UIntPtr((uint)text.Capacity), text,
                0x0002, 60, out ignored);
        return new ControlInfo {
            Handle = window.ToInt64(), Class = windowClass, Text = text.ToString(),
            Visible = IsWindowVisible(window), Enabled = IsWindowEnabled(window),
            TopLevel = topLevel, Id = topLevel ? 0 : GetDlgCtrlID(window)
        };
    }

    public static ControlInfo[] List(int processId)
    {
        var result = new List<ControlInfo>();
        EnumWindows(delegate(IntPtr root, IntPtr unused) {
            uint owner;
            GetWindowThreadProcessId(root, out owner);
            if (owner != (uint)processId || result.Count >= 32)
                return true;

            result.Add(Describe(root, true));
            EnumChildWindows(root, delegate(IntPtr child, IntPtr unusedChild) {
                if (result.Count >= 32)
                    return false;
                GetWindowThreadProcessId(child, out owner);
                if (owner == (uint)processId)
                {
                    var control = Describe(child, false);
                    if (control.Class == "Button" || control.Class == "Static" || control.Class == "#32770")
                        result.Add(control);
                }
                return true;
            }, IntPtr.Zero);
            return true;
        }, IntPtr.Zero);
        return result.ToArray();
    }

    public static bool Click(long handle, int processId, string expectedText)
    {
        var window = new IntPtr(handle);
        uint owner;
        GetWindowThreadProcessId(window, out owner);
        if (owner != (uint)processId)
            return false;
        var control = Describe(window, false);
        return control.Class == "Button" && control.Visible && control.Enabled &&
            control.Text == expectedText && PostMessage(window, 0x00F5, IntPtr.Zero, IntPtr.Zero);
    }
}
'@

$helper = Join-Path $PSScriptRoot 'Titanyung-Task-Uninstall-Old.exe'
if (-not (Test-Path -LiteralPath $helper -PathType Leaf)) {
    throw 'Missing legacy uninstall helper.'
}

$fixtures = [ordered]@{
    '3.1.1' = 'cb0cdb5ee0b301641777bbf5241057167bc2aa508651a9fcc95dc6d404ae9eaf'
    '3.1.2' = 'f449b811cab935f48150c374c382514e47a8bf6456a566ba6fbb3277c1386603'
    'r2' = '8b310b52d53664c538c36c9e91627a0e789c46932d147c6dc8df6c1f0a401816'
    'r3' = '6f2d9bac41867303eaed8fb90568dc91c48ed20e7da13d6ae698aade53227ad3'
}
$repairedR3 = '420f18db930c2db317f941d84830d8578de63436ea97d12800483507a0de43d3'
$legacyId = 'af057fa8-e7cf-5e47-9de3-a5c930593724'
$legacyInstallKey = "HKLM:\Software\$legacyId"
$legacyUninstallKey = "HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\$legacyId"
$legacyUserInstallKey = "HKCU:\Software\$legacyId"
$legacyUserUninstallKey = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\$legacyId"
$previewKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\TitanyungTaskWebView2Preview'
$legacyRoot = Join-Path $env:ProgramFiles 'Titanyung Task'
$legacyExe = Join-Path $legacyRoot 'Titanyung Task.exe'
$legacyUninstaller = Join-Path $legacyRoot 'Uninstall Titanyung Task.exe'
$backupRoot = Join-Path $env:ProgramData 'Titanyung-Task-Repair'
$previewRoot = Join-Path $env:LOCALAPPDATA 'Programs\Titanyung Task WebView2 Preview'
$previewProfile = Join-Path $env:LOCALAPPDATA 'Titanyung Task WebView2 Preview\WebView2Profile'
$legacyProfile = Join-Path $env:APPDATA 'titanyung-task'
$legacyProductProfile = Join-Path $env:APPDATA 'Titanyung Task'

foreach ($path in @($legacyRoot, $backupRoot, $previewRoot, $previewProfile, $legacyProfile,
           $legacyProductProfile, $legacyInstallKey, $legacyUninstallKey, $legacyUserInstallKey,
           $legacyUserUninstallKey, $previewKey)) {
    if (Test-Path -LiteralPath $path) { throw "Refusing to use existing runner path: $path" }
}

function Assert-Sha256 {
    param([string]$Path, [string]$Expected)
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf) -or
        (Get-FileHash -Algorithm SHA256 -LiteralPath $Path).Hash -ne $Expected) {
        throw "Fixture hash changed or is missing: $Path"
    }
}

function Write-Sentinel {
    param([string]$Path, [string]$Contents)
    [IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($Path)) | Out-Null
    [IO.File]::WriteAllText($Path, $Contents, [Text.Encoding]::UTF8)
    return (Get-FileHash -Algorithm SHA256 -LiteralPath $Path).Hash
}

$sentinels = [ordered]@{}
foreach ($revision in $fixtures.Keys) {
    $sample = Join-Path $PSScriptRoot "legacy-uninstaller-$revision.exe"
    Assert-Sha256 $sample $fixtures[$revision]
    $originalSha512 = (Get-FileHash -Algorithm SHA512 -LiteralPath $sample).Hash.ToLowerInvariant()
    $name = Join-Path $backupRoot "$originalSha512.before-crc-repair"
    $sentinels[$name] = Write-Sentinel $name "intentionally invalid historic backup for $revision"
}

$previewExe = Join-Path $previewRoot 'TaskWebView2Preview.exe'
$sentinels[$previewExe] = Write-Sentinel $previewExe 'preview installation must remain'
foreach ($profilePath in @($previewProfile, $legacyProfile, $legacyProductProfile)) {
    $marker = Join-Path $profilePath 'fixture-marker'
    $sentinels[$marker] = Write-Sentinel $marker 'profile must remain'
}

$legacyExeHash = Write-Sentinel $legacyExe 'legacy installation fixture'
$legacyArchive = Join-Path $legacyRoot 'resources\app.asar'
$legacyArchiveHash = Write-Sentinel $legacyArchive 'legacy archive that removal should delete'

function Set-FixtureRegistry {
    param([string]$Key, [string]$Name, [string]$Value)
    if (-not (Test-Path -LiteralPath $Key)) { New-Item -Path $Key -Force | Out-Null }
    New-ItemProperty -LiteralPath $Key -Name $Name -PropertyType String -Value $Value -Force | Out-Null
}

Set-FixtureRegistry $legacyInstallKey 'InstallLocation' $legacyRoot
Set-FixtureRegistry $legacyInstallKey 'ShortcutName' 'Titanyung Task'
Set-FixtureRegistry $legacyInstallKey 'KeepShortcuts' 'true'
Set-FixtureRegistry $legacyUninstallKey 'DisplayName' 'Titanyung Task'
Set-FixtureRegistry $legacyUninstallKey 'UninstallString' ('"{0}" /allusers' -f $legacyUninstaller)
Set-FixtureRegistry $previewKey 'DisplayName' 'Titanyung Task WebView2 Preview'
Set-FixtureRegistry $previewKey 'InstallLocation' $previewRoot
$previewUninstallValue = '"preview fixture must remain"'
Set-FixtureRegistry $previewKey 'UninstallString' $previewUninstallValue

function Assert-OtherInstallationsUnchanged {
    foreach ($path in $sentinels.Keys) { Assert-Sha256 $path $sentinels[$path] }
    $entry = Get-ItemProperty -LiteralPath $previewKey
    if ($entry.DisplayName -ne 'Titanyung Task WebView2 Preview' -or
        $entry.InstallLocation -ne $previewRoot -or $entry.UninstallString -ne $previewUninstallValue) {
        throw 'Preview registry was changed.'
    }
}

function Assert-LegacyNotRemoved {
    param([string]$ExpectedUninstaller)
    Assert-Sha256 $legacyExe $legacyExeHash
    Assert-Sha256 $legacyArchive $legacyArchiveHash
    Assert-Sha256 $legacyUninstaller $ExpectedUninstaller
    if ((Get-ItemProperty -LiteralPath $legacyInstallKey).InstallLocation -ne $legacyRoot -or
        (Get-ItemProperty -LiteralPath $legacyUninstallKey).UninstallString -ne ('"{0}" /allusers' -f $legacyUninstaller)) {
        throw 'Legacy registry was changed before confirmation.'
    }
    Assert-OtherInstallationsUnchanged
}

function Get-VerifiedChild {
    param([int]$HelperId)
    $children = Get-CimInstance -ClassName Win32_Process -Filter (
        "ParentProcessId = $HelperId AND Name = 'task-legacy-uninstall.exe'")
    foreach ($child in $children) {
        if ([string]::IsNullOrWhiteSpace($child.ExecutablePath) -or
            $child.ExecutablePath -eq $legacyUninstaller -or
            [IO.Path]::GetFileName($child.ExecutablePath) -ne 'task-legacy-uninstall.exe') {
            throw 'Unexpected path for the staged NSIS uninstaller.'
        }
        Assert-Sha256 $child.ExecutablePath $repairedR3
        if ($child.CommandLine -notmatch '(?i)(?:^|\s)/allusers(?:\s|$)' -or
            $child.CommandLine -notmatch [regex]::Escape("_?=$legacyRoot") -or
            $child.CommandLine -match '(?i)(?:^|\s)(?:/S|--updated|--delete-app-data)(?:\s|$)') {
            throw 'Unexpected arguments for the native uninstall confirmation.'
        }
        return $child
    }
}

function Normalize-ButtonName {
    param([string]$Name)
    return ($Name -replace '&', '' -replace '\s*\([A-Za-z]\)\s*$','').Trim()
}

function Get-DialogButton {
    param([int]$ProcessId, [string]$NamePattern)
    # Prefer the native NSIS IDOK button when its actual caption matches.
    $native = [LegacyTestWindows]::List($ProcessId) | Where-Object {
        -not $_.TopLevel -and $_.Class -eq 'Button' -and $_.Visible -and $_.Enabled -and
            (Normalize-ButtonName $_.Text) -match $NamePattern
    } | Sort-Object @{ Expression = { if ($_.Id -eq 1) { 0 } else { 1 } } } | Select-Object -First 1
    if ($null -ne $native) {
        return [pscustomobject]@{ Handle = $native.Handle; Text = $native.Text; ProcessId = $ProcessId; Automation = $null }
    }

    $root = [System.Windows.Automation.AutomationElement]::RootElement
    $pidProperty = [System.Windows.Automation.AutomationElement]::ProcessIdProperty
    $controlProperty = [System.Windows.Automation.AutomationElement]::ControlTypeProperty
    $pidCondition = New-Object System.Windows.Automation.PropertyCondition($pidProperty, $ProcessId)
    $buttonCondition = New-Object System.Windows.Automation.PropertyCondition(
        $controlProperty, [System.Windows.Automation.ControlType]::Button)
    $dialogs = $root.FindAll([System.Windows.Automation.TreeScope]::Children, $pidCondition)
    foreach ($dialog in $dialogs) {
        try {
            if ($dialog.Current.ClassName -ne '#32770' -or $dialog.Current.IsOffscreen) { continue }
            foreach ($button in $dialog.FindAll([System.Windows.Automation.TreeScope]::Descendants, $buttonCondition)) {
                $name = Normalize-ButtonName $button.Current.Name
                if ($name -notmatch $NamePattern -or -not $button.Current.IsEnabled -or $button.Current.IsOffscreen) {
                    continue
                }
                $invoker = $null
                if ($button.TryGetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern, [ref]$invoker)) {
                    return [pscustomobject]@{ Handle = 0; Text = $name; ProcessId = $ProcessId; Automation = $invoker }
                }
            }
        }
        catch [System.Windows.Automation.ElementNotAvailableException] { }
    }
}

function Invoke-MatchedButton {
    param($Button)
    if ($Button.Handle) {
        if (-not [LegacyTestWindows]::Click($Button.Handle, $Button.ProcessId, $Button.Text)) {
            throw 'The verified native button changed before it could be invoked.'
        }
        return
    }
    $Button.Automation.Invoke()
}

function Write-InteractiveDiagnostics {
    param([int]$HelperId, [int]$ObservedChild)
    $matches = @(Get-CimInstance -ClassName Win32_Process -Filter "Name = 'task-legacy-uninstall.exe'")
    $children = @($matches | ForEach-Object {
        $matchesDigest = $false
        if ($_.ExecutablePath) {
            try { $matchesDigest = (Get-FileHash -Algorithm SHA256 -LiteralPath $_.ExecutablePath).Hash -eq $repairedR3 } catch { }
        }
        [ordered]@{
            pid = $_.ProcessId
            parent = $_.ParentProcessId
            session = $_.SessionId
            repairedR3 = $matchesDigest
            allUsers = $_.CommandLine -match '(?i)(?:^|\s)/allusers(?:\s|$)'
            boundInstall = $_.CommandLine -match [regex]::Escape("_?=$legacyRoot")
            silentArgument = $_.CommandLine -match '(?i)(?:^|\s)/S(?:\s|$)'
            windows = [LegacyTestWindows]::List([int]$_.ProcessId)
        }
    })
    $snapshot = [ordered]@{
        helperPid = $HelperId
        helperWindows = [LegacyTestWindows]::List($HelperId)
        verifiedChildEverObserved = $ObservedChild -ne 0
        verifiedChildPid = $ObservedChild
        stagedCandidates = $children
    }
    Write-Output ('LEGACY_INTERACTIVE_UI ' + ($snapshot | ConvertTo-Json -Depth 7 -Compress))
}

$silentVerified = @()
$originalHandle = $null
$process = $null
$verifiedChildId = $null
try {
    foreach ($revision in $fixtures.Keys) {
        $sample = Join-Path $PSScriptRoot "legacy-uninstaller-$revision.exe"
        Copy-Item -LiteralPath $sample -Destination $legacyUninstaller -Force
        # Keep the installed binary readable, but deny all writes and replacement.
        $originalHandle = [IO.File]::Open($legacyUninstaller, 'Open', 'Read', 'Read')
        try {
            $process = Start-Process -FilePath $helper -ArgumentList '/S' -PassThru
            if (-not $process.WaitForExit(16000)) { throw "Staging-only mode did not exit for $revision." }
            if ($process.ExitCode -ne 0) { throw "Staging-only mode returned $($process.ExitCode) for $revision." }
            Assert-LegacyNotRemoved $fixtures[$revision]
            $silentVerified += $revision
        }
        finally {
            $originalHandle.Dispose()
            $originalHandle = $null
        }
    }

    Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'legacy-uninstaller-r3.exe') -Destination $legacyUninstaller -Force
    $originalHandle = [IO.File]::Open($legacyUninstaller, 'Open', 'Read', 'Read')
    $process = Start-Process -FilePath $helper -PassThru
    $confirm = $null
    $welcomeAdvanced = $false
    $until = [DateTime]::UtcNow.AddSeconds(35)
    do {
        $child = Get-VerifiedChild $process.Id
        if ($null -ne $child) {
            $verifiedChildId = [int]$child.ProcessId
            $confirm = Get-DialogButton $verifiedChildId '^(?i:Uninstall|\u5378\s*\u8f7d)$'
            if ($null -eq $confirm -and -not $welcomeAdvanced) {
                $welcome = [LegacyTestWindows]::List($verifiedChildId) | Where-Object {
                    $_.Visible -and $_.Text -match 'Welcome to Titanyung Task Uninstall|\u6b22\u8fce.*Titanyung Task'
                } | Select-Object -First 1
                if ($null -ne $welcome) {
                    $next = Get-DialogButton $verifiedChildId '^(?i:Next|\u4e0b\u4e00\u6b65)\s*>?$'
                    if ($null -ne $next) {
                        Assert-LegacyNotRemoved $fixtures['r3']
                        Invoke-MatchedButton $next
                        $welcomeAdvanced = $true
                    }
                }
            }
        }
        if ($null -ne $confirm) { break }
        if ($process.HasExited) { throw 'The helper exited before the verified confirmation appeared.' }
        Start-Sleep -Milliseconds 150
    } while ([DateTime]::UtcNow -lt $until)
    Write-InteractiveDiagnostics $process.Id $verifiedChildId
    if ($null -eq $confirm) { throw 'The staged r3 uninstaller never displayed its confirmation.' }

    Assert-LegacyNotRemoved $fixtures['r3']
    $originalHandle.Dispose()
    $originalHandle = $null
    Invoke-MatchedButton $confirm

    $until = [DateTime]::UtcNow.AddSeconds(35)
    while ((Test-Path -LiteralPath $legacyRoot) -or (Test-Path -LiteralPath $legacyInstallKey) -or
           (Test-Path -LiteralPath $legacyUninstallKey)) {
        if ([DateTime]::UtcNow -ge $until) { throw 'Legacy installation remained after confirmation.' }
        Start-Sleep -Milliseconds 150
    }
    Assert-OtherInstallationsUnchanged

    # NSIS can present its completion page after removing the app files.
    $finishInvoked = $false
    $finishUntil = [DateTime]::UtcNow.AddSeconds(12)
    while (-not $process.HasExited -and [DateTime]::UtcNow -lt $finishUntil) {
        if (-not $finishInvoked) {
            $finishChild = Get-VerifiedChild $process.Id
            if ($null -ne $finishChild -and $finishChild.ProcessId -eq $verifiedChildId) {
                $finish = Get-DialogButton $verifiedChildId '^(?i:Finish|Close|\u5b8c\u6210|\u5173\u95ed)$'
                if ($null -ne $finish) {
                    $finishInvoked = $true
                    Invoke-MatchedButton $finish
                }
            }
        }
        Start-Sleep -Milliseconds 150
    }
    if (-not $process.HasExited) { throw 'The helper did not close after the normal uninstall completed.' }
    if ($process.ExitCode -ne 0) { throw "Interactive uninstall returned $($process.ExitCode)." }

    $report = [ordered]@{
        stagingOnlyVerified = $silentVerified
        stagedR3DigestChecked = $true
        nativeConfirmationWithoutMutation = $true
        legacyInstallAndRegistryRemovedAfterClick = $true
        previewAndProfilesUnchanged = $true
        mismatchedBackupsUnchanged = $true
    }
    Write-Output ('LEGACY_CLEAN_UNINSTALL_VERIFIED ' + ($report | ConvertTo-Json -Compress))
}
finally {
    if ($null -ne $originalHandle) { $originalHandle.Dispose() }
    if ($null -ne $process -and -not $process.HasExited) {
        if ($null -ne $verifiedChildId) {
            $child = Get-VerifiedChild $process.Id
            if ($null -ne $child -and $child.ProcessId -eq $verifiedChildId) {
                Stop-Process -Id $verifiedChildId -Force -ErrorAction SilentlyContinue
            }
        }
        Stop-Process -Id $process.Id -Force -ErrorAction SilentlyContinue
    }
}
