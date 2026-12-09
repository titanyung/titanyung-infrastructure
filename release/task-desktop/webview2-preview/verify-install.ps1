[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Setup,
    [string]$PreviousSetup,
    [string]$ExpectedVersion
)

$ErrorActionPreference = 'Stop'
$Setup = (Resolve-Path -LiteralPath $Setup).Path
$previewName = 'Titanyung Task WebView2 Preview'
$installDir = Join-Path $env:LOCALAPPDATA "Programs/$previewName"
$profile = Join-Path $env:LOCALAPPDATA "$previewName/WebView2Profile"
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

foreach ($path in @($installDir, $profile, $desktopLink, $previousDesktopLink, $publicDesktopLink, $startFolder, $arp)) {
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
if ($ExpectedVersion -and $registration.DisplayVersion -ne $ExpectedVersion) {
    throw "Installed preview version is not $ExpectedVersion"
}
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
foreach ($check in @('controlInitialized', 'secureOrigin', 'workbenchAuthentication', 'linksOpenInNewWindow', 'scriptPopupOpensInNewWindow', 'nativeBackNavigation', 'reloadNavigation', 'televisionFromDashboard', 'brandingRestored', 'workbenchWindowPreserved', 'narrowChromeFits')) {
    if ($smoke.checks.$check -ne $true) { throw "Missing installed app check $check" }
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
try {
    if ($previewProcess.WaitForExit(1000)) { throw 'Preview exited during normal startup' }
    $blockedSetup = Start-Process -FilePath $Setup -ArgumentList '/S' -PassThru
    if (-not $blockedSetup.WaitForExit(30000)) {
        Stop-Process -Id $blockedSetup.Id -Force -ErrorAction SilentlyContinue
        throw 'Setup did not respond to an open preview'
    }
    if ($blockedSetup.ExitCode -ne 3) { throw "Expected setup to detect the running preview, got $($blockedSetup.ExitCode)" }
} finally {
    if (-not $previewProcess.HasExited) {
        if (-not $previewProcess.CloseMainWindow() -or -not $previewProcess.WaitForExit(6000)) {
            Stop-Process -Id $previewProcess.Id -Force -ErrorAction SilentlyContinue
            $null = $previewProcess.WaitForExit(6000)
        }
    }
}

New-Item -ItemType Directory -Path $profile -Force | Out-Null
$profileMarker = Join-Path $profile 'verification-marker.txt'
Set-Content -LiteralPath $profileMarker -Value 'preserve this profile'
$before = (Get-FileHash -LiteralPath $app).Hash
Invoke-CheckedProcess $Setup '/S' 180000
Assert-Shortcut $desktopLink $app
if ((Get-FileHash -LiteralPath $app).Hash -ne $before) { throw 'Reinstall changed the app executable' }
if ((Get-Content -LiteralPath $profileMarker -Raw).Trim() -ne 'preserve this profile') { throw 'Reinstall lost the app profile' }

Remove-PreviewAndWait
if ((Get-Content -LiteralPath $profileMarker -Raw).Trim() -ne 'preserve this profile') { throw 'Uninstall lost the app profile' }

if ($PreviousSetup) {
    Invoke-CheckedProcess (Resolve-Path -LiteralPath $PreviousSetup).Path '/S' 180000
    Assert-Shortcut $previousDesktopLink $app
    Assert-Shortcut $previousStartLink $app
    Assert-Shortcut $previousRemoveLink $uninstaller
    $previousApp = (Get-FileHash -LiteralPath $app).Hash
    if ($previousApp -eq $before) { throw 'Expected a different prior app executable for the upgrade check' }
    Invoke-CheckedProcess $Setup '/S' 180000
    Assert-Shortcut $desktopLink $app
    Assert-Shortcut $startLink $app
    Assert-Shortcut $removeLink $uninstaller
    foreach ($path in @($previousDesktopLink, $previousStartLink, $previousRemoveLink)) {
        if (Test-Path -LiteralPath $path) { throw "Upgrade left a shortcut under the old preview name: $path" }
    }
    if ((Get-FileHash -LiteralPath $app).Hash -ne $before) { throw 'Upgrade failed to install the verified new executable' }
    if ((Get-Content -LiteralPath $profileMarker -Raw).Trim() -ne 'preserve this profile') { throw 'Upgrade lost the existing WebView2 profile' }
    Remove-PreviewAndWait
    Write-Output 'VERIFIED Upgrade renamed the preview shortcuts and preserved its WebView2 profile'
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
Write-Output 'VERIFIED Fresh install, shortcuts, embedded WebView2, running-app detection, reinstall, uninstall and profile preservation'
