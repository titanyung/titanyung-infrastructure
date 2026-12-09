$ErrorActionPreference = 'Stop'
$tool = Join-Path $PSScriptRoot 'Titanyung-Task-Remove-Legacy-Electron.exe'
$allowlist = Get-Content -Raw (Join-Path (Split-Path -Parent $PSScriptRoot) 'legacy-uninstallers.json') | ConvertFrom-Json
$oldDir = Join-Path $env:ProgramFiles 'Titanyung Task'
$program = Join-Path $oldDir 'Titanyung Task.exe'
$uninstaller = Join-Path $oldDir 'Uninstall Titanyung Task.exe'
$appId = 'af057fa8-e7cf-5e47-9de3-a5c930593724'
$legacyAppKey = "HKLM:\Software\$appId"
$legacyUninstallKey = "HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\$appId"
$electronProfile = Join-Path $env:APPDATA 'Titanyung Task'
$webviewProfile = Join-Path $env:LOCALAPPDATA 'Titanyung Task WebView2 Preview/WebView2Profile'
$webviewDir = Join-Path $env:LOCALAPPDATA 'Programs/Titanyung Task WebView2 Preview'
$webviewKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\TitanyungTaskWebView2Preview'

function Invoke-ExpectedExit {
    param([string]$Path, [string]$Arguments, [int]$ExitCode)
    $process = Start-Process -FilePath $Path -ArgumentList $Arguments -PassThru
    if (-not $process.WaitForExit(45000)) { throw "Timed out waiting for $Path" }
    if ($process.ExitCode -ne $ExitCode) { throw "$Path returned $($process.ExitCode), expected $ExitCode" }
}

foreach ($path in @($oldDir, $electronProfile, $webviewDir, $webviewProfile, $legacyAppKey, $legacyUninstallKey, $webviewKey)) {
    if (Test-Path -LiteralPath $path) { throw 'The legacy recovery test needs an isolated Windows runner' }
}
foreach ($path in @($oldDir, $electronProfile, $webviewDir, $webviewProfile)) {
    New-Item -ItemType Directory -Path $path -Force | Out-Null
}
foreach ($path in @($legacyAppKey, $legacyUninstallKey, $webviewKey)) { New-Item -Path $path -Force | Out-Null }
New-ItemProperty -LiteralPath $legacyAppKey -Name 'InstallLocation' -Value $oldDir | Out-Null
New-ItemProperty -LiteralPath $legacyAppKey -Name 'ShortcutName' -Value '任务管理系统' | Out-Null
New-ItemProperty -LiteralPath $legacyUninstallKey -Name 'DisplayName' -Value '任务管理系统' | Out-Null
New-ItemProperty -LiteralPath $webviewKey -Name 'DisplayName' -Value '任务管理系统 WebView2 预览' | Out-Null
Copy-Item -LiteralPath (Join-Path $env:SystemRoot 'System32/where.exe') -Destination $program
foreach ($path in @($electronProfile, $webviewDir, $webviewProfile)) {
    Set-Content -LiteralPath (Join-Path $path 'recovery-sentinel.txt') -Value 'keep this data'
}

foreach ($release in $allowlist) {
    $sample = Join-Path $PSScriptRoot "legacy-uninstaller-$($release.release).exe"
    if ((Get-FileHash -LiteralPath $sample).Hash.ToLowerInvariant() -ne $release.old_sha256) { throw 'Unexpected original legacy uninstaller bytes' }
    Copy-Item -LiteralPath $sample -Destination $uninstaller -Force
    Invoke-ExpectedExit $tool '/S' 0
    if ((Get-FileHash -LiteralPath $uninstaller).Hash.ToLowerInvariant() -ne $release.repaired_sha256) { throw 'The helper changed bytes outside the known repair' }
    $backup = Join-Path $env:ProgramData 'Titanyung-Task-Repair'
    $backups = @(Get-ChildItem -LiteralPath $backup -File | ForEach-Object { (Get-FileHash -LiteralPath $_.FullName).Hash.ToLowerInvariant() })
    if ($backups -notcontains $release.old_sha256) { throw 'Missing backup of the old uninstaller' }
    Invoke-ExpectedExit $tool '/S' 0
    if ((Get-FileHash -LiteralPath $uninstaller).Hash.ToLowerInvariant() -ne $release.repaired_sha256) { throw 'Repeat repair changed a valid uninstaller' }
    Write-Output "VERIFIED_LEGACY_CRC $($release.release)"
}

$verifiedCopy = Join-Path $env:RUNNER_TEMP 'verified-legacy-uninstaller.exe'
Copy-Item -LiteralPath $uninstaller -Destination $verifiedCopy
$fixture = [IO.File]::ReadAllBytes($uninstaller)
$fixture[$fixture.Length - 10] = $fixture[$fixture.Length - 10] -bxor 1
[IO.File]::WriteAllBytes($uninstaller, $fixture)
$unknownHash = (Get-FileHash -LiteralPath $uninstaller).Hash
Invoke-ExpectedExit $tool '/S' 3
if ((Get-FileHash -LiteralPath $uninstaller).Hash -ne $unknownHash) { throw 'Unknown uninstaller bytes changed' }
Copy-Item -LiteralPath $verifiedCopy -Destination $uninstaller -Force
if (-not (Test-Path -LiteralPath $program)) { throw 'Repair should not remove the old program before native uninstall' }

Invoke-ExpectedExit $uninstaller '/allusers /S' 0
$deadline = [DateTime]::UtcNow.AddSeconds(40)
while (((Test-Path -LiteralPath $oldDir) -or (Test-Path -LiteralPath $legacyUninstallKey)) -and [DateTime]::UtcNow -lt $deadline) {
    Start-Sleep -Milliseconds 250
}
if (Test-Path -LiteralPath $oldDir) { throw 'The verified native uninstaller did not remove the old program directory' }
if ((Test-Path -LiteralPath $legacyAppKey) -or (Test-Path -LiteralPath $legacyUninstallKey)) { throw 'Old Electron registration was left behind' }
if (-not (Test-Path -LiteralPath $webviewKey)) { throw 'The WebView2 registration was removed' }
foreach ($path in @($electronProfile, $webviewDir, $webviewProfile)) {
    if ((Get-Content (Join-Path $path 'recovery-sentinel.txt') -Raw).Trim() -ne 'keep this data') { throw 'A profile or the WebView2 installation changed' }
}
Write-Output 'VERIFIED Legacy removal completed while preserving both profiles and the WebView2 installation'
