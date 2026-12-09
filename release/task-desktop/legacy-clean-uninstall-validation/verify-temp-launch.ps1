$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted' -or $env:RUNNER_OS -ne 'Windows') {
    throw 'Requires a fresh Windows test runner'
}
$helper = Join-Path $PSScriptRoot 'Titanyung-Task-Uninstall-Old-v2.exe'
$old = Join-Path $env:ProgramFiles 'Titanyung Task'
$original = Join-Path $old 'Uninstall Titanyung Task.exe'
$guid = 'af057fa8-e7cf-5e47-9de3-a5c930593724'
$registry = "HKLM:\Software\$guid"
$removal = "HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\$guid"
$backup = Join-Path $env:ProgramData 'Titanyung-Task-Repair'
$profile = Join-Path $env:LOCALAPPDATA 'Titanyung Task WebView2 Preview\WebView2Profile'
$legacyProfile = Join-Path $env:APPDATA 'Titanyung Task'
foreach ($p in @($old,$registry,$removal,$backup,$profile,$legacyProfile)) {
    if (Test-Path -LiteralPath $p) { throw "Test target already exists: $p" }
}
foreach ($p in @($old,$backup,$profile,$legacyProfile)) { New-Item -ItemType Directory -Path $p -Force | Out-Null }
foreach ($p in @($registry,$removal)) { New-Item -Path $p -Force | Out-Null }
New-ItemProperty -LiteralPath $registry -Name 'InstallLocation' -Value $old | Out-Null
New-ItemProperty -LiteralPath $removal -Name 'DisplayName' -Value 'Titanyung Task' | Out-Null
Set-Content (Join-Path $old 'legacy-files.fixture') 'old'
Set-Content (Join-Path $backup 'previous-backup.fixture') 'preserve backup'
Set-Content (Join-Path $profile 'profile.fixture') 'preserve profile'
Set-Content (Join-Path $legacyProfile 'profile.fixture') 'preserve old profile'

$fixture = Join-Path $PSScriptRoot 'legacy-uninstaller-r3.exe'
if ((Get-FileHash -LiteralPath $fixture).Hash.ToLowerInvariant() -ne '6f2d9bac41867303eaed8fb90568dc91c48ed20e7da13d6ae698aade53227ad3') { throw 'Unexpected old uninstaller' }
Copy-Item -LiteralPath $fixture -Destination $original
$verified = Join-Path $env:RUNNER_TEMP 'task-legacy-uninstall.exe'
@'
const crypto = require('node:crypto');
const fs = require('node:fs');
const {embeddedUninstallers} = require('./release/task-desktop/fix-nsis-uninstaller.cjs');
const hash = bin => crypto.createHash('sha256').update(bin).digest('hex');
const helper = fs.readFileSync(process.argv[2]);
if (hash(helper) !== 'dca7fecaa6b4d9a69ca5e8488663343febbaa75e8b4ac437bf8257d13c8625cc') throw Error('unexpected helper');
const bin = embeddedUninstallers(helper).find(bin => hash(bin) === '420f18db930c2db317f941d84830d8578de63436ea97d12800483507a0de43d3');
if (!bin) throw Error('missing verified r3 payload');
fs.writeFileSync(process.argv[3], bin, {flag: 'wx'});
'@ | node - $helper $verified
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
$process = Start-Process -FilePath $verified -ArgumentList "/allusers /S _?=$old" -PassThru
if (-not $process.WaitForExit(35000) -or $process.ExitCode -ne 0) { throw 'Temporary native uninstallation failed' }
foreach ($p in @($old,$registry,$removal)) {
    if (Test-Path -LiteralPath $p) { throw "Old installation remained: $p" }
}
foreach ($p in @((Join-Path $backup 'previous-backup.fixture'),(Join-Path $profile 'profile.fixture'),(Join-Path $legacyProfile 'profile.fixture'))) {
    if (-not (Test-Path -LiteralPath $p)) { throw "Data should have been retained: $p" }
}
Write-Output 'VERIFIED_TEMP_NATIVE_COMMAND The exact embedded r3 uninstaller removed the old installation and retained backups and profiles'
