[CmdletBinding()]
param([Parameter(Mandatory)][string]$Setup)

$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_OS -ne 'Windows' -or
    $env:RUNNER_ENVIRONMENT -ne 'github-hosted' -or -not [Environment]::Is64BitProcess) {
    throw 'This diagnostic requires an ephemeral x64 Windows GitHub-hosted runner.'
}
$expected = 'a184579ec920f860f4397bff151727b8486c1a69d5f0ebf77c3fcd782093dd80'
$setupPath = (Resolve-Path -LiteralPath $Setup).Path
if ((Get-FileHash -LiteralPath $setupPath -Algorithm SHA256).Hash.ToLowerInvariant() -ne $expected) {
    throw 'Unexpected 3.1.5 installer SHA-256.'
}

$previewDirectory = 'Titanyung Task WebView2 Preview'
$installDirectory = Join-Path $env:LOCALAPPDATA "Programs/$previewDirectory"
$normalProfile = Join-Path $env:LOCALAPPDATA "$previewDirectory/WebView2Profile"
if ((Test-Path -LiteralPath $installDirectory) -or (Test-Path -LiteralPath $normalProfile)) {
    throw 'The route test requires a clean preview install and profile.'
}
$installer = Start-Process -FilePath $setupPath -ArgumentList '/S' -PassThru
try {
    if (-not $installer.WaitForExit(180000)) {
        $installer.Kill()
        throw 'Timed out installing the exact 3.1.5 preview.'
    }
    if ($installer.ExitCode -ne 0) { throw "3.1.5 setup exit code $($installer.ExitCode)." }
} finally {
    $installer.Dispose()
}

$application = Join-Path $installDirectory 'TaskWebView2Preview.exe'
$version = (Get-Item -LiteralPath $application).VersionInfo.FileVersion
if ($version -notmatch '^3\.1\.5(?:\.0)?$') { throw 'Installed executable version is not 3.1.5.' }
$isolatedProfile = Join-Path $env:RUNNER_TEMP "tvb-route-profile-$([Guid]::NewGuid())"
$binding = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
try {
    $binding.Start()
    $port = $binding.LocalEndpoint.Port
} finally {
    $binding.Stop()
}

$start = [Diagnostics.ProcessStartInfo]::new($application)
$start.UseShellExecute = $false
$start.Environment['WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS'] = "--remote-debugging-port=$port --remote-debugging-address=127.0.0.1"
$start.Environment['WEBVIEW2_USER_DATA_FOLDER'] = $isolatedProfile
$process = [Diagnostics.Process]::Start($start)
try {
    Write-Output "TVB_ROUTE_INSTALL fileVersion=$version sha256=$expected"
    node (Join-Path $PSScriptRoot 'probe.cjs') $port
    if ($LASTEXITCODE -ne 0) { throw "Route diagnostic exited with $LASTEXITCODE." }
} finally {
    if (-not $process.HasExited) {
        if (-not $process.CloseMainWindow() -or -not $process.WaitForExit(5000)) {
            # The suite may leave independent windows. Close only the process it explicitly started.
            $process.Kill()
            $null = $process.WaitForExit(5000)
        }
    }
    $process.Dispose()
    Remove-Item -LiteralPath $isolatedProfile -Recurse -Force -ErrorAction SilentlyContinue
}
