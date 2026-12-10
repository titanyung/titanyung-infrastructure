$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_OS -ne 'Windows' -or
    $env:RUNNER_ENVIRONMENT -ne 'github-hosted' -or -not [Environment]::Is64BitProcess) {
    throw 'This lab must run on ephemeral hosted Windows x64.'
}

$payload = Join-Path $env:RUNNER_TEMP 'tvb-webview2-inprivate-lab/TaskWebView2Preview.exe'

function Measure-Mode([string]$Mode, [bool]$PrivateMode) {
    $report = Join-Path $env:RUNNER_TEMP "tvb-webview2-inprivate-lab-$Mode.json"
    $start = [Diagnostics.ProcessStartInfo]::new($payload)
    $start.UseShellExecute = $false
    $start.Environment['TASK_TVB_CLIENT_REPORT'] = $report
    $start.Environment['TASK_TVB_LAB_INPRIVATE'] = if ($PrivateMode) { '1' } else { '0' }
    foreach ($name in @('WEBVIEW2_BROWSER_EXECUTABLE_FOLDER', 'WEBVIEW2_RELEASE_CHANNELS', 'WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS')) {
        $null = $start.Environment.Remove($name)
    }

    $process = [Diagnostics.Process]::Start($start)
    try {
        if (-not $process.WaitForExit(75000)) { $process.Kill(); throw "The $Mode probe timed out." }
        if (-not (Test-Path -LiteralPath $report)) { throw "The $Mode probe produced no report." }
        $result = Get-Content -LiteralPath $report -Raw | ConvertFrom-Json
        Write-Host ('TVB_INPRIVATE_LAB ' + (@{ mode = $Mode; diagnostic = $result } | ConvertTo-Json -Depth 30 -Compress))
        if ($process.ExitCode -ne 0) { throw "The $Mode probe exited with $($process.ExitCode)." }
        return $result
    } finally { $process.Dispose() }
}

$regular = Measure-Mode -Mode 'regular' -PrivateMode $false
$private = Measure-Mode -Mode 'inprivate' -PrivateMode $true
if (-not $regular.runtimeVersion -or $regular.runtimeVersion -ne $private.runtimeVersion) {
    throw 'The two results did not use the same full WebView2 Runtime.'
}
if ($regular.cases[0].isInPrivate -ne $false -or $private.cases[0].isInPrivate -ne $true -or
    $regular.cases[0].effectiveLevel -ne 'Basic' -or $private.cases[0].effectiveLevel -ne 'Basic') {
    throw 'Controller readback did not prove regular and InPrivate with Basic in both.'
}
foreach ($result in @($regular,$private)) {
    if ($result.cases[0].error -or $result.cases[0].providerObservedMs -lt 21000) {
        throw 'A controller failed to observe the provider for the requested interval.'
    }
}
Write-Host "TVB_INPRIVATE_LAB_VERIFIED runtime=$($regular.runtimeVersion) controls=regular-basic,inprivate-basic"
