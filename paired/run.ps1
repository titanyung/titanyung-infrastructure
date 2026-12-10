$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_OS -ne 'Windows' -or
    $env:RUNNER_ENVIRONMENT -ne 'github-hosted' -or -not [Environment]::Is64BitProcess) {
    throw 'This lab is scoped to ephemeral Windows x64 GitHub-hosted runners.'
}

$payload = Join-Path $env:RUNNER_TEMP 'tvb-edge160-paired/TaskWebView2Preview.exe'
$metadataUri = 'https://edgeupdates.microsoft.com/api/products?view=enterprise'
$officialCdn = @('msedge.sf.dl.delivery.mp.microsoft.com', 'msedge.sb.dl.delivery.mp.microsoft.com',
    'msedge.b.tlu.dl.delivery.mp.microsoft.com')

function Assert-MicrosoftSignature([string]$Path) {
    $signature = Get-AuthenticodeSignature -LiteralPath $Path
    if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Subject -notmatch '(?:^|,\s*)CN=Microsoft Corporation(?:,|$)') {
        throw 'Expected a valid Microsoft Corporation Authenticode signature.'
    }
}

$products = Invoke-RestMethod -Uri $metadataUri -MaximumRedirection 0 -TimeoutSec 35
$products = @($products | Where-Object Product -eq 'Beta')
if ($products.Count -ne 1) { throw 'Microsoft metadata did not contain one Beta product channel.' }
$selected = $products[0].Releases | Where-Object {
    $_.Platform -eq 'Windows' -and $_.Architecture -eq 'x64' -and $_.ProductVersion -match '^160\.\d+\.\d+\.\d+$'
} | Sort-Object @{ Expression = { [Version]$_.ProductVersion }; Descending = $true } | Select-Object -First 1
if (-not $selected) { throw 'The official catalog does not offer the Edge 160 Beta x64 build.' }
$artifacts = @($selected.Artifacts | Where-Object ArtifactName -eq 'msi')
if ($artifacts.Count -ne 1) { throw 'Expected exactly one Beta MSI in official metadata.' }
$artifact = $artifacts[0]
$msiUri = [Uri]$artifact.Location
if (-not $msiUri.IsAbsoluteUri -or $msiUri.Scheme -ne 'https' -or -not $msiUri.IsDefaultPort -or
    $msiUri.UserInfo -or $msiUri.Query -or $msiUri.Fragment -or $msiUri.IdnHost -notin $officialCdn -or
    $msiUri.AbsolutePath -notmatch '^/filestreamingservice/files/[0-9a-f-]{36}/MicrosoftEdgeBetaEnterpriseX64\.msi$' -or
    $artifact.HashAlgorithm -ne 'SHA256' -or $artifact.Hash -notmatch '^[a-f0-9]{64}$') {
    throw 'Microsoft metadata did not provide the expected fixed-host HTTPS x64 Beta MSI and SHA-256.'
}

$msi = Join-Path $env:RUNNER_TEMP 'MicrosoftEdgeBetaEnterpriseX64.msi'
Invoke-WebRequest -Uri $msiUri -OutFile $msi -MaximumRedirection 0 -TimeoutSec 150
$digest = (Get-FileHash -LiteralPath $msi -Algorithm SHA256).Hash
if ($digest -ne $artifact.Hash) { throw 'Beta MSI does not match the official SHA-256.' }
if ($artifact.SizeInBytes -and (Get-Item -LiteralPath $msi).Length -ne $artifact.SizeInBytes) {
    throw 'Beta MSI does not match the official package size.'
}
Assert-MicrosoftSignature $msi
Write-Host "TVB_EDGE160_MICROSOFT verified=$($selected.ProductVersion) sha256=$digest signature=Microsoft"

$installer = Start-Process -FilePath "$env:SystemRoot\System32\msiexec.exe" -ArgumentList @('/i', "`"$msi`"", '/qn', '/norestart') -PassThru
try {
    if (-not $installer.WaitForExit(190000)) { $installer.Kill(); throw 'Beta installation timed out.' }
    if ($installer.ExitCode -notin @(0, 3010)) { throw "Beta MSI exited $($installer.ExitCode)." }
} finally { $installer.Dispose() }

$beta = @(${env:ProgramFiles(x86)}, $env:ProgramFiles) | ForEach-Object {
    Join-Path $_ 'Microsoft/Edge Beta/Application/msedge.exe'
} | Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } | Select-Object -First 1
if (-not $beta) { throw 'Installed Edge Beta executable was not found.' }
Assert-MicrosoftSignature $beta
$installed = (Get-Item -LiteralPath $beta).VersionInfo.ProductVersion
if ($installed -ne $selected.ProductVersion) { throw 'Installed Beta executable did not match official package version.' }


$report = Join-Path $env:RUNNER_TEMP 'edge160-embedded.json'
$start = [Diagnostics.ProcessStartInfo]::new($payload)
$start.UseShellExecute = $false
$start.Environment['TASK_TVB_CLIENT_REPORT'] = $report
$null = $start.Environment.Remove('WEBVIEW2_RELEASE_CHANNELS')
$null = $start.Environment.Remove('WEBVIEW2_BROWSER_EXECUTABLE_FOLDER')
$null = $start.Environment.Remove('WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS')
$process = [Diagnostics.Process]::Start($start)
$embeddedError = $null
try {
    if (-not $process.WaitForExit(80000)) {
        $process.Kill()
        throw 'The embedded Edge 160 test timed out.'
    }
    if (-not (Test-Path -LiteralPath $report)) { throw 'The embedded test produced no report.' }
    $embedded = Get-Content -LiteralPath $report -Raw | ConvertFrom-Json
    Write-Host ('TVB_EDGE160_EMBEDDED ' + ($embedded | ConvertTo-Json -Depth 20 -Compress))
    if ($process.ExitCode -ne 0) { throw "The embedded test exited with $($process.ExitCode)." }
    $expected = [Regex]::Escape($installed)
    if ($embedded.runtimeVersion -notmatch "^$expected\s+beta$" -or $embedded.availableRuntime -notmatch "^$expected\s+beta$") {
        throw 'The embedded test did not select the installed Edge 160 Beta runtime.'
    }
} catch {
    $embeddedError = $_.Exception.Message
    Write-Output "TVB_EDGE160_EMBEDDED_TEST_LIMIT $embeddedError"
} finally { $process.Dispose() }

$desktopLines = @(node browser.cjs)
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
$desktopResult = $null
foreach ($line in $desktopLines) {
    if ($line.StartsWith('TVB_EDGE160_DESKTOP ')) {
        Write-Host $line
        $desktopResult = $line.Substring('TVB_EDGE160_DESKTOP '.Length) | ConvertFrom-Json
    }
}
if ($desktopResult.browserVersion -ne $installed) { throw 'The desktop test did not use the same Edge Beta build.' }
if ($embeddedError) { throw $embeddedError }
Write-Output "TVB_EDGE160_PAIRED runtime=$installed"
