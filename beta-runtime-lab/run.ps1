$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_OS -ne 'Windows' -or
    $env:RUNNER_ENVIRONMENT -ne 'github-hosted' -or -not [Environment]::Is64BitProcess) {
    throw 'This lab is scoped to ephemeral Windows x64 GitHub-hosted runners.'
}

$payload = Join-Path $env:RUNNER_TEMP 'tvb-edge-beta-app/TaskWebView2Preview.exe'
$requestedBeta = [Version]'159.0.4402.48'
$metadataUri = 'https://edgeupdates.microsoft.com/api/products?view=enterprise'
$officialCdn = @('msedge.sf.dl.delivery.mp.microsoft.com', 'msedge.sb.dl.delivery.mp.microsoft.com',
    'msedge.b.tlu.dl.delivery.mp.microsoft.com')

function Assert-MicrosoftSignature([string]$Path) {
    $signature = Get-AuthenticodeSignature -LiteralPath $Path
    if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Subject -notmatch '(?:^|,\s*)CN=Microsoft Corporation(?:,|$)') {
        throw 'Expected a valid Microsoft Corporation Authenticode signature.'
    }
}

function Measure-Channel([string]$Label, [string]$Channel, [string]$FixedFolder) {
    $report = Join-Path $env:RUNNER_TEMP "tvb-edge-lab-$Label.json"
    $start = [Diagnostics.ProcessStartInfo]::new($payload)
    $start.UseShellExecute = $false
    $start.Environment['TASK_TVB_CLIENT_REPORT'] = $report
    $start.Environment['WEBVIEW2_RELEASE_CHANNELS'] = $Channel
    $null = $start.Environment.Remove('WEBVIEW2_BROWSER_EXECUTABLE_FOLDER')
    $null = $start.Environment.Remove('WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS')
    if ($FixedFolder) { $start.Environment['WEBVIEW2_BROWSER_EXECUTABLE_FOLDER'] = $FixedFolder }
    $process = [Diagnostics.Process]::Start($start)
    try {
        if (-not $process.WaitForExit(85000)) {
            $process.Kill()
            throw "The $Label probe timed out."
        }
        if (-not (Test-Path -LiteralPath $report)) { throw "The $Label probe produced no report." }
        $result = Get-Content -LiteralPath $report -Raw | ConvertFrom-Json
        Write-Host ('TVB_EDGE_LAB_REPORT ' + (@{ label = $Label; diagnostic = $result } | ConvertTo-Json -Depth 30 -Compress))
        if ($process.ExitCode -ne 0) { throw "The $Label probe exited with $($process.ExitCode)." }
        return $result
    } finally { $process.Dispose() }
}

$baseline = Measure-Channel -Label 'evergreen-baseline' -Channel '0'
if ($baseline.runtimeVersion -notmatch '^158\.') {
    # The older CAB is only an isolated laboratory control when the runner's Evergreen is newer.
    $fixedUri = 'https://msedge.sf.dl.delivery.mp.microsoft.com/filestreamingservice/files/4fe269a2-de5a-488b-b6a0-9d9a42d641b8/Microsoft.WebView2.FixedVersionRuntime.158.0.4370.45.x64.cab'
    $fixedSha = 'a7d41bc8b51f5594130113c8e218742a2762fbc74c4ee4c2a4e59b9ec172aff5'
    try {
        $cab = Join-Path $env:RUNNER_TEMP 'tvb-edge-lab-fixed158.cab'
        $expanded = Join-Path $env:RUNNER_TEMP 'tvb-edge-lab-fixed158'
        New-Item -ItemType Directory -Path $expanded | Out-Null
        Invoke-WebRequest -Uri $fixedUri -OutFile $cab -MaximumRedirection 0 -TimeoutSec 150
        if ((Get-FileHash -LiteralPath $cab -Algorithm SHA256).Hash.ToLowerInvariant() -ne $fixedSha) {
            throw 'The fixed 158 CAB SHA-256 differs.'
        }
        & "$env:SystemRoot\System32\expand.exe" $cab '-F:*' $expanded | Out-Null
        if ($LASTEXITCODE -ne 0) { throw 'Could not expand the fixed 158 CAB.' }
        $fixed = @(Get-ChildItem -LiteralPath $expanded -Filter 'msedgewebview2.exe' -File -Recurse)
        if ($fixed.Count -ne 1) { throw 'Expected exactly one fixed WebView2 executable.' }
        Assert-MicrosoftSignature $fixed[0].FullName
        if ($fixed[0].VersionInfo.ProductVersion -ne '158.0.4370.45') { throw 'Unexpected fixed WebView2 executable version.' }
        $older = Measure-Channel -Label 'fixed-158-baseline' -Channel '0' -FixedFolder $fixed[0].DirectoryName
        if ($older.runtimeVersion -ne '158.0.4370.45') { throw 'Fixed 158 did not select the expected runtime.' }
    } catch { Write-Host ('TVB_EDGE_LAB_FIXED158 unavailable ' + $_.Exception.GetType().Name) }
}

$products = Invoke-RestMethod -Uri $metadataUri -MaximumRedirection 0 -TimeoutSec 35
$products = @($products | Where-Object Product -eq 'Beta')
if ($products.Count -ne 1) { throw 'Microsoft metadata did not contain one Beta product channel.' }
$releases = @($products[0].Releases | Where-Object {
    $_.Platform -eq 'Windows' -and $_.Architecture -eq 'x64' -and $_.ProductVersion -match '^\d+(\.\d+){3}$'
} | Sort-Object @{ Expression = { [Version]$_.ProductVersion }; Descending = $true })
if ($releases.Count -eq 0) { throw 'Official metadata had no Windows x64 Beta artifact.' }
$selected = $releases | Where-Object { [Version]$_.ProductVersion -eq $requestedBeta } | Select-Object -First 1
$selection = 'exact'
if (-not $selected) {
    $selected = $releases | Where-Object { ([Version]$_.ProductVersion).Major -eq 159 } | Select-Object -First 1
    $selection = 'another-159'
}
if (-not $selected) {
    $selected = $releases | Sort-Object @{ Expression = { [Math]::Abs(([Version]$_.ProductVersion).Major - 159) } },
        @{ Expression = { [Version]$_.ProductVersion }; Descending = $true } | Select-Object -First 1
    $selection = 'nearest-published-beta'
}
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
Write-Host "TVB_EDGE_LAB_BETA_OFFICIAL requested=$requestedBeta selected=$($selected.ProductVersion) selection=$selection sha256=$digest signature=Microsoft"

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

$measurement = Measure-Channel -Label 'edge-beta-preview' -Channel '1'
$expected = [Regex]::Escape($selected.ProductVersion)
if ($measurement.runtimeVersion -notmatch "^$expected\s+beta$") {
    throw 'WebView2 did not select the exact installed Beta preview runtime.'
}
