#Requires -Version 7.0
<#
.SYNOPSIS
    Upload a file to VirusTotal, wait for the verdict and fail once detections
    reach the configured threshold.

.DESCRIPTION
    A new, unsigned .exe is what machine-learning scanners flag. v0.6.0 was
    reported as Trojan:Win32/Sabsik.EN.A!ml by Microsoft, 1 of 71 engines, and
    Microsoft Defender runs on every PC WinMedic is for. The release workflow
    runs this on every published binary so detections show up in the run
    summary and false positives can be reported to vendors.

    The verdict goes to the console and, in GitHub Actions, to the job summary.
    Exit code 1 means at least -FailThreshold engines (default: 6) flagged the
    file, the analysis did not finish in time, or VirusTotal returned zero
    verdicts (an unscanned binary never exits 0). Detections below the
    threshold emit warnings and exit 0.

        ./scripts/virustotal-scan.ps1 target/release/winmedic.exe

.PARAMETER Path
    The file to upload. Up to 650 MB (files over 31 MB automatically use
    VirusTotal's one-time upload_url endpoint).

.PARAMETER ApiKey
    A VirusTotal API key. Defaults to $env:VIRUSTOTAL_API_KEY.

.PARAMETER ApiBase
    The API root. Only a test points it anywhere else.

.PARAMETER PollSeconds
    Seconds between two looks at the analysis. The free API allows four
    requests a minute.

.PARAMETER MaxPolls
    How often to look before giving up.

.PARAMETER FailThreshold
    Minimum number of flagging engines required to exit with code 1. Defaults
    to 6 (1-5 detections warn and exit 0).
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory, Position = 0)]
    [string] $Path,

    [string] $ApiKey = $env:VIRUSTOTAL_API_KEY,

    [string] $ApiBase = 'https://www.virustotal.com/api/v3',

    [int] $PollSeconds = 30,

    [int] $MaxPolls = 40,

    [ValidateRange(1, [int]::MaxValue)]
    [int] $FailThreshold = 6
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if (-not $ApiKey) {
    throw 'No VirusTotal API key: pass -ApiKey or set VIRUSTOTAL_API_KEY.'
}

$headers = @{ 'x-apikey' = $ApiKey }
$name = [System.IO.Path]::GetFileName($Path)
$sha256 = (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLower()
$report = "https://www.virustotal.com/gui/file/$sha256/detection"

function Send-VirusTotalFile {
    param(
        [Parameter(Mandatory)] [string] $Uri,
        [Parameter(Mandatory)] [System.IO.FileInfo] $File,
        [Parameter(Mandatory)] [string] $FileName,
        [Parameter(Mandatory)] [string] $ApiKey
    )

    # PowerShell's Invoke-RestMethod -Form calls MultipartFormDataContent.Add(content, name, fileName),
    # which emits a quoted boundary and an RFC 5987 `filename*=utf-8''...` parameter.
    # VirusTotal's /files/upload_url endpoint (App Engine /_ah/upload/) rejects that with
    # HTTP 400 "Malformed multipart body." Build RFC 7578 headers explicitly without `filename*`
    # or boundary quotes so both /files and /files/upload_url accept the upload.
    $boundary = [guid]::NewGuid().ToString('N')
    $safeName = $FileName -replace '[\\"\r\n]', '_'
    $client = [System.Net.Http.HttpClient]::new()
    $client.Timeout = [TimeSpan]::FromMinutes(10)
    $multipart = [System.Net.Http.MultipartFormDataContent]::new($boundary)
    $stream = $null
    $fileContent = $null
    $request = $null
    $response = $null
    try {
        $multipart.Headers.ContentType.Parameters.Clear()
        $multipart.Headers.ContentType.Parameters.Add(
            [System.Net.Http.Headers.NameValueHeaderValue]::new('boundary', $boundary)
        )

        $stream = [System.IO.File]::OpenRead($File.FullName)
        $fileContent = [System.Net.Http.StreamContent]::new($stream)
        $disposition = [System.Net.Http.Headers.ContentDispositionHeaderValue]::new('form-data')
        $disposition.Name = '"file"'
        $disposition.FileName = "`"$safeName`""
        $fileContent.Headers.ContentDisposition = $disposition
        $fileContent.Headers.ContentType = [System.Net.Http.Headers.MediaTypeHeaderValue]::new('application/octet-stream')
        $multipart.Add($fileContent)

        $request = [System.Net.Http.HttpRequestMessage]::new([System.Net.Http.HttpMethod]::Post, $Uri)
        $request.Headers.Add('x-apikey', $ApiKey)
        $request.Headers.Accept.Add([System.Net.Http.Headers.MediaTypeWithQualityHeaderValue]::new('application/json'))
        $request.Content = $multipart

        $response = $client.SendAsync($request).GetAwaiter().GetResult()
        $body = $response.Content.ReadAsStringAsync().GetAwaiter().GetResult()
        if (-not $response.IsSuccessStatusCode) {
            throw "VirusTotal upload failed ($([int]$response.StatusCode) $($response.ReasonPhrase)): $body"
        }
        return $body | ConvertFrom-Json
    } finally {
        if ($response) { $response.Dispose() }
        if ($request) { $request.Dispose() }
        if ($fileContent) { $fileContent.Dispose() }
        if ($stream) { $stream.Dispose() }
        $multipart.Dispose()
        $client.Dispose()
    }
}

$file = Get-Item -LiteralPath $Path
$uploadUri = if ($file.Length -gt 31MB) {
    (Invoke-RestMethod -Method Get -Uri "$ApiBase/files/upload_url" -Headers $headers).data
} else {
    "$ApiBase/files"
}
$upload = Send-VirusTotalFile -Uri $uploadUri -File $file -FileName $name -ApiKey $ApiKey
$id = $upload.data.id
Write-Host "Uploaded $name ($sha256), analysis $id"

$attributes = $null
for ($i = 0; $i -lt $MaxPolls; $i++) {
    Start-Sleep -Seconds $PollSeconds
    try {
        $attributes = (Invoke-RestMethod -Uri "$ApiBase/analyses/$id" -Headers $headers).data.attributes
    } catch {
        # A rate limit or a hiccup; the next look may well succeed.
        Write-Host "Could not read the analysis: $($_.Exception.Message)"
        continue
    }
    Write-Host "Analysis: $($attributes.status)"
    if ($attributes.status -eq 'completed') { break }
}

if (-not $attributes -or $attributes.status -ne 'completed') {
    $timeoutSeconds = $PollSeconds * $MaxPolls
    $summary = @(
        "### VirusTotal: analysis timed out for $name"
        ''
        "VirusTotal did not complete scanning within $timeoutSeconds s. Refusing to treat an unscanned binary as clean."
        ''
        "[Report]($report)"
    )
    $summary | ForEach-Object { Write-Host $_ }
    if ($env:GITHUB_STEP_SUMMARY) {
        $summary | Out-File -FilePath $env:GITHUB_STEP_SUMMARY -Append -Encoding utf8
    }
    Write-Host "::error::VirusTotal had not finished with $name after $timeoutSeconds s: $report"
    exit 1
}

$stats = $attributes.stats
$verdicts = $stats.malicious + $stats.suspicious + $stats.undetected + $stats.harmless
if ($verdicts -le 0) {
    $summary = @(
        "### VirusTotal: 0 engine verdicts for $name"
        ''
        'VirusTotal reported a completed analysis with zero engine verdicts. Refusing to treat an unscanned binary as clean.'
        ''
        "[Report]($report)"
    )
    $summary | ForEach-Object { Write-Host $_ }
    if ($env:GITHUB_STEP_SUMMARY) {
        $summary | Out-File -FilePath $env:GITHUB_STEP_SUMMARY -Append -Encoding utf8
    }
    Write-Host "::error::VirusTotal returned 0 engine verdicts for $name`: $report"
    exit 1
}
$flagged = @(
    $attributes.results.PSObject.Properties.Value |
        Where-Object { $_.category -in 'malicious', 'suspicious' } |
        Sort-Object engine_name
)

$summary = @("### VirusTotal: $($flagged.Count) of $verdicts engines flag $name", '', "[Report]($report)")
if ($flagged.Count) {
    if ($flagged.Count -lt $FailThreshold) {
        $summary += '', "Below the failure threshold of $FailThreshold detections (warning only)."
    }
    $summary += '', '| Engine | Detection |', '| :--- | :--- |'
    $summary += $flagged | ForEach-Object { "| $($_.engine_name) | $($_.result) |" }
    $summary += '', 'Report each false positive to its vendor: [Microsoft](https://www.microsoft.com/en-us/wdsi/filesubmission) (Software developer, Incorrectly detected), [everyone else](https://docs.virustotal.com/docs/false-positive-contacts).'
}
$summary | ForEach-Object { Write-Host $_ }
if ($env:GITHUB_STEP_SUMMARY) {
    $summary | Out-File -FilePath $env:GITHUB_STEP_SUMMARY -Append -Encoding utf8
}

$failed = $flagged.Count -ge $FailThreshold
if ($flagged.Count) {
    $level = if ($failed) { 'error' } else { 'warning' }
    $detail = if ($failed) { "threshold: $FailThreshold" } else { "below failure threshold of $FailThreshold" }
    Write-Host "::${level}::$($flagged.Count) of $verdicts engines flag $name ($detail): $report"
    foreach ($engine in $flagged) {
        Write-Host "::${level}::$($engine.engine_name) flags $name as $($engine.result): $report"
    }
}
if ($failed) { exit 1 }
