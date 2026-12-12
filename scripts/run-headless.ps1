# Headless Edge + Firefox against the release build, everything in one run
# (`?auto`): bandwidth tests, a browser->peer file upload, and a download of
# every file in the peer's shared folder (down.bin), which each browser sends
# back as roundtrip-<name>. SHA-256s are compared both ways.
#
# Needs `cargo build --release` first. Each run gets its own folder under
# tmp\headless\; nothing is deleted.
param([int]$BwMib = 100, [int]$FileMib = 100, [int]$Port = 8090, [string[]]$Only = @('edge', 'firefox'),
      [int]$Chunk = 16384)
$ErrorActionPreference = 'Stop'

$proj = Resolve-Path (Join-Path $PSScriptRoot '..')
$run = Join-Path $proj ('tmp\headless\' + (Get-Date -Format 'yyyyMMdd-HHmmss'))
New-Item -ItemType Directory -Force $run, "$run\profile-edge", "$run\profile-firefox", "$run\shared" | Out-Null
$log = Join-Path $run 'peer.log'
$exe = Join-Path $proj 'target\release\webrtc-file-browser.exe'

# The file the browsers download: random bytes.
$src = Join-Path $run 'shared\down.bin'
$rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
$out = [System.IO.File]::Create($src)
$buf = New-Object byte[] (1MB)
for ($i = 0; $i -lt $FileMib; $i++) { $rng.GetBytes($buf); $out.Write($buf, 0, $buf.Length) }
$out.Close()
$srcSha = (Get-FileHash $src -Algorithm SHA256).Hash.ToLower()

# The peer runs under cmd so its output goes to a file while we keep its stdin.
$psi = New-Object System.Diagnostics.ProcessStartInfo
$psi.FileName = 'cmd.exe'
$psi.Arguments = "/c $exe all --http 127.0.0.1:$Port --dir $run\received --share $run\shared > $log 2>&1"
$psi.UseShellExecute = $false
$psi.RedirectStandardInput = $true
# Not inherited, so a leftover peer can't hold our caller's output open.
$psi.RedirectStandardOutput = $true
$psi.RedirectStandardError = $true
$psi.CreateNoWindow = $true
$psi.WorkingDirectory = $proj
$psi.EnvironmentVariables['NO_COLOR'] = '1'
$peer = [System.Diagnostics.Process]::Start($psi)

function Get-Log { if (Test-Path $log) { (Get-Content $log) -replace "\x1b\[[0-9;]*m", '' } else { @() } }
function Wait-Log([string]$pattern, [int]$count, [int]$seconds) {
    $end = (Get-Date).AddSeconds($seconds)
    while ((Get-Date) -lt $end) {
        if (@(Get-Log | Select-String -Pattern $pattern).Count -ge $count) { return $true }
        Start-Sleep -Milliseconds 500
    }
    Write-Output "TIMEOUT waiting for $count x '$pattern'"
    return $false
}

$browsers = @()
try {
    if (-not (Wait-Log 'signal: open' 1 30)) { throw 'peer did not start' }
    $url = "http://localhost:$Port/?auto&mib=$BwMib&filemib=$FileMib&chunk=$Chunk"
    if ($Only -contains 'edge') {
        $browsers += Start-Process 'C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe' -PassThru -ArgumentList `
            '--headless=new', '--disable-gpu', '--no-first-run', '--no-default-browser-check', "--user-data-dir=$run\profile-edge", $url
    }
    if ($Only -contains 'firefox') {
        $browsers += Start-Process 'C:\Program Files\Mozilla Firefox\firefox.exe' -PassThru -ArgumentList `
            '--headless', '--no-remote', '-profile', "$run\profile-firefox", $url
    }

    Wait-Log 'auto run done' $browsers.Count 600 | Out-Null
    Start-Sleep -Seconds 1
}
finally {
    # By this run's folder in the command line: a browser may have restarted
    # itself (Firefox applying an update) under a new process id.
    $ErrorActionPreference = 'Continue'
    $ours = Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -like "*$run*" }
    foreach ($p in $ours) { try { Stop-Process -Id $p.ProcessId -Force -ErrorAction Stop } catch {} }
}

$lines = Get-Log
Write-Output "run folder: $run"
Write-Output '--- log (selected) ---'
$lines | Select-String -Pattern 'connected$|upload from browser|download to browser|received |asks for|sent .* to browser|\] auto: sending|auto run done|WARN|ERROR|failed|rejecting' |
    ForEach-Object { $_.Line -replace '^\S+\s+', '' }

Write-Output '--- SHA-256 checks ---'
# Browser -> peer: the hash each browser announced vs what the peer computed.
foreach ($m in ($lines | Select-String -Pattern '^\[(\d+)\] auto: sending auto-upload\.bin, .* sha256 ([0-9a-f]{64})')) {
    $id, $want = $m.Matches[0].Groups[1].Value, $m.Matches[0].Groups[2].Value
    $got = $lines | Select-String -Pattern "session ${id}: received .*auto-upload[^\\]*: .*sha256 ([0-9a-f]{64})" |
        ForEach-Object { $_.Matches[0].Groups[1].Value } | Select-Object -First 1
    Write-Output ("session {0} upload:    {1}" -f $id, $(if ($got -eq $want) { "match $want" } else { "MISMATCH browser $want peer $got" }))
}
# Peer -> browser -> peer: the original vs the copy each browser sent back.
foreach ($m in ($lines | Select-String -Pattern 'session (\d+): received .*roundtrip-down[^\\]*: .*sha256 ([0-9a-f]{64})')) {
    $id, $got = $m.Matches[0].Groups[1].Value, $m.Matches[0].Groups[2].Value
    Write-Output ("session {0} roundtrip: {1}" -f $id, $(if ($got -eq $srcSha) { "match $srcSha" } else { "MISMATCH original $srcSha back $got" }))
}
