# Runs the page in headless Edge (`?auto`), then reads the file table and
# takes a screenshot over the DevTools protocol, to see the listing and the
# per-file statuses. Needs `cargo build --release` first. Each run gets its
# own folder under tmp\headless\; nothing is deleted.
param([int]$Port = 8091, [int]$DebugPort = 9333, [int[]]$BigMib = @(3))
$ErrorActionPreference = 'Stop'

$proj = Resolve-Path (Join-Path $PSScriptRoot '..')
$run = Join-Path $proj ('tmp\headless\ui-' + (Get-Date -Format 'yyyyMMdd-HHmmss'))
New-Item -ItemType Directory -Force $run, "$run\shared\sub", "$run\profile" | Out-Null
[System.IO.File]::WriteAllBytes("$run\shared\small.txt", [byte[]](65..90))
$rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
for ($i = 0; $i -lt $BigMib.Count; $i++) {
    $bytes = New-Object byte[] ($BigMib[$i] * 1MB)
    $rng.GetBytes($bytes)
    [System.IO.File]::WriteAllBytes("$run\shared\Big $($i + 1).bin", $bytes)
}
[System.IO.File]::WriteAllBytes("$run\shared\empty.dat", (New-Object byte[] 0))
[System.IO.File]::WriteAllBytes("$run\shared\sub\hidden.txt", [byte[]](1, 2, 3))
$log = Join-Path $run 'peer.log'
$exe = Join-Path $proj 'target\release\webrtc-file-browser.exe'

$psi = New-Object System.Diagnostics.ProcessStartInfo
$psi.FileName = 'cmd.exe'
$psi.Arguments = "/c $exe all --http 127.0.0.1:$Port --dir $run\received --share $run\shared > $log 2>&1"
$psi.UseShellExecute = $false
$psi.RedirectStandardInput = $true
$psi.RedirectStandardOutput = $true
$psi.RedirectStandardError = $true
$psi.CreateNoWindow = $true
$psi.WorkingDirectory = $proj
$psi.EnvironmentVariables['NO_COLOR'] = '1'
$null = [System.Diagnostics.Process]::Start($psi)

# One DevTools command over the page's WebSocket; returns the parsed reply.
function Invoke-Cdp([string]$ws, [string]$method, [hashtable]$params) {
    $sock = New-Object System.Net.WebSockets.ClientWebSocket
    $cancel = [System.Threading.CancellationToken]::None
    $sock.ConnectAsync([Uri]$ws, $cancel).Wait()
    $msg = @{ id = 1; method = $method; params = $params } | ConvertTo-Json -Compress -Depth 5
    $bytes = [System.Text.Encoding]::UTF8.GetBytes($msg)
    $sock.SendAsync([ArraySegment[byte]]$bytes, 'Text', $true, $cancel).Wait()
    $buf = New-Object byte[] 65536
    $all = New-Object System.IO.MemoryStream
    do {
        $r = $sock.ReceiveAsync([ArraySegment[byte]]$buf, $cancel).Result
        $all.Write($buf, 0, $r.Count)
    } while (-not $r.EndOfMessage)
    $sock.Dispose()
    [System.Text.Encoding]::UTF8.GetString($all.ToArray()) | ConvertFrom-Json
}

try {
    Start-Sleep -Seconds 2
    $url = "http://localhost:$Port/?auto&mib=1&filemib=1"
    $null = Start-Process 'C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe' -PassThru -ArgumentList `
        '--headless=new', '--disable-gpu', '--no-first-run', '--window-size=900,1100', `
        "--remote-debugging-port=$DebugPort", "--user-data-dir=$run\profile", $url
    $end = (Get-Date).AddSeconds(60)
    while ((Get-Date) -lt $end -and -not (Select-String -Path $log -Pattern 'auto run done' -Quiet)) { Start-Sleep -Milliseconds 500 }
    Start-Sleep -Seconds 1

    $page = (Invoke-RestMethod "http://127.0.0.1:$DebugPort/json") | Where-Object { $_.type -eq 'page' } | Select-Object -First 1
    $expr = "[document.getElementById('listinfo').textContent, ...[...document.querySelectorAll('#shared tr')].map(r => [...r.cells].map(c => c.textContent + (c.querySelector('button')?.disabled ? ' (disabled)' : '')).join(' | '))].join('\n')"
    $res = Invoke-Cdp $page.webSocketDebuggerUrl 'Runtime.evaluate' @{ expression = $expr; returnByValue = $true }
    Write-Output '--- file table ---'
    Write-Output $res.result.result.value
    $shot = Invoke-Cdp $page.webSocketDebuggerUrl 'Page.captureScreenshot' @{ format = 'png'; captureBeyondViewport = $true }
    [System.IO.File]::WriteAllBytes("$run\page.png", [Convert]::FromBase64String($shot.result.data))
    Write-Output '--- peer log (selected) ---'
    Get-Content $log | Select-String 'asks for|sent .* to browser|received |WARN|ERROR|auto run done' | ForEach-Object { $_.Line -replace '^\S+\s+', '' }
}
finally {
    $ErrorActionPreference = 'Continue'
    $ours = Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -like "*$run*" }
    foreach ($p in $ours) { try { Stop-Process -Id $p.ProcessId -Force -ErrorAction Stop } catch {} }
    Write-Output "run folder: $run"
}
