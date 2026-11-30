$ErrorActionPreference = "Continue"
$projectDir = "D:\project\cloud dan amj"
$cfExe = "C:\Users\asus\.gemini\antigravity\brain\674edd55-7878-41dc-bfa2-68146b95d92c\scratch\cloudflared.exe"
$logFile = "C:\Users\asus\.gemini\antigravity\brain\674edd55-7878-41dc-bfa2-68146b95d92c\scratch\cf_watchdog.log"

Set-Location $projectDir

function Update-RepoTunnelUrl($newUrl) {
    Write-Host "[WATCHDOG] Updating repository & Vercel with new tunnel URL: $newUrl"
    $files = @(
        "$projectDir\frontend\index.html",
        "$projectDir\frontend\docs.html",
        "$projectDir\frontend\vercel.json",
        "$projectDir\vercel.json"
    )
    foreach ($f in $files) {
        if (Test-Path $f) {
            $content = [System.IO.File]::ReadAllText($f)
            $updated = [regex]::Replace($content, 'https://[-a-z0-9]+\.(trycloudflare\.com|lhr\.life)', $newUrl)
            if ($updated -ne $content) {
                [System.IO.File]::WriteAllText($f, $updated)
            }
        }
    }
    git add frontend/index.html frontend/docs.html frontend/vercel.json vercel.json start_tunnel_vps.ps1
    git commit -m "chore(tunnel): auto-heal Tunnel URL to $newUrl"
    for ($retry = 1; $retry -le 3; $retry++) {
        git -c http.version=HTTP/1.1 push origin main
        if ($LASTEXITCODE -eq 0) {
            Write-Host "[WATCHDOG] Successfully pushed $newUrl to GitHub & Vercel!"
            break
        }
        Write-Host "[WATCHDOG] git push retry $retry/3..."
        Start-Sleep -Seconds 2
    }
}

function Wait-ForInternetUnlock {
    while ($true) {
        $probe = curl.exe -i -s --max-time 3 "http://neverssl.com" | Out-String
        if ($probe -and ($probe -notmatch "internet\.ugm\.ac\.id") -and ($probe -notmatch "10\.13\.254\.233")) {
            return
        }
        Write-Host "[WATCHDOG] Waiting for UGM Captive Portal login (https://internet.ugm.ac.id/en/) or active internet..."
        Start-Sleep -Seconds 5
    }
}

Wait-ForInternetUnlock
git add frontend/index.html start_tunnel_vps.ps1
git commit -m "feat(ha): add zero-downtime Edge Failover Engine and dual-tunnel watchdog"
for ($retry = 1; $retry -le 3; $retry++) {
    git -c http.version=HTTP/1.1 push origin main
    if ($LASTEXITCODE -eq 0) { break }
    Start-Sleep -Seconds 2
}

function Ensure-BackendTarget {
    try {
        $vpsResp = Invoke-WebRequest -Uri "http://10.33.109.93:80/api/v1/health" -TimeoutSec 3 -UseBasicParsing -ErrorAction Stop
        if ($vpsResp.StatusCode -eq 200) {
            Write-Host "[WATCHDOG] Campus VPS (10.33.109.93:80) is ONLINE. Using Campus VPS backend."
            return @{ Url = "http://10.33.109.93:80"; HostHeader = "10.33.109.93" }
        }
    } catch {
        Write-Host "[WATCHDOG] Campus VPS (10.33.109.93:80) is unreachable. Falling back to local FastAPI backend (127.0.0.1:8000)..."
    }

    $localAlive = $false
    try {
        $localResp = Invoke-WebRequest -Uri "http://127.0.0.1:8000/api/v1/health" -TimeoutSec 2 -UseBasicParsing -ErrorAction Stop
        if ($localResp.StatusCode -eq 200) { $localAlive = $true }
    } catch {}

    if (-not $localAlive) {
        Write-Host "[WATCHDOG] Starting local FastAPI backend on http://127.0.0.1:8000 ..."
        $pythonExe = if (Test-Path "$projectDir\.venv\Scripts\python.exe") { "$projectDir\.venv\Scripts\python.exe" } else { "python" }
        Start-Process -FilePath $pythonExe -ArgumentList "-m uvicorn backend.main:app --host 127.0.0.1 --port 8000" -WorkingDirectory $projectDir -WindowStyle Hidden
        for ($i = 0; $i -lt 10; $i++) {
            Start-Sleep -Seconds 1
            try {
                $chk = Invoke-WebRequest -Uri "http://127.0.0.1:8000/api/v1/health" -TimeoutSec 2 -UseBasicParsing -ErrorAction Stop
                if ($chk.StatusCode -eq 200) {
                    Write-Host "[WATCHDOG] Local FastAPI backend is ONLINE on 127.0.0.1:8000."
                    break
                }
            } catch {}
        }
    } else {
        Write-Host "[WATCHDOG] Local FastAPI backend (127.0.0.1:8000) is already ONLINE."
    }

    return @{ Url = "http://127.0.0.1:8000"; HostHeader = "127.0.0.1:8000" }
}

function Test-CloudflarePort7844 {
    try {
        $tcp = New-Object System.Net.Sockets.TcpClient
        $iar = $tcp.BeginConnect("region1.v2.argotunnel.com", 7844, $null, $null)
        $ok = $iar.AsyncWaitHandle.WaitOne(2000, $false)
        if ($ok -and $tcp.Connected) {
            $tcp.Close()
            return $true
        }
        $tcp.Close()
    } catch {}
    return $false
}

$useSshFallback = -not (Test-CloudflarePort7844)
if ($useSshFallback) {
    Write-Host "[WATCHDOG] Port 7844 (Cloudflare Tunnel) is blocked on current network. Using SSH Port-22 Tunnel (localhost.run) automatically."
}

while ($true) {
    Wait-ForInternetUnlock
    $useSshFallback = -not (Test-CloudflarePort7844)
    if (Test-Path $logFile) { Remove-Item $logFile -Force -ErrorAction SilentlyContinue }
    $target = Ensure-BackendTarget
    $targetUrl = $target.Url
    $hostHeader = $target.HostHeader

    if (-not $useSshFallback) {
        Write-Host "[WATCHDOG] Starting cloudflared tunnel to $targetUrl ..."
        $cfOutFile = "$logFile.out"
        $proc = Start-Process -FilePath $cfExe -ArgumentList "tunnel --url $targetUrl --http-host-header $hostHeader --no-autoupdate" -RedirectStandardOutput $cfOutFile -RedirectStandardError $logFile -PassThru -NoNewWindow

        $currentUrl = ""
        $needsRestart = $false

        while (-not $proc.HasExited) {
            Start-Sleep -Seconds 3
            if (Test-Path $logFile) {
                $tail = Get-Content $logFile -Tail 50 -ErrorAction SilentlyContinue | Out-String
                if ($tail -match 'hard_fail=true') {
                    Write-Host "[WATCHDOG] Campus Wi-Fi blocks Cloudflare Port 7844 (hard_fail=true). Switching to SSH Port-22 Tunnel (localhost.run)..."
                    $useSshFallback = $true
                    $needsRestart = $true
                    break
                }
                if (-not $currentUrl -and ($tail -match 'Registered tunnel connection')) {
                    $fullText = Get-Content $logFile -ErrorAction SilentlyContinue | Out-String
                    $m = [regex]::Match($fullText, 'https://[-a-z0-9]+\.trycloudflare\.com')
                    if ($m.Success) {
                        $currentUrl = $m.Value
                        Write-Host "[WATCHDOG] Active Cloudflare Tunnel URL: $currentUrl"
                        Update-RepoTunnelUrl $currentUrl
                    }
                }
                if ($tail -match 'Unauthorized: Tunnel not found') {
                    Write-Host "[WATCHDOG] Detected expired tunnel after laptop sleep! Auto-restarting..."
                    $needsRestart = $true
                    break
                }
            }
        }

        if ($needsRestart -and -not $proc.HasExited) {
            Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
        }
    } else {
        $sshTarget = if ($hostHeader -eq "10.33.109.93") { "10.33.109.93:80" } else { "127.0.0.1:8000" }
        Write-Host "[WATCHDOG] Starting SSH Reverse Tunnel (localhost.run) to $sshTarget ..."
        $sshErrFile = "$logFile.err"
        if (Test-Path $sshErrFile) { Remove-Item $sshErrFile -Force -ErrorAction SilentlyContinue }
        $proc = Start-Process -FilePath "ssh.exe" -ArgumentList "-o StrictHostKeyChecking=no -o ServerAliveInterval=25 -o ExitOnForwardFailure=yes -T -R 80:$sshTarget nokey@localhost.run" -RedirectStandardOutput $logFile -RedirectStandardError $sshErrFile -PassThru -NoNewWindow

        $lastUrl = ""
        while (-not $proc.HasExited) {
            Start-Sleep -Seconds 3
            if (Test-Path $logFile) {
                $content = Get-Content $logFile -Tail 30 -ErrorAction SilentlyContinue | Out-String
                $matches = [regex]::Matches($content, 'https://[-a-z0-9]+\.lhr\.life')
                if ($matches.Count -gt 0) {
                    $latest = $matches[$matches.Count - 1].Value
                    if ($latest -ne $lastUrl) {
                        $lastUrl = $latest
                        Write-Host "[WATCHDOG] Active SSH Tunnel URL: $lastUrl"
                        Update-RepoTunnelUrl $lastUrl
                    }
                }
            }
        }
    }
    Start-Sleep -Seconds 3
}
