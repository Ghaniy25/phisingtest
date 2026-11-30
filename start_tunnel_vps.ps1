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
            $updated = [regex]::Replace($content, 'https://[-a-z0-9]+\.trycloudflare\.com', $newUrl)
            if ($updated -ne $content) {
                [System.IO.File]::WriteAllText($f, $updated)
            }
        }
    }
    git add frontend/index.html frontend/docs.html frontend/vercel.json vercel.json
    git commit -m "chore(tunnel): auto-heal Cloudflare Tunnel URL to $newUrl"
    git push origin main
    Write-Host "[WATCHDOG] Successfully pushed $newUrl to GitHub & Vercel!"
}

while ($true) {
    if (Test-Path $logFile) { Remove-Item $logFile -Force -ErrorAction SilentlyContinue }
    Write-Host "[WATCHDOG] Starting cloudflared tunnel to http://10.33.109.93:80 ..."
    $proc = Start-Process -FilePath $cfExe -ArgumentList "tunnel --url http://10.33.109.93:80 --http-host-header 10.33.109.93 --no-autoupdate --logfile `"$logFile`"" -PassThru -NoNewWindow

    $currentUrl = ""
    $needsRestart = $false

    while (-not $proc.HasExited) {
        Start-Sleep -Seconds 3
        if (Test-Path $logFile) {
            $tail = Get-Content $logFile -Tail 40 -ErrorAction SilentlyContinue | Out-String
            if (-not $currentUrl) {
                $m = [regex]::Match($tail, 'https://[-a-z0-9]+\.trycloudflare\.com')
                if ($m.Success) {
                    $currentUrl = $m.Value
                    Write-Host "[WATCHDOG] Active Tunnel URL: $currentUrl"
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
    Start-Sleep -Seconds 3
}
