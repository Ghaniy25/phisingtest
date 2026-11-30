@echo off
title Auto-Healing Cloudflare Tunnel Watchdog -> Campus VPS (10.33.109.93:80)
echo ============================================================================
echo   AUTO-HEALING TUNNEL KE BACKEND VPS KAMPUS (http://10.33.109.93:80)
echo ============================================================================
echo   Otomatis menyambung ulang dan meng-update Vercel jika laptop habis Sleep!
echo ============================================================================
powershell -ExecutionPolicy Bypass -File "%~dp0start_tunnel_vps.ps1"
pause
