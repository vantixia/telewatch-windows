$dir = 'C:\ProgramData\TelegramPowerAlert'
$stateFile = "$dir\toolstate.json"
$inv = [Globalization.CultureInfo]::InvariantCulture
$ist = [TimeZoneInfo]::FindSystemTimeZoneById('India Standard Time')
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$cfg = Get-Content "$dir\config.json" -Raw | ConvertFrom-Json
function Send($text) {
  for ($i = 0; $i -lt 3; $i++) {
    try { Invoke-RestMethod -Method Post -TimeoutSec 8 -Uri "https://api.telegram.org/bot$($cfg.token)/sendMessage" -Body @{ chat_id = $cfg.chat_id; text = $text } | Out-Null; return $true }
    catch { Start-Sleep 2 }
  }
  return $false
}
# Chrome Remote Desktop is handled precisely by remote-watch.ps1; VPN clients are not remote-control tools.
$pattern = '^(anydesk|teamviewer.*|tv_w32|tv_x64|ultraviewer.*|rustdesk|winvnc.*|vncserver.*|tvnserver|uvnc_service|srservice|splashtop.*|screenconnect.*|meshagent|supremo.*|ammyyadmin|rserver3|radmin.*|lmiguardian|lmi_rescue.*|dwagent|parsecd|nxd.*|nxserver.*|sunshine|todesk.*|aweray.*|quickassist|msra)$'
$now = Get-Process -ErrorAction SilentlyContinue | ? { $_.ProcessName -match $pattern } | Group-Object ProcessName | % { $_.Name }
$prev = $null
if (Test-Path $stateFile) { try { $prev = @((Get-Content $stateFile -Raw | ConvertFrom-Json).running) } catch {} }
if ($null -eq $prev) { @{ running = @($now) } | ConvertTo-Json | Set-Content $stateFile; exit 0 }   # first run = baseline, no alerts
$t = [TimeZoneInfo]::ConvertTimeFromUtc([DateTime]::UtcNow, $ist).ToString('dd MMM yyyy, hh:mm:ss tt', $inv) + ' IST'
$ok = $true
foreach ($n in @($now) | ? { $_ -and $_ -notin $prev }) {
  if (-not (Send "$([char]::ConvertFromUtf32(0x1F6E0)) REMOTE-ACCESS TOOL STARTED: $n`nPC: $env:COMPUTERNAME`nTime: $t")) { $ok = $false }
}
foreach ($n in @($prev) | ? { $_ -and $_ -notin @($now) }) {
  if (-not (Send "$([char]::ConvertFromUtf32(0x1F6E0)) Remote-access tool stopped: $n`nPC: $env:COMPUTERNAME`nTime: $t")) { $ok = $false }
}
if ($ok) { @{ running = @($now) } | ConvertTo-Json | Set-Content $stateFile }