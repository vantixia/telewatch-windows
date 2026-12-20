param([switch]$ForceOffline)
$dir = 'C:\ProgramData\TelegramPowerAlert'
$stateFile = "$dir\netstate.json"
$ist = [TimeZoneInfo]::FindSystemTimeZoneById('India Standard Time')
$inv = [Globalization.CultureInfo]::InvariantCulture
function Test-Tcp($h, $p) {
  try { $c = New-Object Net.Sockets.TcpClient; $ok = $c.ConnectAsync($h, $p).Wait(4000) -and $c.Connected; $c.Close(); return $ok } catch { return $false }
}
function Test-Online {
  if ($ForceOffline) { return $false }
  for ($i = 0; $i -lt 3; $i++) {            # 3 tries to ignore momentary blips
    if ((Test-Tcp 'api.telegram.org' 443) -or (Test-Tcp '1.1.1.1' 443)) { return $true }
    Start-Sleep -Seconds 3
  }
  return $false
}
function Fmt($utc) { [TimeZoneInfo]::ConvertTimeFromUtc($utc, $ist).ToString('hh:mm:ss tt', $inv) + ' IST' }

$offlineSince = $null
if (Test-Path $stateFile) {
  try { $s = Get-Content $stateFile -Raw | ConvertFrom-Json; if ($s.offline_since) { $offlineSince = [DateTime]::Parse($s.offline_since, $inv, 'RoundtripKind') } } catch {}
}
$online = Test-Online
if (-not $online) {
  if (-not $offlineSince) {
    $start = [DateTime]::UtcNow
    $boot = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToUniversalTime()
    if ($boot -gt $start.AddMinutes(-3)) { $start = $boot }   # offline since boot
    @{ offline_since = $start.ToString('o') } | ConvertTo-Json | Set-Content $stateFile
  }
  exit 0
}
if ($offlineSince) {
  $boot = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToUniversalTime()
  if ($offlineSince -lt $boot) { $offlineSince = $boot }      # ignore time the PC was powered off
  $end = [DateTime]::UtcNow
  $dur = $end - $offlineSince
  $durText = if ($dur.TotalMinutes -ge 60) { '{0}h {1}m' -f [int]$dur.TotalHours, $dur.Minutes } elseif ($dur.TotalSeconds -ge 60) { '{0}m {1}s' -f [int]$dur.TotalMinutes, $dur.Seconds } else { '{0}s' -f [int]$dur.TotalSeconds }
  $detail = "PC was ON but had no internet`nFrom: $(Fmt $offlineSince)`nTo: $(Fmt $end)`nDuration: $durText"
  $p = Start-Process powershell.exe -Wait -PassThru -WindowStyle Hidden -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-File',"$dir\notify.ps1",'-Event','restored','-Detail',('"' + ($detail -replace '"','') + '"')
  if ($p.ExitCode -eq 0) { Remove-Item $stateFile -Force }
}