param(
  [Parameter(Mandatory)][ValidateSet('boot','shutdown','lock','unlock','restored')][string]$Event,
  [string]$Detail = ''
)
$dir = 'C:\ProgramData\TelegramPowerAlert'
try {
  $cfg = Get-Content "$dir\config.json" -Raw | ConvertFrom-Json
  [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
  $inv = [Globalization.CultureInfo]::InvariantCulture
  $fmt = 'dd MMM yyyy, hh:mm:ss tt'
  $ist = [TimeZoneInfo]::FindSystemTimeZoneById('India Standard Time')
  $now = [TimeZoneInfo]::ConvertTimeFromUtc([DateTime]::UtcNow, $ist).ToString($fmt, $inv) + ' IST'
  $pc  = $env:COMPUTERNAME
  $tries = 6; $delay = 2
  switch ($Event) {
    'boot' {
      $bootUtc = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToUniversalTime()
      $bootIst = [TimeZoneInfo]::ConvertTimeFromUtc($bootUtc, $ist).ToString($fmt, $inv) + ' IST'
      $text = "$([char]::ConvertFromUtf32(0x1F7E2)) $pc is ON`nBooted at: $bootIst`nAlert sent: $now"
      $tries = 40; $delay = 5
    }
    'shutdown' {
      $kind = 'shutdown'
      try { $kind = (Get-WinEvent -FilterHashtable @{LogName='System'; Id=1074} -MaxEvents 1).Properties[4].Value } catch {}
      $text = "$([char]::ConvertFromUtf32(0x1F534)) $pc is going OFF ($kind)`n$now"
      $tries = 6; $delay = 1
    }
    'lock'   { $text = "$([char]::ConvertFromUtf32(0x1F512)) $pc is LOCKED`n$now" }
    'unlock' { $text = "$([char]::ConvertFromUtf32(0x1F513)) $pc is UNLOCKED`n$now" }
    'restored' { $text = "$([char]::ConvertFromUtf32(0x1F7E0)) $pc internet is BACK`n$Detail`nAlert sent: $now"; $tries = 3 }
  }
  for ($i = 0; $i -lt $tries; $i++) {
    $body = $text
    if ($Event -eq 'boot' -and $i -gt 0) { $body += "`n(No internet at boot - alert delayed ~$($i * $delay)s)" }
    try {
      Invoke-RestMethod -Method Post -TimeoutSec 8 -Uri "https://api.telegram.org/bot$($cfg.token)/sendMessage" -Body @{ chat_id = $cfg.chat_id; text = $body } | Out-Null
      exit 0
    } catch {
      "$((Get-Date).ToString('s')) $Event try $i failed: $($_.Exception.Message)" | Add-Content "$dir\alert.log"
      Start-Sleep -Seconds $delay
    }
  }
  exit 1
} catch {
  "$((Get-Date).ToString('s')) $Event fatal: $($_.Exception.Message)" | Add-Content "$dir\alert.log"
  exit 2
}