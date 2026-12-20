param([switch]$Test)
$dir = 'C:\ProgramData\TelegramPowerAlert'
$stateFile = "$dir\remote.json"
$inv = [Globalization.CultureInfo]::InvariantCulture
$ist = [TimeZoneInfo]::FindSystemTimeZoneById('India Standard Time')
$pc  = $env:COMPUTERNAME
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
function FmtT($utc) { [TimeZoneInfo]::ConvertTimeFromUtc($utc.ToUniversalTime(), $ist).ToString('dd MMM yyyy, hh:mm:ss tt', $inv) + ' IST' }
function Em($cp) { [char]::ConvertFromUtf32($cp) }
$cfg = Get-Content "$dir\config.json" -Raw | ConvertFrom-Json
function Send($text) {
  for ($i = 0; $i -lt 3; $i++) {
    try { Invoke-RestMethod -Method Post -TimeoutSec 8 -Uri "https://api.telegram.org/bot$($cfg.token)/sendMessage" -Body @{ chat_id = $cfg.chat_id; text = $text } | Out-Null; return $true }
    catch { "$((Get-Date).ToString('s')) remote-watch send failed: $($_.Exception.Message)" | Add-Content "$dir\alert.log"; Start-Sleep 2 }
  }
  return $false
}
if ($Test) { if (Send "$(Em 0x1F6A8) TEST: remote-login alerts are active on $pc`n$(FmtT ([DateTime]::UtcNow))") { exit 0 } else { exit 1 } }

$mutex = New-Object Threading.Mutex($false, 'Global\TelegramRemoteWatch')
[void]$mutex.WaitOne(60000)
try {
  Start-Sleep -Seconds 4   # let related events (NLA + RDP session) all land so they can be merged
  $start = [DateTime]::UtcNow
  $last = $start; $seen = @{}; $cool = @{}
  if (Test-Path $stateFile) {
    try {
      $s = Get-Content $stateFile -Raw | ConvertFrom-Json
      if ($s.last) { $last = [DateTime]::Parse($s.last, $inv, 'RoundtripKind') }
      foreach ($k in @($s.seen)) { if ($k) { $seen[$k] = 1 } }
      if ($s.cool) { foreach ($p in $s.cool.PSObject.Properties) { $cool[$p.Name] = [DateTime]::Parse($p.Value, $inv, 'RoundtripKind') } }
    } catch {}
  }
  $since = $last.AddSeconds(-5)
  function ToV4($ip) {
  # strict: dotted-quad (optionally IPv4-mapped) that .NET also accepts as a valid IPv4 address
  if ([string]$ip -notmatch '^(?:::ffff:)?(\d{1,3}(?:\.\d{1,3}){3})$') { return $null }
  $a = $null
  if ([Net.IPAddress]::TryParse($Matches[1], [ref]$a) -and $a.AddressFamily -eq [Net.Sockets.AddressFamily]::InterNetwork) { return $a.ToString() }
  return $null
}
  function IsLocalIp($ip) { $v = ToV4 $ip; return (-not $v) -or $v.StartsWith('127.') -or $v -eq '0.0.0.0' }
  $alerts = New-Object Collections.ArrayList     # @{key; text; coolKey}
  $fails = @{}                                    # ip -> @{users; count; keys}
  $rdpIps = @{}

  # --- RDP sessions (logon / reconnect) ---
  try {
    Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-TerminalServices-LocalSessionManager/Operational'; Id=21,25; StartTime=$since} -ErrorAction Stop | Sort-Object TimeCreated | ForEach-Object {
      $key = "ts:$($_.RecordId)"; if ($seen.ContainsKey($key)) { return }
      $x = ([xml]$_.ToXml()).Event.UserData.EventXML
      $ip = ToV4 ([string]$x.Address)
      if (IsLocalIp $ip) { $seen[$key] = 1; return }
      $rdpIps[$ip] = 1
      $what = if ($_.Id -eq 25) { 'reconnected' } else { 'logged in' }
      [void]$alerts.Add(@{ key = $key; text = "$(Em 0x1F6A8) REMOTE DESKTOP (RDP) - $what`nPC: $pc`nUser: $($x.User)`nFrom IP: $ip`nTime: $(FmtT $_.TimeCreated)" })
    }
  } catch {}

  # --- Security log: network / RDP logons and failures ---
  try {
    Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4624,4625; StartTime=$since} -ErrorAction Stop | Sort-Object TimeCreated | ForEach-Object {
      $key = "sec:$($_.RecordId)"; if ($seen.ContainsKey($key)) { return }
      $d = @{}; ([xml]$_.ToXml()).Event.EventData.Data | ForEach-Object { $d[$_.Name] = [string]$_.'#text' }
      $ip = ToV4 $d['IpAddress']; $lt = $d['LogonType']; $user = $d['TargetUserName']
      if ((IsLocalIp $ip) -or ($lt -notin '3','10')) { $seen[$key] = 1; return }
      if ($_.Id -eq 4625) {
        if (-not $fails.ContainsKey($ip)) { $fails[$ip] = @{ users = @{}; count = 0; keys = @(); time = $_.TimeCreated } }
        $fails[$ip].count++; $fails[$ip].users[$user] = 1; $fails[$ip].keys += $key
        return
      }
      if ($user -match '\$$' -or $user -in 'ANONYMOUS LOGON','-' -or -not $user) { $seen[$key] = 1; return }
      if ($lt -eq '10') {
        if ($rdpIps.ContainsKey($ip)) { $seen[$key] = 1; return }   # already reported via the RDP session log
        $rdpIps[$ip] = 1
        [void]$alerts.Add(@{ key = $key; text = "$(Em 0x1F6A8) REMOTE DESKTOP (RDP) logon`nPC: $pc`nUser: $user`nFrom IP: $ip`nTime: $(FmtT $_.TimeCreated)" })
      } else {
        if ($rdpIps.ContainsKey($ip)) { $seen[$key] = 1; return }   # RDP's pre-auth (NLA) step, not a separate event
        $ck = "net:$user|$ip"
        if ($cool.ContainsKey($ck) -and ($start - $cool[$ck]).TotalMinutes -lt 10) { $seen[$key] = 1; return }
        [void]$alerts.Add(@{ key = $key; coolKey = $ck; text = "$(Em 0x1F310) NETWORK LOGON from another device`nPC: $pc`nUser: $user`nFrom IP: $ip`nTime: $(FmtT $_.TimeCreated)" })
      }
    }
  } catch {}

  # --- OpenSSH server (only if installed) ---
  try {
    Get-WinEvent -FilterHashtable @{LogName='OpenSSH/Operational'; StartTime=$since} -ErrorAction Stop | Sort-Object TimeCreated | ForEach-Object {
      $key = "ssh:$($_.RecordId)"; if ($seen.ContainsKey($key)) { return }
      $m = $_.Message
      if ($m -match 'Accepted (\S+) for (\S+) from (\S+) port') {
        $v4 = ToV4 $Matches[3]; if (-not $v4) { $seen[$key] = 1; return }
        [void]$alerts.Add(@{ key = $key; text = "$(Em 0x1F511) SSH LOGIN ACCEPTED ($($Matches[1]))`nPC: $pc`nUser: $($Matches[2])`nFrom IP: $v4`nTime: $(FmtT $_.TimeCreated)" })
      } elseif ($m -match 'Failed (\S+) for (invalid user )?(\S+) from (\S+) port') {
        $ip = ToV4 $Matches[4]; if (-not $ip) { $seen[$key] = 1; return }
        if (-not $fails.ContainsKey($ip)) { $fails[$ip] = @{ users = @{}; count = 0; keys = @(); time = $_.TimeCreated } }
        $fails[$ip].count++; $fails[$ip].users[$Matches[3]] = 1; $fails[$ip].keys += $key
      } else { $seen[$key] = 1 }
    }
  } catch {}

  # --- Chrome Remote Desktop (host writes connect/disconnect events to the Application log) ---
  $deferred = $false
  try {
    $crd = @(Get-WinEvent -FilterHashtable @{LogName='Application'; ProviderName='chromoting'; StartTime=$since} -ErrorAction Stop | Sort-Object TimeCreated)
    $ipByClient = @{}
    foreach ($ev in $crd) {
      if ($ev.Message -match "Channel IP for client: (\S+) ip='([^']*)'") {
        $cid = $Matches[1]; $raw = $Matches[2] -replace ':\d+$',''
        $v4 = ToV4 $raw
        if ($v4 -and -not $ipByClient.ContainsKey($cid)) { $ipByClient[$cid] = $v4 }
      }
    }
    foreach ($ev in $crd) {
      $key = "crd:$($ev.RecordId)"; if ($seen.ContainsKey($key)) { continue }
      if ($ev.Message -match 'Client connected: (\S+)') {
        $cid = $Matches[1].TrimEnd('.'); $acct = ($cid -split '/')[0]
        $age = ($start - $ev.TimeCreated.ToUniversalTime()).TotalSeconds
        if (-not $ipByClient.ContainsKey($cid) -and $age -lt 20) { $deferred = $true; continue }   # IP event usually follows a few seconds later
        $ipText = if ($ipByClient.ContainsKey($cid)) { $ipByClient[$cid] } else { 'hidden (relayed via Google)' }
        [void]$alerts.Add(@{ key = $key; text = "$(Em 0x1F6A8) CHROME REMOTE DESKTOP - connected`nPC: $pc`nAccount: $acct`nFrom IP: $ipText`nTime: $(FmtT $ev.TimeCreated)" })
      } elseif ($ev.Message -match 'Client disconnected: (\S+)') {
        $acct = ($Matches[1] -split '/')[0]
        [void]$alerts.Add(@{ key = $key; text = "$(Em 0x1F4F4) CHROME REMOTE DESKTOP - disconnected`nPC: $pc`nAccount: $acct`nTime: $(FmtT $ev.TimeCreated)" })
      } else { $seen[$key] = 1 }
    }
  } catch {}
  # --- failed-login summaries (max one per IP per 5 min) ---
  foreach ($ip in $fails.Keys) {
    $f = $fails[$ip]; $ck = "fail:$ip"
    if ($cool.ContainsKey($ck) -and ($start - $cool[$ck]).TotalMinutes -lt 5) { foreach ($k in $f.keys) { $seen[$k] = 1 }; continue }
    $users = ($f.users.Keys | Select-Object -First 3) -join ', '
    [void]$alerts.Add(@{ key = $f.keys[0]; extraKeys = $f.keys; coolKey = $ck; text = "$(Em 0x26A0) FAILED REMOTE LOGINS`nPC: $pc`nAttempts: $($f.count)`nUser(s): $users`nFrom IP: $ip`nTime: $(FmtT $f.time)" })
  }

  $allOk = $true
  foreach ($a in $alerts) {
    if (Send $a.text) {
      $seen[$a.key] = 1; foreach ($k in @($a.extraKeys)) { if ($k) { $seen[$k] = 1 } }
      if ($a.coolKey) { $cool[$a.coolKey] = $start }
    } else { $allOk = $false }
  }
  if ($allOk -and -not $deferred) { $last = $start }
  $coolOut = @{}; foreach ($k in $cool.Keys) { if (($start - $cool[$k]).TotalHours -lt 2) { $coolOut[$k] = $cool[$k].ToString('o') } }
  @{ last = $last.ToString('o'); seen = @($seen.Keys | Select-Object -Last 500); cool = $coolOut } | ConvertTo-Json | Set-Content $stateFile
} finally { $mutex.ReleaseMutex() }