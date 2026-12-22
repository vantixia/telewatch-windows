param([switch]$Test)
# TeleWatch remote-login watcher.
# Design notes (these exist because earlier versions re-sent alerts hundreds of times or could lose them):
#  - Progress is tracked per event log as a RecordId watermark, not as timestamps or a "seen" list.
#  - Every alert text is also hashed into sent.log, so even if bookkeeping ever fails the same alert is never sent twice.
#  - Runs are serialised with an exclusive file lock; a run that cannot get the lock exits instead of running unprotected.
#  - State is written atomically, and every failure is logged to alert.log.
#  - Each event is handled on its own: one malformed or hostile event is reported and skipped, never allowed to stall monitoring.
#  - FAILED logins have their own watermarks and are only read once per 5-minute window; the summary is computed straight from the
#    event log, so there is no carried-over counter to lose, evict or double-count. Watermarks only advance after delivery.
#  - Successful logins are never throttled.
# TELEWATCH_DIR / TELEWATCH_DRYRUN are test hooks only; they are not set on a normal install.
$ErrorActionPreference = 'Stop'
$dir = if ($env:TELEWATCH_DIR) { $env:TELEWATCH_DIR } else { 'C:\ProgramData\TelegramPowerAlert' }
$stateFile = "$dir\remote.json"
$sentFile  = "$dir\sent.log"
$logFile   = "$dir\alert.log"
$inv = [Globalization.CultureInfo]::InvariantCulture
$ist = [TimeZoneInfo]::FindSystemTimeZoneById('India Standard Time')
$pc  = $env:COMPUTERNAME
$failWindowSeconds = 300
$failMaxEvents = 5000
$sendDeadline = (Get-Date).AddSeconds(150)   # total time budget for sending in one run (the task limit is 5 minutes)
$stopSending = $false                    # set after a rate limit we cannot wait out; the rest is retried next run
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

function Log($m) { try { "$((Get-Date).ToString('s')) remote-watch: $m" | Add-Content $logFile } catch {} }
function FmtT($t) { [TimeZoneInfo]::ConvertTimeFromUtc($t.ToUniversalTime(), $ist).ToString('dd MMM yyyy, hh:mm:ss tt', $inv) + ' IST' }
function Em($cp) { [char]::ConvertFromUtf32($cp) }
function Get-Hash($s) { $sha = [Security.Cryptography.SHA1]::Create(); (([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($s)))) -replace '-', '') }

function Clip($v, [int]$max = 64) {
  # event-derived text is attacker-controlled: strip control characters and cap the length before it goes into an alert
  $t = ([string]$v) -replace '[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]', '?'   # control, invisible/format (bidi, zero-width) and line/paragraph separators
  if ($t.Length -gt $max) { return $t.Substring(0, $max) + '...' }
  return $t
}
function Q($v, [int]$max = 64) { return '"' + (Clip $v $max) + '"' }   # usernames are untrusted: quote them so their boundaries are visible

function ToV4($ip) {
  # strict: dotted-quad (optionally IPv4-mapped) that .NET also accepts as a valid IPv4 address
  if ([string]$ip -notmatch '^(?:::ffff:)?(\d{1,3}(?:\.\d{1,3}){3})$') { return $null }
  $a = $null
  if ([Net.IPAddress]::TryParse($Matches[1], [ref]$a) -and $a.AddressFamily -eq [Net.Sockets.AddressFamily]::InterNetwork) { return $a.ToString() }
  return $null
}
function IsIpText($t) { $o = $null; return [Net.IPAddress]::TryParse([string]$t, [ref]$o) }
function IsLocalIp($ip) { $v = ToV4 $ip; return (-not $v) -or $v.StartsWith('127.') -or $v -eq '0.0.0.0' }

$cfg = Get-Content "$dir\config.json" -Raw | ConvertFrom-Json
function Send-Telegram($text, [switch]$IsFallback) {
  if ($text.Length -gt 3500) { $text = $text.Substring(0, 3500) + '...' }   # Telegram's hard limit is 4096
  if ($env:TELEWATCH_DRYRUN) { Add-Content "$dir\dryrun.txt" "---`n$text"; return $true }
  if ($script:stopSending -or (Get-Date) -gt $script:sendDeadline) { return $false }   # undelivered alerts keep their watermarks and are retried next run
  for ($i = 0; $i -lt 3; $i++) {
    try {
      Invoke-RestMethod -Method Post -TimeoutSec 8 -Uri "https://api.telegram.org/bot$($cfg.token)/sendMessage" -Body @{ chat_id = $cfg.chat_id; text = $text } | Out-Null
      return $true
    } catch {
      $code = 0; try { $code = [int]$_.Exception.Response.StatusCode } catch {}
      if ($code -eq 400 -and -not $IsFallback) {
        # Telegram refused this particular message (bad request): retrying it can never work and would stall monitoring forever.
        # Keep a cleaned copy and Telegram's reason in alert.log, then try a short fixed alert. Only if THAT is delivered do we
        # report success; if it is not (e.g. "chat not found" - a configuration error), the run is retried instead of losing alerts.
        $why = ''; try { $why = [string]$_.ErrorDetails.Message } catch {}
        Log "Telegram rejected an alert (HTTP 400: $(Clip $why 200)). Dropped text: $((Clip $text 400) -replace '\s+', ' ')"
        return (Send-Telegram "$(Em 0x26A0) An alert on $pc was rejected by Telegram (HTTP 400) and could not be delivered. See alert.log." -IsFallback)
      }
      $wait = 2
      if ($code -eq 429) {   # rate limited: wait as long as Telegram asks, but only if that is short and fits the budget
        $wait = 5; try { $wait = [Math]::Min(30, [Math]::Max(1, [int](([string]$_.ErrorDetails.Message | ConvertFrom-Json).parameters.retry_after))) } catch {}
      }
      Log "send failed: $($_.Exception.Message)"
      if ($i -ge 2) { return $false }   # last attempt: do not sleep for nothing
      if ($wait -gt 10 -or (Get-Date).AddSeconds($wait) -gt $script:sendDeadline) {
        if ($code -eq 429) { $script:stopSending = $true }   # stop hammering; the remaining alerts are retried next run
        return $false
      }
      Start-Sleep -Seconds $wait
    }
  }
  return $false
}
if ($Test) {
  if (Send-Telegram "$(Em 0x1F6A8) TEST: remote-login alerts are active on $pc`n$(FmtT ([DateTime]::UtcNow))") { exit 0 } else { exit 1 }
}

function Get-NewEvents($log, $sel, $after, [int]$max = 0) {
  $script:lastReadOk = $true
  try {
    $q = @{ LogName = $log; FilterXPath = "*[System[${sel}EventRecordID>$after]]"; ErrorAction = 'Stop' }
    if ($max -gt 0) { $q['MaxEvents'] = $max; $q['Oldest'] = $true }   # oldest first, so a capped read still continues where it stopped
    return @(Get-WinEvent @q | Sort-Object RecordId)
  } catch {
    if ($_.Exception.Message -notmatch 'No events were found|not found|does not exist|There is not an event log') {
      Log "reading $log failed: $($_.Exception.Message)"
      $script:lastReadOk = $false   # a real read error is NOT the same as "no new events"
    }
    return @()
  }
}
function Get-OldestId($log) { try { return [long](Get-WinEvent -LogName $log -Oldest -MaxEvents 1 -ErrorAction Stop).RecordId } catch { return [long]0 } }
function Test-LogGap([long]$wm, [long]$oldest, [long]$newest) {
  # Records between our watermark and the oldest record still in the log were overwritten or cleared before we could read them
  # (log flooded or wiped). Returns the missing range, or $null when nothing is missing.
  if ($oldest -gt ($wm + 1) -and $newest -gt $wm) { return [pscustomobject]@{ From = $wm + 1; To = $oldest - 1 } }
  return $null
}
function Get-NewestId($log) {
  # 0 = the log exists but is empty; -1 = the log does not exist; $null = it exists but cannot be read right now
  # (the reason is left in $script:lastReadError). Callers must never treat these three alike.
  $script:lastReadError = ''
  try { return [long](Get-WinEvent -LogName $log -MaxEvents 1 -ErrorAction Stop).RecordId }
  catch {
    $m = $_.Exception.Message
    if ($m -match 'No events were found') { return [long]0 }
    if ($m -match 'There is not an event log') { return [long]-1 }
    $script:lastReadError = $m
    return $null
  }
}
function Read-Source($spec, [long]$wmK, [long]$newestK, [bool]$due) {
  # The watermark follows the LOG position, not just the last matching event: after a complete, successful read it moves to the
  # newest record that existed before the read (even if nothing matched). Otherwise a busy log rolling past a stale watermark
  # would look like lost records.
  $isFail = [bool]$spec.Fail
  if ($isFail -and -not $due) { return [pscustomobject]@{ Events = @(); NewWm = $wmK } }   # inside the window: leave them in the log
  $ev = @(Get-NewEvents $spec.Log $spec.Sel $wmK $(if ($isFail) { $failMaxEvents } else { 0 }))
  $new = $wmK
  if ($ev.Count -gt 0) { $new = [long]($ev | Select-Object -Last 1).RecordId }
  $capped = $isFail -and $ev.Count -ge $failMaxEvents
  if ($script:lastReadOk -and -not $capped) { $new = [Math]::Max($new, $newestK) }
  return [pscustomobject]@{ Events = $ev; NewWm = $new }
}

# Fail = true: failed-login sources, read at most once per window and capped per read.
$src = [ordered]@{
  ts   = @{ Log = 'Microsoft-Windows-TerminalServices-LocalSessionManager/Operational'; Sel = '(EventID=21 or EventID=25) and ' }
  sec  = @{ Log = 'Security'; Sel = '(EventID=4624) and ' }
  ssh  = @{ Log = 'OpenSSH/Operational'; Sel = '' }
  crd  = @{ Log = 'Application'; Sel = "Provider[@Name='chromoting'] and " }
  secf = @{ Log = 'Security'; Sel = '(EventID=4625) and '; Fail = $true }
  sshf = @{ Log = 'OpenSSH/Operational'; Sel = ''; Fail = $true }
}

Start-Sleep -Seconds 4   # let related events (e.g. RDP's NLA step and the session event) all land first
# Exclusive lock on a file inside the locked-down data folder (a named mutex could be grabbed by any local user to silence us).
function Get-RunLock([string]$path, [int]$seconds) {
  $deadline = (Get-Date).AddSeconds($seconds)
  while ($true) {
    try { return [IO.File]::Open($path, [IO.FileMode]::OpenOrCreate, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None) }
    catch [IO.IOException] { if ((Get-Date) -gt $deadline) { return $null }; Start-Sleep -Milliseconds 500 }
  }
}
$runLock = $null
try {
  $runLock = Get-RunLock "$dir\remote.lock" 120
  if (-not $runLock) { Log 'another run held the lock for over 2 minutes; skipping this run'; exit 0 }

  $nowEpoch = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
  $nowUtc = [DateTime]::UtcNow

  # ---- load state: one RecordId watermark per source, network-logon cooldowns, time of the last failed-login summary ----
  $wm = @{}; $cool = @{}; $lastFail = [long]0; $vanMarks = @{}; $seenMarks = @{}
  if (Test-Path $stateFile) {
    try {
      $s = Get-Content $stateFile -Raw | ConvertFrom-Json
      foreach ($k in $src.Keys) { if ($null -ne $s.wm.$k) { $wm[$k] = [long]$s.wm.$k } }
      if ($s.cool) { foreach ($p in $s.cool.PSObject.Properties) { $cool[$p.Name] = [long]$p.Value } }
      if ($null -ne $s.lastFail) { $lastFail = [long]$s.lastFail }
      if ($s.vanished) { foreach ($p in $s.vanished.PSObject.Properties) { $vanMarks[$p.Name] = 1 } }
      if ($s.seen) { foreach ($p in $s.seen.PSObject.Properties) { $seenMarks[$p.Name] = 1 } }
    } catch { Log "state unreadable, starting from now: $($_.Exception.Message)" }
  }
  $wmOrig = $wm.Clone()   # what we fall back to if an alert cannot be delivered (so a gap alert is raised again, not lost)
  $gaps = New-Object Collections.ArrayList
  $unreadable = New-Object Collections.ArrayList
  $vanished = New-Object Collections.ArrayList
  $vanNow = @{}; $vanClear = New-Object Collections.ArrayList; $seenNow = @{}
  $newest = @{}; $skip = @{}
  foreach ($k in $src.Keys) {
    $n = Get-NewestId $src[$k].Log
    if ($null -eq $n) {
      # the log exists but cannot be read right now: leave this source exactly as it is, but say so instead of going quiet
      $skip[$k] = $true
      Log "cannot read $($src[$k].Log): $(Clip $script:lastReadError 200)"
      [void]$unreadable.Add([pscustomobject]@{ Key = $k; Log = $src[$k].Log; Text = "$($src[$k].Log) ($(Clip $script:lastReadError 100))" })
      continue
    }
    if ($n -lt 0) {
      $skip[$k] = $true
      if ($seenMarks.ContainsKey($k) -or ($wm.ContainsKey($k) -and $wm[$k] -gt 0)) {
        # a log we WERE monitoring has disappeared (removed / disabled): keep the saved position so the reset and gap checks
        # still work if it comes back, and say so
        if (-not $wm.ContainsKey($k)) { $wm[$k] = [long]0; $wmOrig[$k] = [long]0 }
        Log "event log $($src[$k].Log) has disappeared (saved position #$($wm[$k]) kept)"
        [void]$vanished.Add([pscustomobject]@{ Log = $src[$k].Log })
        $vanNow[$k] = 1   # remembered on disk: when the log returns it must be treated as possibly recreated
      } else {
        # never seen (e.g. no SSH server installed): remember position 0 so its very first events are read once it appears
        $wm[$k] = [long]0; $wmOrig[$k] = [long]0
      }
      continue
    }
    $newest[$k] = $n
    $seenNow[$k] = 1   # from now on a disappearance of this log is noteworthy, whatever its record numbers are
    if (-not $wm.ContainsKey($k)) { $wm[$k] = $n; $wmOrig[$k] = $n; continue }   # first run: never alert on history
    if ($vanMarks.ContainsKey($k)) {
      # this log had disappeared and is back. It may have been recreated with new numbering, so its record numbers can no
      # longer be compared with our saved position (a recreated log can quickly pass it): never trust the old position.
      $oldestNow = [long](Get-OldestId $src[$k].Log)
      $lost = if ($oldestNow -gt 1) { "; records #1-#$($oldestNow - 1) were already overwritten" } else { '' }
      Log "event log $($src[$k].Log) has returned after disappearing; reading it from its oldest record"
      [void]$gaps.Add([pscustomobject]@{ Key = $k; Text = "$($src[$k].Log): the log had disappeared and has returned (possibly recreated); everything in it is being read now$lost" })
      $wm[$k] = [Math]::Max([long]0, $oldestNow - 1)
      [void]$vanClear.Add($k)
      [void]$cool.Remove("vanished:$($src[$k].Log)")   # so the NEXT disappearance is alerted at once
      continue
    }
    if ($wm[$k] -gt $n) {
      # our saved position is beyond the newest record: the log was cleared or its numbering restarted
      Log "event log $($src[$k].Log) was cleared or reset (saved position #$($wm[$k]) is beyond the newest record #$n)"
      # whatever survives in the log was written after the reset, so none of it has been seen: read from the oldest surviving record
      $oldestNow = [long](Get-OldestId $src[$k].Log)
      $lost = if ($oldestNow -gt 1) { "; records #1-#$($oldestNow - 1) written after the reset were already overwritten" } else { '' }
      [void]$gaps.Add([pscustomobject]@{ Key = $k; Text = "$($src[$k].Log): the log was cleared or reset (our position #$($wm[$k]) is beyond its newest record #$n); everything that survives after the reset is being read now$lost" })
      $wm[$k] = [Math]::Max([long]0, $oldestNow - 1)
      continue
    }
    $gap = Test-LogGap $wm[$k] (Get-OldestId $src[$k].Log) $n
    if ($gap) {
      Log "event log gap in $($src[$k].Log): records #$($gap.From)..#$($gap.To) were overwritten or cleared before they could be read"
      [void]$gaps.Add([pscustomobject]@{ Key = $k; Text = "$($src[$k].Log): records #$($gap.From)-#$($gap.To) were overwritten or cleared before they could be read" })
      $wm[$k] = $gap.To   # carry on from the oldest record that still exists
    }
  }
  $failDue = ($nowEpoch - $lastFail) -ge $failWindowSeconds

  $events = @{}; $newWm = @{}
  foreach ($k in $src.Keys) {
    if ($skip.ContainsKey($k)) { $events[$k] = @(); if ($wm.ContainsKey($k)) { $newWm[$k] = $wm[$k] }; continue }
    $r = Read-Source $src[$k] $wm[$k] $newest[$k] $failDue
    $events[$k] = @($r.Events); $newWm[$k] = $r.NewWm
  }

  $alerts = New-Object Collections.ArrayList
  $fails = @{}
  $rdpIps = @{}
  $batchSeen = @{}      # in-run de-duplication only; cooldowns are written after a successful send
  $unparseable = New-Object Collections.ArrayList

  function New-FailBucket($t) { [pscustomobject]@{ Users = (New-Object 'Collections.Generic.HashSet[string]'); N = 0; Time = $t; Samples = (New-Object Collections.ArrayList) } }
  function Add-Fail($ip, $user, $t, $sample) {
    # Users is a real HashSet: unlike a hashtable, a username such as "Count" or "Keys" cannot shadow its members.
    if (-not $fails.ContainsKey($ip)) { $fails[$ip] = New-FailBucket $t }
    $b = $fails[$ip]; $b.N++
    if ($user -and $b.Users.Count -lt 10) { [void]$b.Users.Add([string]$user) }
    if ($sample -and $b.Samples.Count -lt 2) { [void]$b.Samples.Add($sample) }
  }
  function Skip-BadEvent($name, $e, $err) {
    Log "could not parse $name event $($e.RecordId): $($err.Exception.Message)"
    [void]$unparseable.Add("$name #$($e.RecordId)")
  }

  # ---- RDP sessions (logon / reconnect) ----
  foreach ($e in $events['ts']) {
    try {
      $x = ([xml]$e.ToXml()).Event.UserData.EventXML
      $ip = ToV4 ([string]$x.Address)
      if (IsLocalIp $ip) { continue }
      $rdpIps[$ip] = 1
      $what = if ($e.Id -eq 25) { 'reconnected' } else { 'logged in' }
      [void]$alerts.Add(@{ text = "$(Em 0x1F6A8) REMOTE DESKTOP (RDP) - $what`nPC: $pc`nUser: $(Q $x.User)`nFrom IP: $ip`nTime: $(FmtT $e.TimeCreated)" })
    } catch { Skip-BadEvent 'RDP' $e $_ }
  }

  # ---- Security log: successful network / RDP logons ----
  # Fields are read from the event's Properties (no XML parsing), so unusual characters in a username cannot break us.
  #   4624: 5=TargetUserName 8=LogonType 18=IpAddress
  foreach ($e in $events['sec']) {
    try {
      $p = $e.Properties
      $user = [string]$p[5].Value; $lt = [string]$p[8].Value
      $ip = ToV4 ([string]$p[18].Value)
      if ((IsLocalIp $ip) -or ($lt -notin '3', '10')) { continue }
      if ($user -match '\$$' -or $user -in 'ANONYMOUS LOGON', '-' -or -not $user) { continue }
      if ($lt -eq '10') {
        if ($rdpIps.ContainsKey($ip)) { continue }     # already reported via the RDP session log
        $rdpIps[$ip] = 1
        [void]$alerts.Add(@{ text = "$(Em 0x1F6A8) REMOTE DESKTOP (RDP) logon`nPC: $pc`nUser: $(Q $user)`nFrom IP: $ip`nTime: $(FmtT $e.TimeCreated)" })
      } else {
        if ($rdpIps.ContainsKey($ip)) { continue }     # RDP's pre-auth (NLA) step, not a separate event
        $ck = "net:$user|$ip"
        if (($cool.ContainsKey($ck) -and ($nowEpoch - $cool[$ck]) -lt 600) -or $batchSeen.ContainsKey($ck)) { continue }
        $batchSeen[$ck] = 1
        [void]$alerts.Add(@{ coolKey = $ck; text = "$(Em 0x1F310) NETWORK LOGON from another device`nPC: $pc`nUser: $(Q $user)`nFrom IP: $ip`nTime: $(FmtT $e.TimeCreated)" })
      }
    } catch { Skip-BadEvent 'Security' $e $_ }
  }

  # ---- OpenSSH server: SUCCESSFUL logins (only if installed) ----
  # Anchored to the start of the sshd line and to its fixed "from <ip> port <n>" tail, so a hostile username (which may contain
  # spaces or the words "Accepted"/"from"/"port") cannot forge or hide an entry.
  $sshPrefix = '(?s)^\s*(?:sshd:\s*)?(?:PID\s+\d+:\s*)?'
  $sshTail   = ' from (\S+) port \d+(?:\s+ssh2.*)?$'
  foreach ($e in $events['ssh']) {
    try {
      $m = $e.Message
      if (-not ($m -match ($sshPrefix + 'Accepted\b'))) { continue }
      # Case rules are deliberate: the ambiguity count is case-INsensitive (conservative: any look-alike counts), while the
      # extraction patterns are case-SENSITIVE, because sshd's own text is always lowercase "from <ip> port <n>".
      # sshd appends exactly one "from <ip> port <n>"; a second one can only come from attacker-influenced text (username,
      # certificate ID), so we never guess which one is real.
      $ambiguous = [regex]::Matches($m, '\sfrom\s\S+\sport\s\d+', [Text.RegularExpressions.RegexOptions]::IgnoreCase).Count -gt 1
      # A successful login is never dropped, never merged into a shared alert and never subject to a cooldown:
      # if it cannot be verified it gets its own alert showing the cleaned raw line. The event number keeps distinct logins distinct.
      if (-not $ambiguous -and $m -cmatch ($sshPrefix + 'Accepted (\S+) for (.+)' + $sshTail)) {
        $meth = $Matches[1]; $usr = $Matches[2]; $addr = $Matches[3]
        $v4 = ToV4 $addr
        if ($v4) {
          [void]$alerts.Add(@{ text = "$(Em 0x1F511) SSH LOGIN ACCEPTED ($(Clip $meth 20))`nPC: $pc`nUser: $(Q $usr)`nFrom IP: $v4`nTime: $(FmtT $e.TimeCreated)`nEvent: #$($e.RecordId)" })
          continue
        }
        if (IsIpText $addr) { continue }   # a real IPv6 source: ignored by design (IPv4-only alerts)
      }
      [void]$alerts.Add(@{ text = "$(Em 0x1F511) SSH LOGIN ACCEPTED (source could not be verified)`nPC: $pc`nRaw log line: $(Q $m 1000)`nTime: $(FmtT $e.TimeCreated)`nEvent: #$($e.RecordId)" })
    } catch { Skip-BadEvent 'SSH' $e $_ }
  }

  # ---- FAILED logins (Security 4625 + sshd), read once per window ----
  #   4625: 5=TargetUserName 10=LogonType 19=IpAddress
  foreach ($e in $events['secf']) {
    try {
      $p = $e.Properties
      $user = [string]$p[5].Value; $lt = [string]$p[10].Value
      $ip = ToV4 ([string]$p[19].Value)
      if ((IsLocalIp $ip) -or ($lt -notin '3', '10')) { continue }
      Add-Fail $ip $user $e.TimeCreated $null
    } catch { Skip-BadEvent 'Security' $e $_ }
  }
  foreach ($e in $events['sshf']) {
    try {
      $m = $e.Message
      if (-not ($m -match ($sshPrefix + 'Failed\b'))) { continue }
      $ambiguous = [regex]::Matches($m, '\sfrom\s\S+\sport\s\d+', [Text.RegularExpressions.RegexOptions]::IgnoreCase).Count -gt 1
      # For failures sshd's own "from <ip> port <n> [ssh2]" is always the LAST thing on the line (nothing the client controls
      # follows it), so even a username full of look-alike text cannot change which address we use.
      $addr = $null; $fu = ''
      if ($m -cmatch ($sshPrefix + 'Failed (\S+) for (?:invalid user )?(.+) from (\S+) port \d+(?: ssh2)?\s*$')) { $fu = $Matches[2]; $addr = $Matches[3] }
      elseif (-not $ambiguous -and $m -cmatch ($sshPrefix + 'Failed (\S+) for (?:invalid user )?(.+)' + $sshTail)) { $fu = $Matches[2]; $addr = $Matches[3] }
      if ($null -eq $addr) {
        # cannot tell where it came from: keep the evidence instead of discarding it
        Log "ambiguous sshd failure (event $($e.RecordId)): $(Clip $m 300)"
        Add-Fail 'ambiguous source' $null $e.TimeCreated (Q $m 160)
        continue
      }
      $ip = ToV4 $addr
      if (-not $ip) { if (IsIpText $addr) { continue } else { throw "unparseable source address '$(Clip $addr 40)'" } }
      Add-Fail $ip $fu $e.TimeCreated $null
    } catch { Skip-BadEvent 'SSH' $e $_ }
  }

  # ---- Chrome Remote Desktop (the host writes connect/disconnect events to the Application log) ----
  $crd = @($events['crd'])
  $ipByClient = @{}
  foreach ($e in $crd) {
    try {
      if ($e.Message -match "Channel IP for client: (\S+) ip='([^']*)'") {
        $cid = $Matches[1]; $v4 = ToV4 ($Matches[2] -replace ':\d+$', '')
        if ($v4 -and -not $ipByClient.ContainsKey($cid)) { $ipByClient[$cid] = $v4 }
      }
    } catch { Skip-BadEvent 'Chrome Remote Desktop' $e $_ }
  }
  $deferMin = $null
  foreach ($e in $crd) {
    try {
      if ($e.Message -match 'Client connected: (\S+)') {
        $cid = $Matches[1].TrimEnd('.'); $acct = Clip (($cid -split '/')[0])
        $age = ($nowUtc - $e.TimeCreated.ToUniversalTime()).TotalSeconds
        if (-not $ipByClient.ContainsKey($cid) -and $age -lt 20) {   # the IP line normally follows within a few seconds
          if ($null -eq $deferMin -or $e.RecordId -lt $deferMin) { $deferMin = [long]$e.RecordId }
          continue
        }
        $ipText = if ($ipByClient.ContainsKey($cid)) { $ipByClient[$cid] } else { 'hidden (relayed via Google)' }
        [void]$alerts.Add(@{ text = "$(Em 0x1F6A8) CHROME REMOTE DESKTOP - connected`nPC: $pc`nAccount: $acct`nFrom IP: $ipText`nTime: $(FmtT $e.TimeCreated)" })
      } elseif ($e.Message -match 'Client disconnected: (\S+)') {
        $acct = Clip (($Matches[1] -split '/')[0])
        [void]$alerts.Add(@{ text = "$(Em 0x1F4F4) CHROME REMOTE DESKTOP - disconnected`nPC: $pc`nAccount: $acct`nTime: $(FmtT $e.TimeCreated)" })
      }
    } catch { Skip-BadEvent 'Chrome Remote Desktop' $e $_ }
  }
  if ($null -ne $deferMin) { $newWm['crd'] = [Math]::Min([long]$newWm['crd'], $deferMin - 1) }   # re-read from the deferred event next run

  # ---- failed-login summary: top 5 sources, the rest rolled up. Built only from this window's events (see header). ----
  if ($fails.Count -gt 0) {
    $ranked = @($fails.GetEnumerator() | Sort-Object { $_.Value.N } -Descending)
    Log "failed-login breakdown: $(Clip (($ranked | ForEach-Object { '{0}={1} [{2}]' -f $_.Key, $_.Value.N, ((@($_.Value.Users) | Select-Object -First 5 | ForEach-Object { Clip $_ 30 }) -join '/') }) -join '; ') 3000)"
    foreach ($r in ($ranked | Select-Object -First 5)) {
      $f = $r.Value
      $users = ($f.Users | Select-Object -First 3 | ForEach-Object { Q $_ }) -join ', '
      $body = "$(Em 0x26A0) FAILED REMOTE LOGINS`nPC: $pc`nAttempts: $($f.N)`nUser(s): $users`nFrom IP: $($r.Key)`nTime: $(FmtT $f.Time)"
      if ($f.Samples.Count -gt 0) { $body += "`nSample line(s): " + ($f.Samples -join ' | ') }
      [void]$alerts.Add(@{ text = $body })
    }
    if ($ranked.Count -gt 5) {
      $restN = (@($ranked | Select-Object -Skip 5) | ForEach-Object { $_.Value.N } | Measure-Object -Sum).Sum
      $restList = (@($ranked | Select-Object -Skip 5) | Select-Object -First 25 | ForEach-Object { "$($_.Key) ($($_.Value.N))" }) -join ', '
      if ($ranked.Count - 5 -gt 25) { $restList += ', ...' }
      [void]$alerts.Add(@{ text = "$(Em 0x26A0) FAILED REMOTE LOGINS (more sources)`nPC: $pc`nAttempts: $restN from $($ranked.Count - 5) other sources`nSources (attempts): $restList`nTime: $(FmtT $nowUtc)" })
    }
    if ($events['secf'].Count -ge $failMaxEvents -or $events['sshf'].Count -ge $failMaxEvents) {
      [void]$alerts.Add(@{ text = "$(Em 0x26A0) Very many failed logins on $pc - only the first $failMaxEvents events of this window were counted; the rest follow in the next summary.`nTime: $(FmtT $nowUtc)" })
    }
  }

  # ---- event-log gaps: someone (or a flood) overwrote or cleared records before we read them ----
  # Never suppressed: identical text is already de-duplicated by sent.log, and all gaps of a run go into ONE alert.
  if ($gaps.Count -gt 0) {
    [void]$alerts.Add(@{ text = "$(Em 0x26A0) EVENT LOG GAP on $pc - records were overwritten or cleared before they could be read (log flooded or wiped?). Some activity may not have been seen:`n$((@($gaps) | Select-Object -First 5 | ForEach-Object { $_.Text }) -join "`n")`nTime: $(FmtT $nowUtc)" })
  }
  # ---- a log that exists but cannot be read: alerts based on it are paused, so say so (at most once an hour per LOG) ----
  # The time is part of the text on purpose: identical text would be swallowed by the sent.log de-duplication for good.
  foreach ($u in @($unreadable | Sort-Object Log -Unique)) {
    $ck = "unreadable:$($u.Log)"
    if ($cool.ContainsKey($ck) -and ($nowEpoch - $cool[$ck]) -lt 3600) { continue }
    [void]$alerts.Add(@{ coolKey = $ck; text = "$(Em 0x26A0) TeleWatch on $pc cannot read the $($u.Text) log - alerts based on it are paused until it can be read.`nTime: $(FmtT $nowUtc)" })
  }
  # ---- a log we were monitoring has disappeared ----
  foreach ($v in @($vanished | Sort-Object Log -Unique)) {
    $ck = "vanished:$($v.Log)"
    if ($cool.ContainsKey($ck) -and ($nowEpoch - $cool[$ck]) -lt 3600) { continue }
    [void]$alerts.Add(@{ coolKey = $ck; text = "$(Em 0x26A0) The $($v.Log) event log that TeleWatch was monitoring on $pc has disappeared (removed or disabled?). Alerts based on it are paused; our saved position is kept so tampering is still detected if it returns.`nTime: $(FmtT $nowUtc)" })
  }

  # ---- events we could not read: say so instead of silently ignoring them ----
  if ($unparseable.Count -gt 0 -and -not ($cool.ContainsKey('unparseable') -and ($nowEpoch - $cool['unparseable']) -lt 300)) {
    $list = ($unparseable | Select-Object -First 5) -join ', '
    [void]$alerts.Add(@{ coolKey = 'unparseable'; text = "$(Em 0x26A0) $($unparseable.Count) event(s) on $pc could not be read and were skipped`n$list`nCheck Event Viewer for suspicious activity.`nTime: $(FmtT $nowUtc)" })
  }

  # ---- send (identical text is never sent twice; cooldowns start only after delivery) ----
  $sent = @{}
  if (Test-Path $sentFile) { foreach ($l in Get-Content $sentFile -Tail 500) { if ($l) { $sent[$l] = 1 } } }
  $allOk = $true
  foreach ($a in $alerts) {
    $h = Get-Hash $a.text
    if ($sent.ContainsKey($h)) { continue }
    if (Send-Telegram $a.text) {
      $sent[$h] = 1; Add-Content $sentFile $h
      if ($a.coolKey) { $cool[$a.coolKey] = $nowEpoch }
    } else { $allOk = $false }
  }
  if ((Test-Path $sentFile) -and @(Get-Content $sentFile).Count -gt 800) { Get-Content $sentFile -Tail 400 | Set-Content $sentFile }

  # ---- save state (watermarks and the failure window only advance if every alert went out) ----
  $final = if ($allOk) { $newWm } else { $wmOrig }
  if ($allOk -and $failDue -and $fails.Count -gt 0) { $lastFail = $nowEpoch }
  $coolOut = @{}; foreach ($k in $cool.Keys) { if (($nowEpoch - $cool[$k]) -lt 7200) { $coolOut[$k] = $cool[$k] } }
  $vanOut = @{}
  foreach ($k in $vanMarks.Keys) { if (-not ($allOk -and $vanClear.Contains($k))) { $vanOut[$k] = 1 } }   # cleared only after delivery
  foreach ($k in $vanNow.Keys) { $vanOut[$k] = 1 }
  $seenOut = @{}; foreach ($k in $seenMarks.Keys) { $seenOut[$k] = 1 }; foreach ($k in $seenNow.Keys) { $seenOut[$k] = 1 }
  $json = @{ wm = $final; cool = $coolOut; lastFail = $lastFail; vanished = $vanOut; seen = $seenOut } | ConvertTo-Json -Depth 4
  Set-Content -LiteralPath "$stateFile.tmp" -Value $json
  Move-Item -LiteralPath "$stateFile.tmp" -Destination $stateFile -Force
} catch {
  Log "error at line $($_.InvocationInfo.ScriptLineNumber): $($_.Exception.Message)"
  exit 1
} finally {
  if ($runLock) { $runLock.Dispose() }
}
