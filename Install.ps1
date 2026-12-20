#Requires -Version 5.1
<#
.SYNOPSIS
  Installs TeleWatch: Telegram alerts for power, lock, network and remote-access events on Windows.

.DESCRIPTION
  Run from an elevated (Administrator) PowerShell window. Without parameters it asks for the bot
  token and finds your chat ID automatically. Safe to re-run: it overwrites its own files and tasks.

.PARAMETER Token         Bot token from @BotFather.
.PARAMETER ChatId        Telegram chat ID to alert. Auto-detected if omitted.
.PARAMETER NoRemoteWatch Skip remote-login monitoring (RDP/SSH/network logons, Chrome Remote Desktop).
.PARAMETER NoNetMonitor  Skip internet-outage monitoring.
.PARAMETER NoToolWatch   Skip remote-access tool (AnyDesk, TeamViewer, ...) start/stop alerts.

.EXAMPLE
  .\Install.ps1
.EXAMPLE
  .\Install.ps1 -NoToolWatch -WhatIf
#>
[CmdletBinding(SupportsShouldProcess)]
param(
  [string]$Token,
  [string]$ChatId,
  [switch]$NoRemoteWatch,
  [switch]$NoNetMonitor,
  [switch]$NoToolWatch
)
$ErrorActionPreference = 'Stop'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

# The scripts in src\ refer to this folder by path, so keep it in sync if you ever change it.
$dir    = Join-Path $env:ProgramData 'TelegramPowerAlert'
$srcDir = Join-Path $PSScriptRoot 'src'

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin -and -not $WhatIfPreference) { throw 'Run this script from an elevated (Administrator) PowerShell window.' }

foreach ($f in 'notify.ps1','netmon.ps1','remote-watch.ps1','tool-watch.ps1') {
  if (-not (Test-Path (Join-Path $srcDir $f))) { throw "Missing src\$f - run the installer from the repository root." }
}

function ConvertTo-PlainText([securestring]$s) {
  $b = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($s)
  try { [Runtime.InteropServices.Marshal]::PtrToStringBSTR($b) } finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($b) }
}

# ---------- 1. Bot token and chat ID ----------
if (-not $Token) {
  if ($WhatIfPreference) { $Token = '0:dry-run' }
  else { $Token = ConvertTo-PlainText (Read-Host 'Bot token (from @BotFather)' -AsSecureString) }
}
$Token = $Token.Trim()

if (-not $WhatIfPreference) {
  try { $me = (Invoke-RestMethod "https://api.telegram.org/bot$Token/getMe").result }
  catch { throw 'Telegram rejected that bot token. Check it with @BotFather and try again.' }
  Write-Host "Bot OK: @$($me.username)"

  if (-not $ChatId) {
    for ($try = 0; $try -lt 3 -and -not $ChatId; $try++) {
      $upd = (Invoke-RestMethod "https://api.telegram.org/bot$Token/getUpdates").result |
        Where-Object { $_.message.chat.type -eq 'private' } | Select-Object -Last 1
      if ($upd) { $ChatId = [string]$upd.message.chat.id; break }
      Read-Host "Open Telegram, press Start / send any message to @$($me.username), then press Enter" | Out-Null
    }
    if (-not $ChatId) { throw 'No chat found. Message your bot first, or pass -ChatId.' }
  }
} elseif (-not $ChatId) { $ChatId = '0' }
Write-Host "Alerts will go to chat $ChatId"

# ---------- 2. Files (folder locked to SYSTEM + Administrators: it holds the token) ----------
if ($PSCmdlet.ShouldProcess($dir, 'Create folder, lock permissions, copy scripts, write config')) {
  New-Item -ItemType Directory -Force $dir | Out-Null
  icacls $dir /inheritance:r /grant:r 'SYSTEM:(OI)(CI)F' 'Administrators:(OI)(CI)F' | Out-Null
  Copy-Item (Join-Path $srcDir '*.ps1') $dir -Force
  @{ token = $Token; chat_id = $ChatId } | ConvertTo-Json | Set-Content -Encoding UTF8 (Join-Path $dir 'config.json')
}

# ---------- 3. Scheduled tasks (run as SYSTEM, hidden) ----------
$startBoundary = (Get-Date).AddDays(-1).ToString('s')

function Get-Subscription([string]$path, [string]$select) {
  [Security.SecurityElement]::Escape("<QueryList><Query Id=`"0`" Path=`"$path`"><Select Path=`"$path`">$select</Select></Query></QueryList>")
}
function New-EventTrigger([string]$path, [string]$select) {
  "<EventTrigger><Enabled>true</Enabled><Subscription>$(Get-Subscription $path $select)</Subscription></EventTrigger>"
}
function New-RepeatTrigger([string]$interval) {
  "<TimeTrigger><Repetition><Interval>$interval</Interval><StopAtDurationEnd>false</StopAtDurationEnd></Repetition><StartBoundary>$startBoundary</StartBoundary><Enabled>true</Enabled></TimeTrigger>"
}
function Register-AlertTask([string]$name, [string]$triggers, [string]$arguments, [string]$policy = 'Parallel', [string]$limit = 'PT10M') {
  $xml = @"
<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.4" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <Triggers>$triggers</Triggers>
  <Principals><Principal id="Author"><UserId>S-1-5-18</UserId><RunLevel>HighestAvailable</RunLevel></Principal></Principals>
  <Settings>
    <MultipleInstancesPolicy>$policy</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <StartWhenAvailable>true</StartWhenAvailable>
    <ExecutionTimeLimit>$limit</ExecutionTimeLimit>
    <Hidden>true</Hidden>
  </Settings>
  <Actions Context="Author"><Exec>
    <Command>powershell.exe</Command>
    <Arguments>-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "$dir\$arguments"</Arguments>
  </Exec></Actions>
</Task>
"@
  [void][xml]$xml   # fail early if the XML is malformed
  if ($PSCmdlet.ShouldProcess($name, 'Register scheduled task')) {
    Register-ScheduledTask -TaskName $name -Xml $xml -Force | Out-Null
  }
  Write-Host "  task: $name"
}

Write-Host 'Registering tasks...'
Register-AlertTask 'TelegramAlert-Boot'     '<BootTrigger><Enabled>true</Enabled></BootTrigger>' 'notify.ps1 -Event boot'
Register-AlertTask 'TelegramAlert-Shutdown' (New-EventTrigger 'System' "*[System[Provider[@Name='User32'] and EventID=1074]]") 'notify.ps1 -Event shutdown'
Register-AlertTask 'TelegramAlert-Lock'     '<SessionStateChangeTrigger><Enabled>true</Enabled><StateChange>SessionLock</StateChange></SessionStateChangeTrigger>' 'notify.ps1 -Event lock'
Register-AlertTask 'TelegramAlert-Unlock'   '<SessionStateChangeTrigger><Enabled>true</Enabled><StateChange>SessionUnlock</StateChange></SessionStateChangeTrigger>' 'notify.ps1 -Event unlock'

if (-not $NoNetMonitor) {
  Register-AlertTask 'TelegramAlert-NetMonitor' ((New-RepeatTrigger 'PT1M') + '<BootTrigger><Enabled>true</Enabled></BootTrigger>') 'netmon.ps1' 'IgnoreNew' 'PT3M'
}

if (-not $NoRemoteWatch) {
  # Needed so Windows records remote logons (4624) and failures (4625). GUID = "Logon" subcategory, locale-independent.
  if ($PSCmdlet.ShouldProcess('Audit policy', 'Enable Logon success+failure auditing')) {
    auditpol /set /subcategory:"{0CCE9215-69AE-11D9-BED3-505054503030}" /success:enable /failure:enable | Out-Null
  }
  $secSelect = "*[System[(EventID=4624 or EventID=4625)]] and *[EventData[(Data[@Name='LogonType']='3' or Data[@Name='LogonType']='10') and Data[@Name='IpAddress']!='-' and Data[@Name='IpAddress']!='::1' and Data[@Name='IpAddress']!='127.0.0.1']]"
  $triggers = (New-EventTrigger 'Microsoft-Windows-TerminalServices-LocalSessionManager/Operational' '*[System[(EventID=21 or EventID=25)]]') +
              (New-EventTrigger 'Security' $secSelect) +
              (New-EventTrigger 'Application' "*[System[Provider[@Name='chromoting']]]") +
              (New-RepeatTrigger 'PT5M')
  if (Get-WinEvent -ListLog 'OpenSSH/Operational' -ErrorAction SilentlyContinue) { $triggers += New-EventTrigger 'OpenSSH/Operational' '*' }
  Register-AlertTask 'TelegramAlert-RemoteWatch' $triggers 'remote-watch.ps1' 'Parallel' 'PT5M'
}

if (-not $NoToolWatch) {
  Register-AlertTask 'TelegramAlert-ToolWatch' (New-RepeatTrigger 'PT1M') 'tool-watch.ps1' 'IgnoreNew' 'PT2M'
}

# ---------- 4. Confirmation message ----------
if (-not $WhatIfPreference) {
  $text = "$([char]::ConvertFromUtf32(0x2705)) TeleWatch installed on $env:COMPUTERNAME"
  Invoke-RestMethod -Method Post -Uri "https://api.telegram.org/bot$Token/sendMessage" -Body @{ chat_id = $ChatId; text = $text } | Out-Null
  Write-Host 'Done. A confirmation message was sent to Telegram.'
} else {
  Write-Host 'Dry run finished - nothing was changed.'
}
