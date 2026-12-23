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

function Test-TrustedPath([string]$path) {
  # True only if the file and its folder are not links, are owned by SYSTEM/Administrators, and nobody else can write to them.
  $trusted = 'S-1-5-18', 'S-1-5-32-544'
  $writeMask = [Security.AccessControl.FileSystemRights]'WriteData,AppendData,WriteAttributes,WriteExtendedAttributes,Delete,DeleteSubdirectoriesAndFiles,ChangePermissions,TakeOwnership'
  foreach ($p in $path, (Split-Path -Parent $path)) {
    $item = Get-Item -LiteralPath $p -Force -ErrorAction Stop
    if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { return $false }
    $acl = Get-Acl -LiteralPath $p
    if ($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin $trusted) { return $false }
    foreach ($r in $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
      $who = $r.IdentityReference.Value
      if ($r.AccessControlType -eq 'Allow' -and ($r.FileSystemRights -band $writeMask) -and $who -notin $trusted -and $who -ne 'S-1-3-0') { return $false }
    }
  }
  return $true
}

# ---------- 1. Bot token and chat ID ----------
$cfgPath = Join-Path $dir 'config.json'
if (-not $Token -and -not $ChatId) {
  try {
    # Only trust a saved config that nobody but SYSTEM/Administrators could have written; otherwise pair from scratch.
    if (Test-TrustedPath $cfgPath) {
      $old = Get-Content -LiteralPath $cfgPath -Raw -ErrorAction Stop | ConvertFrom-Json
      $Token = [string]$old.token; $ChatId = [string]$old.chat_id
      Write-Host 'Re-using the bot token and chat saved by the previous install.'
    } else { Write-Host 'A saved config exists but is not trusted (wrong owner, links or loose permissions); ignoring it.' -ForegroundColor Yellow }
  } catch { $Token = $null; $ChatId = $null }
}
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
    # Anyone can message a public bot, so never trust "the latest chat". Pair with a one-time code instead.
    $rng = [Security.Cryptography.RandomNumberGenerator]::Create(); $bytes = New-Object byte[] 4; $rng.GetBytes($bytes)
    $code = ([BitConverter]::ToUInt32($bytes, 0) % 1000000).ToString('000000')
    Write-Host ''
    Write-Host "Pairing: in Telegram, send this code to @$($me.username):  $code" -ForegroundColor Yellow
    Write-Host 'Waiting up to 2 minutes...'
    $deadline = (Get-Date).AddMinutes(2)
    while (-not $ChatId -and (Get-Date) -lt $deadline) {
      $hit = (Invoke-RestMethod "https://api.telegram.org/bot$Token/getUpdates").result |
        Where-Object { $_.message.chat.type -eq 'private' -and ([string]$_.message.text).Trim() -eq $code } | Select-Object -Last 1
      if ($hit) {
        $ChatId = [string]$hit.message.chat.id
        Write-Host "Paired with $($hit.message.from.first_name) (@$($hit.message.from.username)), chat $ChatId"
      } else { Start-Sleep -Seconds 3 }
    }
    if (-not $ChatId) { throw 'Pairing timed out. Run again and send the code, or pass -ChatId.' }
  }
} elseif (-not $ChatId) { $ChatId = '0' }
Write-Host "Alerts will go to chat $ChatId"

# ---------- 2. Files (folder locked to SYSTEM + Administrators: it holds the token) ----------
function Assert-NoLinks([string]$path) {
  # Refuse to run recursive ACL/owner changes if anything inside could redirect them (symlinks, junctions, hard links).
  $stack = New-Object Collections.Stack
  $stack.Push($path)
  while ($stack.Count -gt 0) {
    foreach ($i in Get-ChildItem -LiteralPath $stack.Pop() -Force) {
      if ($i.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "Found a link inside the data folder: $($i.FullName). Inspect it, remove it, then re-run." }
      if ($i.PSIsContainer) { $stack.Push($i.FullName) }
      elseif (@(fsutil hardlink list $i.FullName | Where-Object { $_ }).Count -gt 1) { throw "Found a hard link inside the data folder: $($i.FullName). Inspect it, remove it, then re-run." }
    }
  }
}

function Initialize-SecureDir([string]$path) {
  # These scripts run as SYSTEM, so a folder (or file in it) that a normal user could write to is a privilege-escalation path.
  $adminSid = '*S-1-5-32-544'; $systemSid = '*S-1-5-18'
  if (-not (Test-Path -LiteralPath $path)) {
    # Created with its locked ACL in one step. If someone else wins a race and creates it first, this is a no-op
    # and the validation below catches it - so it is always run, whether we created the folder or it already existed.
    $sec = New-Object Security.AccessControl.DirectorySecurity
    $sec.SetAccessRuleProtection($true, $false)
    foreach ($sid in 'S-1-5-18', 'S-1-5-32-544') {
      $rule = New-Object Security.AccessControl.FileSystemAccessRule((New-Object Security.Principal.SecurityIdentifier $sid), 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')
      $sec.AddAccessRule($rule)
    }
    [IO.Directory]::CreateDirectory($path, $sec) | Out-Null
  }
  $item = Get-Item -LiteralPath $path -Force
  if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "$path is a link/junction. Remove it and re-run." }
  $owner = (Get-Acl -LiteralPath $path).GetOwner([Security.Principal.SecurityIdentifier]).Value
  if ($owner -notin 'S-1-5-18', 'S-1-5-32-544') {
    throw "$path already exists and is owned by $owner, not SYSTEM/Administrators. Inspect it, delete it, then re-run."
  }
  # 1. Lock the folder itself first so nobody can add entries (e.g. a junction) while we work on the contents.
  icacls $path /setowner $adminSid | Out-Null
  if ($LASTEXITCODE) { throw "icacls /setowner failed on $path" }
  icacls $path /inheritance:r /grant:r "${systemSid}:(OI)(CI)F" "${adminSid}:(OI)(CI)F" | Out-Null
  if ($LASTEXITCODE) { throw "icacls could not lock $path" }
  # 2. Contents. TeleWatch's folder never has subfolders, and the top level is already locked, so refusing any subfolder
  #    means there is no deeper level an attacker could swap a link into while we work. Files: bail out on links, then
  #    take ownership and reset ACLs (/L = never follow links).
  if (Get-ChildItem -LiteralPath $path -Force -Directory | Select-Object -First 1) {
    throw "Unexpected subfolder inside $path. Inspect the folder, remove it, then re-run."
  }
  Assert-NoLinks $path
  if (Get-ChildItem -LiteralPath $path -Force | Select-Object -First 1) {
    icacls "$path\*" /setowner $adminSid /T /C /L | Out-Null
    if ($LASTEXITCODE) { throw "icacls could not take ownership of the contents of $path" }
    icacls "$path\*" /reset /T /C /L | Out-Null
    if ($LASTEXITCODE) { throw "icacls could not reset permissions inside $path" }
  }
}

if ($PSCmdlet.ShouldProcess($dir, 'Create folder, lock permissions, copy scripts, write config')) {
  Initialize-SecureDir $dir
  # Delete first, then copy: never write through a pre-existing file or hard link.
  foreach ($f in Get-ChildItem (Join-Path $srcDir '*.ps1')) {
    $target = Join-Path $dir $f.Name
    if (Test-Path -LiteralPath $target) { Remove-Item -LiteralPath $target -Force }
    Copy-Item $f.FullName $target
    $o = (Get-Acl -LiteralPath $target).GetOwner([Security.Principal.SecurityIdentifier]).Value
    if ($o -notin 'S-1-5-18', 'S-1-5-32-544') { throw "$target is owned by $o after copy - aborting." }
  }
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
function Register-AlertTask([string]$name, [string]$triggers, [string]$arguments, [string]$policy = 'Parallel', [string]$limit = 'PT10M', [int]$priority = 7) {
  # $arguments is "script.ps1" or "script.ps1 -Param value". Only the script path may be quoted, the parameters must stay outside
  # the quotes (quoting all of it makes PowerShell look for a file literally called "notify.ps1 -Event boot").
  $scriptName, $scriptParams = $arguments -split ' ', 2
  $paramText = if ($scriptParams) { " $scriptParams" } else { '' }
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
    <Priority>$priority</Priority>
    <Hidden>true</Hidden>
  </Settings>
  <Actions Context="Author"><Exec>
    <Command>powershell.exe</Command>
    <Arguments>-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "$dir\$scriptName"$paramText</Arguments>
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
Register-AlertTask 'TelegramAlert-Boot'     '<BootTrigger><Enabled>true</Enabled></BootTrigger>' 'notify.ps1 -Event boot' 'Parallel' 'PT10M' 4
Register-AlertTask 'TelegramAlert-Shutdown' (New-EventTrigger 'System' "*[System[Provider[@Name='User32'] and EventID=1074]]") 'notify.ps1 -Event shutdown' 'Parallel' 'PT10M' 4
Register-AlertTask 'TelegramAlert-Lock'     '<SessionStateChangeTrigger><Enabled>true</Enabled><StateChange>SessionLock</StateChange></SessionStateChangeTrigger>' 'notify.ps1 -Event lock' 'Parallel' 'PT10M' 4
Register-AlertTask 'TelegramAlert-Unlock'   '<SessionStateChangeTrigger><Enabled>true</Enabled><StateChange>SessionUnlock</StateChange></SessionStateChangeTrigger>' 'notify.ps1 -Event unlock' 'Parallel' 'PT10M' 4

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
