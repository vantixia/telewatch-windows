#Requires -Version 5.1
<#
.SYNOPSIS
  Removes all TeleWatch scheduled tasks and its data folder (including the saved bot token).
  The Windows "Logon" audit policy enabled by the installer is left as-is.
#>
[CmdletBinding(SupportsShouldProcess)]
param()
$ErrorActionPreference = 'Stop'

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin -and -not $WhatIfPreference) { throw 'Run this script from an elevated (Administrator) PowerShell window.' }

foreach ($t in Get-ScheduledTask -TaskName 'TelegramAlert-*' -ErrorAction SilentlyContinue) {
  if ($PSCmdlet.ShouldProcess($t.TaskName, 'Unregister scheduled task')) {
    Unregister-ScheduledTask -TaskName $t.TaskName -Confirm:$false
    Write-Host "removed task: $($t.TaskName)"
  }
}

$dir = Join-Path $env:ProgramData 'TelegramPowerAlert'
if (Test-Path $dir) {
  if ($PSCmdlet.ShouldProcess($dir, 'Delete folder')) {
    Remove-Item $dir -Recurse -Force
    Write-Host "removed folder: $dir"
  }
}
Write-Host 'TeleWatch removed. Remember to revoke the bot token in @BotFather if you no longer need it.'
