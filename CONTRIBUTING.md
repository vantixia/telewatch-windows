# Contributing to TeleWatch

Thanks for helping out! Issues and pull requests are welcome.

## Ground rules

- **Keep scripts ASCII-only.** Windows PowerShell 5.1 misreads BOM-less UTF-8. Build emoji with `[char]::ConvertFromUtf32(0x1F7E2)` instead of pasting them.
- **Target Windows PowerShell 5.1** (built in to Windows 10/11). Don't rely on PowerShell 7-only features.
- **Never commit secrets.** `config.json`, logs and state files are in `.gitignore`. Check `git status` before committing.
- **Keep alerts short and scannable**: one emoji, a title, then a few `Label: value` lines.

## Testing your change

1. Syntax-check every script:
   ```powershell
   Get-ChildItem *.ps1, src\*.ps1 | ForEach-Object {
     $e = $null
     [void][Management.Automation.Language.Parser]::ParseFile($_.FullName, [ref]$null, [ref]$e)
     '{0}: {1}' -f $_.Name, $(if ($e.Count) { $e[0].Message } else { 'OK' })
   }
   ```
2. Dry-run the installer. It registers nothing and changes nothing:
   ```powershell
   .\Install.ps1 -WhatIf
   ```
3. For changes to `src\*.ps1`, install on a test machine or VM and trigger the event for real (lock the screen, restart, connect over RDP, ...). Check `C:\ProgramData\TelegramPowerAlert\alert.log` if an alert doesn't arrive.

## Security-sensitive areas

The scripts run as `SYSTEM`. Treat these with extra care and explain the reasoning in your pull request:

- **`Initialize-SecureDir` in `Install.ps1`.** It decides who can write to a folder SYSTEM executes code from. Don't loosen its checks (owner, links, subfolders).
- **Anything that parses data from event logs or remote hosts** (`remote-watch.ps1`). Treat it as untrusted input.
- **Anything that puts new data in alerts.** Alerts leave the machine via Telegram.

## Ideas that would be welcome

- Optional IPv6 source addresses in remote-login alerts (currently ignored by design).
- A configurable time zone instead of the fixed IST.
- Alerts for more remote-access tools, or per-connection alerts where the tool logs them.
- Tests for the parsing helpers.

## Reporting a vulnerability

Please open a private security advisory on GitHub (Security tab) rather than a public issue.
