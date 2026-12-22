# TeleWatch for Windows

Get a **Telegram message** whenever something important happens on your Windows PC: it turns on or off, locks or unlocks, loses internet, or someone connects remotely.

No server, no cloud service, no third-party software. Just PowerShell and Windows Task Scheduler talking to your own Telegram bot.

## What it alerts on

| Alert | Fires when |
|---|---|
| 🟢 **PC is ON** | Windows starts, even before anyone logs in. Shows the real boot time and notes if the network was down. |
| 🔴 **PC is going OFF** | Shutdown or restart begins (says which). |
| 🔒 / 🔓 **Locked / Unlocked** | The session is locked or unlocked. |
| 🟠 **Internet is BACK** | After an outage: when it started, when it ended, how long. |
| 🚨 **Remote Desktop (RDP)** | Someone logs in or reconnects over RDP, with user and source IP. |
| 🔑 **SSH login** | A successful login to the Windows OpenSSH server. |
| 🌐 **Network logon** | Another device logs in over the network (file sharing, WinRM, ...). |
| ⚠️ **Failed remote logins** | Failed attempts from another machine, grouped per IP (max one alert per IP per 5 min). |
| 🚨 / 📴 **Chrome Remote Desktop** | A client connects or disconnects, with Google account and IP. |
| 🛠 **Remote tool started/stopped** | AnyDesk, TeamViewer, UltraViewer, RustDesk, VNC servers, Splashtop, ScreenConnect and similar start or stop. |

All times are shown in **IST** (change the time zone ID in `src\*.ps1` if you want another).
Source IPs are **IPv4 only**; IPv4-mapped IPv6 (`::ffff:1.2.3.4`) is shown as `1.2.3.4`.

## Requirements

- Windows 10 / 11 (works on Home edition, no Group Policy needed)
- Windows PowerShell 5.1 (built in)
- Administrator rights to install
- A Telegram bot: talk to [@BotFather](https://t.me/BotFather), send `/newbot`, copy the token

## Install

```powershell
git clone https://github.com/vantixia/telewatch-windows.git
cd telewatch-windows
# open PowerShell as Administrator, then:
.\Install.ps1
```

The installer asks for your bot token, then prints a one-time code. Send that code to your bot in Telegram and the installer pairs with exactly that chat (so a stranger who messages your bot can't hijack the alerts). It then registers the tasks and sends a confirmation message.

Options:

```powershell
.\Install.ps1 -Token "123:ABC" -ChatId "123456789"   # non-interactive
.\Install.ps1 -NoRemoteWatch    # skip RDP / SSH / network-logon / Chrome Remote Desktop alerts
.\Install.ps1 -NoNetMonitor     # skip internet-outage alerts
.\Install.ps1 -NoToolWatch      # skip remote-tool start/stop alerts
.\Install.ps1 -WhatIf           # dry run, changes nothing
```

If PowerShell blocks the script, run: `powershell -ExecutionPolicy Bypass -File .\Install.ps1`

## Uninstall

```powershell
.\Uninstall.ps1
```

Removes every `TelegramAlert-*` scheduled task and the data folder (which contains the token). Revoke the token in @BotFather with `/revokentoken` if you're done with it.

## How it works

Everything runs as hidden Scheduled Tasks under `SYSTEM`; scripts live in `C:\ProgramData\TelegramPowerAlert`.

| Task | Trigger | Script |
|---|---|---|
| `TelegramAlert-Boot` | system startup | `notify.ps1 -Event boot` |
| `TelegramAlert-Shutdown` | System log event 1074 (User32) | `notify.ps1 -Event shutdown` |
| `TelegramAlert-Lock` / `-Unlock` | session lock / unlock | `notify.ps1 -Event lock/unlock` |
| `TelegramAlert-NetMonitor` | every minute | `netmon.ps1` |
| `TelegramAlert-RemoteWatch` | RDP session, Security 4624/4625, Chrome Remote Desktop and OpenSSH log events, plus a 5-minute catch-up | `remote-watch.ps1` |
| `TelegramAlert-ToolWatch` | every minute | `tool-watch.ps1` |

The installer also turns on Windows' *Logon* audit policy (success and failure) so remote logons are recorded. The uninstaller does not turn that policy back off.

## Security notes

- The bot token is stored in `C:\ProgramData\TelegramPowerAlert\config.json`. The folder's permissions are locked to `SYSTEM` and `Administrators`. Anyone with admin rights on the PC can read it.
- The scripts in that folder run as `SYSTEM`, so the installer refuses to reuse a pre-existing folder that is owned by anyone other than `SYSTEM`/`Administrators`, is a junction, or contains any subfolder or link; it locks the folder before touching its contents and takes ownership of any files already inside.
- Telegram bot messages are not end-to-end encrypted. Alerts contain the PC name, usernames and source IPs.
- If you ever paste your token anywhere public, revoke it with `/revokentoken` in @BotFather and update `config.json`.
- Never commit `config.json`. It's in `.gitignore`.

## Threat model (what TeleWatch can and cannot do)

TeleWatch is a **tripwire for a home or small-office PC**. It tells you about power, network and remote-access activity, including logins and failed logins from other machines, so you notice things you did not do.

- It **does** report activity by remote and non-administrator users, and it is hardened against hostile text in event logs (usernames, SSH lines) and against alert flooding.
- It **tries** to notice event-log tampering (overwritten, cleared or vanished logs) and says so when it does. That detection is best effort.
- It **cannot** protect against someone with **administrator rights on the PC**. An administrator can stop the scheduled tasks, edit the scripts, read the bot token, clear or recreate event logs, or disable the bot. If you suspect that, treat the machine as compromised and rotate the bot token.
- It is not a replacement for endpoint protection, a firewall, or proper log forwarding. For anything that matters, ship logs off the machine.

## Limitations (please read)

- **No alert can be sent while the PC has no internet.** Outages are reported once the connection returns (🟠), with the exact start and end time.
- **Hard power loss, battery death or a crash can't send a 🔴.** You'll see a 🟢 later with no 🔴 before it.
- **Shutdown alert is best-effort.** It fires when shutdown starts; Windows may stop the task if shutdown is extremely fast.
- **Chrome Remote Desktop** logs the client IP with the last number zeroed (e.g. `152.58.86.0`), and when the connection is relayed through Google no client IP is logged at all, so the alert says "hidden".
- **Remote tools other than Chrome Remote Desktop**: you get a start/stop alert for the tool, not per-connection alerts.
- **IPv6 remote sources are ignored by design (IPv4-only alerts).** This is a real detection gap: someone connecting from an IPv6-only address will not trigger RDP / network-logon / failed-login alerts. If your network uses IPv6, don't rely on those alerts alone. Showing IPv6 is a welcome contribution.
- **Network-logon alerts can be chatty** on a PC with file sharing open (port 445). Each user+IP pair is limited to one alert per 10 minutes.
- Remote *outgoing* connections made from the PC are not monitored.

## Files

```
Install.ps1          installer (run as Administrator)
Uninstall.ps1        remover
config.example.json  shape of the config file the installer writes
src/notify.ps1       boot / shutdown / lock / unlock / restored alerts
src/netmon.ps1       internet outage tracking
src/remote-watch.ps1 RDP, SSH, network logons, failed logins, Chrome Remote Desktop
src/tool-watch.ps1   remote-access tool start/stop
```

## Contributing

Issues and pull requests are welcome. Keep scripts ASCII-only (emoji are built with `[char]::ConvertFromUtf32`) so they run correctly under Windows PowerShell 5.1 regardless of file encoding.

## License

[MIT](LICENSE)
