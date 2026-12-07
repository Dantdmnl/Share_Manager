# Requirements

**For:** anyone who wants to know whether Share Manager runs on their PC, and what it needs from
the network. To install it, go to [Getting started](getting-started.md).

## What you need

| | Needed | Notes |
| --- | --- | --- |
| Windows | Windows 10 or 11 | The Windows 11 style window needs Windows 10 version 1809 (build 17763) or later. |
| PowerShell | Windows PowerShell 5.1 | Included in Windows. Nothing else to install. |
| Rights | A normal user account | No administrator rights. Drives are mapped for your account only. |
| A share | A path such as `\\nas\photos`, with its username and password | Any SMB file server: a NAS, a Windows PC or server, or a Samba server. |
| Optional | PowerShell 7.5 or later | Only for the Windows 11 style window. Share Manager offers to install it with `winget`; see [The window (GUI)](gui.md#windows-11-style-and-powershell-7). |

## What each part uses

| Part | Uses |
| --- | --- |
| Windows Forms window and CLI | Windows PowerShell 5.1 or PowerShell 7. |
| Windows 11 style window | PowerShell 7.5 or later (WPF with Fluent themes, part of .NET 9). With an older PowerShell 7, Share Manager uses the standard window. The standard window (**Classic**, and **Modern** without Windows 11 style) always opens in Windows PowerShell 5.1, also when Share Manager was started in PowerShell 7. |
| Connecting drives | The Windows networking API, as `net use` and Explorer use, for any mapped drive. |
| Reconnect at logon (AutoMap) | A script in your Startup folder, and the password saved in Windows Credential Manager for each server. |
| Passwords | Windows Data Protection API (DPAPI) for your account; see [Credentials](credentials.md). |
| Updates | An internet connection to GitHub, only when you check for updates. |
| Installing PowerShell 7 | `winget` (App Installer from the Microsoft Store). Without it, Share Manager opens Microsoft's download page instead. |

## Network

| From your PC to | Why |
| --- | --- |
| Your file servers, SMB (TCP port 445) | Connecting, checking whether a server is reachable, and opening drives. Through a VPN this works the same way; raise the [network timeouts](preferences.md#network-timeouts) for slow links. |
| `api.github.com` and `github.com` (HTTPS) | Only for **Check for Updates** and installing an update. |

Share Manager does not contact anything else; see [Privacy and data](privacy.md#network-traffic).

## Where it is tested

| Check | Where |
| --- | --- |
| Automatic, on every change | GitHub Actions on Windows: syntax and analyzer, the regression tests in Windows PowerShell 5.1, AutoMap scenarios, and start-up tests of both windows, including the Windows 11 style in PowerShell 7. See [Releases and CI](releases.md). |
| By hand, before each release | Windows 10 and Windows 11, in Windows PowerShell 5.1 and PowerShell 7, at 100% and higher display scaling. |

The automatic checks run on GitHub's Windows Server machines. Share Manager is not tested by hand
on Windows Server, or on Remote Desktop servers shared by several users.
