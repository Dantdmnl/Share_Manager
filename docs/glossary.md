# Terms explained

Short explanations of the words these pages use, in alphabetical order.

**AutoMap**
:   The small script Share Manager installs when **Map drive persistently (reconnect at logon)**
    is on. It runs each time you sign in and connects your enabled shares. See
    [Reconnect at logon](shares.md#reconnect-at-logon).

**Category**
:   A label you give a share, such as *Home* or *Work*, to filter the list.

**CLI**
:   The command-line interface: Share Manager's menu in a terminal window, used with the
    keyboard. See [Using the CLI](cli.md).

**Credential**
:   A username with its password. Several shares can use the same credential. See
    [Credentials](credentials.md).

**Credential Manager**
:   The place where Windows keeps saved passwords for servers and websites. When reconnect at
    logon is on, Share Manager also saves the password for each server there, so AutoMap can
    connect at logon.

**DPAPI**
:   The Windows Data Protection API. Share Manager uses it to encrypt passwords so that only your
    Windows account on this PC can read them.

**Drive letter**
:   The letter, such as `P:`, under which a share appears in Explorer.

**Execution policy**
:   A Windows PowerShell setting that decides which scripts may run. If it blocks Share Manager,
    see [Getting started](getting-started.md#2-run-it).

**Favorite**
:   A share you marked with a star. Favorites can be shown on their own.

**GUI**
:   The graphical interface: Share Manager's window. See [The window (GUI)](gui.md).

**Mapping**, **map a drive**
:   Connecting a share to a drive letter, so it appears in Explorer like a disk.

**NAS**
:   Network-attached storage: a small file server at home or in the office.

**PowerShell 7**
:   The newer, separately installed version of PowerShell, started with `pwsh`. Share Manager
    uses version 7.5 or later for the Windows 11 style window.

**Red X**
:   Explorer's mark for a mapped drive that is not connected right now, for example because the
    server is off or you are not on the right network.

**Share**
:   A folder on a file server that is shared over the network, such as `\\nas\photos`. In Share
    Manager, a share also has a name, a drive letter and a username.

**SMB**
:   Server Message Block, the protocol Windows uses for file sharing. NAS devices and Samba
    servers speak it too.

**UNC path**
:   The network address of a share: two backslashes, the server name or IP address, and the share
    name, such as `\\nas\photos` or `\\192.168.1.100\share`.

**VPN**
:   A secure connection to a remote network, such as your office network from home. Shares behind
    a VPN can only be reached while it is connected.

**Windows 11 style**
:   The modern (Fluent) Share Manager window. It follows your light or dark mode and needs
    PowerShell 7.5 or later. It also works on Windows 10.

**Windows PowerShell 5.1**
:   The version of PowerShell included in Windows 10 and 11, started with `powershell`. Share
    Manager runs in it without anything extra.

**winget**
:   The Windows Package Manager. Share Manager uses it to install or update PowerShell 7 when
    you agree.
